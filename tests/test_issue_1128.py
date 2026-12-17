"""Issue #1128 — the entity_overrides cache must not hide the table from a
running process.

Two defects, each reproduced red against 7de4ef2f:

1. a failed read of the active rows was cached (`lru_cache`): an empty list
   stayed even when the store came back, and the failure was logged at debug
   only;
2. a row activated by ANOTHER process (API_WORKERS>1, or a script writing to
   the store directly) was invisible until this process restarted, because
   the list was read once per process.

The contract under test now: the active rows are re-read at the start of every
traitement (Stage 2b's entry point) and every finalize (`without_denied_listed`,
the finalize's first read of the lists), once per bundle — every reader of one
bundle sees the same version — and a failed read is never cached (a warning
when a store is configured, silent for a CLI without one).
"""
from __future__ import annotations

import logging
import multiprocessing as mp
import sys
import time
from uuid import uuid4

import psycopg

import api.db as db
import pipeline.overrides as ov
from models.schemas import EntityType, RawEntity
from pipeline import promotion as pm
from pipeline import stage2b_gazetteer as gaz
from pipeline.stage3_llm import LLMEnrichmentResult


def _other_process_write(temp_db, term: str, entity_type: str, action: str, display: str | None = None) -> None:
    """Insert an ACTIVE row through a separate connection — what another
    process (a second API worker, or an operator in psql) does while this one
    keeps running."""
    conn = psycopg.connect(db.DATABASE_URL, autocommit=True)
    try:
        conn.execute(f'SET search_path TO "{db._PG_SCHEMA}"')
        conn.execute(
            "INSERT INTO entity_overrides (id, term, entity_type, action, status, display, origin, "
            "created_at, updated_at) VALUES (%s,%s,%s,%s,'active',%s,'manual',%s,%s)",
            (str(uuid4()), term.strip().lower(), entity_type, action, display or term.strip(),
             db.now_iso(), db.now_iso()),
        )
    finally:
        conn.close()


def _llm() -> LLMEnrichmentResult:
    return LLMEnrichmentResult(malware_families=["Emotet"], threat_actors=["APT29"])


# ── Defect 1: a failed read is never cached, and it is visible ───────────────

def test_a_failed_read_is_never_cached_and_warns_when_a_store_is_configured(temp_db, monkeypatch, caplog):
    pm.add_manual(temp_db.get_conn(), "Emotet", "malware", "deny", temp_db.now_iso())
    ov.reload()

    real_get_conn = db.get_conn
    calls = {"n": 0}

    def flaky():
        calls["n"] += 1
        if calls["n"] == 1:
            raise RuntimeError("store down")
        return real_get_conn()

    monkeypatch.setattr(db, "get_conn", flaky)
    with caplog.at_level(logging.WARNING):
        assert ov.denied_keys() == frozenset()          # fail-soft: nothing acts
    warnings = [r for r in caplog.records
                if r.name == "pipeline.overrides" and r.levelno == logging.WARNING]
    assert warnings, "a failed read with a store configured must log a warning"

    monkeypatch.setattr(db, "get_conn", real_get_conn)
    # the next read — same bundle — succeeds and returns the real list:
    assert ov.is_denied("Emotet", "malware") is True
    assert ("emotet", "malware") in ov.denied_keys()


def test_a_cli_without_a_store_stays_silent(monkeypatch, caplog):
    monkeypatch.setattr(db, "DATABASE_URL", None)
    db.reset_connections()
    ov.reload()
    with caplog.at_level(logging.DEBUG):
        assert ov.denied_keys() == frozenset()
        assert ov.promoted_entries() == []
        assert ov.is_denied("Emotet", "malware") is False
    assert not [r for r in caplog.records
                if r.name == "pipeline.overrides" and r.levelno >= logging.WARNING]


# ── Defect 2: another process's row is seen at the next traitement / finalize ──

def test_the_next_traitement_sees_a_row_another_process_activated(temp_db):
    ov.reload()
    assert ov.denied_keys() == frozenset()
    assert "WannaCry" in {e.value for e in gaz.match_gazetteer("WannaCry was used.")}
    assert "ARGUEPATCH" not in {e.value for e in gaz.match_gazetteer("The ARGUEPATCH loader.")}

    _other_process_write(temp_db, "WannaCry", "malware", "deny")
    _other_process_write(temp_db, "ArguePatch", "malware", "promote", display="ARGUEPATCH")

    # the next traitement (Stage 2b's entry) re-reads the list once:
    ents = gaz.match_gazetteer("WannaCry was used; so was the ARGUEPATCH loader.")
    values = {e.value for e in ents}
    assert "WannaCry" not in values                       # the new deny row acts
    assert "ARGUEPATCH" in values                        # the new promote row is in the gazetteer
    assert ov.is_denied("WannaCry", "malware") is True


def test_the_next_finalize_sees_a_row_another_process_activated(temp_db):
    ov.reload()
    kept, removed = ov.without_denied_listed(_llm())
    assert removed == () and kept.malware_families == ["Emotet"]

    _other_process_write(temp_db, "Emotet", "malware", "deny")

    # without_denied_listed is the finalize's first read of the lists (api/worker.py):
    kept, removed = ov.without_denied_listed(LLMEnrichmentResult(
        malware_families=["Emotet", "APT29"], threat_actors=["APT29"]))
    assert kept.malware_families == ["APT29"]
    assert removed == (("Emotet", "malware"),)


def test_the_whole_bundle_sees_one_version(temp_db):
    _other_process_write(temp_db, "Emotet", "malware", "deny")
    # a traitement starts (Stage 2b's entry point): the list is read once for this bundle
    assert "Emotet" not in {e.value for e in gaz.match_gazetteer("Emotet was used.")}
    first = ov.denied_keys()
    assert ("emotet", "malware") in first

    # the table changes mid-bundle: every reader of THIS bundle still sees `first`
    _other_process_write(temp_db, "WannaCry", "malware", "deny")
    assert ov.denied_keys() == first
    assert ov.is_denied("WannaCry", "malware") is False
    ents = [RawEntity(value="WannaCry", entity_type=EntityType.MALWARE, confidence=0.9, source="cyner")]
    assert ov.drop_denied(ents) == ents
    # Stage 4 of the same run reads the same version through without_denied_listed:
    kept, removed = ov.without_denied_listed(LLMEnrichmentResult(malware_families=["WannaCry"]))
    assert removed == () and kept.malware_families == ["WannaCry"]

    # the next bundle re-reads, once:
    ov.begin_bundle()
    assert ("wannacry", "malware") in ov.denied_keys()
    assert ov.is_denied("WannaCry", "malware") is True
    assert ov.drop_denied(ents) == []


# ── Two real processes ────────────────────────────────────────────────────────

def _child_entry(pipe) -> None:
    import os

    import api.db as db
    db.reset_connections()               # the forked fd must not be shared with the parent
    import pipeline.overrides as ov
    from pipeline import stage2b_gazetteer as gaz
    from pipeline.stage3_llm import LLMEnrichmentResult

    try:
        ov.reload()
        pipe.send(("cached", len(ov.denied_keys())))
        pipe.recv()                      # the parent activated a row in the store meanwhile

        # a finalize starts in THIS process (its first read of the lists):
        _kept, removed = ov.without_denied_listed(LLMEnrichmentResult(malware_families=["WannaCry"]))
        pipe.send(("finalize", removed == (("WannaCry", "malware"),)))

        # a new traitement starts in THIS process (Stage 2b's entry point):
        ents = gaz.match_gazetteer("WannaCry was used by the Lazarus Group.")
        pipe.send(("traitement", ov.is_denied("WannaCry", "malware"), sorted(e.value for e in ents)))
    finally:
        pipe.close()
        os._exit(0)                       # skip pytest's atexit handlers in the fork


def _recv(pipe, timeout: float = 120):
    if not pipe.poll(timeout):
        raise TimeoutError("the child process did not answer")
    return pipe.recv()


def test_two_processes_the_running_one_sees_the_row_the_other_activated(temp_db):
    ov.reload()
    assert ov.denied_keys() == frozenset()

    ctx = mp.get_context("fork")
    parent, child = ctx.Pipe()
    proc = ctx.Process(target=_child_entry, args=(child,))
    proc.start()
    try:
        kind, n = _recv(parent)
        assert (kind, n) == ("cached", 0)           # the child read the empty list once

        _other_process_write(temp_db, "WannaCry", "malware", "deny")   # "the other process" writes
        parent.send("go")

        kind, ok = _recv(parent)
        assert kind == "finalize" and ok is True, "the child's next finalize must re-read the list"

        kind, denied, values = _recv(parent)
        assert kind == "traitement"
        assert denied is True, "the child's next traitement must re-read the list"
        assert "WannaCry" not in values and "Lazarus Group" in values
    finally:
        parent.close()
        proc.join(60)
    assert proc.exitcode == 0


# ── The finalize script re-reads at each run ─────────────────────────────────

def test_promote_overrides_rereads_the_list_at_each_run(temp_db, monkeypatch, capsys):
    import scripts.promote_overrides as po

    seen: list[set[str]] = []
    real = ov.promoted_entries

    def spy():
        entries = real()
        seen.append({e["name"] for e in entries})
        return entries

    monkeypatch.setattr(ov, "promoted_entries", spy)
    monkeypatch.setattr(sys, "argv", ["promote_overrides", "--json"])
    assert po.main() == 0
    assert seen[-1] == set()

    _other_process_write(temp_db, "ArguePatch", "malware", "promote", display="ARGUEPATCH")
    assert po.main() == 0                      # same process, second run
    assert "arguepatch" in seen[-1], "the script must re-read the list at the start of every run"
    capsys.readouterr()


# ── The cost of the re-read on a large list ──────────────────────────────────

def test_the_cost_of_rereading_a_large_list(temp_db):
    conn = temp_db.get_conn()
    now = temp_db.now_iso()
    conn.executemany(
        "INSERT INTO entity_overrides (id, term, entity_type, action, status, display, origin, "
        "created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?)",
        [(str(uuid4()), f"term-{i:05d}", "malware", "deny", "active", f"Term {i:05d}", "manual", now, now)
         for i in range(5000)],
    )
    conn.commit()

    ov.reload()
    t0 = time.perf_counter()
    cold = ov.denied_keys()
    t_cold = time.perf_counter() - t0

    t0 = time.perf_counter()
    warm = ov.denied_keys()
    t_warm = time.perf_counter() - t0

    ov.begin_bundle()                              # the next bundle starts: one re-read
    t0 = time.perf_counter()
    again = ov.denied_keys()
    t_reread = time.perf_counter() - t0

    assert len(cold) == 5000 and warm == cold == again
    assert t_warm < t_cold, "a read inside the bundle must cost no query"
    assert t_reread < 5.0, f"one full re-read of 5000 rows took {t_reread:.2f}s"
    print(f"\n[1128] 5000 active rows: first read {t_cold * 1000:.1f} ms, "
          f"re-read at begin_bundle {t_reread * 1000:.1f} ms, cached read {t_warm * 1e6:.0f} us")


# ── Race: a bundle begun while a read is in flight ───────────────────────────

def test_a_begin_during_a_read_does_not_pin_the_old_result_to_the_new_bundle(temp_db, monkeypatch):
    """One process serves bundle exports and override mutations from a thread
    pool: a begin_bundle() (a PATCH route's reload()) can land while a read is in
    flight.  The in-flight result belongs to the bundle the read STARTED in — it
    must not be cached as the new bundle's version, or a row another process
    activated meanwhile stays invisible for that whole bundle (#1128 defect 2,
    in-process).  The interleaving is simulated deterministically: the fake read
    begins a bundle itself, mid-read, as another thread would."""
    _other_process_write(temp_db, "Emotet", "malware", "deny")
    ov.reload()

    real = ov._read_active
    calls = {"n": 0}

    def interleaved():
        calls["n"] += 1
        if calls["n"] == 1:
            ov.begin_bundle()      # another thread's reload() lands mid-read
            _other_process_write(temp_db, "WannaCry", "malware", "deny")
            return (frozenset({("emotet", "malware")}), ())   # what the store answered before
        return real()

    monkeypatch.setattr(ov, "_read_active", interleaved)
    first = ov.denied_keys()
    assert first == frozenset({("emotet", "malware")})
    keys = ov.denied_keys()        # the bundle begin_bundle() opened mid-read
    assert ("wannacry", "malware") in keys, \
        "the new bundle must re-read the table; the in-flight read belongs to the old bundle"


# ── No credential leak in the failure log ────────────────────────────────────

def test_a_failed_read_never_logs_the_store_url(monkeypatch, caplog):
    """backend_from_url puts the whole DATABASE_URL (password included) in its
    ValueError; the read-failure warning must not repeat it."""
    monkeypatch.setattr(db, "DATABASE_URL", "mysql://analyst:Sup3rSecretPw@db.internal:5432/ctiparsor")
    db.reset_connections()
    ov.reload()
    with caplog.at_level(logging.WARNING):
        assert ov.denied_keys() == frozenset()
    warnings = [r for r in caplog.records
                if r.name == "pipeline.overrides" and r.levelno == logging.WARNING]
    assert warnings, "a failed read with a store configured must still log a warning"
    text = "\n".join(r.getMessage() for r in caplog.records)
    assert "Sup3rSecretPw" not in text, "the store URL (password) must not reach the logs"
    assert "db.internal" not in text


# ── Security review (secrev-1128): the failure warning must never carry the store secret ──

def test_a_failed_read_never_logs_a_repr_escaped_password(monkeypatch, caplog):
    """backend_from_url reports a bad scheme as {url!r}: a password holding a quote
    or a backslash is repr-escaped there, so the raw DATABASE_URL is NOT a substring
    of the message and a plain str.replace misses it — the password would reach the
    warning log."""
    monkeypatch.setattr(db, "DATABASE_URL", "mysql://analyst:S3cr3t\\X@db.internal:5432/ctiparsor")
    db.reset_connections()
    ov.reload()
    with caplog.at_level(logging.WARNING):
        assert ov.denied_keys() == frozenset()
    warnings = [r for r in caplog.records
                if r.name == "pipeline.overrides" and r.levelno >= logging.WARNING]
    assert warnings, "a failed read with a store configured must still log a warning"
    text = "\n".join(r.getMessage() for r in caplog.records)
    assert "S3cr3t" not in text, "a repr-escaped password must not reach the logs"
    assert "db.internal" not in text


# ── Security review (secrev-1128): fail-soft must leave a trace in the stage report ──

def test_an_unreadable_overrides_list_is_flagged_in_the_stage2b_report(temp_db, monkeypatch, caplog):
    """When the list is unreadable, no deny/promote row acts for the bundle (fail-soft,
    a warning in the logs) — the stage-2b report must say so too, or a denied name
    ships with no visible trace (#1128)."""
    from pipeline import gazetteer_policy as gp

    ov.reload()

    def boom():
        raise RuntimeError("store down")

    monkeypatch.setattr(ov, "_read_active", boom)
    with caplog.at_level(logging.WARNING):
        _ents, trace = gaz.match_gazetteer_traced("WannaCry was used by the Lazarus Group.")
    assert any(r.name == "pipeline.overrides" and r.levelno >= logging.WARNING for r in caplog.records)
    assert gp.summary(trace).get("policy_overrides_unreadable") == 1, \
        "stage 2b's report counts must flag that the overrides list was unreadable"
