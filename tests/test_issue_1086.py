"""Issue #1086 — an entity_overrides term longer than the B-tree index row
(2 704 bytes on (term, entity_type, action)) makes the upsert fail with
"index row size ... exceeds btree version 4 maximum 2704".

The term is capped at the entry points (compute_candidates, add_manual)
with a visible refusal: a warning and a dropped candidate for the
auto-grown ones, a ValueError for a hand-written rule (the API turns it
into a 400).
"""
from __future__ import annotations

import logging

import pytest

from pipeline import promotion as pm
from pipeline.promotion import compute_candidates

# The cap the pipeline enforces, in bytes of the stored (normalised) term.
# Before the fix there is no cap at all; the fallback is what the tests assume.
CAP = getattr(pm, "_MAX_TERM_BYTES", 2048)


def _d(value: str, etype: str, source: str, accepted: int | None, job: str):
    return (value, etype, source, accepted, job)


def _long_rows(n_bytes: int, etype: str = "threat_actor") -> list[tuple]:
    value = "a" * n_bytes
    return [_d(value, etype, "cyner", 0, f"j{i}") for i in range(3)]


# ── compute_candidates ────────────────────────────────────────────────────────

def test_an_overlong_term_never_becomes_a_candidate(caplog):
    with caplog.at_level(logging.WARNING, logger="pipeline.promotion"):
        candidates = compute_candidates(_long_rows(CAP + 1))
    assert candidates == []
    assert any("bytes" in r.message and str(CAP + 1) in r.message for r in caplog.records
               if r.levelno == logging.WARNING)


def test_a_term_at_the_cap_still_becomes_a_candidate():
    [c] = compute_candidates(_long_rows(CAP))
    assert c.action == "deny" and len(c.term.encode("utf-8")) == CAP


def test_the_cap_counts_bytes_not_characters():
    # "é" is two bytes in UTF-8: 1 024 of them sit exactly at the cap, one more is over.
    assert compute_candidates(_long_rows(0, etype="malware")) == []  # sanity: empty value
    rows = [_d("é" * (CAP // 2), "threat_actor", "cyner", 0, f"j{i}") for i in range(3)]
    [c] = compute_candidates(rows)
    assert len(c.term.encode("utf-8")) == CAP
    assert compute_candidates([_d("é" * (CAP // 2 + 1), "threat_actor", "cyner", 0, f"j{i}")
                               for i in range(3)]) == []


# ── apply_candidates on a real store ──────────────────────────────────────────

def test_an_overlong_decision_is_dropped_before_the_upsert(temp_db):
    conn = temp_db.get_conn()
    candidates = compute_candidates(_long_rows(CAP + 500))
    written = pm.apply_candidates(conn, candidates, temp_db.now_iso())
    assert written == 0
    assert pm.list_overrides(conn) == []


def test_a_term_at_the_cap_upserts_fine_on_postgresql(temp_db):
    conn = temp_db.get_conn()
    pm.add_manual(conn, "a" * CAP, "threat_actor", "deny", temp_db.now_iso())
    [row] = pm.list_overrides(conn)
    assert len(row["term"].encode("utf-8")) == CAP


# ── add_manual ────────────────────────────────────────────────────────────────

def test_add_manual_refuses_an_overlong_term_for_both_actions(temp_db):
    conn = temp_db.get_conn()
    for action in ("deny", "promote"):
        with pytest.raises(ValueError, match=str(CAP)):
            pm.add_manual(conn, "a" * (CAP + 1), "threat_actor", action, temp_db.now_iso())
    assert pm.list_overrides(conn) == []


def test_add_manual_accepts_a_term_at_the_cap(temp_db):
    conn = temp_db.get_conn()
    row = pm.add_manual(conn, "a" * CAP, "threat_actor", "deny", temp_db.now_iso())
    assert len(row["term"].encode("utf-8")) == CAP
