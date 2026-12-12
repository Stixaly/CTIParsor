"""The eight bugs of the 2026-12-12 bug hunt, each pinned by a test that fails without its fix."""
from __future__ import annotations

from pipeline import ioc_role
from pipeline.funnel import stage_volumes

# --- 1. the funnel counts every IoC Stage 3 did not offer the model, not 1 ----------

def test_the_funnel_counts_every_omitted_ioc():
    stages = [{"stage": "3", "status": "ran", "counts": {"llm_calls": 1, "ioc_omitted": 12}}]
    by = {r["stage"]: r for r in stage_volumes(stages, None)}
    assert by["3"]["removed"] == {"ioc_omitted": 12}


# --- 3. the offset map has one entry per normalised character after an https scheme --

def test_the_offset_map_stays_aligned_after_every_scheme():
    for text in ("https://evil.com", "hxxps://evil.com", "http://evil.com", "hxxp://evil.com",
                 "see HTTPS://a.example and hxxps[:]//b.example then c.example"):
        norm, imap = ioc_role._norm_with_map(text)
        assert len(norm) == len(imap), text


def test_a_url_after_an_https_url_is_located_at_its_own_offset():
    # (a domain inside a URL is not a mention of its own: the "/" before it is word-ish)
    for text in ("https://a.example/x then https://b.example/y",
                 "hxxps://a.example/x then hxxps://b.example/y"):
        ctx = ioc_role.ReportContext(text)
        second = text.index("then ") + 5
        assert ctx.mention_positions(text[second:]) == [second], text


def test_the_window_after_several_https_urls_is_not_shifted():
    text = "https://a.example https://b.example https://c.example dropped by the loader 10.0.0.1"
    ctx = ioc_role.ReportContext(text)
    assert ctx.mention_positions("10.0.0.1") == [text.index("10.0.0.1")]


# --- 5. a Suricata rule's description keeps every metadata option, not the last ------

def test_the_suricata_description_keeps_every_metadata_option():
    from pathlib import Path

    from pipeline.detection.suricata import SuricataAdapter

    line = ('alert tcp any any -> any any (msg:"x"; metadata:created_at 2024_01_01; '
            'sid:1000001; metadata:signature_severity Major; rev:1;)')
    rule = SuricataAdapter()._to_rule(line, Path("t.rules"), 1, "et", "MIT")
    assert rule is not None
    assert "created_at 2024_01_01" in rule.description
    assert "signature_severity Major" in rule.description


# --- 8. a hash the layout wrapped still gets the sentence it sits in ------------------

def test_a_wrapped_hash_gets_its_context():
    from models.schemas import EntityType, RawEntity
    from pipeline.stage2_extraction import _attach_mention_context

    sha = "a" * 40 + "b" * 24
    text = f"Intro.\n\nThe dropper has SHA-256 {sha[:40]}\n{sha[40:]} and runs at boot."
    e = RawEntity(value=sha, entity_type=EntityType.SHA256)
    _attach_mention_context(text, [e])
    assert "dropper" in e.context


# --- 4. a failed swap of a fetched corpus keeps the previous copy ---------------------

def _tarball_corpus(tmp_path, monkeypatch):
    import io
    import tarfile

    import pipeline.detection.sync as sync_mod
    from pipeline import web_capture

    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        data = b"alert tcp any any -> any any (sid:1;)\n"
        info = tarfile.TarInfo(name="rules/new.rules")
        info.size = len(data)
        tar.addfile(info, io.BytesIO(data))
    archive = buf.getvalue()

    def fake_download(url, dest, *, timeout):
        dest.write_bytes(archive)
        return len(archive)

    monkeypatch.setattr(web_capture, "_resolve_all", lambda host: ["93.184.216.34"])
    monkeypatch.setattr(sync_mod, "_download", fake_download)
    monkeypatch.setattr(sync_mod, "_fetch_text", lambda url, timeout: None)
    monkeypatch.setattr(sync_mod, "validate_url", lambda url: url)
    dest = tmp_path / "et"
    (dest / "rules").mkdir(parents=True)
    (dest / "rules" / "old.rules").write_text("old", encoding="utf-8")
    return sync_mod, {"name": "et", "path": str(dest), "tarball": "https://x/e.tar.gz"}, dest


def test_a_failed_swap_keeps_the_previous_corpus(tmp_path, monkeypatch):
    from pathlib import Path

    sync_mod, corpus, dest = _tarball_corpus(tmp_path, monkeypatch)
    real_rename = Path.rename

    def rename(self, target):
        if self.name.endswith(".staging"):
            raise OSError("disk full")
        return real_rename(self, target)

    monkeypatch.setattr(Path, "rename", rename)
    ok, _detail = sync_mod.fetch_tarball(corpus)
    assert not ok
    assert (dest / "rules" / "old.rules").read_text(encoding="utf-8") == "old"
    assert not (tmp_path / ".et.previous").exists()


def test_a_successful_swap_leaves_only_the_new_corpus(tmp_path, monkeypatch):
    sync_mod, corpus, dest = _tarball_corpus(tmp_path, monkeypatch)
    ok, detail = sync_mod.fetch_tarball(corpus)
    assert ok, detail
    assert (dest / "rules" / "new.rules").exists()
    assert not (dest / "rules" / "old.rules").exists()
    assert not (tmp_path / ".et.previous").exists()
    assert not (tmp_path / ".et.staging").exists()


# --- 6. a backfill stopped half-way leaves the Sigma atoms as they were ---------------

def test_a_failed_atom_backfill_rolls_back_its_delete(temp_db, monkeypatch):
    import pytest

    import scripts.build_rule_atoms as bra
    from models.detection import DetectionRule
    from pipeline.detection.store import replace_corpus_rules

    temp_db.get_conn()
    rconn = temp_db.get_rule_conn()
    rules = [DetectionRule(id=f"sig:{n}", corpus="sig", title=f"r{n}", raw=f"title: r{n}\n",
                           atoms=[("process", f"evil{n}.exe")]) for n in (1, 2)]
    replace_corpus_rules(rconn, "sig", rules)

    def count():
        return rconn.execute("SELECT COUNT(*) FROM rule_atoms WHERE rule_id LIKE 'sig:%'").fetchone()[0]
    before = count()
    assert before == 2

    calls = {"n": 0}

    def extract(doc):
        calls["n"] += 1
        if calls["n"] == 2:
            raise RuntimeError("stopped half-way")
        return []
    monkeypatch.setattr(bra, "extract_atoms", extract)
    with pytest.raises(RuntimeError):
        bra.backfill(rconn, progress=lambda _m: None)
    assert count() == before


# --- 7. a job that never reached the queue is failed, not left "uploaded" -------------

def _start_with(temp_db, tmp_path, monkeypatch, run):
    import api.worker
    from api.routes._common import start_job

    temp_db.get_conn()
    dest = tmp_path / "job-x.txt"
    dest.write_text("report", encoding="utf-8")
    monkeypatch.setattr(api.worker, "run_pipeline_async", run)
    return lambda: start_job("job-x", dest, "r.txt", None, None), dest


def _status(temp_db):
    with temp_db.get_conn() as conn:
        return conn.execute("SELECT status FROM jobs WHERE id='job-x'").fetchone()[0]


def test_a_database_error_before_the_queue_fails_the_job(temp_db, tmp_path, monkeypatch):
    import pytest
    from fastapi import HTTPException

    def run(job_id, file_path, filename):
        raise RuntimeError("database went away")
    start, dest = _start_with(temp_db, tmp_path, monkeypatch, run)
    with pytest.raises(HTTPException) as caught:
        start()
    assert caught.value.status_code == 503
    assert _status(temp_db) == "failed"
    assert not dest.exists()


def test_an_error_after_the_job_is_queued_answers_queued(temp_db, tmp_path, monkeypatch):
    from api.db import set_job_status

    def run(job_id, file_path, filename):
        set_job_status(job_id, "queued")
        raise RuntimeError("progress event failed")
    start, dest = _start_with(temp_db, tmp_path, monkeypatch, run)
    assert start()["status"] == "queued"
    assert _status(temp_db) == "queued"
    assert dest.exists()


# --- 2. a dropped column of a keyless table is one difference, not every row ----------

def _keyless(rows, columns):
    from scripts import migration_compare as mc
    return mc.Table(dict(columns), (), mc._keyed(rows, (), tuple(columns)))


def test_a_dropped_column_of_a_keyless_table_does_not_lose_its_rows():
    from scripts import migration_compare as mc

    before = {"log": _keyless([{"job": "a", "msg": "x", "extra": 1}, {"job": "b", "msg": "y", "extra": 2}],
                              {"job": "text", "msg": "text", "extra": "integer"})}
    after = {"log": _keyless([{"job": "a", "msg": "x"}, {"job": "b", "msg": "y"}],
                             {"job": "text", "msg": "text"})}
    result = mc.compare(before, after, strict=True)
    lines = [d.line() for d in result.differences]
    assert len(lines) == 1 and "column dropped" in lines[0], lines


def test_a_changed_value_of_a_keyless_table_is_still_caught():
    from scripts import migration_compare as mc

    before = {"log": _keyless([{"job": "a", "msg": "x", "extra": 1}],
                              {"job": "text", "msg": "text", "extra": "integer"})}
    after = {"log": _keyless([{"job": "a", "msg": "CHANGED"}], {"job": "text", "msg": "text"})}
    lines = [d.line() for d in mc.compare(before, after).differences]
    assert any("row missing" in line for line in lines), lines


def test_a_corpus_left_only_aside_by_a_dead_run_is_put_back(tmp_path, monkeypatch):
    sync_mod, corpus, dest = _tarball_corpus(tmp_path, monkeypatch)
    dest.rename(tmp_path / ".et.previous")          # the run died between the two renames

    def fail(url, dest, *, timeout):
        raise OSError("network down")
    monkeypatch.setattr(sync_mod, "_download", fail)
    sync_mod.fetch_tarball(corpus)
    assert (dest / "rules" / "old.rules").read_text(encoding="utf-8") == "old"


def test_a_hash_wrapped_early_is_found_by_a_short_prefix():
    from models.schemas import EntityType, RawEntity
    from pipeline.stage2_extraction import _attach_mention_context

    sha = "c" * 12 + "d" * 52
    text = f"Intro.\n\nThe loader has SHA-256 {sha[:12]}\n{sha[12:]} and exits."
    e = RawEntity(value=sha, entity_type=EntityType.SHA256)
    _attach_mention_context(text, [e])
    assert "loader" in e.context


def test_a_value_absent_from_the_text_gets_no_context():
    from models.schemas import EntityType, RawEntity
    from pipeline.stage2_extraction import _attach_mention_context

    e = RawEntity(value="e" * 64, entity_type=EntityType.SHA256)
    _attach_mention_context("Nothing here but words.", [e])
    assert e.context == ""
