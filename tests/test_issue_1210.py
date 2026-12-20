"""A rule field holding a NUL byte or a lone UTF-16 surrogate must not fail the rebuild (#1210).

PostgreSQL TEXT refuses a NUL byte (a psycopg.DataError at the INSERT of the
store) and a lone surrogate cannot even be encoded to UTF-8: one such field in
one rule used to abort the whole corpus transaction, so the rebuild route
answered 500 and every corpus after the guilty one was never re-ingested. The
store applies the same rule as `storable_text` (api/routes/_common.py) before
the INSERT: the entry is skipped, with its reason in the summary's
`file_errors`, and the rebuild answers its summary.
"""
from __future__ import annotations

import api.routes.settings as settings_mod
from models.detection import DetectionRule
from pipeline.detection.builder import rebuild_store
from pipeline.detection.store import corpus_counts, replace_corpus_rules

_GOOD_SIGMA = (
    "title: Good Rule\n"
    "id: 11111111-0000-0000-0000-0000000000aa\n"
    "logsource: {product: windows}\n"
    "detection:\n"
    "  selection: {Image: good-marker}\n"
    "  condition: selection\n"
)

# PyYAML reads the double-quoted escape \0 as a real NUL byte in the id.
_NUL_ID_SIGMA = (
    "title: Nul Id Rule\n"
    'id: "a\\0b"\n'
    "logsource: {product: windows}\n"
    "detection:\n"
    "  selection: {Image: nul-marker}\n"
    "  condition: selection\n"
)

# PyYAML reads the double-quoted escape \ud800 as a lone UTF-16 surrogate in the id.
_SURROGATE_ID_SIGMA = (
    "title: Surrogate Id Rule\n"
    'id: "\\ud800"\n'
    "logsource: {product: windows}\n"
    "detection:\n"
    "  selection: {Image: surrogate-marker}\n"
    "  condition: selection\n"
)

_GOOD_SURICATA = b'alert tcp any any -> any any (msg:"Good"; sid:1000002; rev:1;)\n'
# A real 0x00 byte inside the msg: `raw=line` and `title` carry it to the store.
_NUL_SURICATA = b'alert tcp any any -> any any (msg:"nu\x00l"; sid:1000001; rev:1;)\n'


def _config(tmp_path, clone, entries) -> str:
    """A registry file whose corpora point at local clones under `tmp_path`."""
    lines = ["corpora:\n"]
    for name, adapter, sub in entries:
        lines.append(
            f"  - name: {name}\n    adapter: {adapter}\n"
            f"    path: {(clone / sub).as_posix()}\n    license: proprietary\n    enabled: true\n"
        )
    cfg = tmp_path / "detection_corpora.yaml"
    cfg.write_text("".join(lines), encoding="utf-8")
    return cfg.as_posix()


def _rule_conn(temp_db):
    temp_db.get_conn()          # job store
    return temp_db.get_rule_conn()


def _stored_ids(conn) -> list[str]:
    return [r[0] for r in conn.execute("SELECT id FROM detection_rules ORDER BY id").fetchall()]


def test_store_skips_a_rule_with_a_nul_or_surrogate_field_and_reports_the_reason_issue_1210(temp_db):
    conn = _rule_conn(temp_db)
    good = DetectionRule(id="c:good", corpus="c", title="good", raw="ok")
    nul_id = DetectionRule(id="c:bad\x00id", corpus="c", title="bad", raw="x")
    surrogate_title = DetectionRule(id="c:surr", corpus="c", title="bad \ud800 title", raw="y")
    skipped: list[tuple[str, str]] = []

    written = replace_corpus_rules(
        conn, "c", [good, nul_id, surrogate_title],
        on_skipped=lambda where, reason: skipped.append((where, reason)),
    )

    assert written == 1                                   # only the storable rule is written
    assert _stored_ids(conn) == ["c:good"]
    assert len(skipped) == 2
    reasons = " ".join(reason for _where, reason in skipped)
    assert "NUL" in reasons and "surrogate" in reasons


def test_rebuild_skips_sigma_rules_with_nul_or_surrogate_id_and_keeps_the_rest_issue_1210(temp_db, tmp_path):
    clone = tmp_path / "clone"
    clone.mkdir()
    (clone / "good.yml").write_text(_GOOD_SIGMA, encoding="utf-8")
    (clone / "bad.yml").write_text(_NUL_ID_SIGMA, encoding="utf-8")
    (clone / "surr.yml").write_text(_SURROGATE_ID_SIGMA, encoding="utf-8")
    config = _config(tmp_path, clone, [("demo", "sigma", ".")])
    conn = _rule_conn(temp_db)

    summary = rebuild_store(conn, config)                 # must not raise

    assert summary["written"] == {"demo": 1}
    assert summary["total"] == 1
    assert _stored_ids(conn) == ["demo:11111111-0000-0000-0000-0000000000aa"]
    assert {row["corpus"]: row["rules"] for row in corpus_counts(conn)} == {"demo": 1}
    errors = summary["file_errors"]["demo"]
    assert sorted(e["path"] for e in errors) == ["bad.yml", "surr.yml"]
    by_path = {e["path"]: e["error"] for e in errors}
    assert "NUL" in by_path["bad.yml"]
    assert "surrogate" in by_path["surr.yml"]


def test_rebuild_ingests_the_corpus_after_the_guilty_one_issue_1210(temp_db, tmp_path):
    """On the base the DataError aborted the rebuild: 'later' was never re-ingested."""
    clone = tmp_path / "clone"
    (clone / "demo").mkdir(parents=True)
    (clone / "later").mkdir(parents=True)
    (clone / "demo" / "good.yml").write_text(_GOOD_SIGMA, encoding="utf-8")
    (clone / "demo" / "bad.yml").write_text(_NUL_ID_SIGMA, encoding="utf-8")
    (clone / "later" / "rule.yml").write_text(
        _GOOD_SIGMA.replace("11111111-0000-0000-0000-0000000000aa", "22222222-0000-0000-0000-0000000000bb"),
        encoding="utf-8",
    )
    config = _config(tmp_path, clone, [("demo", "sigma", "demo"), ("later", "sigma", "later")])
    conn = _rule_conn(temp_db)

    summary = rebuild_store(conn, config)

    assert summary["written"] == {"demo": 1, "later": 1}
    assert summary["total"] == 2
    assert sorted(_stored_ids(conn)) == [
        "demo:11111111-0000-0000-0000-0000000000aa",
        "later:22222222-0000-0000-0000-0000000000bb",
    ]
    assert [e["path"] for e in summary["file_errors"]["demo"]] == ["bad.yml"]


def test_rebuild_skips_a_suricata_rule_with_a_nul_byte_issue_1210(temp_db, tmp_path):
    clone = tmp_path / "clone"
    clone.mkdir()
    (clone / "bad.rules").write_bytes(_GOOD_SURICATA + _NUL_SURICATA)
    config = _config(tmp_path, clone, [("et", "suricata", ".")])
    conn = _rule_conn(temp_db)

    summary = rebuild_store(conn, config)                 # must not raise

    assert summary["written"] == {"et": 1}
    assert _stored_ids(conn) == ["et:1:1000002"]
    errors = summary["file_errors"]["et"]
    assert [e["path"] for e in errors] == ["bad.rules:2"]  # source_ref is "<path>:<lineno>"
    assert "NUL" in errors[0]["error"]


def test_rebuild_route_answers_its_summary_not_a_500_issue_1210(temp_db, temp_db_client, tmp_path, monkeypatch):
    clone = tmp_path / "clone"
    clone.mkdir()
    (clone / "good.yml").write_text(_GOOD_SIGMA, encoding="utf-8")
    (clone / "bad.yml").write_text(_NUL_ID_SIGMA, encoding="utf-8")
    cfg = tmp_path / "detection_corpora.yaml"
    cfg.write_text(
        "corpora:\n  - name: demo\n    adapter: sigma\n"
        f"    path: {clone.as_posix()}\n    license: proprietary\n    enabled: true\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(settings_mod, "_CONFIG", cfg)

    response = temp_db_client.post("/api/settings/corpora/rebuild")

    assert response.status_code == 200, response.text
    body = response.json()
    assert body["written"] == {"demo": 1}
    assert body["total"] == 1
    assert [e["path"] for e in body["file_errors"]["demo"]] == ["bad.yml"]
    assert "NUL" in body["file_errors"]["demo"][0]["error"]
