"""scripts/build_rule_atoms.py (#1614): a re-run leaves no stale platform behind, and a
Sigma body it cannot re-parse keeps the atoms it already had."""
from __future__ import annotations

import scripts.build_rule_atoms as bra
from models.detection import DetectionRule
from pipeline.detection.store import replace_corpus_rules


def _scalar(rconn, sql, *args):
    return rconn.execute(sql, args).fetchone()[0]


def test_a_rule_that_lost_its_platform_is_cleared(temp_db):
    temp_db.get_conn()
    rconn = temp_db.get_rule_conn()
    # The stored platform says windows; the body no longer names one.
    rule = DetectionRule(id="sig:plat", corpus="sig", title="plat", raw="title: plat\n", platform="windows")
    replace_corpus_rules(rconn, "sig", [rule])

    bra.backfill(rconn, progress=lambda _m: None)

    assert _scalar(rconn, "SELECT platform FROM detection_rules WHERE id=?", "sig:plat") == ""


def test_a_body_that_does_not_parse_keeps_its_atoms(temp_db):
    temp_db.get_conn()
    rconn = temp_db.get_rule_conn()
    # Two YAML documents in one body: safe_load refuses it, the ingestion keeps it.
    raw = "title: multi\n---\ntitle: second\n"
    rule = DetectionRule(id="sig:multi", corpus="sig", title="multi", raw=raw,
                         atoms=[("process", "evil.exe")])
    replace_corpus_rules(rconn, "sig", [rule])
    before = _scalar(rconn, "SELECT COUNT(*) FROM rule_atoms WHERE rule_id=?", "sig:multi")
    assert before == 1

    bra.backfill(rconn, progress=lambda _m: None)

    assert _scalar(rconn, "SELECT COUNT(*) FROM rule_atoms WHERE rule_id=?", "sig:multi") == before
