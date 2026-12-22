"""The `human_only` export: what a person accepted, and nothing else (ADR-0111, amended)."""
from __future__ import annotations

import json

import pytest

from api import worker
from pipeline import decisions
from tests.test_reviewed_export_929_930 import (  # noqa: F401 - `db` is a fixture
    _assert_no_dangling,
    _entity,
    _fixture_rows,
    _job,
    _names,
    _rel,
    _row,
    _stage5_validated,
    _triples,
    db,
)

ABOUT_THE_BUNDLE = {"report", "identity", "marking-definition", "extension-definition", "artifact"}


def _llm_json(db, job):  # noqa: F811
    """Objects Stage 4 builds from the LLM's lists, with no review row to accept."""
    with db.get_conn() as conn:
        conn.execute("UPDATE jobs SET llm_result_json=? WHERE id=?", (json.dumps({
            "targeted_countries": ["France"], "targeted_sectors": ["energy"],
            "course_of_action": ["Patch the server"]}), job))
        conn.commit()


def test_a_report_nobody_read_gives_no_entity_and_no_relationship(db, monkeypatch):  # noqa: F811
    _stage5_validated(monkeypatch)
    job = _job(db)
    _entity(db, job, "APT29", "threat_actor", accepted=1, origin="auto_policy")
    _entity(db, job, "SUNBURST", "malware", accepted=1, origin="auto_policy")
    _entity(db, job, "185.220.101.45", "ipv4", accepted=None)
    _rel(db, job, "APT29", "uses", "SUNBURST", accepted=1, origin="default")
    _llm_json(db, job)
    worker.re_run_final_stages(job, quick=True, mode="human_only")
    row = _row(db)
    kinds = [o["type"] for o in json.loads(row["bundle_json"])["objects"]]
    assert set(kinds) <= ABOUT_THE_BUNDLE and kinds.count("identity") <= 1   # the author, no sector
    _assert_no_dangling(row["bundle_json"])
    ledger = json.loads(row["bundle_ledger_json"])
    assert {(e["value"], e["reason"]) for e in ledger["entities"] if e["outcome"] == "dropped"} >= {
        ("APT29", "not_reviewed"), ("SUNBURST", "not_reviewed"), ("185.220.101.45", "not_reviewed")}
    assert {r["reason"] for r in ledger["removed"] if r["kind"] in ("location", "course-of-action")} == {
        "not_reviewed"}


def test_the_empty_export_is_valid_stix(db):  # noqa: F811
    """Same report, judged by the real Stage 5: an export with nothing left must not be refused."""
    job = _job(db)
    _entity(db, job, "SUNBURST", "malware", accepted=1, origin="auto_policy")
    _llm_json(db, job)
    worker.re_run_final_stages(job, quick=True, mode="human_only")
    assert _row(db)["bundle_validation"] != "invalid"


def test_only_the_rows_an_analyst_accepted_ship(db, temp_db_client, monkeypatch):  # noqa: F811
    _stage5_validated(monkeypatch)
    job = _job(db)
    _fixture_rows(db, job)   # APT29 human; SUNBURST auto; WellMess pending; an IP held; Mimikatz rejected
    _entity(db, job, "GoldMax", "malware", accepted=1, origin="human_bulk")
    _entity(db, job, "45.77.65.211", "ipv4", accepted=1, origin="human")
    _rel(db, job, "APT29", "uses", "GoldMax", accepted=1, origin="human")
    _rel(db, job, "GoldMax", "communicates-with", "45.77.65.211", accepted=1, origin="default")
    worker.re_run_final_stages(job, quick=True, mode="all")

    res = temp_db_client.get(f"/api/jobs/{job}/bundle", params={"mode": "human_only"})
    assert res.status_code == 200 and res.headers["X-Export-Mode"] == "human_only"
    body = json.dumps(res.json())
    assert _names(body, "malware") == ["GoldMax"]
    assert _names(body, "ipv4-addr") == ["45.77.65.211"]
    triples = _triples(body)
    assert ("APT29", "uses", "GoldMax") in triples
    # The Indicator of the accepted address is derived from it; no other edge was read.
    assert {verb for _, verb, _ in triples} == {"uses", "based-on"}
    assert {o["x_ctiparsor_review_status"] for o in res.json()["objects"]
            if "x_ctiparsor_review_status" in o} == {"human"}
    _assert_no_dangling(body)


def test_the_country_of_an_accepted_relationship_stays(db, monkeypatch):  # noqa: F811
    """No review row carries a targeted country, so the accepted edge is what vouches for it."""
    _stage5_validated(monkeypatch)
    job = _job(db)
    _entity(db, job, "APT29", "threat_actor", accepted=1, origin="human")
    _rel(db, job, "APT29", "targets", "France", accepted=1, origin="human")
    _llm_json(db, job)
    worker.re_run_final_stages(job, quick=True, mode="human_only")
    body = _row(db)["bundle_json"]
    assert _triples(body) == {("APT29", "targets", "France")}
    assert _names(body, "location") == ["France"]
    assert "energy" not in body


@pytest.mark.parametrize("mode", decisions.REVIEW_EXPORT_MODES)
def test_each_row_ships_or_is_withheld_never_both_nor_neither(db, mode):  # noqa: F811
    job = _job(db)
    states = [(a, o, h) for a in (0, 1, None) for o in (None, "human", "human_bulk", "auto_policy", "default",
                                                        "baseline_stix", "legacy", "inherited")
              for h in (None, "why")]
    for i, (accepted, origin, held) in enumerate(states):
        _entity(db, job, f"n{i}", "malware", accepted=accepted, origin=origin, held_reason=held)

    def ids(where):
        return {r["id"] for r in db.get_conn().execute(f"SELECT id FROM entities WHERE {where}").fetchall()}

    ships, withheld = ids(decisions.ship_predicate(mode)), ids(decisions.withheld_predicate(mode))
    assert not ships & withheld and len(ships | withheld) == len(states)
