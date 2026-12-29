"""One bulk decision, followed to the end (#946): what the call says it changed, what the journal holds,
what a reload shows and what the rebuilt bundle ships are the same rows."""
from __future__ import annotations

import json

import api.worker as worker
from evaluation.review_effort import job_report
from tests.test_reviewed_export_929_930 import (  # noqa: F401 - `db` is a fixture
    _assert_no_dangling,
    _entity,
    _job,
    _names,
    _rel,
    _stage5_validated,
    _triples,
    db,
)


def _journal(db, job):  # noqa: F811
    with db.get_conn() as conn:
        return [dict(r) for r in conn.execute(
            "SELECT target_kind, target_id, previous, accepted, origin, created_at FROM review_decisions "
            "WHERE job_id=? ORDER BY created_at, id", (job,)).fetchall()]


def test_a_bulk_decision_is_the_same_in_the_journal_the_store_and_the_bundle(db, temp_db_client, monkeypatch):  # noqa: F811
    _stage5_validated(monkeypatch)
    job = _job(db)
    _entity(db, job, "APT29", "threat_actor", accepted=1, origin="human")
    _entity(db, job, "SUNBURST", "malware", accepted=None)
    _entity(db, job, "WellMess", "malware", accepted=None)
    _entity(db, job, "GoldMax", "malware", accepted=None, held_reason="verification call failed")
    _entity(db, job, "Mimikatz", "tool", accepted=None)
    _rel(db, job, "APT29", "uses", "SUNBURST", accepted=None)
    _rel(db, job, "APT29", "uses", "WellMess", accepted=None)
    malware = {f"{job}-malware-SUNBURST", f"{job}-malware-WellMess"}
    base = f"/api/jobs/{job}"

    # The action, and what it says it changed.
    done = temp_db_client.post(f"{base}/entities/bulk", json={"entity_type": "malware", "action": "accept"})
    assert done.status_code == 200 and done.json()["updated"] == 2      # the held card is not one of them
    rejected = temp_db_client.post(f"{base}/entities/bulk", json={"entity_type": "tool", "action": "reject"})
    assert rejected.json()["updated"] == 1
    kept, refused = f"{job}-APT29-uses-SUNBURST", f"{job}-APT29-uses-WellMess"
    for rel, action in ((kept, "accept"), (refused, "reject")):
        assert temp_db_client.post(f"{base}/relationships/bulk",
                                   json={"ids": [rel], "action": action}).json()["updated"] == 1

    # The journal: one line for each row that changed, no line for the others.
    journal = _journal(db, job)
    assert {(r["target_id"], r["previous"], r["accepted"]) for r in journal} == {
        *((row, None, 1) for row in malware), (f"{job}-tool-Mimikatz", None, 0), (kept, None, 1), (refused, None, 0)}
    assert len(journal) == 5 and {r["origin"] for r in journal} == {"human_bulk"}
    assert len({r["created_at"] for r in journal if r["target_id"] in malware}) == 1

    # A reload shows the state the journal ends on.
    decided = {r["target_id"]: bool(r["accepted"]) for r in journal}
    shown = {r["id"]: r["accepted"] for kind in ("entities", "relationships")
             for r in temp_db_client.get(f"{base}/{kind}").json()}
    assert {row: shown[row] for row in decided} == decided
    assert shown[f"{job}-malware-GoldMax"] is None

    # The report of the review: one action, several decisions.
    with db.get_conn() as conn:
        row = conn.execute("SELECT * FROM jobs WHERE id=?", (job,)).fetchone()
        report = job_report(conn, row, {}, 300.0, False)
    assert (report["human"], report["bulk"], report["operations"]) == (5, 5, 4)
    assert report["ordre"][0]["decisions"] == 2 and report["fiches"]["examinees"] is None

    # The rebuilt bundle ships what was accepted, and nothing that was refused or held.
    worker.re_run_final_stages(job, quick=True, mode="reviewed_only")
    served = temp_db_client.get(f"{base}/bundle", params={"mode": "reviewed_only"})
    assert served.status_code == 200
    bundle = json.dumps(served.json())
    assert _names(bundle, "malware") == ["SUNBURST", "WellMess"] and _names(bundle, "tool") == []
    uses = {(s, t) for s, verb, t in _triples(bundle) if verb == "uses"}
    assert uses == {("APT29", "SUNBURST")}
    _assert_no_dangling(bundle)


def test_a_bulk_decision_that_changes_nothing_leaves_no_trace(db, temp_db_client):  # noqa: F811
    job = _job(db)
    _entity(db, job, "GoldMax", "malware", accepted=None, held_reason="verification call failed")
    done = temp_db_client.post(f"/api/jobs/{job}/entities/bulk", json={"entity_type": "malware", "action": "accept"})
    assert done.json()["updated"] == 0 and _journal(db, job) == []
