"""GET /api/jobs/{id}/funnel (ADR-0109): the per-stage volumes of one report —
entries, exits and removals by reason per stage, computed from the stored stage
report and the mapping ledger, with no gold.  Shown on the report page."""
import json


def _add_job(db, job_id: str, run_config_json: str | None = None,
             bundle_ledger_json: str | None = None) -> None:
    ts = db.now_iso()
    with db.get_conn() as conn:
        conn.execute(
            "INSERT INTO jobs (id, original_filename, status, created_at, updated_at, "
            "run_config_json, bundle_ledger_json) VALUES (?,?,?,?,?,?,?)",
            (job_id, "report.pdf", "for_review", ts, ts, run_config_json, bundle_ledger_json))
        conn.commit()


def test_funnel_returns_per_stage_volumes_with_removals_by_reason(temp_db_client, temp_db):
    # Real stored shape: counts nested under "counts", details flat at the root.
    report = [
        {"stage": "2", "status": "ran", "reason": "", "seconds": 0.1, "counts": {"entities": 3},
         "discarded_iocs": {"version_number": 1}},
        {"stage": "3", "status": "ran", "counts": {"llm_calls": 2},
         "dropped_by_3b": [{"kind": "name", "reason": "not_in_text", "value": "GhostAPT"}]},
        {"stage": "3doc", "status": "ran", "counts": {"relationships": 1},
         "dropped_by_3b": [{"kind": "relationship", "reason": "endpoint_not_in_text",
                            "triple": ["A", "uses", "B"]}]},
        {"stage": "4", "status": "ran", "counts": {"objects": 5}},
        {"stage": "4b", "status": "ran", "counts": {"aliases_merged": 1}},
    ]
    ledger = {"version": 1,
              "entities": [{"value": "X", "entity_type": "malware", "outcome": "dropped",
                            "reason": "ambiguous_name"}],
              "relationships": [],
              "removed": [{"stix_id": "x--1", "kind": "object", "reason": "alias_merge"}]}
    _add_job(temp_db, "j1", json.dumps({"stage_report": report}), json.dumps(ledger))

    r = temp_db_client.get("/api/jobs/j1/funnel")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["job_id"] == "j1"
    by = {s["stage"]: s for s in body["stages"]}
    assert [s["stage"] for s in body["stages"]] == ["2", "3", "3doc", "4", "4b"]
    assert by["2"]["out"] == 3 and by["2"]["counts"] == {"entities": 3}
    assert by["2"]["removed"] == {"version_number": 1}
    assert by["3"]["removed"] == {"not_in_text": 1}
    assert by["3doc"]["removed"] == {"endpoint_not_in_text": 1}
    assert by["4"]["out"] == 5 and by["4"]["removed"] == {"ambiguous_name": 1}
    assert by["4b"]["removed"] == {"alias_merge": 1}
    assert body["removal_audit"] == []


def test_funnel_404s_without_a_stage_report_and_names_a_reasonless_removal(temp_db_client, temp_db):
    _add_job(temp_db, "j2")
    assert temp_db_client.get("/api/jobs/j2/funnel").status_code == 404
    assert temp_db_client.get("/api/jobs/nope/funnel").status_code == 404

    _add_job(temp_db, "j3",
             json.dumps({"stage_report": [{"stage": "4", "status": "ran", "counts": {"objects": 1}}]}),
             json.dumps({"entities": [{"value": "X", "entity_type": "malware", "outcome": "dropped"}]}))
    body = temp_db_client.get("/api/jobs/j3/funnel").json()
    assert body["stages"][0]["removed"] == {"sans_raison": 1}
    assert body["removal_audit"] and "without a reason" in body["removal_audit"][0]


def test_funnel_500s_on_a_corrupt_ledger_like_the_ledger_endpoint(temp_db_client, temp_db):
    stages = json.dumps({"stage_report": [{"stage": "4", "status": "ran", "counts": {"objects": 1}}]})
    for i, bad in enumerate(["{not json", '"x"', "[1]"]):
        _add_job(temp_db, f"bad{i}", stages, bad)
        r = temp_db_client.get(f"/api/jobs/bad{i}/funnel")
        assert r.status_code == 500, bad
        assert r.json()["detail"] == "Bundle ledger JSON is corrupted"


def test_funnel_without_a_ledger_still_answers_200(temp_db_client, temp_db):
    _add_job(temp_db, "noledger",
             json.dumps({"stage_report": [{"stage": "4", "status": "ran", "counts": {"objects": 1}}]}))
    assert temp_db_client.get("/api/jobs/noledger/funnel").status_code == 200
