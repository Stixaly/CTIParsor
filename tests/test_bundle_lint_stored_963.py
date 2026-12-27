"""The consistency report is stored with the bundle it describes, and counted in /metrics (#963)."""
from __future__ import annotations

import json

import pytest

import api.bundle_lint_store as store
import api.worker as worker
from tests import test_bundle_ledger
from tests.test_jobs_routes import _add_job

DANGLING = {"type": "bundle", "objects": [{"type": "report", "id": "report--a", "object_refs": ["tool--SECRET"]}]}
CLEAN = {"type": "bundle", "objects": []}
LEDGER = '{"version":1,"objects":{},"relationships":[]}'


def _row(db, job_id):
    with db.get_conn() as conn:
        return conn.execute("SELECT bundle_lint_json, bundle_lint_counts FROM jobs WHERE id=?", (job_id,)).fetchone()


def _run_ends(job_id, bundle):
    return worker._finalize_job(job_id, "for_review", None, bundle_json=json.dumps(bundle), ledger_json=LEDGER,
                                validation="validated")


def test_the_report_is_written_with_the_bundle_and_replaced_with_it(temp_db, temp_db_client):
    _add_job(temp_db, "j963", status="processing")
    assert _run_ends("j963", DANGLING)
    first = _row(temp_db, "j963")
    assert json.loads(first["bundle_lint_json"])["report"]["counts"]["L01"] == 1
    answer = temp_db_client.get("/api/jobs/j963/bundle/lint").json()
    assert answer == json.loads(first["bundle_lint_json"])["report"]

    assert _run_ends("j963", CLEAN)
    assert temp_db_client.get("/api/jobs/j963/bundle/lint").json()["counts"]["L01"] == 0


def test_a_finalize_writes_the_report_too(temp_db, temp_db_client):
    test_bundle_ledger.test_finalize_stores_the_ledger_and_the_api_serves_it(temp_db, temp_db_client)
    row = _row(temp_db, "job-ledger")
    assert json.loads(row["bundle_lint_json"])["report"]["not_evaluated"] == {}
    assert row["bundle_lint_counts"]


def test_a_check_that_fails_stops_nothing_and_leaves_no_old_report(temp_db, monkeypatch):
    _add_job(temp_db, "j963", status="processing")
    assert _run_ends("j963", DANGLING)
    monkeypatch.setattr(store, "lint_bundle", lambda *a: 1 / 0)
    assert _run_ends("j963", CLEAN)
    row = _row(temp_db, "j963")
    assert row["bundle_lint_json"] is None and row["bundle_lint_counts"] is None


@pytest.mark.parametrize("stored", [None, "not json", "[]", '{"version": 0, "report": {"counts": {}}}',
                                    '{"version": 1, "report": {"counts": {"L01": 0}}}'])
def test_a_missing_or_outdated_report_is_computed(temp_db, temp_db_client, stored):
    _add_job(temp_db, "j963", bundle_json=json.dumps(DANGLING), bundle_ledger_json=LEDGER, bundle_lint_json=stored)
    assert temp_db_client.get("/api/jobs/j963/bundle/lint").json()["counts"]["L01"] == 1


def test_metrics_survive_counts_written_by_hand(temp_db):
    from api.routes import metrics
    _job_id = "hand963"
    with temp_db.get_conn() as conn:
        conn.execute("INSERT INTO jobs (id, original_filename, status, bundle_json, bundle_lint_counts, created_at, "
                     "updated_at) VALUES (?,?,?,?,?::jsonb,?,?)",
                     (_job_id, "r.txt", "completed", "{}", "[1]", temp_db.now_iso(), temp_db.now_iso()))
        conn.commit()
        text = metrics.render(metrics._job_families(conn))
    assert "ctiparsor_bundles_linted 0" in text


def test_metrics_count_the_findings_per_rule_and_name_nothing(temp_db, temp_db_client, monkeypatch):
    monkeypatch.setenv("METRICS_TOKEN", "t")
    for job_id, bundle in (("a", DANGLING), ("b", DANGLING), ("c", CLEAN), ("refused", DANGLING)):
        _add_job(temp_db, job_id, status="processing")
        assert _run_ends(job_id, bundle)
    _add_job(temp_db, "before", bundle_json=json.dumps(DANGLING))
    with temp_db.get_conn() as conn:
        conn.execute("UPDATE jobs SET bundle_validation='invalid' WHERE id='refused'")
        conn.commit()
    text = temp_db_client.get("/metrics", headers={"Authorization": "Bearer t"}).text
    assert 'ctiparsor_bundle_lint_findings{rule="L01"} 2' in text
    assert 'ctiparsor_bundle_lint_findings{rule="L03"} 0' in text
    assert "ctiparsor_bundles_linted 3" in text
    assert "SECRET" not in text
