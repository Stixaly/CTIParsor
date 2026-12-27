"""The priority of a report in the real queue (#683)."""
import threading
from datetime import datetime, timedelta, timezone

import pytest

from api.auth.config import ROLES
from api.auth.permissions import PERMISSIONS
from pipeline import queue_priority

_NOW = datetime(2026, 12, 27, 12, 0, tzinfo=timezone.utc)
_URL = "/api/jobs/{}/priority"


@pytest.fixture
def queue(temp_db, temp_db_client, monkeypatch):
    """The API and a claim of the real queue; every report has its source file."""
    from api import queue_loop, worker
    monkeypatch.setenv("QUEUE_PRIORITY_HEAD_START_MIN", "60")
    monkeypatch.setattr(worker, "_upload_path_for", lambda job_id: f"{job_id}.txt")

    def claim(worker_id="w1"):
        claimed = queue_loop.claim_next_queued(worker_id)
        return claimed[0] if claimed else None
    temp_db_client.claim = claim
    return temp_db_client


def _add(temp_db, job_id, minute, status="queued"):
    sent = (_NOW + timedelta(minutes=minute)).isoformat()
    with temp_db.get_conn() as conn:
        conn.execute("INSERT INTO jobs (id, original_filename, status, created_at, updated_at) VALUES (?,?,?,?,?)",
                     (job_id, f"{job_id}.txt", status, sent, sent))
        conn.commit()


def _claims(queue):
    return list(iter(queue.claim, None))


def test_the_queue_takes_high_then_normal_then_low_and_keeps_the_order_of_a_level(temp_db, queue):
    for minute, job_id in enumerate(["n1", "low", "h1", "n2", "h2"]):
        _add(temp_db, job_id, minute)
    for job_id, priority in {"low": "low", "h1": "high", "h2": "high"}.items():
        answer = queue.put(_URL.format(job_id), json={"priority": priority})
        assert answer.status_code == 200 and answer.json() == {"job_id": job_id, "priority": priority}
    assert {j["id"]: j["priority"] for j in queue.get("/api/jobs").json()} == {
        "n1": "normal", "n2": "normal", "low": "low", "h1": "high", "h2": "high"}
    assert queue.get("/api/jobs/h1").json()["priority"] == "high"
    assert _claims(queue) == ["h1", "h2", "n1", "n2", "low"]


def test_a_flow_of_high_reports_does_not_starve_a_normal_one(temp_db, queue):
    """One high report every 10 minutes, one claim every 10 minutes: the normal one leaves after its hour."""
    _add(temp_db, "normal", 0)
    order = []
    for i in range(12):
        _add(temp_db, f"high-{i:02d}", 10 * i + 1)
        queue.put(_URL.format(f"high-{i:02d}"), json={"priority": "high"})
        order.append(queue.claim())
    assert order.index("normal") == 6          # the six sent in the 60 minutes after it, and no other


def test_a_priority_set_back_to_normal_gives_the_place_back(temp_db, queue):
    _add(temp_db, "a", 0)
    _add(temp_db, "b", 1)
    for priority in ("high", "normal"):
        queue.put(_URL.format("b"), json={"priority": priority})
    assert _claims(queue) == ["a", "b"]


def test_a_started_report_is_not_stopped_and_its_priority_does_not_change(temp_db, queue):
    _add(temp_db, "a", 0)
    _add(temp_db, "b", 1)
    assert queue.claim() == "a"
    queue.put(_URL.format("b"), json={"priority": "high"})
    refused = queue.put(_URL.format("a"), json={"priority": "low"})
    assert refused.status_code == 409 and "processing" in refused.json()["detail"]
    job = queue.get("/api/jobs/a").json()
    assert job["status"] == "processing" and job["priority"] == "normal"


def test_a_report_that_a_dead_worker_gives_back_keeps_its_place(temp_db, queue):
    from api import queue_loop
    for minute, job_id in enumerate(["n", "h"]):
        _add(temp_db, job_id, minute)
    queue.put(_URL.format("h"), json={"priority": "high"})
    assert queue.claim("dead") == "h"
    queue_loop.requeue_orphans(unconditional=True)
    assert _claims(queue) == ["h", "n"]


def test_two_workers_never_take_the_same_report(temp_db, queue):
    for i in range(12):
        _add(temp_db, f"j{i:02d}", i)
        queue.put(_URL.format(f"j{i:02d}"), json={"priority": ("low", "normal", "high")[i % 3]})
    taken: list[str] = []
    threads = [threading.Thread(target=lambda n=n: taken.extend(iter(lambda: queue.claim(f"w{n}"), None)))
               for n in range(3)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert sorted(taken) == [f"j{i:02d}" for i in range(12)]


@pytest.mark.parametrize("body", [{"priority": "urgent"}, {"priority": 3}, {}])
def test_only_the_three_levels_are_accepted(temp_db, queue, body):
    _add(temp_db, "a", 0)
    assert queue.put(_URL.format("a"), json=body).status_code == 422
    assert queue.put(_URL.format("nope"), json={"priority": "high"}).status_code == 404


def test_an_analyst_may_change_it_and_a_reader_not():
    assert ROLES.index(PERMISSIONS[("PUT", "/api/jobs/{job_id}/priority")]) == ROLES.index("analyst") > 0


def test_the_waits_are_published_by_priority_without_any_report_data(temp_db, queue):
    _add(temp_db, "secret-report", 0)
    _add(temp_db, "other", 1)
    queue.put(_URL.format("secret-report"), json={"priority": "high"})
    waiting = queue.get("/api/queue/status").json()["queue"]["by_priority"]
    assert {label: group["depth"] for label, group in waiting.items()} == {"low": 0, "normal": 1, "high": 1}
    assert waiting["low"]["oldest_seconds"] is None and waiting["high"]["oldest_seconds"] is not None
    from api.routes import metrics
    with temp_db.get_conn() as conn:
        text = metrics.render(metrics._job_families(conn))
    assert 'ctiparsor_queued_jobs{priority="high"} 1' in text and "secret-report" not in text


def test_a_time_that_cannot_be_moved_leaves_the_report_where_it_is():
    assert queue_priority.queue_from("not a time", queue_priority.HIGH) is None
    assert queue_priority.queue_from("0001-01-01T00:00:00+00:00", queue_priority.HIGH) is None
    assert queue_priority.queue_from(_NOW.isoformat(), queue_priority.NORMAL) is None
