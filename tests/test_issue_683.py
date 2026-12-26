"""Tests for bounded queue priority, aging fairness, and lease recovery (#683)."""
from __future__ import annotations

import json
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from pipeline.queue_priority import (
    PRIORITY_HIGH,
    PRIORITY_LOW,
    PRIORITY_NORMAL,
    PRIORITY_URGENT,
    BoundedPriorityQueue,
    ClassWaitMetrics,
    PriorityPolicy,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
BENCH_SCRIPT = REPO_ROOT / "scripts" / "bench_queue_priority.py"


class _FakeClock:
    def __init__(self, start: float = 0.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now


def test_concurrent_multi_worker_claims_exact_once() -> None:
    clock = _FakeClock(10.0)
    queue = BoundedPriorityQueue(clock_fn=clock)
    total_jobs = 30
    for idx in range(total_jobs):
        priority = PRIORITY_NORMAL if idx % 3 != 0 else PRIORITY_HIGH
        queue.enqueue(f"job-{idx:03d}", priority=priority, actor_id="lead-1", actor_role="lead_analyst")

    def _worker(worker_id: str) -> list[str]:
        claimed_ids: list[str] = []
        while True:
            job = queue.claim_next(worker_id)
            if job is None:
                break
            claimed_ids.append(job.job_id)
            queue.complete(job.job_id, worker_id)
        return claimed_ids

    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(_worker, ["w1", "w2", "w3", "w4"]))

    all_claimed = [job_id for batch in results for job_id in batch]
    assert len(all_claimed) == total_jobs
    assert len(set(all_claimed)) == total_jobs
    assert set(all_claimed) == {f"job-{idx:03d}" for idx in range(total_jobs)}


def test_fifo_ordering_for_equal_priorities() -> None:
    clock = _FakeClock(100.0)
    queue = BoundedPriorityQueue(clock_fn=clock)
    for job_id in ("first", "second", "third", "fourth"):
        queue.enqueue(job_id, priority=PRIORITY_NORMAL, actor_id="u1", actor_role="analyst")

    claimed_order: list[str] = []
    for _ in range(4):
        job = queue.claim_next("worker-1")
        assert job is not None
        claimed_order.append(job.job_id)
        queue.complete(job.job_id, "worker-1")

    assert claimed_order == ["first", "second", "third", "fourth"]


def test_aging_prevents_starvation_under_continuous_high_priority_stream() -> None:
    def _run(max_aging_boost: int) -> tuple[list[str], dict[str, ClassWaitMetrics]]:
        clock = _FakeClock(0.0)
        policy = PriorityPolicy(aging_step_seconds=60.0, max_aging_boost=max_aging_boost, lease_seconds=120.0)
        queue = BoundedPriorityQueue(policy, clock_fn=clock)
        queue.enqueue("ord-1", priority=PRIORITY_NORMAL, actor_id="a1", actor_role="analyst")
        queue.enqueue("low-1", priority=PRIORITY_LOW, actor_id="a1", actor_role="analyst")
        high_no = 0
        completed: list[str] = []
        for step in range(20):
            clock.now = step * 20.0
            high_no += 1
            queue.enqueue(f"hi-{high_no:02d}", priority=PRIORITY_HIGH, actor_id="lead", actor_role="lead_analyst")
            job = queue.claim_next("w1")
            assert job is not None
            clock.now += 20.0
            queue.complete(job.job_id, "w1")
            completed.append(job.job_id)
        return completed, queue.wait_metrics()

    completed_no_aging, _ = _run(max_aging_boost=0)
    assert "ord-1" not in completed_no_aging
    assert "low-1" not in completed_no_aging

    completed_aging, metrics_aging = _run(max_aging_boost=4)
    assert "ord-1" in completed_aging
    assert "low-1" in completed_aging
    assert metrics_aging["normal"].max_wait_seconds <= 400.0
    assert metrics_aging["low"].max_wait_seconds <= 400.0


def test_lease_expiry_recovery_preserves_enqueued_at_and_sequence() -> None:
    clock = _FakeClock(0.0)
    policy = PriorityPolicy(aging_step_seconds=60.0, max_aging_boost=4, lease_seconds=120.0)
    queue = BoundedPriorityQueue(policy, clock_fn=clock)
    original = queue.enqueue("job-aged", priority=PRIORITY_NORMAL, actor_id="a1", actor_role="analyst")
    clock.now = 10.0
    queue.enqueue("job-newer", priority=PRIORITY_NORMAL, actor_id="a1", actor_role="analyst")

    claimed = queue.claim_next("dead-worker")
    assert claimed is not None and claimed.job_id == "job-aged"

    # Renew succeeds while owned and before expiry.
    clock.now = 60.0
    renewed = queue.renew_lease("job-aged", "dead-worker")
    assert renewed.lease_expires_at == 180.0

    # Wrong worker cannot renew or complete.
    with pytest.raises(PermissionError):
        queue.renew_lease("job-aged", "other-worker")
    with pytest.raises(PermissionError):
        queue.complete("job-aged", "other-worker")

    # Advance past lease expiration; recovery preserves original aging metadata.
    clock.now = 180.0
    recovered = queue.recover_expired_leases()
    assert recovered == ["job-aged"]

    after = queue.get_job("job-aged")
    assert after is not None
    assert after.status == "queued"
    assert after.enqueued_at == original.enqueued_at
    assert after.sequence_no == original.sequence_no
    assert after.lease_recoveries == 1
    assert after.worker_id is None

    # Re-claim chooses the recovered aged job ahead of the newer job.
    reclaimed = queue.claim_next("live-worker")
    assert reclaimed is not None and reclaimed.job_id == "job-aged"


def test_role_authorization_and_audit_trail() -> None:
    clock = _FakeClock(50.0)
    queue = BoundedPriorityQueue(clock_fn=clock)
    queue.enqueue("j1", priority=PRIORITY_NORMAL, actor_id="analyst-1", actor_role="analyst")

    # Analyst cannot enqueue elevated priority directly.
    with pytest.raises(PermissionError):
        queue.enqueue("j-elev", priority=PRIORITY_HIGH, actor_id="analyst-1", actor_role="analyst")

    # Analyst cannot escalate an existing queued job.
    with pytest.raises(PermissionError):
        queue.set_priority("j1", PRIORITY_URGENT, actor_id="analyst-1", actor_role="analyst", reason="self-escalate")

    # Missing job audited as not_found for authorized role.
    missing_evt = queue.set_priority("missing", PRIORITY_HIGH, actor_id="admin-1", actor_role="admin", reason="triage")
    assert missing_evt.outcome == "not_found"

    # Authorized lead_analyst updates queued job.
    ok_evt = queue.set_priority("j1", PRIORITY_URGENT, actor_id="lead-1", actor_role="lead_analyst", reason="active IR")
    assert ok_evt.outcome == "updated"
    assert ok_evt.old_priority == PRIORITY_NORMAL
    assert ok_evt.new_priority == PRIORITY_URGENT

    outcomes = [event.outcome for event in queue.audit_log()]
    assert outcomes == ["denied_role", "denied_role", "not_found", "updated"]
    for event in queue.audit_log():
        assert set(event.to_dict()) == {
            "event_id",
            "job_id",
            "actor_id",
            "actor_role",
            "old_priority",
            "new_priority",
            "reason",
            "outcome",
            "recorded_at",
        }


def test_non_preemption_leaves_running_job_untouched() -> None:
    clock = _FakeClock(0.0)
    queue = BoundedPriorityQueue(clock_fn=clock)
    queue.enqueue("run-1", priority=PRIORITY_NORMAL, actor_id="a1", actor_role="analyst")
    claimed = queue.claim_next("worker-a")
    assert claimed is not None and claimed.status == "running"

    event = queue.set_priority("run-1", PRIORITY_URGENT, actor_id="admin-1", actor_role="admin", reason="escalate")
    assert event.outcome == "denied_running_non_preemptive"
    current = queue.get_job("run-1")
    assert current is not None
    assert current.status == "running"
    assert current.worker_id == "worker-a"
    assert current.base_priority == PRIORITY_NORMAL

    # Complete leaves job completed and also rejects priority changes non-preemptively.
    queue.complete("run-1", "worker-a")
    after_done = queue.set_priority(
        "run-1",
        PRIORITY_LOW,
        actor_id="admin-1",
        actor_role="admin",
        reason="deprioritize",
    )
    assert after_done.outcome == "denied_running_non_preemptive"


def test_priority_bounds_and_policy_validation() -> None:
    with pytest.raises(ValueError):
        PriorityPolicy(min_priority=3, max_priority=1)
    with pytest.raises(ValueError):
        PriorityPolicy(aging_step_seconds=0.0)
    with pytest.raises(ValueError):
        PriorityPolicy(lease_seconds=-10.0)
    with pytest.raises(ValueError):
        PriorityPolicy(max_aging_boost=-1)

    queue = BoundedPriorityQueue(clock_fn=_FakeClock(0.0))
    with pytest.raises(ValueError):
        queue.enqueue("too-low", priority=-1, actor_role="analyst")
    with pytest.raises(ValueError):
        queue.enqueue("too-high", priority=4, actor_role="analyst")
    queue.enqueue("ok", priority=PRIORITY_NORMAL, actor_id="a1", actor_role="analyst")
    with pytest.raises(ValueError):
        queue.set_priority("ok", 99, actor_id="admin-1", actor_role="admin", reason="bad")

    assert [e.outcome for e in queue.audit_log()] == ["denied_bounds", "denied_bounds", "denied_bounds"]


def test_wait_metrics_contain_only_numeric_fields() -> None:
    clock = _FakeClock(0.0)
    queue = BoundedPriorityQueue(clock_fn=clock)
    queue.enqueue("job-001", priority=PRIORITY_NORMAL, actor_id="a1", actor_role="analyst")
    clock.now = 42.5
    claimed = queue.claim_next("w1")
    assert claimed is not None
    queue.complete("job-001", "w1")

    metrics = queue.wait_metrics()
    assert set(metrics) == {"low", "normal", "high", "urgent"}
    normal = metrics["normal"].to_dict()
    assert normal["completed_count"] == 1
    assert normal["avg_wait_seconds"] == 42.5
    assert normal["p95_wait_seconds"] == 42.5
    assert normal["max_wait_seconds"] == 42.5
    assert set(normal) == {
        "priority_class",
        "label",
        "queued_count",
        "running_count",
        "completed_count",
        "avg_wait_seconds",
        "p95_wait_seconds",
        "max_wait_seconds",
    }
    # Ensure no sensitive text keys exist on job records either.
    job_keys = set(claimed.to_dict())
    assert not (job_keys & {"title", "filename", "text", "content", "report_text"})


def test_bench_cli_json_and_outputs(tmp_path: Path) -> None:
    out_json = tmp_path / "bench.json"
    out_md = tmp_path / "bench.md"
    proc = subprocess.run(
        [sys.executable, str(BENCH_SCRIPT), "--json", "--out-json", str(out_json), "--out-md", str(out_md)],
        capture_output=True,
        text=True,
        check=True,
    )
    data = json.loads(proc.stdout)
    assert out_json.exists() and out_md.exists()
    sc_a = data["scenarios"]["A_strict_no_aging"]
    sc_b = data["scenarios"]["B_bounded_with_aging"]
    assert sc_a["ordinary_jobs_starved"] > 0
    assert sc_b["ordinary_jobs_starved"] == 0
    assert "Queue Priority Simulation Summary (#683)" in out_md.read_text(encoding="utf-8")
