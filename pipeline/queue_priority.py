"""Bounded priority queue with aging fairness, role-checked updates, and lease recovery (#683).

This module provides a pure standard-library, thread-safe in-memory queue model
for evaluating bounded job prioritization without introducing database schema
changes or altering ``api/worker.py`` runtime contracts.

Key properties:
- Bounded integer priorities in ``[min_priority, max_priority]`` with
  deterministic FIFO tie-breaking via monotonically increasing sequence numbers.
- Aging fairness boosts queued jobs over time so a continuous high-priority
  stream cannot starve ordinary jobs.
- Role authorization and non-preemption: only allowed roles may enqueue above
  normal priority or modify priority, every attempt is recorded in an immutable
  audit trail, and running or completed jobs are never preempted.
- Lease expiry recovery requeues abandoned jobs while preserving their original
  ``enqueued_at`` timestamp and ``sequence_no``.
- Metadata-only records and strictly numeric per-class wait metrics contain no
  report titles, filenames, texts, or other sensitive CTI content.
"""
from __future__ import annotations

import math
import threading
import time
from collections import deque
from collections.abc import Callable, Collection
from dataclasses import dataclass, replace
from typing import Any

DEFAULT_HISTORY_LIMIT = 10_000
PRIORITY_LOW = 0
PRIORITY_NORMAL = 1
PRIORITY_HIGH = 2
PRIORITY_URGENT = 3

MIN_PRIORITY = 0
MAX_PRIORITY = 3

PRIORITY_LABELS: dict[int, str] = {
    PRIORITY_LOW: "low",
    PRIORITY_NORMAL: "normal",
    PRIORITY_HIGH: "high",
    PRIORITY_URGENT: "urgent",
}

DEFAULT_PRIORITY = PRIORITY_NORMAL
PRIORITY_CHANGE_ALLOWED_ROLES: frozenset[str] = frozenset({"admin", "lead_analyst"})
DEFAULT_AGING_STEP_SECONDS = 60.0
DEFAULT_LEASE_SECONDS = 120.0

VALID_AUDIT_OUTCOMES: frozenset[str] = frozenset({
    "updated",
    "denied_role",
    "denied_running_non_preemptive",
    "denied_bounds",
    "not_found",
})


def _is_int(value: Any) -> bool:
    """Return True when value is an int and not a bool."""
    return isinstance(value, int) and not isinstance(value, bool)


def _is_finite_number(value: Any) -> bool:
    """Return True when value is a finite int or float and not a bool."""
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(float(value))


def _p95(samples: Collection[float]) -> float:
    """Compute the nearest-rank 95th percentile of a non-empty sample list."""
    ordered = sorted(samples)
    index = min(len(ordered) - 1, math.ceil(0.95 * len(ordered)) - 1)
    return ordered[index]


def _priority_label(priority_class: int) -> str:
    """Return the human-readable label for a priority class integer."""
    return PRIORITY_LABELS.get(priority_class, f"priority_{priority_class}")


@dataclass(frozen=True)
class PriorityPolicy:
    """Configuration bounds and fairness parameters for ``BoundedPriorityQueue``."""

    min_priority: int = MIN_PRIORITY
    max_priority: int = MAX_PRIORITY
    aging_step_seconds: float = DEFAULT_AGING_STEP_SECONDS
    max_aging_boost: int = 4
    lease_seconds: float = DEFAULT_LEASE_SECONDS
    allowed_roles: frozenset[str] = PRIORITY_CHANGE_ALLOWED_ROLES

    def __post_init__(self) -> None:
        """Validate policy bounds, positive durations, and allowed roles."""
        if not _is_int(self.min_priority) or not _is_int(self.max_priority):
            raise ValueError("min_priority and max_priority must be integers")
        if self.min_priority < 0 or self.max_priority < self.min_priority:
            raise ValueError("priority bounds must satisfy 0 <= min_priority <= max_priority")
        if not _is_finite_number(self.aging_step_seconds) or float(self.aging_step_seconds) <= 0.0:
            raise ValueError("aging_step_seconds must be a finite positive number")
        if not _is_int(self.max_aging_boost) or self.max_aging_boost < 0:
            raise ValueError("max_aging_boost must be a non-negative integer")
        if not _is_finite_number(self.lease_seconds) or float(self.lease_seconds) <= 0.0:
            raise ValueError("lease_seconds must be a finite positive number")
        if not isinstance(self.allowed_roles, frozenset):
            raise ValueError("allowed_roles must be a frozenset of role names")
        if any(not isinstance(role, str) or not role.strip() for role in self.allowed_roles):
            raise ValueError("allowed_roles entries must be non-empty strings")

    def to_dict(self) -> dict[str, Any]:
        """Serialize the policy configuration to a JSON-compatible dictionary."""
        return {
            "min_priority": self.min_priority,
            "max_priority": self.max_priority,
            "aging_step_seconds": float(self.aging_step_seconds),
            "max_aging_boost": self.max_aging_boost,
            "lease_seconds": float(self.lease_seconds),
            "allowed_roles": sorted(self.allowed_roles),
        }


@dataclass(frozen=True)
class QueueJob:
    """Metadata-only representation of a queued, running, or completed job.

    Contains strictly operational scheduling fields and never stores report
    titles, filenames, document text, or other sensitive CTI content.
    """

    job_id: str
    base_priority: int
    enqueued_at: float
    sequence_no: int
    status: str = "queued"
    worker_id: str | None = None
    claimed_at: float | None = None
    lease_expires_at: float | None = None
    started_at: float | None = None
    completed_at: float | None = None
    lease_recoveries: int = 0

    def to_dict(self) -> dict[str, Any]:
        """Serialize job metadata to a JSON-compatible dictionary."""
        return {
            "job_id": self.job_id,
            "base_priority": self.base_priority,
            "enqueued_at": self.enqueued_at,
            "sequence_no": self.sequence_no,
            "status": self.status,
            "worker_id": self.worker_id,
            "claimed_at": self.claimed_at,
            "lease_expires_at": self.lease_expires_at,
            "started_at": self.started_at,
            "completed_at": self.completed_at,
            "lease_recoveries": self.lease_recoveries,
        }


@dataclass(frozen=True)
class PriorityAuditEvent:
    """Immutable audit record for a priority enqueue check or update attempt."""

    event_id: str
    job_id: str
    actor_id: str
    actor_role: str
    old_priority: int | None
    new_priority: int | None
    reason: str
    outcome: str
    recorded_at: float

    def __post_init__(self) -> None:
        """Validate that the recorded audit outcome is one of the allowed values."""
        if self.outcome not in VALID_AUDIT_OUTCOMES:
            raise ValueError(f"unsupported audit outcome: {self.outcome!r}")

    def to_dict(self) -> dict[str, Any]:
        """Serialize the audit record to a JSON-compatible dictionary."""
        return {
            "event_id": self.event_id,
            "job_id": self.job_id,
            "actor_id": self.actor_id,
            "actor_role": self.actor_role,
            "old_priority": self.old_priority,
            "new_priority": self.new_priority,
            "reason": self.reason,
            "outcome": self.outcome,
            "recorded_at": self.recorded_at,
        }


@dataclass(frozen=True)
class ClassWaitMetrics:
    """Strictly numeric queue depth and wait-time statistics per priority class."""

    priority_class: int
    label: str
    queued_count: int
    running_count: int
    completed_count: int
    avg_wait_seconds: float
    p95_wait_seconds: float
    max_wait_seconds: float

    def to_dict(self) -> dict[str, Any]:
        """Serialize the priority class metrics to a JSON-compatible dictionary."""
        return {
            "priority_class": self.priority_class,
            "label": self.label,
            "queued_count": self.queued_count,
            "running_count": self.running_count,
            "completed_count": self.completed_count,
            "avg_wait_seconds": self.avg_wait_seconds,
            "p95_wait_seconds": self.p95_wait_seconds,
            "max_wait_seconds": self.max_wait_seconds,
        }


class BoundedPriorityQueue:
    """Thread-safe bounded priority queue with aging fairness and lease recovery."""

    def __init__(
        self,
        policy: PriorityPolicy | None = None,
        *,
        clock_fn: Callable[[], float] = time.monotonic,
        history_limit: int = DEFAULT_HISTORY_LIMIT,
    ) -> None:
        """Initialize the queue with an optional policy and monotonic clock source.
        `history_limit` is how many audit events, and how many wait samples per class, are
        kept: past it the oldest go (#1673)."""
        if not _is_int(history_limit) or history_limit < 1:
            raise ValueError("history_limit must be a positive integer")
        self.policy = policy if policy is not None else PriorityPolicy()
        self._clock_fn = clock_fn
        self._lock = threading.RLock()
        self._jobs: dict[str, QueueJob] = {}
        self._audit_events: deque[PriorityAuditEvent] = deque(maxlen=history_limit)
        self._wait_samples: dict[int, deque[float]] = {
            priority: deque(maxlen=history_limit)
            for priority in range(self.policy.min_priority, self.policy.max_priority + 1)
        }
        self._next_sequence_no = 0
        self._next_event_no = 0

    def _record_audit(
        self,
        *,
        job_id: str,
        actor_id: str,
        actor_role: str,
        old_priority: int | None,
        new_priority: int | None,
        reason: str,
        outcome: str,
        recorded_at: float,
    ) -> PriorityAuditEvent:
        """Append an immutable audit event while holding the queue lock."""
        self._next_event_no += 1
        event = PriorityAuditEvent(
            event_id=f"evt-{self._next_event_no:06d}",
            job_id=job_id,
            actor_id=actor_id,
            actor_role=actor_role,
            old_priority=old_priority,
            new_priority=new_priority,
            reason=reason,
            outcome=outcome,
            recorded_at=recorded_at,
        )
        self._audit_events.append(event)
        return event

    def enqueue(
        self,
        job_id: str,
        *,
        priority: int = DEFAULT_PRIORITY,
        actor_id: str = "system",
        actor_role: str,
    ) -> QueueJob:
        """Enqueue a unique metadata-only job after validating bounds and caller role."""
        if not isinstance(job_id, str) or not job_id.strip():
            raise ValueError("job_id must be a non-empty string")
        normalized_job_id = job_id.strip()

        with self._lock:
            now = float(self._clock_fn())
            if normalized_job_id in self._jobs:
                raise ValueError(f"duplicate job_id: {normalized_job_id}")

            in_bounds = _is_int(priority) and self.policy.min_priority <= priority <= self.policy.max_priority
            if not in_bounds:
                self._record_audit(
                    job_id=normalized_job_id,
                    actor_id=actor_id,
                    actor_role=actor_role,
                    old_priority=None,
                    new_priority=priority if _is_int(priority) else None,
                    reason="enqueue_out_of_bounds",
                    outcome="denied_bounds",
                    recorded_at=now,
                )
                raise ValueError(
                    f"priority {priority!r} outside allowed bounds "
                    f"[{self.policy.min_priority}, {self.policy.max_priority}]"
                )

            if priority > PRIORITY_NORMAL and actor_role not in self.policy.allowed_roles:
                self._record_audit(
                    job_id=normalized_job_id,
                    actor_id=actor_id,
                    actor_role=actor_role,
                    old_priority=None,
                    new_priority=priority,
                    reason="enqueue_elevated_priority",
                    outcome="denied_role",
                    recorded_at=now,
                )
                raise PermissionError(
                    f"role {actor_role!r} is not authorized to enqueue priority {priority}"
                )

            self._next_sequence_no += 1
            job = QueueJob(
                job_id=normalized_job_id,
                base_priority=priority,
                enqueued_at=now,
                sequence_no=self._next_sequence_no,
                status="queued",
            )
            self._jobs[normalized_job_id] = job
            return job

    def effective_priority(self, job: QueueJob, now: float) -> tuple[int, int, float, int]:
        """Compute the sortable aging-adjusted priority key for a job.

        Lower tuples are claimed first: higher boosted priority, then higher
        base priority, then older ``enqueued_at``, then smaller ``sequence_no``.
        """
        wait = max(0.0, float(now) - job.enqueued_at)
        boost = min(int(wait // float(self.policy.aging_step_seconds)), self.policy.max_aging_boost)
        boosted = min(job.base_priority + boost, self.policy.max_priority + self.policy.max_aging_boost)
        return (-boosted, -job.base_priority, job.enqueued_at, job.sequence_no)

    def set_priority(
        self,
        job_id: str,
        new_priority: int,
        *,
        actor_id: str,
        actor_role: str,
        reason: str,
    ) -> PriorityAuditEvent:
        """Update a queued job's priority if authorized, auditing every outcome.

        Running and completed jobs are never preempted; attempting to change
        their priority records a ``denied_running_non_preemptive`` event and
        leaves the job untouched.
        """
        if not isinstance(job_id, str) or not job_id.strip():
            raise ValueError("job_id must be a non-empty string")
        normalized_job_id = job_id.strip()

        with self._lock:
            now = float(self._clock_fn())
            existing = self._jobs.get(normalized_job_id)
            old_priority = existing.base_priority if existing is not None else None
            audit_new = new_priority if _is_int(new_priority) else None

            if actor_role not in self.policy.allowed_roles:
                self._record_audit(
                    job_id=normalized_job_id,
                    actor_id=actor_id,
                    actor_role=actor_role,
                    old_priority=old_priority,
                    new_priority=audit_new,
                    reason=reason,
                    outcome="denied_role",
                    recorded_at=now,
                )
                raise PermissionError(f"role {actor_role!r} is not authorized to change job priority")

            in_bounds = (
                _is_int(new_priority) and self.policy.min_priority <= new_priority <= self.policy.max_priority
            )
            if not in_bounds:
                self._record_audit(
                    job_id=normalized_job_id,
                    actor_id=actor_id,
                    actor_role=actor_role,
                    old_priority=old_priority,
                    new_priority=audit_new,
                    reason=reason,
                    outcome="denied_bounds",
                    recorded_at=now,
                )
                raise ValueError(
                    f"priority {new_priority!r} outside allowed bounds "
                    f"[{self.policy.min_priority}, {self.policy.max_priority}]"
                )

            if existing is None:
                return self._record_audit(
                    job_id=normalized_job_id,
                    actor_id=actor_id,
                    actor_role=actor_role,
                    old_priority=None,
                    new_priority=new_priority,
                    reason=reason,
                    outcome="not_found",
                    recorded_at=now,
                )

            if existing.status in ("running", "completed"):
                return self._record_audit(
                    job_id=normalized_job_id,
                    actor_id=actor_id,
                    actor_role=actor_role,
                    old_priority=existing.base_priority,
                    new_priority=new_priority,
                    reason=reason,
                    outcome="denied_running_non_preemptive",
                    recorded_at=now,
                )

            self._jobs[normalized_job_id] = replace(existing, base_priority=new_priority)
            return self._record_audit(
                job_id=normalized_job_id,
                actor_id=actor_id,
                actor_role=actor_role,
                old_priority=existing.base_priority,
                new_priority=new_priority,
                reason=reason,
                outcome="updated",
                recorded_at=now,
            )

    def claim_next(self, worker_id: str) -> QueueJob | None:
        """Atomically recover expired leases and claim the highest-priority queued job."""
        if not isinstance(worker_id, str) or not worker_id.strip():
            raise ValueError("worker_id must be a non-empty string")
        normalized_worker = worker_id.strip()

        with self._lock:
            self.recover_expired_leases()
            now = float(self._clock_fn())
            queued = [job for job in self._jobs.values() if job.status == "queued"]
            if not queued:
                return None

            chosen = min(queued, key=lambda job: self.effective_priority(job, now))
            wait_seconds = max(0.0, now - chosen.enqueued_at)
            self._wait_samples[chosen.base_priority].append(wait_seconds)

            claimed = replace(
                chosen,
                status="running",
                worker_id=normalized_worker,
                claimed_at=now,
                lease_expires_at=now + float(self.policy.lease_seconds),
                started_at=chosen.started_at if chosen.started_at is not None else now,
            )
            self._jobs[chosen.job_id] = claimed
            return claimed

    def renew_lease(self, job_id: str, worker_id: str) -> QueueJob:
        """Extend the active lease for a running job owned by ``worker_id``."""
        with self._lock:
            self.recover_expired_leases()
            job = self._jobs.get(job_id)
            if job is None:
                raise ValueError(f"unknown job_id: {job_id}")
            if job.status != "running":
                raise ValueError(f"job {job_id} is not running (status={job.status})")
            if job.worker_id != worker_id:
                raise PermissionError(f"worker {worker_id!r} does not own lease for job {job_id}")

            now = float(self._clock_fn())
            renewed = replace(job, lease_expires_at=now + float(self.policy.lease_seconds))
            self._jobs[job_id] = renewed
            return renewed

    def recover_expired_leases(self) -> list[str]:
        """Requeue running jobs whose lease has expired, preserving aging metadata.

        Original ``enqueued_at`` and ``sequence_no`` values are preserved so
        recovered jobs retain accumulated wait time and fairness ordering.
        """
        with self._lock:
            now = float(self._clock_fn())
            expired_jobs = [
                job
                for job in self._jobs.values()
                if job.status == "running" and job.lease_expires_at is not None and job.lease_expires_at <= now
            ]
            expired_jobs.sort(key=lambda job: job.sequence_no)

            recovered_ids: list[str] = []
            for job in expired_jobs:
                self._jobs[job.job_id] = replace(
                    job,
                    status="queued",
                    worker_id=None,
                    claimed_at=None,
                    lease_expires_at=None,
                    lease_recoveries=job.lease_recoveries + 1,
                )
                recovered_ids.append(job.job_id)
            return recovered_ids

    def complete(self, job_id: str, worker_id: str) -> QueueJob:
        """Mark a running job as completed when owned by ``worker_id``."""
        with self._lock:
            job = self._jobs.get(job_id)
            if job is None:
                raise ValueError(f"unknown job_id: {job_id}")
            if job.status != "running":
                raise ValueError(f"job {job_id} is not running (status={job.status})")
            if job.worker_id != worker_id:
                raise PermissionError(f"worker {worker_id!r} does not own job {job_id}")

            now = float(self._clock_fn())
            completed = replace(job, status="completed", completed_at=now, lease_expires_at=None)
            self._jobs[job_id] = completed
            return completed

    def get_job(self, job_id: str) -> QueueJob | None:
        """Return the current immutable metadata snapshot for a job, or None."""
        with self._lock:
            return self._jobs.get(job_id)

    def wait_metrics(self) -> dict[str, ClassWaitMetrics]:
        """Return strictly numeric queue depth and wait-time metrics per class."""
        with self._lock:
            metrics: dict[str, ClassWaitMetrics] = {}
            for priority_class in range(self.policy.min_priority, self.policy.max_priority + 1):
                class_jobs = [job for job in self._jobs.values() if job.base_priority == priority_class]
                samples = self._wait_samples[priority_class]
                avg_wait = sum(samples) / len(samples) if samples else 0.0
                p95_wait = _p95(samples) if samples else 0.0
                max_wait = max(samples) if samples else 0.0
                label = _priority_label(priority_class)
                metrics[label] = ClassWaitMetrics(
                    priority_class=priority_class,
                    label=label,
                    queued_count=sum(1 for job in class_jobs if job.status == "queued"),
                    running_count=sum(1 for job in class_jobs if job.status == "running"),
                    completed_count=sum(1 for job in class_jobs if job.status == "completed"),
                    avg_wait_seconds=round(avg_wait, 4),
                    p95_wait_seconds=round(p95_wait, 4),
                    max_wait_seconds=round(max_wait, 4),
                )
            return metrics

    def audit_log(self) -> tuple[PriorityAuditEvent, ...]:
        """Return an immutable snapshot of the priority audit events kept, oldest first."""
        with self._lock:
            return tuple(self._audit_events)
