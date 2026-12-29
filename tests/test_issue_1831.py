"""A run that stored its result has time to exit (#1831).

The subprocess writes its final status and releases its lease, then it still cleans up. A stop pass
(`stop_cancelled_if_due`) in between read the released lease as a reclaimed job and killed it: a job
that succeeded was logged as crashed, and its checkpoint could stay on disk.
"""
from __future__ import annotations

from typing import Any

import pytest

from api import queue_loop


class _Handle:
    terminated = False

    def terminate(self) -> None:
        self.terminated = True

    def join(self, timeout: float | None = None) -> None:
        pass

    def is_alive(self) -> bool:
        return False


class _Store:
    """The job row as the stop pass reads it."""

    def __init__(self, status: str, worker_id: str | None) -> None:
        self.row = {"status": status, "worker_id": worker_id}

    def __enter__(self) -> _Store:
        return self

    def __exit__(self, *exc: Any) -> bool:
        return False

    def execute(self, sql: str, params: Any = None) -> _Store:
        return self

    def fetchone(self) -> dict[str, str | None]:
        return self.row


def _running(monkeypatch, status: str, worker_id: str | None):
    store, handle = _Store(status, worker_id), _Handle()
    monkeypatch.setattr(queue_loop, "get_conn", lambda: store)
    monkeypatch.setattr(queue_loop, "claim_next_queued", lambda worker_id=None: None)
    loop = queue_loop.WorkerLoop(max_concurrent=1, worker_id="w1", spawn=lambda *a: handle)
    loop._handles["j1"] = handle
    return loop, handle, store


@pytest.mark.parametrize("status", ["for_review", "failed"])
def test_a_finished_run_is_left_to_exit(monkeypatch, caplog, status):
    loop, handle, _ = _running(monkeypatch, status, None)
    assert loop.stop_cancelled_if_due(now=100.0) == 0
    assert loop.stop_cancelled_if_due(now=100.0 + queue_loop.FINISH_GRACE_S - 1) == 0
    assert not handle.terminated and loop.running_ids == ["j1"]
    assert "stopping the subprocess" not in caplog.text


def test_a_finished_run_that_never_exits_is_stopped(monkeypatch):
    loop, handle, _ = _running(monkeypatch, "for_review", None)
    assert loop.stop_cancelled_if_due(now=100.0) == 0
    assert loop.stop_cancelled_if_due(now=100.0 + queue_loop.FINISH_GRACE_S) == 1
    assert handle.terminated and loop.running_ids == []


@pytest.mark.parametrize(("status", "worker_id"), [
    ("cancelled", None),
    ("cancelled", "w1"),
    ("queued", None),             # its lease expired: requeued
    ("processing", "w2"),         # taken by another loop
])
def test_a_run_that_lost_its_job_is_stopped_at_once(monkeypatch, status, worker_id):
    loop, handle, _ = _running(monkeypatch, status, worker_id)
    assert loop.stop_cancelled_if_due(now=100.0) == 1
    assert handle.terminated


def test_the_grace_of_a_run_starts_again_with_the_next_one(monkeypatch):
    """The same job, run again later in this loop, does not inherit the time of its first run."""
    loop, _, store = _running(monkeypatch, "for_review", None)
    assert loop.stop_cancelled_if_due(now=100.0) == 0
    loop._handles.pop("j1")                                   # it exited
    assert loop.stop_cancelled_if_due(now=110.0) == 0
    loop._handles["j1"] = again = _Handle()
    assert loop.stop_cancelled_if_due(now=500.0) == 0
    assert not again.terminated
