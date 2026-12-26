"""The retention sweep runs in the first hour after a boot (#1562).

`time.monotonic()` counts from the boot, so a last-sweep stamp of 0.0 made every pass within
RETENTION_SWEEP_S of the boot look like a sweep that had just run.
"""
from __future__ import annotations

from api import queue_loop


def test_the_first_sweep_is_not_held_back_by_the_uptime_issue_1562(monkeypatch):
    ran: list[str] = []
    monkeypatch.setattr("api.export_tmp_sweep.sweep_orphan_export_temps", lambda: ran.append("tmp"))
    monkeypatch.setattr("api.export_reconcile.settle_marked_exports", lambda: None)
    monkeypatch.setattr("api.routes.jobs.sweep_expired_jobs", lambda: 0)
    loop = queue_loop.WorkerLoop(max_concurrent=1, spawn=lambda *a: None)
    # 100 s after the boot: well inside RETENTION_SWEEP_S.
    loop.sweep_if_due(100.0)
    assert ran == ["tmp"]
