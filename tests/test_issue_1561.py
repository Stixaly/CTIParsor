"""A job cancelled while its subprocess is starting keeps its handle (#1561).

`_kick_locked` registers the job with a None handle, then spawns outside the lock. The loop's own
stop pass (`stop_cancelled_if_due`) could pop that entry in between, so the handle the spawn returns
was dropped and the subprocess ran uncounted. The race is made deterministic with events: the spawn
waits until the stop pass has run.
"""
from __future__ import annotations

import threading
from typing import Any

from api import queue_loop


class _Handle:
    def terminate(self) -> None:
        pass

    def join(self, timeout: float | None = None) -> None:
        pass

    def is_alive(self) -> bool:
        return False

    def kill(self) -> None:
        pass


class _NoRow:
    """The job row is gone (deleted while it was starting): the stop pass would stop it."""

    def __enter__(self) -> _NoRow:
        return self

    def __exit__(self, *exc: Any) -> bool:
        return False

    def execute(self, sql: str, params: Any = None) -> _NoRow:
        return self

    def fetchone(self) -> None:
        return None


def test_a_handle_returned_after_a_stop_pass_is_kept_issue_1561(monkeypatch):
    in_spawn, release = threading.Event(), threading.Event()
    claims = iter([("j1", "/tmp/r.pdf", "r.pdf")])

    def slow_spawn(job_id, file_path, original_filename, on_exit):
        in_spawn.set()
        release.wait(10)
        return _Handle()

    monkeypatch.setattr(queue_loop, "claim_next_queued", lambda worker_id=None: next(claims, None))
    monkeypatch.setattr(queue_loop, "get_conn", lambda: _NoRow())
    loop = queue_loop.WorkerLoop(max_concurrent=2, spawn=slow_spawn)

    kicker = threading.Thread(target=loop.kick)
    kicker.start()
    assert in_spawn.wait(10)
    # With the bug this pass pops the job and then blocks in _on_exit -> kick, behind the spawn:
    # the join times out, which is harmless, the entry is already gone.
    stopper = threading.Thread(target=loop.stop_cancelled_if_due, kwargs={"now": 1e9})
    stopper.start()
    stopper.join(5)
    release.set()
    stopper.join(10)
    kicker.join(10)
    assert not kicker.is_alive()
    assert loop.running_ids == ["j1"]
