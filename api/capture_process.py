"""Runs a URL capture in a process of its own, which can be stopped (#1700).

Each request of a captured page is answered by Python code in the process of the capture, and
Playwright gives an answer to a call only after the requests that came before it.  A page whose
scripts never stop sending them holds every call, and the time limit of the call with it.  A
thread cannot be stopped from outside; a process can, with its browser and all it had in progress.
"""
from __future__ import annotations

import multiprocessing as mp
import os
import signal
import tempfile
import threading
from collections.abc import Callable
from multiprocessing.connection import Connection
from pathlib import Path
from typing import Any

from api.logging_config import get_logger, get_request_id, set_request_id, setup_logging
from pipeline.web_capture import CaptureError, CaptureResult

logger = get_logger(__name__)

#: How long after its deadline a capture stops itself, when the API that would stop it is gone.
_ORPHAN_S = 10.0


def _child(
    conn: Connection, capture: Callable[..., CaptureResult], url: str, dest: Path,
    options: dict[str, Any], tmp: str, deadline_s: float, request_id: str,
) -> None:
    os.setsid()  # one group with Playwright's driver, so that both are killed at once
    watchdog = threading.Timer(deadline_s + _ORPHAN_S, os.killpg, (0, signal.SIGKILL))
    watchdog.daemon = True
    watchdog.start()
    os.environ["TMPDIR"] = tmp
    setup_logging()
    set_request_id(request_id)
    try:
        answer: CaptureResult | Exception = capture(url, dest, **options)
    except CaptureError as exc:
        answer = exc
    except Exception as exc:
        logger.exception("[capture] the capture failed")
        answer = RuntimeError(f"{type(exc).__name__}: {exc}")
    conn.send(answer)
    conn.close()


def _kill(process: mp.process.BaseProcess) -> None:
    """Kill the process and its group.  The browser is in another one: it ends when the driver does."""
    if process.pid is None:  # it could not start: the error that says why is on its way
        return
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:  # already over, or not yet a group of its own
        pass
    process.kill()
    process.join()


def run(
    capture: Callable[..., CaptureResult], url: str, dest: Path, *, deadline_s: float, **options: Any,
) -> CaptureResult:
    """The result of `capture(url, dest, **options)`, or a CaptureError once `deadline_s` is over.

    `capture` is a function of a module: the new process imports it.
    """
    context = mp.get_context("spawn")
    # What the browser writes for itself goes there: a killed browser does not remove it.
    with tempfile.TemporaryDirectory(prefix="cti-capture-", ignore_cleanup_errors=True) as tmp:
        ours, theirs = context.Pipe(duplex=False)
        process = context.Process(
            target=_child, name="url-capture", daemon=True,
            args=(theirs, capture, url, dest, options, tmp, deadline_s, get_request_id()),
        )
        try:
            process.start()
            theirs.close()  # so that the end of the process is seen here as the end of the pipe
            if not ours.poll(deadline_s):
                logger.warning(f"[capture] still running after {deadline_s:.0f} s: the browser is stopped")
                raise CaptureError(f"Capturing {url} timed out after {deadline_s:.0f}s")
            answer = ours.recv()
        except EOFError as exc:
            raise CaptureError(f"The capture of {url} ended without a result") from exc
        finally:
            _kill(process)
            ours.close()
    if isinstance(answer, Exception):
        raise answer
    return answer
