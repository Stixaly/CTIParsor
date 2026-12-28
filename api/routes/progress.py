"""Progress of a job as server-sent events (GET /api/jobs/{job_id}/progress). The stream sends a connected event,
the stored progress events of the job, and a done event with the job's final status."""
import asyncio
import json
import time
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import StreamingResponse

from api.auth import config as auth_config
from api.auth.deps import authenticate
from api.db import EVENT_DONE, STORED_EVENTS, get_conn
from api.rate_limit import limiter
from api.routes._common import refuse_nul_id

router = APIRouter(prefix="/api/jobs", tags=["progress"])

# The names of the stream's events: `connected` (sent here, never stored), then the stored progress types.
# Recorded in contract/formats.json; the frontend's EventSource listeners name only these
# (tests/test_contract_formats.py).
EVENT_CONNECTED = "connected"
SSE_EVENTS = (EVENT_CONNECTED, *STORED_EVENTS)

# The stream is text/event-stream, not JSON, so it has no response_model.  Each frame is
# `id:` (progress events only), `event:` and `data:` (a JSON text).
_SSE: dict[int | str, dict[str, Any]] = {200: {
    "description": (
        "Server-sent events of one job. First `connected` ({job_id}). Then the job's progress events, "
        "each with an `id` that a reconnect sends back as Last-Event-ID; their event names are the stored "
        "event types. Last `done` ({status}, plus `error` when the stream timed out or the job was not found), "
        "once the job is for_review, completed, failed or cancelled, or after 45 minutes."),
    "content": {"text/event-stream": {"schema": {"type": "string"}}},
}}

# Hard ceiling on how long a single SSE connection stays open.  Without it, a job
# wedged in a non-terminal status (e.g. the worker subprocess died without the
# watcher updating the row) keeps the generator polling — and the connection
# open — forever.  Sized above the default worker job timeout (1800 s) plus
# headroom so a legitimately long job still streams to completion.
_POLL_INTERVAL_SECONDS = 0.5
_MAX_STREAM_SECONDS = 2700  # 45 minutes
# With authentication on, the session or token that opened the stream is checked again this often,
# and the stream ends when it no longer holds (signed out, disabled, revoked, expired).
_REAUTH_SECONDS = 60.0
# The worker stores a job's `done` event (with the error, for a failed run) in the same transaction as its
# terminal status, so a poll never sees one without the other.  This window only covers a job that ended
# without a stored `done` (an older job, or a row written some other way): the stream waits this long for
# one before sending a `done` of its own, which carries no reason.
_DONE_GRACE_SECONDS = 2.0
_DONE_GRACE_STEP_SECONDS = 0.1


def _fetch_events_after(job_id: str, last_id: int) -> list[dict]:
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT id, event_type, data FROM progress_events WHERE job_id=? AND id>? ORDER BY id",
            (job_id, last_id),
        ).fetchall()
    return [{"id": r["id"], "event_type": r["event_type"], "data": r["data"]} for r in rows]


def _fetch_job_status(job_id: str) -> str | None:
    with get_conn() as conn:
        row = conn.execute("SELECT status FROM jobs WHERE id=?", (job_id,)).fetchone()
    return row["status"] if row else None


def _parse_last_event_id(request: Request) -> int:
    """Resume point for a reconnecting EventSource.

    The browser replays the id of the last event it received via the
    Last-Event-ID header.  Without honouring it, a transient reconnect restarts
    the generator at 0 and re-streams every prior progress row — the client then
    appends them, producing duplicate progress entries in the UI.
    """
    raw = request.headers.get("last-event-id", "")
    try:
        return max(0, int(raw))
    except (TypeError, ValueError):
        return 0


@limiter.limit("240/minute")      # one stream per open report, and EventSource reconnects by itself
def _count_stream(request: Request) -> None:
    """Count one opening of a progress stream; raises RateLimitExceeded (429) over the limit."""


@router.get("/{job_id}/progress", responses=_SSE)
async def progress_stream(job_id: str, request: Request):
    """Stream the progress of a job as server-sent events. Answer 404 when the id is refused before the stream opens.
    The stream ends at a terminal status, when the job does not exist, when its time limit is reached, or when the
    session ends."""
    # The counter is written in the database: off the event loop, not as a decorator of this coroutine.
    await asyncio.to_thread(_count_stream, request)
    refuse_nul_id(job_id)       # before the stream opens: a 404 here, not a 500 part-way through it

    async def generator():
        # Resume from the client's Last-Event-ID on reconnect (0 on first connect)
        """Yield the events of the stream: connected first, then each stored progress event with its id, then done."""
        last_id = _parse_last_event_id(request)
        # Send initial connection confirmation
        yield f"event: {EVENT_CONNECTED}\ndata: {json.dumps({'job_id': job_id})}\n\n"

        # Bug 5 fix: the SSE client may connect fractionally before the job row
        # is committed (race between upload handler and the first SSE poll).
        # Retry a few times before treating a missing job as a hard 404.
        _not_found_retries = 0
        _MAX_NOT_FOUND = 6   # 6 × 0.5 s = 3 s grace window

        # The stream's age is read from the monotonic clock, never counted in polls: the loop
        # body spends real time in the blocking DB reads (and in the re-auth below) that a
        # poll counter would not see, stretching the cap to hours on a slow base (issue #1228).
        _start = time.monotonic()
        _last_check = _start
        while True:
            # Off the event loop: each read is a blocking psycopg call, made on every poll (0.5 s) for every
            # open stream.  Each pool thread keeps one cached connection for its life (api/db.py, not closed by
            # `with get_conn()`), so connections are bounded by the pool's size, not by polls or streams.
            events = await asyncio.to_thread(_fetch_events_after, job_id, last_id)
            for ev in events:
                # Emit an SSE id: so the browser tracks its resume point and
                # sends it back as Last-Event-ID after a dropped connection.
                yield f"id: {ev['id']}\nevent: {ev['event_type']}\ndata: {ev['data']}\n\n"
                last_id = ev["id"]

                if ev["event_type"] == EVENT_DONE:
                    return

            status = await asyncio.to_thread(_fetch_job_status, job_id)
            if status in ("for_review", "completed", "failed", "cancelled"):  # cancelled is terminal too (#1275)
                # The stored done event may land just after the status: forward it when it does.
                waited = 0.0
                while True:
                    for ev in await asyncio.to_thread(_fetch_events_after, job_id, last_id):
                        yield f"id: {ev['id']}\nevent: {ev['event_type']}\ndata: {ev['data']}\n\n"
                        last_id = ev["id"]
                        if ev["event_type"] == EVENT_DONE:
                            return
                    if waited >= _DONE_GRACE_SECONDS:
                        break
                    await asyncio.sleep(_DONE_GRACE_STEP_SECONDS)
                    waited += _DONE_GRACE_STEP_SECONDS
                yield f"event: {EVENT_DONE}\ndata: {json.dumps({'status': status})}\n\n"
                return
            if status is None:
                _not_found_retries += 1
                if _not_found_retries >= _MAX_NOT_FOUND:
                    # Job genuinely does not exist — close the stream
                    yield f"event: {EVENT_DONE}\ndata: {json.dumps({'status': 'failed', 'error': 'job not found'})}\n\n"
                    return
                # else: wait and retry — the row may not be committed yet

            # Hard timeout — a job stuck in a non-terminal state must not hold the
            # SSE connection open indefinitely.  Close with an explicit done event
            # so the client stops waiting and can re-poll the job status.  Measured
            # as real elapsed time (time.monotonic), so slow polls count towards it too.
            if time.monotonic() - _start >= _MAX_STREAM_SECONDS:
                yield (
                    f"event: {EVENT_DONE}\n"
                    f"data: {json.dumps({'status': status or 'processing', 'error': 'progress stream timed out'})}\n\n"
                )
                return

            await asyncio.sleep(_POLL_INTERVAL_SECONDS)
            if auth_config.enabled() and time.monotonic() - _last_check >= _REAUTH_SECONDS:
                _last_check = time.monotonic()
                user, _ = await asyncio.to_thread(authenticate, request, True)
                if user is None:
                    yield (
                        f"event: {EVENT_DONE}\n"
                        f"data: {json.dumps({'status': status or 'processing', 'error': 'session ended'})}\n\n"
                    )
                    return

    return StreamingResponse(
        generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",
            "Connection": "keep-alive",
        },
    )
