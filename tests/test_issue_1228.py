"""The 45-minute ceiling of the progress stream is real time, not a poll count (issue #1228).

The SSE generator's loop body is not free: every poll makes blocking database
reads off the event loop, and with auth on it re-authenticates.  The stream cap
used to be counted as `_elapsed += _POLL_INTERVAL_SECONDS`, so only the sleep
between polls was seen — on a slow database (or a slow re-auth) a "45 minutes"
stream stayed open for hours.  The cap is now read from time.monotonic(), like
the re-auth check already did.
"""
from __future__ import annotations

import asyncio
import json
import time
from types import SimpleNamespace

from starlette.requests import Request

from api.routes import progress


async def _collect(response) -> list[str]:
    chunks = []
    async for chunk in response.body_iterator:
        chunks.append(chunk if isinstance(chunk, str) else chunk.decode())
    return chunks


def _request() -> Request:
    return Request({"type": "http", "path": "/api/jobs/j1/progress", "headers": []})


def _done_payload(chunk: str) -> dict:
    return json.loads(chunk.split("data: ", 1)[1])


def test_the_cap_counts_slow_database_reads_not_just_the_sleep_issue_1228(monkeypatch):
    """_fetch_job_status sleeps (a slow blocking read) and _MAX_STREAM_SECONDS is tiny: the stream must
    close with the timeout done event after the cap of REAL seconds — about cap / (read + poll) polls —
    not after cap / poll polls, which on the old counter took hours of wall time on a slow base."""
    slow_read = 0.5          # each status read blocks its poll for this long
    poll = 0.05
    cap = 1.0

    calls = {"status": 0}

    def slow_status(job_id):
        calls["status"] += 1
        time.sleep(slow_read)                     # the blocking DB read the old counter ignored
        return "processing"

    monkeypatch.setattr(progress, "_fetch_events_after", lambda job_id, last_id: [])
    monkeypatch.setattr(progress, "_fetch_job_status", slow_status)
    monkeypatch.setattr(progress, "_POLL_INTERVAL_SECONDS", poll)
    monkeypatch.setattr(progress, "_MAX_STREAM_SECONDS", cap)

    async def run():
        response = await progress.progress_stream("j1", _request())
        start = time.monotonic()
        chunks = await _collect(response)
        return chunks, time.monotonic() - start

    chunks, wall = asyncio.run(run())

    assert chunks[0].startswith("event: connected")
    assert chunks[-1].startswith("event: done")
    assert _done_payload(chunks[-1]) == {"status": "processing", "error": "progress stream timed out"}
    # Closed at the cap of REAL seconds: ~cap / (slow_read + poll) = 2 polls, ~1.05 s of wall time.
    # The old poll counter needed cap / poll = 20 polls ≈ 11 s here.
    assert wall >= cap                          # it did not close before the real cap
    assert wall < 5.0                           # far under the ~11 s the poll counter needs
    assert calls["status"] <= 6                 # 2 reads, not 20


def test_the_cap_counts_the_reauth_not_just_the_sleep_issue_1228(monkeypatch):
    """Same cap, but the uncounted time is the re-authentication between polls (auth on, authenticate
    sleeps).  The stream must still close at the cap of real seconds, not after cap / poll polls."""
    slow_reauth = 0.6
    poll = 0.05
    cap = 1.0

    calls = {"status": 0, "auth": 0}

    def status(job_id):
        calls["status"] += 1
        return "processing"

    def slow_authenticate(request, fresh):
        calls["auth"] += 1
        time.sleep(slow_reauth)
        return "a-user", None                     # still signed in: the stream runs on

    monkeypatch.setattr(progress, "_fetch_events_after", lambda job_id, last_id: [])
    monkeypatch.setattr(progress, "_fetch_job_status", status)
    monkeypatch.setattr(progress, "auth_config", SimpleNamespace(enabled=lambda: True))
    monkeypatch.setattr(progress, "authenticate", slow_authenticate)
    monkeypatch.setattr(progress, "_POLL_INTERVAL_SECONDS", poll)
    monkeypatch.setattr(progress, "_REAUTH_SECONDS", poll)   # re-auth eligible on (almost) every poll
    monkeypatch.setattr(progress, "_MAX_STREAM_SECONDS", cap)

    async def run():
        response = await progress.progress_stream("j1", _request())
        start = time.monotonic()
        chunks = await _collect(response)
        return chunks, time.monotonic() - start

    chunks, wall = asyncio.run(run())

    assert chunks[-1].startswith("event: done")
    assert _done_payload(chunks[-1])["error"] == "progress stream timed out"
    # ~cap / (reauth + poll) = 2 polls ≈ 1.3 s of wall time; the old counter needed 20 polls ≈ 13 s.
    assert wall >= cap
    assert wall < 5.0
    assert calls["status"] <= 8
    assert calls["auth"] >= 1                    # the re-auth really ran


def test_a_fast_stream_still_closes_at_the_real_cap_issue_1228(monkeypatch):
    """With instant polls the cap still closes the stream after the real _MAX_STREAM_SECONDS
    (not earlier, not after cap / poll polls of extra waiting)."""
    poll = 0.05
    cap = 0.5

    monkeypatch.setattr(progress, "_fetch_events_after", lambda job_id, last_id: [])
    monkeypatch.setattr(progress, "_fetch_job_status", lambda job_id: "processing")
    monkeypatch.setattr(progress, "_POLL_INTERVAL_SECONDS", poll)
    monkeypatch.setattr(progress, "_MAX_STREAM_SECONDS", cap)

    async def run():
        response = await progress.progress_stream("j1", _request())
        start = time.monotonic()
        chunks = await _collect(response)
        return chunks, time.monotonic() - start

    chunks, wall = asyncio.run(run())

    assert chunks[-1].startswith("event: done")
    assert _done_payload(chunks[-1])["error"] == "progress stream timed out"
    assert cap <= wall < 3 * cap
