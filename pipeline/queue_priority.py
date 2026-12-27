"""The priority of a report in the queue (#683), and the place it gives.

Three levels.  A level is a head start: a `high` report is claimed as if it had been sent `head_start` earlier, a
`low` one as if it had been sent later.  The queue (api/queue_loop.py) then takes the earliest, as it always did.
So a report is only ever overtaken by reports sent within a bounded time after it, whatever the flow of urgent ones:
no report waits for ever, and two reports of one level keep their order.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from pipeline.env_flags import env_bounded_int

LOW, NORMAL, HIGH = 0, 1, 2
LABELS: dict[int, str] = {LOW: "low", NORMAL: "normal", HIGH: "high"}
LEVELS: dict[str, int] = {label: level for level, label in LABELS.items()}


def head_start() -> timedelta:
    """What one level is worth: QUEUE_PRIORITY_HEAD_START_MIN, 240 minutes by default."""
    return timedelta(minutes=env_bounded_int("QUEUE_PRIORITY_HEAD_START_MIN", default=240))


def queue_from(created_at: str, level: int) -> str | None:
    """The time a report of `level` sent at `created_at` is queued from, in the format of `created_at`.

    None for a normal one: its own `created_at` is its place.  None too for a time that cannot be read or moved,
    which leaves the report where it was."""
    if level == NORMAL:
        return None
    try:
        sent = datetime.fromisoformat(created_at)
        if sent.tzinfo is None:
            sent = sent.replace(tzinfo=timezone.utc)
        return (sent.astimezone(timezone.utc) - (level - NORMAL) * head_start()).isoformat()
    except (ValueError, OverflowError):
        return None
