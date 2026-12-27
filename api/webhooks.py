"""Send the webhooks that the database queued (#684, ADR-0157).

A trigger on `jobs` writes one row of `webhook_deliveries` per event and destination, in the
transaction that changes the status (migration v0042).  The queue loop of every worker calls
`deliver_due`, on a thread of its own: it takes one row, sends it, and records the answer.

A delivery is made **at least once**.  A row is taken by moving its next attempt LEASE_S ahead,
so a worker that dies while it sends leaves it to be sent again: the receiver tells the two apart
by `X-CTIParsor-Event-Id`.  No order is promised: `occurred_at` gives it.

What leaves: the id of the event, its type, the id of the report, its status and the time.
Never its title, its text or anything extracted from it.
"""
from __future__ import annotations

import http.client
import json
import os
import re
import time
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path
from threading import Event
from typing import Any
from urllib.parse import urlsplit

from api.db import get_conn, transaction
from api.logging_config import get_logger, one_line
from api.opencti_client import (
    Destination,
    DestinationError,
    _cut_after,
    _PinnedHTTPConnection,
    _PinnedHTTPSConnection,
    check_url,
    tls_context,
)
from pipeline.webhook_signature import (
    EVENT_ID_HEADER,
    KEY_ID_HEADER,
    SIGNATURE_HEADER,
    TIMESTAMP_HEADER,
    sign_webhook_payload,
)

logger = get_logger(__name__)

PAYLOAD_VERSION = "ctiparsor-webhook-event/1"
EVENTS: tuple[str, ...] = ("job.queued", "job.started", "job.for_review", "job.completed", "job.failed",
                           "job.cancelled")
_STATUS = {"job.started": "processing"}          # the others are named after the status

#: The wait before each new attempt, in seconds: seven attempts in about 14 hours, then the row is dead.
BACKOFF_S: tuple[int, ...] = (30, 120, 600, 3_600, 14_400, 28_800)
#: A row is one worker's for that long; longer than any attempt.
LEASE_S = 120
TIMEOUT_S = 10.0
#: The answers of the past that are kept, delivered or dead.
HISTORY_DAYS = 30
MIN_KEY_BYTES = 32
_RETRY_STATUS = frozenset({408, 425, 429})


class KeyUnavailable(Exception):
    """The signing key of a destination cannot be read; the message never holds a key."""


def signing_key(key_id: str) -> bytes:
    """The key `key_id` of WEBHOOK_KEYS_FILE, a JSON object {id: key}.  Read at each use, so a key is
    rotated without a restart."""
    path = (os.getenv("WEBHOOK_KEYS_FILE") or "").strip()
    if not path:
        raise KeyUnavailable("WEBHOOK_KEYS_FILE is not set")
    try:
        if Path(path).stat().st_mode & 0o077:
            raise KeyUnavailable("WEBHOOK_KEYS_FILE is accessible to group or others (chmod 600)")
        keys = json.loads(Path(path).read_text(encoding="utf-8"))
        key = keys.get(key_id)
    except (OSError, ValueError, AttributeError):
        raise KeyUnavailable("WEBHOOK_KEYS_FILE cannot be read as a JSON object") from None
    if not isinstance(key, str):
        raise KeyUnavailable(f"WEBHOOK_KEYS_FILE has no key {key_id!r}")
    if len(key.encode("utf-8")) < MIN_KEY_BYTES:
        raise KeyUnavailable(f"the key {key_id!r} is shorter than {MIN_KEY_BYTES} bytes")
    return key.encode("utf-8")


def check_destination(url: str) -> Destination:
    """The verified address of a destination; DestinationError when it is not allowed.

    The rules are those of an OpenCTI destination (HTTPS, every address public), with a path.  A host named in
    WEBHOOK_PRIVATE_HOSTS may be on a private network: an internal receiver has to be named by the operator."""
    private = {h.strip().lower() for h in (os.getenv("WEBHOOK_PRIVATE_HOSTS") or "").split(",") if h.strip()}
    try:
        host = (urlsplit(url.strip()).hostname or "").lower()
    except ValueError:
        host = ""
    if re.search(r"[\x00-\x20\x7f-\U0010ffff]", url.strip()):
        raise DestinationError("the URL has a blank, a control or a non-ASCII character")
    return check_url(url, base=False, private=host in private)


def payload(row: Any) -> bytes:
    """The body of a delivery, the same bytes at each attempt."""
    return json.dumps({
        "schema_version": PAYLOAD_VERSION,
        "event_id": row["event_id"],
        "event_type": row["event_type"],
        "job_id": row["job_id"],
        "status": _STATUS.get(row["event_type"], row["event_type"].removeprefix("job.")),
        "occurred_at": row["occurred_at"].astimezone(timezone.utc).isoformat(),
    }, separators=(",", ":")).encode("utf-8")


def _retry_after(value: str | None) -> float:
    """The seconds a Retry-After header asks for, at most the longest wait; 0 when it says nothing usable."""
    if not value:
        return 0.0
    try:
        seconds = float(int(value)) if value.strip().isascii() and value.strip().isdigit() else (
            parsedate_to_datetime(value) - datetime.now(timezone.utc)).total_seconds()
    except (ValueError, TypeError, OverflowError):
        return 0.0
    return min(max(seconds, 0.0), float(BACKOFF_S[-1]))


def _post(url: str, body: bytes, headers: dict[str, str]) -> tuple[int, str | None]:
    """(status, Retry-After) of one POST to an address verified just before; a redirect is not followed."""
    dest = check_destination(url)
    parts = urlsplit(url.strip())
    conn: http.client.HTTPConnection
    if dest.scheme == "https":
        conn = _PinnedHTTPSConnection(dest.ips[0], hostname=dest.host, port=dest.port, timeout=TIMEOUT_S,
                                      context=tls_context())
    else:                                        # a dev-allowlisted loopback host
        conn = _PinnedHTTPConnection(dest.ips[0], hostname=dest.host, port=dest.port, timeout=TIMEOUT_S)
    alarm = None
    try:
        conn.connect()
        if conn.sock is not None:
            # A socket timeout starts again at every byte: this one bounds the exchange after the connection.
            alarm = _cut_after(conn.sock, 2 * TIMEOUT_S, Event())
        conn.request("POST", (parts.path or "/") + (f"?{parts.query}" if parts.query else ""), body, headers)
        answer = conn.getresponse()              # its body is not read: only the status counts
        return answer.status, answer.getheader("Retry-After")
    finally:
        if alarm is not None:
            alarm.cancel()
        conn.close()


def work_due() -> bool:
    """Whether `deliver_due` has something to do: a delivery to send, or an old one to drop."""
    with get_conn() as conn:
        row = conn.execute(
            "SELECT EXISTS (SELECT 1 FROM webhook_deliveries WHERE state='pending' AND next_attempt_at <= now()) "
            "OR EXISTS (SELECT 1 FROM webhook_deliveries WHERE state<>'pending' "
            " AND updated_at < now() - make_interval(days => ?)) AS due", (HISTORY_DAYS,)).fetchone()
    return bool(row["due"])


def _take() -> Any:
    """One due delivery with its destination, kept from the other workers for LEASE_S; None when there is none."""
    with get_conn() as conn, transaction(conn):
        return conn.execute(
            "WITH due AS (SELECT id FROM webhook_deliveries WHERE state='pending' AND next_attempt_at <= now() "
            " ORDER BY next_attempt_at, id FOR UPDATE SKIP LOCKED LIMIT 1) "
            "UPDATE webhook_deliveries w SET attempts = attempts + 1, updated_at = now(), "
            " next_attempt_at = now() + make_interval(secs => ?) "
            "FROM due, webhook_destinations d WHERE w.id = due.id AND d.id = w.destination_id "
            "RETURNING w.id, w.event_id, w.event_type, w.job_id, w.occurred_at, w.attempts, d.name, d.url, d.key_id",
            (LEASE_S,)).fetchone()


def _attempt(row: Any) -> tuple[int | None, str | None, float, bool]:
    """Send one delivery: (HTTP status, error, wait asked by the receiver, may it be sent again)."""
    try:
        body, now = payload(row), int(time.time())
        signature = sign_webhook_payload(body, timestamp=now, event_id=row["event_id"],
                                         signing_bytes=signing_key(row["key_id"]))
        status, retry_after = _post(row["url"], body, {
            "Content-Type": "application/json", "User-Agent": "CTIParsor-webhook",
            EVENT_ID_HEADER: row["event_id"], TIMESTAMP_HEADER: str(now), KEY_ID_HEADER: row["key_id"],
            SIGNATURE_HEADER: signature})
    except (KeyUnavailable, DestinationError) as exc:
        return None, str(exc), 0.0, True
    except (OSError, http.client.HTTPException, ValueError) as exc:
        return None, f"{type(exc).__name__}: no answer", 0.0, True
    if 200 <= status < 300:
        return status, None, 0.0, False
    if 300 <= status < 400:
        return status, "the receiver answered a redirect, which is never followed", 0.0, False
    return status, f"the receiver answered {status}", _retry_after(retry_after), \
        status >= 500 or status in _RETRY_STATUS


def deliver_one() -> bool:
    """Send one due delivery and record its outcome; False when none is due."""
    row = _take()
    if row is None:
        return False
    status, error, asked, again = _attempt(row)
    if error is None:
        state, wait = "delivered", 0.0
    elif again and row["attempts"] <= len(BACKOFF_S):
        state, wait = "pending", max(float(BACKOFF_S[row["attempts"] - 1]), asked)
    else:
        state, wait = "dead", 0.0
    with get_conn() as conn, transaction(conn):
        # `attempts`: an attempt that outlived its lease does not write over the one that followed it.
        conn.execute("UPDATE webhook_deliveries SET state=?, http_status=?, error=?, updated_at=now(), "
                     "next_attempt_at = now() + make_interval(secs => ?) WHERE id=? AND attempts=? AND state='pending'",
                     (state, status, error, wait, row["id"], row["attempts"]))
    if error is not None:
        logger.warning(f"[webhook] {one_line(row['name'])}: event {row['event_id']} attempt {row['attempts']} "
                       f"{'given up' if state == 'dead' else f'again in {wait:.0f} s'} ({one_line(error)})")
    return True


def deliver_due(stop: Event | None = None, limit: int = 100) -> int:
    """Send the deliveries that are due, at most `limit`, then drop the old ones; return how many were sent.
    Once `stop` is set, the delivery on its way is the last one."""
    sent = 0
    while sent < limit and not (stop is not None and stop.is_set()) and deliver_one():
        sent += 1
    with get_conn() as conn, transaction(conn):
        conn.execute("DELETE FROM webhook_deliveries WHERE state<>'pending' "
                     "AND updated_at < now() - make_interval(days => ?)", (HISTORY_DAYS,))
    return sent
