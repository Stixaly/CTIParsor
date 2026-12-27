"""The administration of the webhooks (#684, ADR-0157): admin only.

A destination is a name, an address, the events it wants and the id of the key that signs what
it receives.  Nothing is queued or sent while there is no destination.  The deliveries are made
by api/webhooks.py, from the queue loops.
"""
from __future__ import annotations

import re
from typing import Any, Literal

import psycopg
from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel, Field, field_validator

from api.db import _lock, get_conn, now_iso, transaction
from api.opencti_client import DestinationError
from api.response_models.webhooks import DeliveryRecord, ReplayResult, WebhookRecord
from api.routes._common import storable_text
from api.webhooks import EVENTS, KeyUnavailable, check_destination, signing_key

router = APIRouter(prefix="/api/webhooks", tags=["webhooks"])

_NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
_NOT_FOUND: dict[int | str, dict[str, Any]] = {404: {"description": "No webhook with this name."}}
_REFUSED: dict[int | str, dict[str, Any]] = {400: {
    "description": "The address is refused (not https, or not public and not in WEBHOOK_PRIVATE_HOSTS), or the key "
                   "cannot be read: `detail` says why."}}
_COLUMNS = "name, url, key_id, events, created_at, updated_at"


def _identifier(value: str) -> str:
    if not _NAME_RE.fullmatch(value):
        raise ValueError("must match [A-Za-z0-9][A-Za-z0-9._-]{0,63}")
    return value


class KeyChange(BaseModel):
    """Body of PUT /api/webhooks/{name}/key."""

    key_id: str

    _key_id = field_validator("key_id")(_identifier)


class WebhookIn(KeyChange):
    """Body of POST /api/webhooks."""

    name: str
    url: str = Field(min_length=1, max_length=2048)
    events: list[Literal["job.queued", "job.started", "job.for_review", "job.completed", "job.failed",
                         "job.cancelled"]] = Field(default=["job.for_review", "job.completed", "job.failed"],
                                                   min_length=1)

    _name = field_validator("name")(_identifier)


def _record(row: Any) -> dict[str, Any]:
    return {**dict(row), "events": row["events"].split(",")}


def _checked_key(key_id: str) -> None:
    """400 when the key cannot sign, before anything is saved."""
    try:
        signing_key(key_id)
    except KeyUnavailable as exc:
        raise HTTPException(400, str(exc)) from None


@router.get("", response_model=list[WebhookRecord])
def list_webhooks():
    """The administered webhooks, by name."""
    with get_conn() as conn:
        return [_record(r) for r in conn.execute(
            f"SELECT {_COLUMNS} FROM webhook_destinations ORDER BY name").fetchall()]


@router.post("", response_model=WebhookRecord,
             responses={**_REFUSED, 409: {"description": "A webhook with this name already exists."}})
def create_webhook(body: WebhookIn):
    """Register a webhook.  Its address and its key are checked now, and again at each delivery.  It is told what
    happens from now on, not what happened before."""
    try:
        check_destination(body.url)
    except DestinationError as exc:
        raise HTTPException(400, str(exc)) from None
    _checked_key(body.key_id)
    events, ts = ",".join(e for e in EVENTS if e in body.events), now_iso()
    with _lock, get_conn() as conn, transaction(conn):
        try:
            row = conn.execute(
                "INSERT INTO webhook_destinations (name, url, key_id, events, created_at, updated_at) "
                f"VALUES (?,?,?,?,?,?) RETURNING {_COLUMNS}",
                (body.name, body.url.strip(), body.key_id, events, ts, ts)).fetchone()
        except psycopg.errors.UniqueViolation:
            raise HTTPException(409, f"a webhook named {body.name!r} already exists") from None
    return _record(row)


@router.put("/{name}/key", response_model=WebhookRecord, responses={**_REFUSED, **_NOT_FOUND})
def change_webhook_key(name: str, body: KeyChange):
    """Sign with another key of WEBHOOK_KEYS_FILE from the next attempt on, retries included."""
    storable_text(name)
    _checked_key(body.key_id)
    with _lock, get_conn() as conn, transaction(conn):
        row = conn.execute(f"UPDATE webhook_destinations SET key_id=?, updated_at=? WHERE name=? RETURNING {_COLUMNS}",
                           (body.key_id, now_iso(), name)).fetchone()
        if row is None:
            raise HTTPException(404, "No webhook with this name")
    return _record(row)


@router.delete("/{name}", responses=_NOT_FOUND)
def delete_webhook(name: str):
    """Remove a webhook with its deliveries, the ones that wait included."""
    storable_text(name)
    with _lock, get_conn() as conn, transaction(conn):
        if conn.execute("DELETE FROM webhook_destinations WHERE name=?", (name,)).rowcount == 0:
            raise HTTPException(404, "No webhook with this name")
    return {"deleted": name}


def _id_of(conn: Any, name: str) -> int:
    row = conn.execute("SELECT id FROM webhook_destinations WHERE name=?", (storable_text(name),)).fetchone()
    if row is None:
        raise HTTPException(404, "No webhook with this name")
    return row["id"]


@router.get("/{name}/deliveries", response_model=list[DeliveryRecord], responses=_NOT_FOUND)
def list_deliveries(name: str, state: Literal["pending", "delivered", "dead"] | None = None,
                    limit: int = Query(100, ge=1, le=500)):
    """The last deliveries of a webhook, newest first.  Those that are over are kept 30 days."""
    with get_conn() as conn:
        where, params = ("", ()) if state is None else (" AND state=?", (state,))
        return [dict(r) for r in conn.execute(
            "SELECT event_id, event_type, job_id, occurred_at, state, attempts, "
            "CASE WHEN state='pending' THEN next_attempt_at END AS next_attempt_at, http_status, error, updated_at "
            f"FROM webhook_deliveries WHERE destination_id=?{where} ORDER BY id DESC LIMIT ?",
            (_id_of(conn, name), *params, limit)).fetchall()]


@router.post("/{name}/replay", response_model=ReplayResult, responses=_NOT_FOUND)
def replay_dead(name: str):
    """Send the dead deliveries of a webhook again, with the same event ids and a full set of attempts."""
    with _lock, get_conn() as conn, transaction(conn):
        done = conn.execute(
            "UPDATE webhook_deliveries SET state='pending', attempts=0, next_attempt_at=now(), updated_at=now() "
            "WHERE destination_id=? AND state='dead'", (_id_of(conn, name),))
        return {"queued": done.rowcount}
