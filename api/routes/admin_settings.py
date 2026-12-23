"""`/api/settings/llm` (#1447, #1448, ADR-0148, ADR-0149): the administrable LLM settings, their preview and their save.

`GET` answers the active revision.  `POST /api/settings/llm/preview` says what saving a set would do, writes
nothing, and gives the provider's state from the diagnostic already published: no probe is started here.
`PUT` appends a revision when the set is valid, combines well, is not stale and differs from the active one.
The role is the one the permission table gives these operations (api/auth/permissions.py), administrators only.
Nothing here reads a secret: the registry holds none (api/admin_settings.py), and a refused value is never answered.
"""
from __future__ import annotations

import time
from typing import Any

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field

from api.admin_settings import (
    SettingsConflict,
    SettingsRejected,
    active_revision,
    effective_settings,
    plan,
    save,
    shown_errors,
)
from api.auth import store
from api.auth.deps import current_user
from api.db import get_conn
from api.queue_loop import role
from api.rate_limit import limiter
from api.response_models.admin_settings import LlmSettingsPreview, LlmSettingsResponse
from api.routes.llm import _from_workers

router = APIRouter(prefix="/api/settings", tags=["settings"])

_REFUSED: dict[int | str, dict[str, Any]] = {
    422: {"description": "A value, a combination or the reason is refused: `errors` names each field."}}
_CONFLICT: dict[int | str, dict[str, Any]] = {
    409: {"description": "The active revision is not `expected_revision`: another administrator wrote first."}}


class SettingsPreviewBody(BaseModel):
    """The set of settings to preview: registry names and their values (at most 100)."""

    model_config = ConfigDict(extra="forbid")

    values: dict[str, Any] = Field(max_length=100)


class SettingsSaveBody(SettingsPreviewBody):
    """The set to save, the revision it was read from (null: none) and why it changes."""

    expected_revision: Any
    reason: str = ""


def _refused(errors: dict[str, str]) -> JSONResponse:
    """A 422 naming each refused field and why, never the refused value (#1448)."""
    content = {"detail": "the settings are not valid", "errors": shown_errors(errors)}
    return JSONResponse(status_code=422, content=content)


def _published_answer() -> dict[str, Any] | None:
    """The diagnostic the provider state is read from: the newest one a worker published (role api), or the
    local cache while it is fresh (other roles).  Nothing is probed here (#1448)."""
    if role() == "api":
        return _from_workers()
    from pipeline import llm_diagnostic

    hit = llm_diagnostic._CACHE.get(llm_diagnostic._env_key())
    if hit is None or time.monotonic() - hit[0] >= llm_diagnostic._CACHE_TTL_S:
        return None
    return hit[1]


def _provider_state() -> dict[str, str]:
    """The provider's state from the diagnostic already published: `ok` when its model is listed, `failed`
    when the probe says it is not, `unknown` when nothing was probed.  An unavailable probe never makes a set
    invalid (#1448)."""
    answer = _published_answer()
    if answer is None:
        from pipeline import stage3_llm

        return {"name": stage3_llm._PROVIDER, "state": "unknown", "detail": "no diagnostic is available yet"}
    if (answer.get("evaluated_by") or {}).get("state") in ("no_worker", "pending"):
        return {"name": answer["provider"], "state": "unknown", "detail": "no worker has published a diagnostic yet"}
    probe = answer["model_probe"]
    if not probe["probed"]:
        return {"name": answer["provider"], "state": "unknown", "detail": probe["detail"]}
    detail = probe["detail"] or "the model is listed"
    if (answer.get("evaluated_by") or {}).get("state") == "stale":
        detail += " (from an old diagnostic: the worker has not published a newer one)"
    return {"name": answer["provider"], "state": "ok" if probe["reachable"] else "failed", "detail": detail}


@router.get("/llm", response_model=LlmSettingsResponse)
def get_llm_settings(request: Request):
    """The administrable LLM settings: each value a new analysis would use, with its source
    (revision, deployment or default), its bounds and its unit, and the active revision number
    (null when no revision exists).  A running analysis is never changed by this answer."""
    with get_conn() as conn:
        revision, values = active_revision(conn)
    return {"revision": revision, "settings": effective_settings(values)}


@router.post("/llm/preview", response_model=LlmSettingsPreview)
@limiter.limit("60/minute")
def preview_llm_settings(body: SettingsPreviewBody, request: Request,
                         _user: store.User | None = Depends(current_user)):
    """What saving `values` would do: `valid`, each refused field (`errors`), the settings that change
    (`changes`) and the `warnings`, with the provider's state from the last published diagnostic.  Writes nothing."""
    with get_conn() as conn:
        answer = plan(conn, body.values)
    return {**answer, "provider": _provider_state()}


@router.put("/llm", response_model=LlmSettingsResponse, responses={**_CONFLICT, **_REFUSED})
@limiter.limit("30/minute")
def put_llm_settings(body: SettingsSaveBody, request: Request,
                     user: store.User | None = Depends(current_user)):
    """Save `values` as the next revision (#1448).  Refused as a whole (422) when a field or a combination is
    invalid, and 409 when `expected_revision` is not the active one.  A set equal to the active one appends
    nothing.  Answers the settings a new analysis would use, as GET does."""
    expected = body.expected_revision
    if expected is not None and type(expected) is not int:
        return _refused({"expected_revision": "must be an integer, or null when there is no revision"})
    try:
        with get_conn() as conn:
            save(conn, body.values, expected_revision=expected, author_id=user.id if user else None,
                 reason=body.reason)
    except SettingsRejected as exc:
        return _refused(exc.errors)
    except SettingsConflict as exc:
        return JSONResponse(status_code=409, content={
            "detail": "the active revision changed since it was read: reload the settings",
            "active_revision": exc.active})
    return get_llm_settings(request)
