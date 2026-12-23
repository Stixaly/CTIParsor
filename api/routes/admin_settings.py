"""`/api/settings/llm` (#1447, #1448, #1449, ADR-0148 to ADR-0150): the administrable LLM settings, their preview
and their save, and the history of their revisions: the list, the comparison and the restore of an earlier one.

`GET` answers the active revision.  `POST /api/settings/llm/preview` says what saving a set would do, writes
nothing, and gives the provider's state from the diagnostic already published: no probe is started here.
`PUT` appends a revision when the set is valid, combines well, is not stale and differs from the active one.
`GET /api/settings/llm/revisions` pages the history, newest first; `GET /api/settings/llm/compare` says what
changed between two revisions; `POST .../revisions/{revision}/restore/preview` says what restoring one would do,
and `POST .../revisions/{revision}/restore` appends it as a new revision (the values come from the database).
The role is the one the permission table gives these operations (api/auth/permissions.py), administrators only.
Nothing here reads a secret: the registry holds none (api/admin_settings.py), and a refused value is never answered.
"""
from __future__ import annotations

import time
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field

from api import llm_choice
from api.admin_settings import (
    MAX_ATTEMPTS,
    MAX_REVISION,
    RevisionNotFound,
    RevisionUnreadable,
    SettingsConflict,
    SettingsRejected,
    Written,
    active_revision,
    audit_detail,
    compare_revisions,
    current_choice,
    effective_settings,
    list_revisions,
    plan,
    restore,
    restore_plan,
    save_checked,
    shown_errors,
)
from api.auth import store
from api.auth.deps import current_user
from api.db import get_conn
from api.queue_loop import role
from api.rate_limit import limiter
from api.response_models.admin_settings import (
    LlmComparison,
    LlmRevisionList,
    LlmSettingsPreview,
    LlmSettingsResponse,
)
from api.routes.llm import _from_workers, ask_for_diagnostic

router = APIRouter(prefix="/api/settings", tags=["settings"])

_REFUSED: dict[int | str, dict[str, Any]] = {
    422: {"description": "A value, a combination or the reason is refused: `errors` names each field."}}
_CONFLICT: dict[int | str, dict[str, Any]] = {
    409: {"description": "The active revision is not `expected_revision`: another administrator wrote first."}}
_UNREADABLE: dict[int | str, dict[str, Any]] = {
    409: {"description": "The stored values of a revision cannot be read."}}
_MISSING: dict[int | str, dict[str, Any]] = {404: {"description": "No revision has this number."}}


def _unreadable(exc: RevisionUnreadable) -> HTTPException:
    """The answer for a revision whose stored values cannot be read: its number, never its text."""
    return HTTPException(status_code=409, detail=f"the stored values of revision {exc.args[0]} cannot be read")


class SettingsPreviewBody(BaseModel):
    """The set of settings to preview: registry names and their values (at most 100)."""

    model_config = ConfigDict(extra="forbid")

    values: dict[str, Any] = Field(max_length=100)


class SettingsSaveBody(SettingsPreviewBody):
    """The set to save, the revision it was read from (null: none) and why it changes."""

    expected_revision: Any
    reason: str = ""


class RestorePreviewBody(BaseModel):
    """The names a restore leaves out (at most 100): the deployment's value applies to each (#1449)."""

    model_config = ConfigDict(extra="forbid")

    leave_out: list[str] = Field(default_factory=list, max_length=100)


class RestoreBody(RestorePreviewBody):
    """The revision the restore is read against (null: none), why it restores, and the names it leaves out."""

    expected_revision: Any
    reason: str = ""


def _refused(errors: dict[str, str]) -> JSONResponse:
    """A 422 naming each refused field and why, never the refused value (#1448)."""
    content = {"detail": "the settings are not valid", "errors": shown_errors(errors)}
    return JSONResponse(status_code=422, content=content)


def _conflict(active: int | None) -> JSONResponse:
    """A 409 naming the active revision the writer must read again (#1448)."""
    return JSONResponse(status_code=409, content={
        "detail": "the active revision changed since it was read: reload the settings",
        "active_revision": active})


def _refresh_after(written: Written) -> None:
    """Ask for a new diagnostic when the write changed the provider or the model: the published one is about the
    previous pair (#1450)."""
    if current_choice(written.before) != current_choice(written.after):
        ask_for_diagnostic()


def _published_answer() -> dict[str, Any] | None:
    """The diagnostic the provider state is read from: the newest one a worker published (role api), or the
    local cache while it is fresh (other roles).  Nothing is probed here (#1448)."""
    if role() == "api":
        return _from_workers()
    from pipeline import llm_diagnostic
    from pipeline.stage3_llm import text_choice

    with get_conn() as conn:
        choice = llm_choice.active_choice(conn)
    with text_choice(choice):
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

        with get_conn() as conn:
            chosen = llm_choice.active_choice(conn)
        return {"name": chosen.provider if chosen else stage3_llm._PROVIDER, "state": "unknown",
                "detail": "no diagnostic is available yet"}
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
    choice, deployment = current_choice(values), llm_choice.deployment_choice()
    allowed = llm_choice.allowed_providers()
    return {"revision": revision, "provider": choice.provider, "max_attempts": MAX_ATTEMPTS,
            "choice": {"provider": choice.provider, "model": choice.model,
                       "source": "revision" if llm_choice.choice_in(values) else "deployment",
                       "deployment_provider": deployment.provider, "deployment_model": deployment.model,
                       "allowed": allowed, "model_keys": {name: llm_choice.MODEL_KEYS[name] for name in allowed},
                       "refused": bool(llm_choice.check(values)[1])},
            "settings": effective_settings(values)}


@router.get("/llm/revisions", response_model=LlmRevisionList)
def list_llm_revisions(request: Request, limit: int = Query(20, ge=1, le=100),
                       before: int | None = Query(None, ge=1, le=MAX_REVISION)):
    """One page of the history of the settings, the newest revision first (#1449): `limit` at most (1 to 100),
    the revisions below `before` when it is given.  Each names its author, its reason and its changes against the
    revision before it.  `next_before` is the cursor of the next page, null on the last."""
    with get_conn() as conn:
        return list_revisions(conn, limit, before)


@router.get("/llm/compare", response_model=LlmComparison, responses={**_MISSING, **_UNREADABLE})
def compare_llm_revisions(request: Request, from_revision: int = Query(alias="from", ge=0),
                          to_revision: int = Query(alias="to", ge=0)):
    """The settings whose override differs between two revisions (#1449).  Revision 0 is the state before any
    revision.  Each change names the overrides the two revisions hold: null is the deployment's value, which
    this does not know for an old revision.  404 when a revision does not exist."""
    with get_conn() as conn:
        try:
            changes = compare_revisions(conn, from_revision, to_revision)
        except RevisionNotFound:
            raise HTTPException(status_code=404, detail="no revision has this number") from None
        except RevisionUnreadable as exc:
            raise _unreadable(exc) from None
    return {"from_revision": from_revision, "to_revision": to_revision, "changes": changes}


@router.post("/llm/preview", response_model=LlmSettingsPreview)
@limiter.limit("60/minute")
def preview_llm_settings(body: SettingsPreviewBody, request: Request,
                         _user: store.User | None = Depends(current_user)):
    """What saving `values` would do: `valid`, each refused field (`errors`), the settings that change
    (`changes`) and the `warnings`, with the provider's state from the last published diagnostic.  Writes nothing."""
    with get_conn() as conn:
        answer = plan(conn, body.values)
    return {**answer, "provider": _provider_state()}


@router.post("/llm/revisions/{revision}/restore/preview", response_model=LlmSettingsPreview,
             responses={**_MISSING, **_UNREADABLE})
@limiter.limit("60/minute")
def preview_llm_restore(revision: int, body: RestorePreviewBody, request: Request,
                        _user: store.User | None = Depends(current_user)):
    """What restoring `revision` would do (#1449): the same answer as the settings preview, for the revision's values
    without `leave_out`.  A value or a name the registry refuses today is an error on its field; `leave_out` takes
    the deployment's value for it.  Writes nothing.  404 when no revision has the number."""
    with get_conn() as conn:
        try:
            answer = restore_plan(conn, revision, body.leave_out)
        except RevisionNotFound:
            raise HTTPException(status_code=404, detail="no revision has this number") from None
        except RevisionUnreadable as exc:
            raise _unreadable(exc) from None
    return {**answer, "provider": _provider_state()}


@router.post("/llm/revisions/{revision}/restore", response_model=LlmSettingsResponse,
             responses={**_CONFLICT, **_REFUSED, **_MISSING})
@limiter.limit("30/minute")
def restore_llm_settings(revision: int, body: RestoreBody, request: Request,
                         user: store.User | None = Depends(current_user)):
    """Append the values of `revision` as the next revision, without `leave_out` (#1449).  Refused as a whole (422,
    each field named) when a value or a combination is no longer valid, and 409 when `expected_revision` is not the
    active one.  Nothing is appended for a set identical to the active one.  The reason is stored after
    `Restored from revision <n>`.  Answers the settings a new analysis would use, as GET does."""
    expected = body.expected_revision
    if expected is not None and type(expected) is not int:
        return _refused({"expected_revision": "must be an integer, or null when there is no revision"})
    try:
        with get_conn() as conn:
            written = restore(conn, revision, leave_out=body.leave_out, expected_revision=expected,
                              author_id=user.id if user else None, reason=body.reason)
    except RevisionNotFound:
        raise HTTPException(status_code=404, detail="no revision has this number") from None
    except RevisionUnreadable as exc:
        raise _unreadable(exc) from None
    except SettingsRejected as exc:
        return _refused(exc.errors)
    except SettingsConflict as exc:
        return _conflict(exc.active)
    if written.changed:
        request.state.audit_detail = audit_detail(written)
        _refresh_after(written)
    return get_llm_settings(request)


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
            written = save_checked(conn, body.values, expected_revision=expected,
                                   author_id=user.id if user else None, reason=body.reason)
    except SettingsRejected as exc:
        return _refused(exc.errors)
    except SettingsConflict as exc:
        return _conflict(exc.active)
    if written.changed:
        request.state.audit_detail = audit_detail(written)
        _refresh_after(written)
    return get_llm_settings(request)
