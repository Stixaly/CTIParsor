"""`GET /api/settings/llm` (#1447, ADR-0148): the administrable LLM settings and the active revision.

Read-only: writing a revision is #1448.  The role is the one the permission table
gives this operation (api/auth/permissions.py), administrators only.  Nothing
here reads a secret: the registry holds none (api/admin_settings.py).
"""
from __future__ import annotations

from fastapi import APIRouter, Request

from api.admin_settings import active_revision, effective_settings
from api.db import get_conn
from api.response_models.admin_settings import LlmSettingsResponse

router = APIRouter(prefix="/api/settings", tags=["settings"])


@router.get("/llm", response_model=LlmSettingsResponse)
def get_llm_settings(request: Request):
    """The administrable LLM settings: each value a new analysis would use, with its source
    (revision, deployment or default), its bounds and its unit, and the active revision number
    (null when no revision exists).  A running analysis is never changed by this answer."""
    with get_conn() as conn:
        revision, values = active_revision(conn)
    return {"revision": revision, "settings": effective_settings(values)}
