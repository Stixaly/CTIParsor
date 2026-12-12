"""Response models of api/routes/export.py (the OpenCTI export, #677, ADR-0118)."""
from typing import Literal

from pydantic import Field, JsonValue

from api.response_models import Response as ApiResponse

ExportStatus = Literal["pending", "sending", "delivered", "failed"]


class DestinationRecord(ApiResponse):
    """One administered export destination (GET/POST /api/export/destinations).  The API
    token is never part of it: it lives in OPENCTI_TOKEN_FILE, read at each export."""

    id: int
    name: str
    url: str = Field(description="Base URL of the OpenCTI platform; the push goes to <url>/graphql.")
    max_tlp: str = Field(description="The most restrictive TLP this destination accepts; a job above it is "
                                     "refused (fail-closed).")
    created_at: str
    updated_at: str


class ExportRecord(ApiResponse):
    """One row of `export_jobs` (GET /api/jobs/{job_id}/export): the ledger of one push."""

    id: int
    job_id: str
    destination: str
    status: ExportStatus
    attempts: int = Field(description="Push attempts made; never more than OPENCTI_MAX_ATTEMPTS (3).")
    idempotency_key: str = Field(description="sha256 of the exact bundle bytes pushed.")
    result: JsonValue | None = Field(description="The bounded JSON answer of the destination, when there is one.")
    error: str | None = Field(description="The last refusal: unreachable, HTTP error, oversized or unparsable answer, "
                                          "GraphQL errors, or 'interrupted' when a dead process left the row mid-push.")
    created_at: str
    updated_at: str


class ExportResult(ApiResponse):
    """The answer of POST /api/jobs/{job_id}/export/opencti: the ledger row of the push."""

    job_id: str
    destination: str
    status: ExportStatus
    idempotency_key: str
    attempts: int
    result: JsonValue | None
    error: str | None
