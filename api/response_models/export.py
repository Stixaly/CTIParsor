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
    max_pap: str = Field(description="The most restrictive PAP this destination accepts, in the same way.")
    created_at: str
    updated_at: str


class DestinationChoice(ApiResponse):
    """One administered destination an analyst may choose from (GET
    /api/export/opencti-destinations): name, max_tlp and max_pap only, sorted by name.
    The API token is never part of it: it lives in OPENCTI_TOKEN_FILE."""

    name: str
    max_tlp: str
    max_pap: str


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


class ExportPreviewObject(ApiResponse):
    """Read-only assessment of one named object in the stored STIX bundle."""

    stix_id: str
    type: str
    name: str
    state: Literal["new", "joins", "ambiguous", "unverified"]
    opencti_id: str | None = Field(default=None, description="OpenCTI internal ID, only for joins.")
    opencti_name: str | None = Field(default=None, description="OpenCTI primary name, only for joins.")
    reason: str | None = Field(
        default=None, description="Why the lookup is unverified, or what to know of a new object.")


class ExportPreviewCounts(ApiResponse):
    """Number of named bundle objects in each preview state."""

    new: int
    joins: int
    ambiguous: int
    unverified: int


class ExportPreview(ApiResponse):
    """Answer of POST /api/jobs/{job_id}/export/opencti/preview."""

    destination: str
    bundle_sha256: str = Field(description="SHA-256 of the exact stored STIX bundle bytes.")
    checked_at: str = Field(description="UTC timestamp at the start of the lookup.")
    objects: list[ExportPreviewObject]
    counts: ExportPreviewCounts


class TaxiiPushResponse(ApiResponse):
    """Answer of POST /api/jobs/{job_id}/push/taxii (#1023, ADR-0137)."""

    job_id: str
    collection_id: str
    api_root: str
    objects_sent: int
    batches: int
    status: str
    success_count: int
    failure_count: int
    pending_count: int
    status_ids: list[str]
    idempotency_key: str
