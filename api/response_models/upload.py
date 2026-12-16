"""Response models of api/routes/upload.py (POST /api/upload)."""
from typing import Literal

from api.response_models import Response as ApiResponse


class UploadResult(ApiResponse):
    """The job the upload created.  `status` is `processing` for a job the worker has taken,
    `queued` for one that waits; the frontend reads `processing` as the start."""

    job_id: str
    filename: str
    status: Literal["queued", "processing"]


OnDuplicate = Literal["create", "ask"]


class DuplicateScope(ApiResponse):
    """The extraction scope of a report (ADR-0117): the preset and the STIX types it holds."""

    preset: str
    types: list[str]


class ImportSettings(ApiResponse):
    """What can differ between two imports of the same content.  A null scope means every type."""

    tlp_level: str | None
    pap_level: str | None
    extraction_scope: DuplicateScope | None
    pipeline_mode: Literal["full", "enrich"]


class DuplicateReport(ImportSettings):
    """A report already imported with the same content, and the settings it was imported with."""

    id: str
    filename: str
    created_at: str
    status: str


class DuplicateDetail(ApiResponse):
    """The matching reports (at most five, newest first), their total, and the settings requested."""

    reason: Literal["duplicate"] = "duplicate"
    total: int
    reports: list[DuplicateReport]
    requested: ImportSettings


class DuplicateImportResponse(ApiResponse):
    """The 409 body of an import refused because its content was already imported (ADR-0125)."""

    detail: DuplicateDetail
