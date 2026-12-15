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
    preset: str
    types: list[str]


class ImportSettings(ApiResponse):
    tlp_level: str | None
    pap_level: str | None
    extraction_scope: DuplicateScope | None
    pipeline_mode: Literal["full", "enrich"]


class DuplicateReport(ImportSettings):
    id: str
    filename: str
    created_at: str
    status: str


class DuplicateDetail(ApiResponse):
    reason: Literal["duplicate"] = "duplicate"
    total: int
    reports: list[DuplicateReport]
    requested: ImportSettings


class DuplicateImportResponse(ApiResponse):
    detail: DuplicateDetail
