"""Response model of api/routes/extraction_scope.py (GET /api/extraction-scope)."""
from __future__ import annotations

from typing import Literal

from pydantic import Field

from api.response_models import Response as ApiResponse


class ExtractionTypeInfo(ApiResponse):
    """One STIX type a report may choose to extract."""
    type: str
    kind: Literal["sdo", "sco"]


class ExtractionPresetInfo(ApiResponse):
    """A named choice of types."""
    name: str
    types: list[str] | None = Field(description="The types, sorted; null for every type offered.")


class ExtractionScopeOptions(ApiResponse):
    """The types and presets this installation offers (ADR-0117)."""
    types: list[ExtractionTypeInfo] = Field(
        description="In the order of offer. `infrastructure` is listed only where GLiNER is asked for it and can run.")
    presets: list[ExtractionPresetInfo]
    default: str = Field(description="The preset a job gets when it names none.")
