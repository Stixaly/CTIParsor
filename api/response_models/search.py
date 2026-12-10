"""Response models of api/routes/search.py (ADR-0115, issue #688)."""
from __future__ import annotations

from typing import Literal

from pydantic import Field

from api.response_models import Response


class SearchMatch(Response):
    """One place the query matched inside one report, with a plain-text excerpt of it."""

    source: Literal["report", "filename", "entity", "relationship"] = Field(
        description="Which stored text matched: the report's text, its filename, an entity row, a relationship row.")
    field: str = Field(
        description="The stored column that matched: report_text, original_filename, value, context, mitre_id, "
                    "source_value, target_value, relationship_type.")
    match: Literal["exact_ioc", "text"] = Field(
        description="exact_ioc: the query equals the stored value, case-insensitively, defanged or not; "
                    "text: the query appears in the stored text, case-insensitively.")
    value: str | None = Field(None, description="The entity or relationship value, for source entity or relationship.")
    entity_type: str | None = Field(None, description="The entity's type, when source is entity.")
    snippet: str = Field(
        description="A plain-text excerpt of the stored text around the match, at most 240 characters. "
                    "It is text, not HTML: render it escaped.")


class SearchHit(Response):
    """One report the query matched, with where it matched in it."""

    job_id: str
    filename: str
    status: str
    tlp_level: str | None = None
    pap_level: str | None = None
    created_at: str
    matches: list[SearchMatch] = Field(
        description="Where the query matched in this report, at most 5 entries. There is no total count: "
                    "the page and the X-Next-Cursor header are the whole answer.")
