"""Response models for the related reports read."""
from typing import Literal

from pydantic import BaseModel

Strength = Literal["strong", "medium", "weak"]


class RelatedEvidence(BaseModel):
    """One typed, normalized value shared by both reports."""

    entity_type: str
    value: str
    strength: Strength


class EvidenceCounts(BaseModel):
    """Distinct shared values, including those outside the evidence preview."""

    strong: int = 0
    medium: int = 0
    weak: int = 0


class RelatedReport(BaseModel):
    """A report sharing evidence with the source report."""

    job_id: str
    filename: str
    counts: EvidenceCounts
    evidence: list[RelatedEvidence]


class RelatedExclusions(BaseModel):
    """Why source values or candidate reports were left out."""

    benign: int = 0
    common: int = 0
    oversized: int = 0
    blank: int = 0
    probe_limited: int = 0
    reruns: int = 0
    identical_imports: int = 0


class RelatedReports(BaseModel):
    """A bounded page, plus the coverage and exclusions of its comparison."""

    state: Literal["matches", "no_matches", "nothing_to_compare"]
    reports: list[RelatedReport]
    truncated: bool
    source_limited: bool
    compared_values: int
    excluded: RelatedExclusions
