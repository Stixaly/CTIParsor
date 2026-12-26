"""CVE ids of an impossible year (#1661), and the citation of a long value (#1647)."""
from __future__ import annotations

from datetime import UTC, datetime

import pytest

from models.schemas import EntityType
from pipeline import stage2_extraction as s2
from pipeline.stage2f_cve_enrichment import is_valid_cve

NEXT = datetime.now(UTC).year + 1


@pytest.mark.parametrize(("year", "kept"), [
    ("0000", False), ("1998", False), ("1999", True), ("2024", True), (str(NEXT), True), (str(NEXT + 1), False),
    ("9999", False)])
def test_a_cve_has_a_possible_year(year, kept):
    cve = f"CVE-{year}-1234"
    found = [e.value for e in s2.extract_entities(f"The actor exploited {cve} and CVE-2023-23397.")
             if e.entity_type == EntityType.CVE]
    assert found == ([cve] if kept else []) + ["CVE-2023-23397"]
    assert s2.discarded_counts().get("impossible_cve_year", 0) == (0 if kept else 1)
    assert is_valid_cve(cve) is kept


@pytest.mark.parametrize("length", [280, 300, 301, 900])
def test_the_citation_of_a_long_value_starts_with_it(length):
    url = "evil-c2.com/" + "a" * (length - 12)
    text = f"It then downloads the next stage from {url} on each start of the host."
    start = text.index(url)
    citation, at = s2._citation(text, start, start + length)
    assert len(citation) <= s2._QUOTE_MAX and text[at:at + len(citation)] == citation
    assert url in citation if length <= 300 else citation == url[:300]
