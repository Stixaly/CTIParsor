"""An IoC's Indicator is valid from the report's date, not the build's (audit B 8.1.10).

`valid_from` was the time the bundle was built, and there was no
`valid_until`: an IoC a 2021 report names was valid "from today", for ever.
It is now the report's publication date when the document gives one; OpenCTI
computes `valid_until` from its decay rule and creates an Indicator whose
lifetime is over already revoked, as an IoC of an old report should be.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from models.schemas import EntityType, RawEntity
from pipeline import stage4_stix_mapping as s4
from pipeline.bundle_ledger import MappingLedger
from pipeline.stage3_llm import IoCAssociation, LLMEnrichmentResult
from pipeline.temporal import Anchor

IOCS = [RawEntity(value="185.220.101.45", entity_type=EntityType.IPV4),
        RawEntity(value="evil-c2.example-bad.top", entity_type=EntityType.DOMAIN)]
LLM = LLMEnrichmentResult(malware_families=["WellMess"], ioc_associations=[
    IoCAssociation(ioc_value="185.220.101.45", malware_name="WellMess")])
YARA = "rule Loader { strings: $a = \"loader\" condition: $a }"


def _build(anchor):
    ledger = MappingLedger()
    bundle = s4.build_stix_bundle(IOCS, LLM, "r", report_text=f"text\n{YARA}\n",
                                  document_anchor=anchor, ledger=ledger)
    iocs = [o for o in bundle.objects if o["type"] == "indicator" and o["pattern_type"] == "stix"]
    return bundle, iocs, ledger.to_dict()


def _stamp(value) -> datetime:
    return value if isinstance(value, datetime) else datetime.fromisoformat(str(value).replace("Z", "+00:00"))


def test_an_iocs_indicator_is_valid_from_the_report_date():
    _, iocs, ledger = _build(Anchor(value="2021-05-10", source="publication_meta"))
    assert len(iocs) == 2
    for ind in iocs:
        assert _stamp(ind["valid_from"]) == datetime(2021, 5, 10, tzinfo=timezone.utc)
        assert "valid_until" not in ind
        assert ledger["objects"][ind.id]["valid_from_basis"] == "report_published"


def test_without_a_report_date_it_is_the_build_time():
    for anchor in (None,
                   Anchor(value="2021-05-10", source="file_metadata"),        # not publication-grade
                   Anchor(value="2999-01-01", source="publication_meta")):    # not a past date
        before = datetime.now(timezone.utc) - timedelta(seconds=5)
        _, iocs, ledger = _build(anchor)
        for ind in iocs:
            assert _stamp(ind["valid_from"]) >= before
            assert ledger["objects"][ind.id]["valid_from_basis"] == "build_time"


def test_a_quoted_detection_rule_is_valid_from_the_report_date():
    """Like the IoCs (#1219): the build time made each finalize a different bundle."""
    bundle, _, ledger = _build(Anchor(value="2021-05-10", source="publication_meta"))
    rules = [o for o in bundle.objects if o["type"] == "indicator" and o["pattern_type"] == "yara"]
    assert rules and all(_stamp(r["valid_from"]) == datetime(2021, 5, 10, tzinfo=timezone.utc) for r in rules)
    assert all(ledger["objects"][r.id]["valid_from_basis"] == "report_published" for r in rules)


@pytest.mark.parametrize("source", ["publication_meta", "text_header", "analyst"])
def test_report_uses_the_source_publication_date(source):
    anchor = Anchor(value="2023-05-04", source=source, detail="date from source")
    before = datetime.now(timezone.utc)
    bundle, _, ledger = _build(anchor)
    after = datetime.now(timezone.utc)
    [report] = [o for o in bundle.objects if o.type == "report"]
    assert _stamp(report["published"]) == datetime(2023, 5, 4, tzinfo=timezone.utc)
    assert before <= _stamp(report["created"]) <= after
    assert before <= _stamp(report["modified"]) <= after
    assert report["report_types"] == ["threat-report"]
    assert report["x_source_published"] == {"value": anchor.value, "source": source, "detail": anchor.detail}
    assert ledger["objects"][report.id]["published_basis"] == "report_published"


@pytest.mark.parametrize(
    "anchor",
    [
        {"source": "publication_meta", "value": "2023-05-04T22:00:00-03:00"},
        {"source": "legacy_source", "value": "2023-05-04"},
        {"value": "20230504"},
    ],
    ids=["timestamp-prefix", "legacy-source", "compact-without-source"],
)
def test_report_and_indicators_accept_legacy_dict_anchors(anchor):
    bundle, iocs, ledger = _build(anchor)
    expected = datetime(2023, 5, 4, tzinfo=timezone.utc)
    assert iocs
    for ioc in iocs:
        assert _stamp(ioc["valid_from"]) == expected
        assert ledger["objects"][ioc.id]["valid_from_basis"] == "report_published"
    [report] = [o for o in bundle.objects if o.type == "report"]
    assert _stamp(report["published"]) == expected
    assert ledger["objects"][report.id]["published_basis"] == "report_published"


@pytest.mark.parametrize("value", ["1900-01-01", "1989-12-31"])
def test_report_and_indicators_use_build_time_for_pre_1990_anchor(value):
    before = datetime.now(timezone.utc)
    bundle, iocs, ledger = _build(Anchor(value=value, source="text_header"))
    after = datetime.now(timezone.utc)
    [report] = [o for o in bundle.objects if o.type == "report"]
    published = _stamp(report["published"])
    assert before <= published <= after
    entry = ledger["objects"][report.id]
    assert entry["published_basis"] == "build_time"
    assert entry["published_reason"] == "implausible_anchor_date"
    assert iocs
    for ioc in iocs:
        assert _stamp(ioc["valid_from"]) == published
        assert ledger["objects"][ioc.id]["valid_from_basis"] == "build_time"


def test_report_and_indicators_accept_january_1_1990():
    bundle, iocs, ledger = _build(Anchor(value="1990-01-01", source="text_header"))
    [report] = [o for o in bundle.objects if o.type == "report"]
    expected = datetime(1990, 1, 1, tzinfo=timezone.utc)
    assert _stamp(report["published"]) == expected
    entry = ledger["objects"][report.id]
    assert entry["published_basis"] == "report_published"
    assert "published_reason" not in entry
    assert iocs
    for ioc in iocs:
        assert _stamp(ioc["valid_from"]) == expected
        assert ledger["objects"][ioc.id]["valid_from_basis"] == "report_published"


def test_report_and_indicators_use_the_same_build_time_at_midnight(monkeypatch):
    before_midnight = datetime(2023, 5, 4, 23, 59, 59, tzinfo=timezone.utc)
    midnight = datetime(2023, 5, 5, tzinfo=timezone.utc)
    readings = iter([before_midnight, midnight])

    class BuildClock(datetime):
        @classmethod
        def now(cls, tz=None):
            return next(readings, midnight)

    monkeypatch.setattr(s4, "datetime", BuildClock)
    bundle, iocs, ledger = _build({"source": "publication_meta", "value": "2023-05-05"})
    [report] = [o for o in bundle.objects if o.type == "report"]
    assert _stamp(report["published"]) == before_midnight
    assert ledger["objects"][report.id]["published_reason"] == "future_anchor_date"
    assert iocs
    for ioc in iocs:
        assert _stamp(ioc["valid_from"]) == before_midnight
        assert ledger["objects"][ioc.id]["valid_from_basis"] == "build_time"
    assert ledger["objects"][report.id]["published_basis"] == "build_time"


def test_numeric_dict_anchor_falls_back_without_exporting_source_provenance():
    bundle, iocs, ledger = _build({"source": "publication_meta", "value": 20230504})
    [report] = [o for o in bundle.objects if o.type == "report"]
    entry = ledger["objects"][report.id]
    assert entry["published_basis"] == "build_time"
    assert entry["published_reason"] == "invalid_anchor_date"
    assert "x_source_published" not in report
    assert iocs
    for ioc in iocs:
        assert _stamp(ioc["valid_from"]) == _stamp(report["published"])
        assert ledger["objects"][ioc.id]["valid_from_basis"] == "build_time"


@pytest.mark.parametrize(
    ("anchor", "reason"),
    [
        (None, None),
        (Anchor(value="2023-05-04", source="file_metadata"), None),
        ("tomorrow", "future_anchor_date"),   # computed when the test runs, not when it is collected
        (Anchor(value="2023-02-30", source="publication_meta"), "invalid_anchor_date"),
        (Anchor(value="", source="publication_meta"), None),
    ],
)
def test_report_uses_build_time_when_the_anchor_cannot_date_it(anchor, reason):
    if anchor == "tomorrow":
        anchor = Anchor(value=(datetime.now(timezone.utc).date() + timedelta(days=1)).isoformat(),
                        source="publication_meta")
    before = datetime.now(timezone.utc)
    bundle, _, ledger = _build(anchor)
    after = datetime.now(timezone.utc)
    [report] = [o for o in bundle.objects if o.type == "report"]
    assert before <= _stamp(report["published"]) <= after
    entry = ledger["objects"][report.id]
    assert entry["published_basis"] == "build_time"
    assert entry.get("published_reason") == reason
    assert report["report_types"] == ["threat-report"]
