"""The Report built by Stage 4 reads the clock once (#978): `published` (when no source
date is usable), `created` and `modified` are the same build time, on the normal
path and on the path that rebuilds the Report without its optional fields."""
from datetime import datetime, timezone

import pytest

from pipeline import stage4_stix_mapping as stage4
from pipeline.bundle_ledger import MappingLedger
from pipeline.stage3_llm import LLMEnrichmentResult


@pytest.mark.parametrize("fallback", [False, True], ids=["normal", "fallback"])
def test_report_created_and_modified_use_captured_build_time(monkeypatch, fallback):
    build_time = datetime(2026, 12, 12, 23, 59, 59, 123000, tzinfo=timezone.utc)

    class BuildClock(datetime):
        @classmethod
        def now(cls, tz=None):
            return build_time

    monkeypatch.setattr(stage4, "datetime", BuildClock)
    if fallback:
        real_report = stage4.stix2.Report

        def reject_optional_fields(**properties):
            if "x_synthesis_stats" in properties:
                raise ValueError("optional synthesis metadata refused")
            return real_report(**properties)

        monkeypatch.setattr(stage4.stix2, "Report", reject_optional_fields)

    ledger = MappingLedger()
    bundle = stage4.build_stix_bundle(
        [],
        LLMEnrichmentResult(threat_actors=["APT29"]),
        "review repro",
        report_text="APT29 was named in the report.",
        document_anchor={"source": "publication_meta", "value": "2023-02-30"},
        ledger=ledger,
    )
    [report] = [obj for obj in bundle.objects if obj.type == "report"]
    entry = ledger.to_dict()["objects"][report.id]
    assert entry["published_basis"] == "build_time"
    assert entry["published_reason"] == "invalid_anchor_date"
    assert bool(entry.get("fallback")) is fallback
    assert report.published == build_time
    assert report.report_types == ["threat-report"]
    assert (report.created, report.modified) == (build_time, build_time)
