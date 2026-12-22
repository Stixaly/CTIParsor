"""Issue #944 — the tutorial's expected bundle does not drift.

Imports the sample report `docs/tutorial/sample-report.txt` (CISA advisory
AA25-266A, a U.S. Government work in the public domain) through the pipeline
in degraded mode — `SKIP_HEAVY_MODELS=1` and no LLM provider, which is what the
shipped Docker Compose configuration runs (`compose.yaml` sets
`SKIP_HEAVY_MODELS=1`, and no LLM key is configured) — and compares the STIX
object counts by type with the frozen `docs/tutorial/expected-bundle.no-llm.json`.

With an LLM configured the result is richer and different: another model gives
another result, which is why the frozen bundle is the no-LLM one.
"""
from __future__ import annotations

import importlib
import json
from collections import Counter
from pathlib import Path

import pytest

from pipeline.orchestrator import Document, RunOptions, run_document

ROOT = Path(__file__).resolve().parent.parent
SAMPLE = ROOT / "docs" / "tutorial" / "sample-report.txt"
EXPECTED_BUNDLE = ROOT / "docs" / "tutorial" / "expected-bundle.no-llm.json"

# The modules that read SKIP_HEAVY_MODELS once, at import (#SKIP_HEAVY flags):
# patched here so the run is the CI one whatever the developer's environment.
_HEAVY_MODULES = (
    "pipeline.stage2_extraction",
    "pipeline.stage2b_gazetteer",
    "pipeline.stage2c_ttp_semantic",
    "pipeline.stage2d_cyner",
    "pipeline.stage2e_gliner",
)


@pytest.fixture(autouse=True)
def _degraded_mode(monkeypatch):
    """The Compose default and no LLM key: the run the tutorial freezes."""
    monkeypatch.setenv("SKIP_HEAVY_MODELS", "1")
    for name in _HEAVY_MODULES:
        monkeypatch.setattr(importlib.import_module(name), "_SKIP_HEAVY", True)
    monkeypatch.setattr("pipeline.stage2_extraction._nlp", None)
    import pipeline.stage3_llm as stage3_llm

    monkeypatch.setattr(stage3_llm, "_provider_ready", lambda provider=None: False)


def _counts_by_type(bundle: dict) -> Counter:
    return Counter(obj["type"] for obj in bundle["objects"])


def _options() -> RunOptions:
    """The run options of a no-LLM Compose run: every LLM-only pass off."""
    return RunOptions(
        consensus=False,
        document_relations=False,
        verify_relationships=False,
        verify_ttps=False,
        verify_types=False,
        two_pass_relations=False,
        ttp_mode="select",
        llm_parallelism=1,
        disabled=frozenset(),
        required=frozenset(),
    )


def test_sample_report_is_the_cisa_advisory_with_iocs_techniques_and_a_figure():
    """The tutorial promises IoCs, techniques and a figure in the sample report."""
    text = SAMPLE.read_text(encoding="utf-8")
    assert "AA25-266A" in text                      # the CISA alert code
    assert "Indicators of Compromise" in text       # IoC section
    assert "45.32.22[.]62" in text                  # a defanged C2 address
    assert "Overview of Threat Actor Activity" in text  # the Figure 1 caption (NBSP after "Figure")
    assert "T1595.002" in text                       # an ATT&CK technique id


def test_no_llm_run_matches_the_frozen_expected_bundle():
    expected = json.loads(EXPECTED_BUNDLE.read_text(encoding="utf-8"))
    assert expected["type"] == "bundle"
    expected_counts = _counts_by_type(expected)

    result = run_document(
        Document(file_path=str(SAMPLE), original_filename=SAMPLE.name), _options()
    )

    assert result.outcome("3").status == "skipped", "the run must be the no-LLM one"
    assert result.bundle is not None, "Stage 4 produced no bundle"
    run_counts = _counts_by_type(json.loads(result.bundle.serialize()))
    assert run_counts == expected_counts, (
        "the no-LLM bundle of docs/tutorial/sample-report.txt drifted from "
        "docs/tutorial/expected-bundle.no-llm.json — regenerate the frozen bundle "
        "(see docs/tutorial/first-report.md) or fix the pipeline change that moved it"
    )
