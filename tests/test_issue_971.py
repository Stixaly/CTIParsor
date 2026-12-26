# SPDX-FileCopyrightText: CTIParsor contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""Unit and CLI tests for the chunk_has_signals evaluation harness (#971)."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from evaluation.chunk_signal_filter import (
    DEFAULT_MIN_LENGTH,
    DEFAULT_SCORER_THRESHOLD,
    EVALUATION_SOURCE,
    VARIANT_NAMES,
    ChunkRecord,
    EvaluationResult,
    VariantReport,
    build_synthetic_chunk_fixtures,
    decide_chunk,
    evaluate_chunk_signal_filters,
    evaluate_variant,
    load_chunks_from_json,
    render_markdown_report,
    score_threat_activity,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
CLI_SCRIPT = REPO_ROOT / "scripts" / "eval_chunk_signal_filter.py"


def _by_variant(result: EvaluationResult) -> dict[str, VariantReport]:
    """Index variant reports by variant name."""
    return {v.variant: v for v in result.variants}


def test_short_chunks_with_observable_or_known_name() -> None:
    """baseline_length_first rejects short signal chunks; signals_before_length keeps them."""
    short_obs = ChunkRecord(
        doc_id="d1",
        chunk_id="short-obs",
        text="Callback to 198.51.100.25 over TLS.",
        chunk_ents=("198.51.100.25",),
        gold_entities=("198.51.100.25",),
    )
    short_known = ChunkRecord(
        doc_id="d1",
        chunk_id="short-known",
        text="Operators deployed Cobalt Strike beacon.",
        known_values=("Cobalt Strike",),
        gold_entities=("Cobalt Strike",),
    )
    short_empty = ChunkRecord(
        doc_id="d1",
        chunk_id="short-empty",
        text="Page 3 of 10",
    )

    for chunk in (short_obs, short_known):
        assert chunk.char_len < DEFAULT_MIN_LENGTH
        base = decide_chunk("baseline_length_first", chunk)
        reordered = decide_chunk("signals_before_length", chunk)
        assert base.keep is False
        assert base.reason == f"too_short:<{DEFAULT_MIN_LENGTH}"
        assert reordered.keep is True

    assert decide_chunk("signals_before_length", short_obs).reason == "observable"
    assert decide_chunk("signals_before_length", short_known).reason == "known_name"
    assert decide_chunk("signals_before_length", short_empty).keep is False


def test_domain_triggers_rescue_new_actor_narrative_without_observables() -> None:
    """domain_triggers keeps CTI narratives with zero observables and zero known names."""
    narrative = ChunkRecord(
        doc_id="d1",
        chunk_id="new-actor",
        section_type="unknown",
        text=(
            "Researchers identified a previously unseen group that deployed a custom "
            "backdoor, compromised several regional mail servers, and exfiltrated "
            "internal mailbox archives over the course of a six-week campaign. "
            "Analysts attributed the intrusion to an uncategorized operator cluster."
        ),
        gold_entities=("NewGroup",),
        gold_relations=("NewGroup->uses->CustomBackdoor",),
        gold_techniques=("T1041",),
    )
    assert decide_chunk("baseline_length_first", narrative).keep is False
    assert decide_chunk("signals_before_length", narrative).keep is False

    decision = decide_chunk("domain_triggers", narrative)
    assert decision.keep is True
    assert decision.reason == "domain_trigger"
    assert any(f.startswith("noun:") for f in decision.matched_features)
    assert any(f.startswith("verb:") for f in decision.matched_features)


@pytest.mark.parametrize("excluded_section", ["references", "bibliography", "cover", "References"])
def test_section_aware_965_drops_excluded_sections_even_with_cti_keywords(
    excluded_section: str,
) -> None:
    """section_aware_965 always drops references, bibliography, and cover chunks."""
    chunk = ChunkRecord(
        doc_id="d1",
        chunk_id="excluded",
        section_type=excluded_section,
        text=(
            "Threat actor group APT-Demo deployed malware backdoor during a ransomware "
            "campaign and exfiltrated data from compromised targets at 198.51.100.99. "
            "This paragraph is deliberately well over two hundred characters long so "
            "only section awareness prevents forwarding it to the language model."
        ),
        chunk_ents=("198.51.100.99",),
        known_values=("apt-demo",),
    )
    assert decide_chunk("domain_triggers", chunk).keep is True
    decision = decide_chunk("section_aware_965", chunk)
    assert decision.keep is False
    assert decision.reason == f"excluded_section:{excluded_section.lower()}"


@pytest.mark.parametrize("priority_section", ["narrative", "technical_analysis"])
def test_section_aware_965_keeps_priority_sections_even_without_triggers(
    priority_section: str,
) -> None:
    """section_aware_965 always keeps narrative and technical_analysis chunks."""
    chunk = ChunkRecord(
        doc_id="d1",
        chunk_id="priority",
        section_type=priority_section,
        text="Short analyst note without observables or trigger words.",
    )
    decision = decide_chunk("section_aware_965", chunk)
    assert decision.keep is True
    assert decision.reason == f"priority_section:{priority_section}"


def test_threat_activity_scorer_explainable_and_threshold_sensitive() -> None:
    """threat_activity_scorer emits explainable features and respects threshold."""
    subtle = ChunkRecord(
        doc_id="d1",
        chunk_id="subtle",
        section_type="narrative",
        text=(
            "Field notes describe how Silent Heron quietly moved between branch offices "
            "using routine remote desktop sessions that blended into normal shift schedules. "
            "Investigators noticed the pattern only after comparing sign-in timestamps "
            "across several regional locations during the quarterly review."
        ),
    )
    score, features = score_threat_activity(subtle)
    assert score == 1.5
    assert "priority_section:narrative(+1.0)" in features
    assert "substantial_length(+0.5:>=200)" in features

    strict = decide_chunk("threat_activity_scorer", subtle, scorer_threshold=2.0)
    permissive = decide_chunk("threat_activity_scorer", subtle, scorer_threshold=1.5)
    assert strict.keep is False
    assert strict.score == 1.5
    assert "1.50<2.00" in strict.reason
    assert permissive.keep is True
    assert permissive.score == 1.5
    assert "1.50>=1.50" in permissive.reason

    refs = ChunkRecord(
        doc_id="d1",
        chunk_id="refs",
        section_type="references",
        text=(
            "References: Smith, J. Malware group backdoor campaign analysis, 2025. "
            "Doe, A. Adversary deployed ransomware and exfiltrated records, 2025. "
            "Extended bibliography listing historical reports and advisories."
        ),
    )
    ref_decision = decide_chunk("threat_activity_scorer", refs, scorer_threshold=2.0)
    assert ref_decision.keep is False
    assert any("excluded_section:references(-4.0)" in f for f in ref_decision.matched_features)


def test_exclusive_loss_scoping_and_redundancy() -> None:
    """Gold items in kept+skipped chunks have 0 exclusive loss; doc scoping holds."""
    chunks = (
        ChunkRecord(
            doc_id="doc-1",
            chunk_id="kept",
            text="Main chunk mentioning 203.0.113.10 " + ("analysis " * 30),
            chunk_ents=("203.0.113.10",),
            gold_entities=("SharedEnt", "203.0.113.10"),
            gold_relations=("SharedEnt->uses->203.0.113.10",),
            gold_techniques=("T1059",),
        ),
        ChunkRecord(
            doc_id="doc-1",
            chunk_id="skip-redundant",
            text="short duplicate",
            gold_entities=("SharedEnt",),
            gold_relations=("SharedEnt->uses->203.0.113.10",),
            gold_techniques=("T1059",),
        ),
        ChunkRecord(
            doc_id="doc-1",
            chunk_id="skip-exclusive",
            text="short unique",
            gold_entities=("UniqueEnt",),
            gold_relations=("UniqueEnt->targets->Bank",),
            gold_techniques=("T1071",),
        ),
        ChunkRecord(
            doc_id="doc-2",
            chunk_id="skip-other-doc-same-ttp",
            text="short doc2",
            gold_entities=("Doc2Ent",),
            gold_relations=("Doc2Ent->uses->T1059",),
            gold_techniques=("T1059",),
        ),
    )
    report = evaluate_variant("baseline_length_first", chunks)
    assert report.total_chunks == 4
    assert report.kept_chunks == 1
    assert report.skipped_chunks == 3
    assert report.dropped_chunk_share == 0.75

    assert report.entities_loss.total_gold == 4
    assert report.entities_loss.exclusive_lost == 2
    assert report.entities_loss.exclusive_loss_share == 0.5
    assert report.entities_loss.exclusive_lost_items == ("doc-1:UniqueEnt", "doc-2:Doc2Ent")

    assert report.relations_loss.total_gold == 3
    assert report.relations_loss.exclusive_lost == 2

    # T1059 is kept in doc-1, so doc-1:T1059 is NOT lost, while doc-2:T1059 IS exclusively lost.
    assert report.techniques_loss.total_gold == 3
    assert report.techniques_loss.exclusive_lost == 2
    assert report.techniques_loss.exclusive_lost_items == ("doc-1:T1071", "doc-2:T1059")

    ledger = {entry.chunk_id: entry for entry in report.discarded_ledger}
    assert set(ledger) == {"skip-redundant", "skip-exclusive", "skip-other-doc-same-ttp"}
    assert ledger["skip-redundant"].exclusive_gold_entities == ()
    assert ledger["skip-redundant"].exclusive_gold_relations == ()
    assert ledger["skip-redundant"].exclusive_gold_techniques == ()
    assert ledger["skip-exclusive"].exclusive_gold_entities == ("UniqueEnt",)
    assert ledger["skip-exclusive"].exclusive_gold_relations == ("UniqueEnt->targets->Bank",)
    assert ledger["skip-exclusive"].exclusive_gold_techniques == ("T1071",)
    assert ledger["skip-other-doc-same-ttp"].exclusive_gold_techniques == ("T1059",)


def test_empty_input_denominators() -> None:
    """Empty input yields zero shares without division errors."""
    result = evaluate_chunk_signal_filters(())
    assert result.total_docs == 0
    assert result.total_chunks == 0
    assert result.real_llm_executed is False
    for variant in result.variants:
        assert variant.dropped_chunk_share == 0.0
        assert variant.extra_llm_calls_vs_baseline == 0
        assert variant.entities_loss.exclusive_loss_share == 0.0
        assert variant.relations_loss.exclusive_loss_share == 0.0
        assert variant.techniques_loss.exclusive_loss_share == 0.0
        assert variant.discarded_ledger == ()


def test_synthetic_fixture_end_to_end_and_rendering() -> None:
    """Bundled synthetic fixture differentiates all five variants and renders cleanly."""
    fixtures = build_synthetic_chunk_fixtures()
    result = evaluate_chunk_signal_filters(fixtures)
    assert result.source == EVALUATION_SOURCE
    assert result.real_llm_executed is False
    assert result.min_length == DEFAULT_MIN_LENGTH
    assert result.scorer_threshold == DEFAULT_SCORER_THRESHOLD
    assert tuple(v.variant for v in result.variants) == VARIANT_NAMES

    by_name = _by_variant(result)
    base = by_name["baseline_length_first"]
    sig = by_name["signals_before_length"]
    dom = by_name["domain_triggers"]
    sec = by_name["section_aware_965"]
    scr = by_name["threat_activity_scorer"]

    assert base.extra_llm_calls_vs_baseline == 0
    assert sig.extra_llm_calls_vs_baseline == sig.kept_chunks - base.kept_chunks == 2
    assert dom.extra_llm_calls_vs_baseline == 6
    assert sec.extra_llm_calls_vs_baseline == 4
    assert scr.extra_llm_calls_vs_baseline == 3

    assert sec.entities_loss.exclusive_lost == 0
    assert sec.relations_loss.exclusive_lost == 0
    assert sec.techniques_loss.exclusive_lost == 0

    for variant in result.variants:
        assert len(variant.discarded_ledger) == variant.skipped_chunks

    payload = result.to_dict()
    assert payload["real_llm_executed"] is False
    assert len(payload["variants"]) == 5

    md = render_markdown_report(result)
    assert "## Chunk Signal Filter Comparison (#971)" in md
    assert "## Discarded-Chunk Ledger" in md
    assert "`section_aware_965`" in md
    assert "c2-short-ioc" in md
    assert "## Caveats" in md


def test_validation_and_json_loader(tmp_path: Path) -> None:
    """Invalid parameters and malformed JSON inputs raise ValueError cleanly."""
    sample = build_synthetic_chunk_fixtures()[0]
    with pytest.raises(ValueError, match="Unknown variant"):
        decide_chunk("nope", sample)
    with pytest.raises(ValueError, match="min_length"):
        decide_chunk("baseline_length_first", sample, min_length=-1)
    with pytest.raises(ValueError, match="min_length"):
        decide_chunk("baseline_length_first", sample, min_length=True)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="scorer_threshold"):
        decide_chunk("threat_activity_scorer", sample, scorer_threshold=float("nan"))

    good_path = tmp_path / "good.json"
    good_path.write_text(
        json.dumps(
            {
                "source": "internal_replay",
                "real_llm_executed": False,
                "known_values_by_doc": {"doc-x": ["AlphaMalware"]},
                "chunks": [
                    {
                        "doc_id": "doc-x",
                        "chunk_id": "c1",
                        "text": "Observed AlphaMalware staging.",
                        "section_type": "unknown",
                        "gold_entities": ["AlphaMalware"],
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    loaded, source, real_llm = load_chunks_from_json(good_path)
    assert source == "internal_replay"
    assert real_llm is False
    assert loaded[0].known_values == ("AlphaMalware",)

    bad_path = tmp_path / "bad.json"
    bad_path.write_text("{not valid json", encoding="utf-8")
    with pytest.raises(ValueError, match="invalid JSON"):
        load_chunks_from_json(bad_path)

    missing_chunks = tmp_path / "missing_chunks.json"
    missing_chunks.write_text(json.dumps({"source": "empty"}), encoding="utf-8")
    with pytest.raises(ValueError, match="chunks"):
        load_chunks_from_json(missing_chunks)


def test_cli_modes_and_error_handling(tmp_path: Path) -> None:
    """CLI supports --help, default, --json, --out-json, --out-md, and invalid input."""
    help_run = subprocess.run(
        [sys.executable, str(CLI_SCRIPT), "--help"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert help_run.returncode == 0
    assert "--min-length" in help_run.stdout
    assert "--scorer-threshold" in help_run.stdout

    default_run = subprocess.run(
        [sys.executable, str(CLI_SCRIPT)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert default_run.returncode == 0
    assert "Chunk Signal Filter Comparison (#971)" in default_run.stdout

    out_json = tmp_path / "report.json"
    out_md = tmp_path / "report.md"
    json_run = subprocess.run(
        [
            sys.executable,
            str(CLI_SCRIPT),
            "--json",
            "--scorer-threshold",
            "1.5",
            "--out-json",
            str(out_json),
            "--out-md",
            str(out_md),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert json_run.returncode == 0
    parsed = json.loads(json_run.stdout)
    assert parsed["real_llm_executed"] is False
    assert parsed["scorer_threshold"] == 1.5
    assert json.loads(out_json.read_text(encoding="utf-8")) == parsed
    assert "## Discarded-Chunk Ledger" in out_md.read_text(encoding="utf-8")

    scorer_report = next(v for v in parsed["variants"] if v["variant"] == "threat_activity_scorer")
    assert scorer_report["entities_loss"]["exclusive_lost"] == 0

    bad_run = subprocess.run(
        [sys.executable, str(CLI_SCRIPT), "--input", str(tmp_path / "does_not_exist.json")],
        capture_output=True,
        text=True,
        check=False,
    )
    assert bad_run.returncode != 0
    assert "error:" in bad_run.stderr

    bad_threshold = subprocess.run(
        [sys.executable, str(CLI_SCRIPT), "--scorer-threshold", "nan"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert bad_threshold.returncode != 0
    assert "error:" in bad_threshold.stderr
