# SPDX-FileCopyrightText: CTIParsor contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""Unit tests for the URL/domain scan growth benchmark harness (#1413)."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from evaluation.url_domain_perf_bench import (
    STRATEGY_NAMES,
    CorpusProportions,
    StrategyMetrics,
    _compute_growth,
    _compute_stats,
    chunk_text_for_bench,
    generate_url_domain_corpus,
    render_markdown_report,
    run_live_stage2_parity_check,
    run_strategy_on_passage,
    run_url_domain_benchmark,
)

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "bench_url_domain_scan.py"


def test_corpus_generation_proportions_and_orders():
    """Corpus counts sum to size and ordering modes behave deterministically."""
    props = CorpusProportions(
        full_urls=0.4,
        plain_domains=0.2,
        schemeless_paths=0.1,
        same_host_emails=0.1,
        defanged_domains=0.1,
        tech_names=0.1,
    )
    corpus_a = generate_url_domain_corpus(40, proportions=props, order="shuffled", seed=7)
    corpus_b = generate_url_domain_corpus(40, proportions=props, order="shuffled", seed=7)
    corpus_c = generate_url_domain_corpus(40, proportions=props, order="clustered", seed=7)
    corpus_rev = generate_url_domain_corpus(40, proportions=props, order="reversed", seed=7)

    assert corpus_a.size == 40
    assert sum(corpus_a.counts_by_category.values()) == 40
    assert corpus_a.counts_by_category["full_urls"] == 16
    assert corpus_a.counts_by_category["plain_domains"] == 8
    assert corpus_a.text == corpus_b.text
    assert corpus_a.text != corpus_c.text
    assert corpus_c.text != corpus_rev.text
    assert len(corpus_a.passages) >= 1


def test_corpus_chunked_mode_splits_large_n_vs_4n():
    """Larger 4N corpora split into multiple overlapping chunks."""
    small = generate_url_domain_corpus(20, order="interleaved", seed=13)
    large = generate_url_domain_corpus(200, order="interleaved", seed=13)

    assert len(large.text) > len(small.text) * 4
    assert len(large.passages) >= 2
    assert chunk_text_for_bench(large.text, max_chars=500, overlap=100)


def test_all_three_strategies_exact_parity_across_issue_cases():
    """All three strategies emit identical canonical tuples for #1390-#1393 cases."""
    sample = (
        "https://demo.example.com/Alpha\n"
        "https://demo.example.com/alpha\n"
        "Contact info@shared.example.com or visit shared.example.com/login.\n"
        "Fetch other.example.com:8080/Gate.php before emailing ops@other.example.com\n"
        "Built with ASP.NET and Node.js frameworks.\n"
        "Beacon targets asp[.]net and node[.]js endpoints.\n"
        "- Defanged relay d1[.]example[.]com observed.\n\n"
        "  * Defanged relay d2(.)example(.)com observed.\n"
        "    Windows path C:\\Windows\\Temp\\update.com/ignored\n"
        "    Dangling slash plain.example.com/\n"
        "    Bad port badport.example.com:99999/x\n"
        "    Duplicate schemed demo.example.com/Alpha\n"
    )
    outputs = {
        name: [entity.as_tuple() for entity in run_strategy_on_passage(name, sample)]
        for name in STRATEGY_NAMES
    }
    baseline = outputs[STRATEGY_NAMES[0]]
    assert baseline
    for name in STRATEGY_NAMES[1:]:
        assert outputs[name] == baseline, f"parity mismatch for {name}"

    kept_urls = {t[1] for t in baseline if t[0] == "url" and t[5] == ""}
    assert "https://demo.example.com/Alpha" in kept_urls
    assert "https://demo.example.com/alpha" in kept_urls

    kept_schemeless = {t[1] for t in baseline if t[0] == "url_schemeless" and t[5] == ""}
    assert "shared.example.com/login" in kept_schemeless
    assert "other.example.com:8080/Gate.php" in kept_schemeless
    assert "badport.example.com:99999/x" not in kept_schemeless
    assert "plain.example.com/" not in kept_schemeless

    rejected_dups = {
        t[1]
        for t in baseline
        if t[0] == "url_schemeless" and t[5] == "duplicate_schemed_url"
    }
    assert "demo.example.com/Alpha" in rejected_dups

    kept_domains = {t[1] for t in baseline if t[0] == "domain" and t[5] == ""}
    assert "asp.net" in kept_domains
    assert "node.js" in kept_domains
    assert "d1.example.com" in kept_domains
    assert "d2.example.com" in kept_domains

    rejected_tech = {t[1] for t in baseline if t[0] == "domain" and t[5] == "technology_name"}
    assert {"asp.net", "node.js"} <= rejected_tech


def test_live_stage2_parity_smoke():
    """Read-only live parity check passes against pipeline.stage2_extraction."""
    report = run_live_stage2_parity_check()
    assert report.stage2_loaded is True
    assert report.passed is True, report.to_dict()
    assert {c.issue_ref for c in report.cases} == {"#1390", "#1391", "#1392", "#1393"}


def test_growth_ratio_and_missing_pair_handling():
    """Growth summary computes T(4N)/T(N) when present and None when missing."""
    m_base = StrategyMetrics(
        strategy="baseline_linear_scan",
        size=10,
        mode="direct",
        repeats=2,
        median_seconds=0.002,
        iqr_seconds=0.0002,
        min_seconds=0.0019,
        max_seconds=0.0021,
        peak_bytes=1024,
        entity_count=10,
        rejected_count=1,
        parity_ok=True,
        parity_mismatch_count=0,
        samples_seconds=(0.0019, 0.0021),
    )
    m_scaled = StrategyMetrics(
        strategy="baseline_linear_scan",
        size=40,
        mode="direct",
        repeats=2,
        median_seconds=0.010,
        iqr_seconds=0.0005,
        min_seconds=0.0097,
        max_seconds=0.0103,
        peak_bytes=4096,
        entity_count=40,
        rejected_count=4,
        parity_ok=True,
        parity_mismatch_count=0,
        samples_seconds=(0.0097, 0.0103),
    )
    with_pair = _compute_growth([m_base, m_scaled], ["baseline_linear_scan"], ["direct"])
    assert len(with_pair) == 1
    assert with_pair[0].base_size == 10
    assert with_pair[0].scaled_size == 40
    assert with_pair[0].time_growth_ratio == pytest.approx(5.0)
    assert with_pair[0].memory_growth_ratio == pytest.approx(4.0)

    without_pair = _compute_growth([m_base], ["baseline_linear_scan"], ["direct"])
    assert len(without_pair) == 1
    assert without_pair[0].scaled_size is None
    assert without_pair[0].time_growth_ratio is None
    assert without_pair[0].memory_growth_ratio is None


def test_dispersion_stats_and_tracemalloc_fields():
    """Dispersion stats work for single and multi-repeat samples."""
    med1, iqr1, min1, max1 = _compute_stats([0.5])
    assert (med1, iqr1, min1, max1) == (0.5, 0.0, 0.5, 0.5)

    med4, iqr4, min4, max4 = _compute_stats([4.0, 1.0, 2.0, 3.0])
    assert med4 == pytest.approx(2.5)
    assert iqr4 == pytest.approx(1.5)
    assert min4 == 1.0
    assert max4 == 4.0

    result = run_url_domain_benchmark(
        (16, 64),
        repeats=2,
        modes=("direct",),
        include_live_parity=False,
    )
    assert result.pipeline_modified is False
    assert result.real_llm_executed is False
    assert result.all_parity_ok is True
    assert result.live_parity is None
    assert all(m.peak_bytes > 0 for m in result.measurements)
    assert all(m.min_seconds <= m.median_seconds <= m.max_seconds for m in result.measurements)


def test_invalid_inputs_rejected():
    """Invalid API and CLI parameters raise ValueError or exit with status 2."""
    with pytest.raises(ValueError):
        CorpusProportions(full_urls=-1.0)
    with pytest.raises(ValueError):
        CorpusProportions(0, 0, 0, 0, 0, 0)
    with pytest.raises(ValueError):
        generate_url_domain_corpus(0)
    with pytest.raises(ValueError):
        generate_url_domain_corpus(5, order="bogus")
    with pytest.raises(ValueError):
        chunk_text_for_bench("abc", max_chars=0)
    with pytest.raises(ValueError):
        chunk_text_for_bench("abc", max_chars=10, overlap=10)
    with pytest.raises(ValueError):
        run_strategy_on_passage("unknown", "example.com")
    with pytest.raises(ValueError):
        run_url_domain_benchmark((), repeats=1)
    with pytest.raises(ValueError):
        run_url_domain_benchmark((10,), repeats=0)
    with pytest.raises(ValueError):
        run_url_domain_benchmark((10,), modes=("invalid",))
    with pytest.raises(ValueError):
        run_url_domain_benchmark((10,), strategies=("invalid",))

    proc = subprocess.run(
        [sys.executable, str(SCRIPT), "--sizes", "0,10"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 2
    assert "error:" in proc.stderr


def test_rendering_and_cli_options(tmp_path: Path):
    """CLI supports --help, default, --sizes, --repeats, --json, --out-json, --out-md."""
    help_proc = subprocess.run(
        [sys.executable, str(SCRIPT), "--help"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert help_proc.returncode == 0
    assert "--sizes" in help_proc.stdout
    assert "--out-json" in help_proc.stdout
    assert "--out-md" in help_proc.stdout

    out_json = tmp_path / "bench.json"
    out_md = tmp_path / "bench.md"
    proc = subprocess.run(
        [
            sys.executable,
            str(SCRIPT),
            "--sizes",
            "20,80",
            "--repeats",
            "2",
            "--json",
            "--out-json",
            str(out_json),
            "--out-md",
            str(out_md),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    payload = json.loads(proc.stdout)
    assert payload["sizes"] == [20, 80]
    assert payload["repeats"] == 2
    assert payload["pipeline_modified"] is False
    assert payload["real_llm_executed"] is False
    assert payload["all_parity_ok"] is True
    assert payload["live_parity"]["passed"] is True
    assert json.loads(out_json.read_text(encoding="utf-8")) == payload

    md_text = out_md.read_text(encoding="utf-8")
    assert md_text.startswith("# URL and Domain Scan Growth Benchmark (#1413)")
    assert "baseline_linear_scan" in md_text
    assert "interval_bisect_search" in md_text
    assert "next_char_guard_before_copy" in md_text

    # Confirm direct Markdown renderer stays consistent with saved JSON result.
    direct_result = run_url_domain_benchmark((12, 24), repeats=1, include_live_parity=False)
    rendered = render_markdown_report(direct_result)
    assert "| `baseline_linear_scan` | `direct` | 12 |" in rendered
    assert "| `baseline_linear_scan` | `direct` | 12 | n/a | n/a | n/a |" in rendered
