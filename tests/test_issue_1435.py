"""Offline tests for the LLM inference comparison harness (#1435).

All tests use simulated providers only — no network calls or remote LLM servers.
"""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from evaluation.llm_inference_bench import (
    ALLOWED_PARAMETERS,
    BudgetCaps,
    BudgetExceededError,
    CorpusDoc,
    EvaluationSplitError,
    MatrixSpec,
    MatrixValidationError,
    ProviderResponse,
    TlpEgressError,
    VariantSpec,
    format_plan_markdown,
    format_report_markdown,
    plan_matrix,
    run_comparison,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
CLI_SCRIPT = REPO_ROOT / "scripts" / "compare_llm_inference.py"


def _sample_docs(modality: str = "text", split: str = "dev", tlp: str | None = None) -> list[CorpusDoc]:
    return [
        CorpusDoc(
            doc_id="doc-1",
            modality=modality,
            split=split,
            tlp=tlp,
            gold_layers={"ttps": ["T1059", "T1071"], "malware": ["cobalt-strike"]},
            input_ref="fixture/doc-1",
            text="SUPER_SECRET_RAW_REPORT_TEXT_DO_NOT_LEAK_ALPHA",
        ),
        CorpusDoc(
            doc_id="doc-2",
            modality=modality,
            split=split,
            tlp=tlp,
            gold_layers={"ttps": ["T1105"]},
            input_ref="fixture/doc-2",
            text="SUPER_SECRET_RAW_REPORT_TEXT_DO_NOT_LEAK_BETA",
        ),
    ]


def _sample_spec(**overrides: Any) -> MatrixSpec:
    defaults: dict[str, Any] = {
        "name": "offline-temp-sweep",
        "modality": "text",
        "split": "dev",
        "provider": "vllm",
        "endpoint": "http://127.0.0.1:8080",
        "model": "qwen-test-local",
        "tlp": "AMBER",
        "baseline_params": {"temperature": 0.0, "seed": 13, "max_output_tokens": 1024},
        "variants": [
            VariantSpec(variant_id="temp-0.2", params={"temperature": 0.2}),
            VariantSpec(variant_id="tok-2048", params={"max_output_tokens": 2048}),
        ],
        "baseline_repeats": 2,
        "server_version": "vllm-0.6.3",
        "quantization": "nvfp4",
        "hardware": "1x local-gpu",
        "cache_state": "warm",
    }
    defaults.update(overrides)
    return MatrixSpec(**defaults)


def test_allowed_parameters_constant() -> None:
    assert ALLOWED_PARAMETERS == frozenset(
        {"temperature", "seed", "concurrency", "max_output_tokens", "max_chars",
         "top_p", "top_k", "thinking_token_budget"}
    )


def test_dry_run_plan_counts_repeats_fingerprint_and_zero_calls() -> None:
    spec = _sample_spec()
    docs = _sample_docs()
    plan = plan_matrix(spec, docs)

    assert plan["provider_calls"] == 0
    assert plan["defaults_modified"] is False
    assert plan["selectable"] is True
    assert plan["variant_count"] == 3
    # (baseline_repeats=2 + 2 variants) * 2 docs = 8 passes
    assert plan["total_passes"] == 8
    assert len(plan["config_fingerprint"]) == 64
    assert plan["variants"][0]["changed_factors"] == ["temperature"]
    assert plan["variants"][1]["changed_factors"] == ["max_output_tokens"]

    # Deterministic fingerprint for identical spec and docs
    plan_again = plan_matrix(spec, docs)
    assert plan_again["config_fingerprint"] == plan["config_fingerprint"]

    md = format_plan_markdown(plan)
    assert plan["config_fingerprint"] in md
    assert "Provider calls:** 0" in md
    assert "temp-0.2" in md
    assert "Defaults modified:** `false`" in md


def test_ofat_validator_rejects_unknown_param_multifactor_mixed_modality_and_budget() -> None:
    docs = _sample_docs()

    # Unknown parameter
    with pytest.raises(MatrixValidationError, match="Unsupported parameter"):
        plan_matrix(_sample_spec(variants=[VariantSpec("bad", {"min_p": 0.1})]), docs)

    # Multi-factor change when allow_multi_factor=False
    with pytest.raises(MatrixValidationError, match="multiple factors"):
        plan_matrix(
            _sample_spec(
                variants=[VariantSpec("multi", {"temperature": 0.5, "seed": 99})]
            ),
            docs,
        )

    # Allowed when explicitly flagged
    plan_multi = plan_matrix(
        _sample_spec(
            variants=[VariantSpec("multi-ok", {"temperature": 0.5, "seed": 99}, allow_multi_factor=True)]
        ),
        docs,
    )
    assert plan_multi["variants"][0]["changed_factors"] == ["seed", "temperature"]

    # Mixed text / vision modality
    mixed_docs = [
        docs[0],
        CorpusDoc(doc_id="img-1", modality="vision", split="dev", gold_layers={"ttps": ["T1059"]}),
    ]
    with pytest.raises(MatrixValidationError, match="Mixed modalities"):
        plan_matrix(_sample_spec(), mixed_docs)

    # Budget excess: max_variants
    with pytest.raises(BudgetExceededError, match="max_variants"):
        plan_matrix(_sample_spec(), docs, caps=BudgetCaps(max_variants=2))

    # Budget excess: max_passes
    with pytest.raises(BudgetExceededError, match="max_passes"):
        plan_matrix(_sample_spec(), docs, caps=BudgetCaps(max_passes=7))


@pytest.mark.parametrize("split", ["test", "inhouse"])
def test_adr0060_split_guard_blocks_selection_and_allows_diagnostic_only(split: str) -> None:
    spec = _sample_spec(split=split)
    docs = _sample_docs(split=split)

    with pytest.raises(EvaluationSplitError, match="ADR-0060"):
        plan_matrix(spec, docs)

    diag_plan = plan_matrix(spec, docs, allow_diagnostic_only=True)
    assert diag_plan["selectable"] is False
    assert diag_plan["diagnostic_only"] is True


@pytest.mark.parametrize("tlp", ["AMBER", "AMBER+STRICT", "RED", ""])
@pytest.mark.parametrize("provider", ["anthropic", "gemini", "mistral"])
def test_tlp_egress_blocks_hosted_providers_for_restricted_or_unset_tlp(tlp: str, provider: str) -> None:
    spec = _sample_spec(tlp=tlp, provider=provider, endpoint="")
    with pytest.raises(TlpEgressError, match="ADR-0097"):
        plan_matrix(spec, _sample_docs())


@pytest.mark.parametrize("tlp", ["AMBER", "AMBER+STRICT", "RED", ""])
@pytest.mark.parametrize("provider", ["vllm", "ollama"])
@pytest.mark.parametrize("endpoint", ["https://llm.example.com", "http://203.0.113.10:8000", "http://8.8.8.8:8080"])
def test_tlp_egress_blocks_public_endpoints_for_local_providers(tlp: str, provider: str, endpoint: str) -> None:
    spec = _sample_spec(tlp=tlp, provider=provider, endpoint=endpoint)
    with pytest.raises(TlpEgressError, match="ADR-0097"):
        plan_matrix(spec, _sample_docs())


def test_tlp_egress_allows_loopback_private_and_open_tlp(monkeypatch: pytest.MonkeyPatch) -> None:
    for var in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
        monkeypatch.delenv(var, raising=False)

    for endpoint in ("http://127.0.0.1:8080", "http://localhost:11434", "http://192.168.1.50:8000"):
        plan = plan_matrix(_sample_spec(tlp="RED", provider="vllm", endpoint=endpoint), _sample_docs())
        assert plan["egress_decision"]["allowed"] is True
        assert plan["egress_decision"]["local"] is True

    # CLEAR / GREEN allowed on hosted provider
    plan_clear = plan_matrix(_sample_spec(tlp="CLEAR", provider="anthropic", endpoint=""), _sample_docs())
    assert plan_clear["egress_decision"]["allowed"] is True
    assert plan_clear["egress_decision"]["local"] is False


def test_simulated_run_separates_quality_perf_deltas_and_isolates_outputs(tmp_path: Path) -> None:
    spec = _sample_spec(
        variants=[
            VariantSpec(variant_id="faster-same", params={"concurrency": 4}),
            VariantSpec(variant_id="better-qual", params={"temperature": 0.2}),
            VariantSpec(variant_id="worse-qual", params={"max_output_tokens": 256}),
        ],
    )
    docs = _sample_docs()

    def fake_provider(
        doc: CorpusDoc, params: dict[str, Any], _spec: MatrixSpec, variant_id: str, repeat: int
    ) -> ProviderResponse:
        if variant_id == "baseline":
            # doc-1: TP=2 (T1059, cobalt-strike), FP=1 (T9999), FN=1 (T1071)
            # doc-2: TP=1 (T1105), FP=0, FN=0
            preds = (
                {"ttps": ["T1059", "T9999"], "malware": ["cobalt-strike"]}
                if doc.doc_id == "doc-1"
                else {"ttps": ["T1105"]}
            )
            return ProviderResponse(
                predictions=preds,
                duration_s=2.0,
                prompt_tokens=100,
                completion_tokens=50,
                raw_text=f"RAW_INTERNAL_{doc.text}_{repeat}",
            )
        if variant_id == "faster-same":
            preds = (
                {"ttps": ["T1059", "T9999"], "malware": ["cobalt-strike"]}
                if doc.doc_id == "doc-1"
                else {"ttps": ["T1105"]}
            )
            return ProviderResponse(
                predictions=preds,
                duration_s=1.0,
                prompt_tokens=100,
                completion_tokens=50,
            )
        if variant_id == "better-qual":
            preds = (
                {"ttps": ["T1059", "T1071"], "malware": ["cobalt-strike"]}
                if doc.doc_id == "doc-1"
                else {"ttps": ["T1105"]}
            )
            return ProviderResponse(
                predictions=preds,
                duration_s=2.5,
                prompt_tokens=110,
                completion_tokens=60,
            )
        return ProviderResponse(
            predictions={"ttps": ["T9999"]} if doc.doc_id == "doc-1" else {"ttps": []},
            duration_s=0.5,
            prompt_tokens=80,
            completion_tokens=20,
        )

    out_dir = tmp_path / "bench-out"
    report = run_comparison(spec, docs, fake_provider, out_dir=out_dir)

    assert report["provenance"]["defaults_modified"] is False
    for vid in ("baseline", "faster-same", "better-qual", "worse-qual"):
        res_file = out_dir / vid / "result.json"
        assert res_file.exists()
        raw = res_file.read_text(encoding="utf-8")
        assert "SUPER_SECRET_RAW_REPORT_TEXT" not in raw
        assert "RAW_INTERNAL_" not in raw

    # Quality counts for baseline (repeated twice: 2 * (TP=3, FP=1, FN=1) = TP=6, FP=2, FN=2)
    base_q = report["quality"]["baseline"]
    assert (base_q["tp"], base_q["fp"], base_q["fn"]) == (6, 2, 2)
    assert base_q["precision"] == pytest.approx(0.75)
    assert base_q["recall"] == pytest.approx(0.75)
    assert base_q["f1"] == pytest.approx(0.75)
    assert base_q["repeat_f1_spread"] == 0.0

    # Performance metrics
    assert report["performance"]["faster-same"]["mean_latency_s"] == 1.0
    assert report["performance"]["faster-same"]["tokens_per_s"] == 50.0

    # Deltas distinguish speed_only vs quality_gain vs quality_regression
    deltas = report["deltas_vs_baseline"]
    assert deltas["faster-same"]["speed_gain_pct"] == 50.0
    assert deltas["faster-same"]["f1_delta"] == 0.0
    assert deltas["faster-same"]["fp_delta"] == 0.0
    assert deltas["faster-same"]["tokens_delta"] == 0.0
    assert deltas["faster-same"]["quality_classification"] == "speed_only"
    assert deltas["faster-same"]["defaults_modified"] is False

    assert deltas["better-qual"]["quality_classification"] == "quality_gain"
    assert deltas["better-qual"]["f1_delta"] == pytest.approx(0.25)
    assert deltas["better-qual"]["fp_delta"] == -1.0
    assert deltas["better-qual"]["speed_gain_pct"] == -25.0

    assert deltas["worse-qual"]["quality_classification"] == "quality_regression"

    md = format_report_markdown(report)
    assert "## Quality" in md
    assert "## Performance" in md
    assert "## Deltas vs Baseline" in md
    assert "SUPER_SECRET_RAW_REPORT_TEXT" not in md


def test_failures_timeouts_truncation_json_error_unavailable_and_secret_redaction(tmp_path: Path) -> None:
    spec = _sample_spec(
        baseline_repeats=1,
        server_version=None,
        quantization=None,
        variants=[
            VariantSpec("timeout-var", {"concurrency": 2}),
            VariantSpec("json-err-var", {"temperature": 0.4}),
            VariantSpec("fail-secret-var", {"seed": 7}),
            VariantSpec("trunc-var", {"max_output_tokens": 128}),
        ],
    )
    docs = _sample_docs()

    def messy_provider(
        doc: CorpusDoc, _params: dict[str, Any], _spec: MatrixSpec, variant_id: str, _repeat: int
    ) -> ProviderResponse:
        if variant_id == "baseline":
            return ProviderResponse(
                predictions={"ttps": ["T1059", "T1071"], "malware": ["cobalt-strike"]}
                if doc.doc_id == "doc-1"
                else {"ttps": ["T1105"]},
                duration_s=1.0,
                prompt_tokens=None,
                completion_tokens=None,
            )
        if variant_id == "timeout-var":
            raise TimeoutError("Timed out calling endpoint with Bearer my-secret-token-xyz123")
        if variant_id == "json-err-var":
            raise json.JSONDecodeError("Expecting value", "{bad", 1)
        if variant_id == "fail-secret-var":
            raise RuntimeError("Upstream rejected key sk-ant-api03-SECRETVALUE1234567890")
        # Truncated response still returns predictions but marks truncated=True and retry=1
        return ProviderResponse(
            predictions={"ttps": ["T1059"]} if doc.doc_id == "doc-1" else {"ttps": []},
            duration_s=1.2,
            prompt_tokens=40,
            completion_tokens=128,
            retries=1,
            truncated=True,
        )

    out_dir = tmp_path / "messy-out"
    report = run_comparison(spec, docs, messy_provider, out_dir=out_dir)

    # Unavailable metrics remain None and render as "unavailable"
    assert report["provenance"]["server_version"] is None
    assert report["provenance"]["quantization"] is None
    assert report["performance"]["baseline"]["prompt_tokens"] is None
    assert report["performance"]["baseline"]["completion_tokens"] is None
    assert report["performance"]["baseline"]["total_tokens"] is None
    assert report["performance"]["baseline"]["tokens_per_s"] is None

    # No fake zero quality scores for all-failed variants
    assert report["quality"]["timeout-var"]["f1"] is None
    assert report["performance"]["timeout-var"]["timeout_count"] == 2
    assert report["performance"]["json-err-var"]["json_errors"] == 2
    assert report["performance"]["fail-secret-var"]["failure_count"] == 2
    assert report["performance"]["trunc-var"]["truncated_count"] == 2
    assert report["performance"]["trunc-var"]["retries"] == 2
    assert report["deltas_vs_baseline"]["timeout-var"]["quality_classification"] == "insufficient_data"

    # Secrets must be redacted from all persisted files and Markdown
    combined = "\n".join(p.read_text(encoding="utf-8") for p in out_dir.rglob("*.json"))
    md = format_report_markdown(report)
    for secret in ("sk-ant-api03-SECRETVALUE1234567890", "my-secret-token-xyz123"):
        assert secret not in combined
        assert secret not in md
    assert "sk-ant-[REDACTED]" in combined
    assert "Bearer [REDACTED]" in combined
    assert "unavailable" in md


def test_cli_dry_run_markdown_smoke(tmp_path: Path) -> None:
    matrix_path = tmp_path / "matrix.json"
    corpus_path = tmp_path / "corpus.json"
    matrix_path.write_text(
        json.dumps({
            "name": "cli-smoke",
            "modality": "text",
            "split": "dev",
            "provider": "vllm",
            "endpoint": "http://127.0.0.1:8080",
            "model": "qwen-smoke",
            "tlp": "AMBER",
            "baseline_repeats": 2,
            "baseline_params": {"temperature": 0.0, "seed": 13},
            "variants": [{"variant_id": "t02", "params": {"temperature": 0.2}}],
        }),
        encoding="utf-8",
    )
    corpus_path.write_text(
        json.dumps({
            "docs": [
                {"doc_id": "d1", "modality": "text", "split": "dev", "gold_layers": {"ttps": ["T1059"]}},
            ]
        }),
        encoding="utf-8",
    )

    proc = subprocess.run(
        [
            sys.executable,
            str(CLI_SCRIPT),
            "--matrix",
            str(matrix_path),
            "--corpus",
            str(corpus_path),
            "--dry-run",
            "--markdown",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert "# LLM Inference Comparison Plan — cli-smoke" in proc.stdout
    assert "Total passes:** 3" in proc.stdout
    assert "Provider calls:** 0" in proc.stdout
    assert "t02" in proc.stdout
