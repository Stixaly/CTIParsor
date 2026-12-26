# LLM inference settings comparison (#1435)

`evaluation/llm_inference_bench.py` and `scripts/compare_llm_inference.py`
provide a bounded, reproducible harness for comparing already-supported LLM
inference settings on annotated evaluation splits without modifying any
application default.

## Protocol guarantees

- **No silent default changes.** Every plan and report sets
  `defaults_modified: false`. Choosing a setting for deployment remains an
  explicit operator decision.
- **OFAT discipline.** Each candidate variant may change **at most one**
  supported factor relative to `baseline_params`, unless the variant explicitly
  sets `allow_multi_factor: true`. Supported parameters are:
  `temperature`, `seed`, `concurrency`, `max_output_tokens`, and `max_chars`.
- **Single modality per matrix.** `text` and `vision` documents cannot be mixed
  in the same matrix.
- **ADR-0060 split guard.** Parameter selection is allowed only on `dev` and
  `train` splits. `test` and `inhouse` raise `EvaluationSplitError` unless
  `allow_diagnostic_only=True` (`--allow-diagnostic-only`), in which case the
  plan and report mark `selectable: false`. See
  [ADR-0060](../adr/0060-evaluation-protocol.md) and [README.md](README.md).
- **TLP egress guard (ADR-0097).** `AMBER`, `AMBER+STRICT`, `RED`, and unset
  TLP markings (treated as `AMBER`) may only target local providers (`ollama`,
  `vllm`, `lmstudio`) on a loopback, RFC 1918 IPv4, or IPv6 ULA private host
  with no external proxy configured. Hosted providers (`anthropic`, `gemini`,
  `mistral`) and public endpoints raise `TlpEgressError`.
- **Hard budget caps.** Defaults are `max_variants=12` (baseline plus
  candidates), `max_passes=60`, `max_total_tokens=200000`, and
  `max_wall_seconds=1800.0`. Exceeding any cap raises `BudgetExceededError`.
- **Repeat control.** `baseline_repeats` defaults to `2` so run-to-run sampling
  spread (`repeat_f1_spread`) is measured alongside variant deltas.
- **Privacy and redaction.** Raw report text and provider output bodies are
  never written to JSON artifacts or Markdown. Common secret patterns
  (`sk-ant-...`, `sk-...`, `AIza...`, `Bearer ...`, `api_key=...`) and URL
  credentials are redacted before recording.

## Matrix and corpus JSON schemas

Matrix specification (`matrix.json`):

```json
{
  "name": "qwen-temp-sweep-dev",
  "modality": "text",
  "split": "dev",
  "provider": "vllm",
  "endpoint": "http://127.0.0.1:8080",
  "model": "qwen-example",
  "tlp": "AMBER",
  "baseline_repeats": 2,
  "baseline_params": {
    "temperature": 0.0,
    "seed": 13,
    "max_output_tokens": 1024
  },
  "variants": [
    {
      "variant_id": "temp-0.2",
      "params": {"temperature": 0.2}
    },
    {
      "variant_id": "max-tok-2048",
      "params": {"max_output_tokens": 2048}
    }
  ],
  "server_version": "vllm-0.6",
  "quantization": "nvfp4",
  "hardware": "1x GPU",
  "cache_state": "warm"
}
```

Corpus file (`corpus.json`):

```json
{
  "docs": [
    {
      "doc_id": "doc-001",
      "modality": "text",
      "split": "dev",
      "tlp": "AMBER",
      "input_ref": "corpus/doc-001",
      "gold_layers": {
        "ttps": ["T1059", "T1071"],
        "malware": ["example-rat"]
      }
    }
  ]
}
```

Only layers listed in `gold_layers` are scored; missing layers are never
treated as empty gold (ADR-0060).

## CLI usage and dry-run mode

Always run `--dry-run` first to verify the exact variant list, pass count
(including baseline repeats), `config_fingerprint` (SHA-256 of canonical matrix
JSON), TLP egress decision, ADR-0060 split decision, and budget caps with **0
provider calls**:

```bash
python scripts/compare_llm_inference.py \
    --matrix matrix.json \
    --corpus corpus.json \
    --dry-run \
    --markdown
```

Add `--json` to emit machine-readable JSON (the default when `--markdown` is
omitted), `--out-dir <dir>` to save `plan.json` / `plan.md`, and
`--allow-diagnostic-only` when inspecting `test` or `inhouse` without
parameter selection.

Without `--dry-run`, the command runs the comparison and `--out-dir` is
required. It calls the server of the matrix's `endpoint` through the
application's own Stage 3 extraction (`evaluation/llm_inference_live.py`), for
the providers that serve a local model. Before any scored call it checks every
value, asks `/v1/models` whether the server has the model, and makes one
warm-up extraction, which neither the tables nor the budget caps count. The
wall-time cap is checked between two documents, so a run can
exceed it by the length of one. Exit code: 0 when every pass succeeded, 3 when one
failed, 1 when the run is refused. A real run:
[llm-inference-live-2026-12.md](llm-inference-live-2026-12.md).

To execute a comparison against another adapter or a simulated provider in
tests, call the Python API:

```python
from evaluation.llm_inference_bench import (
    BudgetCaps,
    load_corpus_docs,
    load_matrix_spec,
    run_comparison,
)

spec = load_matrix_spec("matrix.json")
docs = load_corpus_docs("corpus.json")
report = run_comparison(
    spec,
    docs,
    provider_fn=my_adapter,  # (doc, params, spec, variant_id, repeat) -> ProviderResponse | dict
    out_dir="data/eval/llm-bench/run-1",
    caps=BudgetCaps(),
)
```

## Output layout and separated sections

When `out_dir` is provided, each variant is isolated in its own directory:

- `<out_dir>/<variant_id>/result.json` — provenance, quality, performance, and
  per-pass redacted status records (no raw report text, no secrets).
- `<out_dir>/report.json` — consolidated report containing:
  1. `quality`: per-variant and per-document `precision`, `recall`, `f1`, `tp`,
     `fp`, `fn`, `residual_errors`, `false_positives`, `scored_passes`, and
     `repeat_f1_spread`.
  2. `performance`: `total_duration_s`, `mean_latency_s`, `p95_latency_s`,
     `tokens_per_s`, `prompt_tokens`, `completion_tokens`, `total_tokens`,
     `retries`, `json_errors`, `truncated_count`, `timeout_count`, and
     `failure_count`.
  3. `deltas_vs_baseline`: `speed_gain_pct`, `latency_delta_s`, and
     `tokens_delta` reported separately from `f1_delta`, `fp_delta`,
     `residual_errors_delta`, and `quality_classification`
     (`quality_gain`, `quality_regression`, `quality_neutral`, `speed_only`, or
     `insufficient_data`), plus `defaults_modified: false`. The quality deltas
     cover only the documents that both the baseline and the variant scored
     (`compared_docs` out of `corpus_docs`), each counted once. When some are
     missing, the classification is `insufficient_data`, unless it is a
     regression.

## Failure and unavailable-metric handling

- Provider errors, `TimeoutError`, malformed JSON (`json_error=True` or
  `json.JSONDecodeError`), and `truncated=True` responses are recorded per pass
  without aborting the matrix or inventing fake zero TP/FP/FN scores.
- Any missing or incomplete metric (`server_version`, `quantization`,
  `prompt_tokens`, `completion_tokens`, `tokens_per_s`, or quality metrics when
  no pass succeeded) is reported as `null` in JSON and rendered as
  `unavailable` in Markdown.
