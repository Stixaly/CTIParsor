# A live comparison of inference settings (#1435)

The comparison harness ([llm-inference-comparison.md](llm-inference-comparison.md)) could plan a run but not make one.
This page shows one real run of it, on a local server, and says what it does and does not tell.

## What ran

- **Documents:** three short texts written for this test (`evaluation/samples/llm_inference/corpus.json`): a loader
  intrusion, a ransomware case, and a text with no threat in it. No real report.
- **What is measured:** the Stage 3 extraction alone, through the code the application runs. The stages before it do not
  run, so nothing found by the regular expressions, the gazetteer or the models of Stage 2 is in the figures or in the
  prompt. The techniques are those the extraction proposes, before the selection of Stage 3f.
- **Settings:** `evaluation/samples/llm_inference/matrix.json`, one factor changed at a time from the baseline, the
  baseline run twice.
- **Server:** a local server that answers in the OpenAI form, model `qwen4-35b-a3b`, 2026-12-26.

```
python scripts/compare_llm_inference.py --matrix matrix.json \
    --corpus evaluation/samples/llm_inference/corpus.json --out-dir data/eval/llm-bench/example
```

The address and the model of the server are the `endpoint` and `model` of the matrix; set them to yours.

## Quality

| Variant | Precision | Recall | F1 | TP | FP | FN | Residual Errors | False Positives | Scored / Total |
|---|---|---|---|---|---|---|---|---|---|
| `baseline` | 0.6207 | 0.9000 | 0.7347 | 36 | 22 | 4 | 26 | 22 | 6 / 6 |
| `temp-0.7` | 0.5862 | 0.8500 | 0.6939 | 17 | 12 | 3 | 15 | 12 | 3 / 3 |
| `max-tok-256` | 1.0000 | 0.4000 | 0.5714 | 8 | 0 | 12 | 12 | 0 | 3 / 3 |
| `chunk-300` | 0.6207 | 0.9000 | 0.7347 | 18 | 11 | 2 | 13 | 11 | 3 / 3 |

## Performance

| Variant | Total (s) | Mean (s) | P95 (s) | Tok/s | Prompt Tok | Comp Tok | Total Tok | Retries | JSON Err | Truncated | Timeouts | Failures |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| `baseline` | 45.2218 | 7.5370 | 11.3843 | 137.5700 | 18802 | 6221 | 25023 | 0 | 0 | 0 | 0 | 0 |
| `temp-0.7` | 20.2736 | 6.7579 | 10.8100 | 148.7600 | 9401 | 3016 | 12417 | 0 | 0 | 0 | 0 | 0 |
| `max-tok-256` | 4.5672 | 1.5224 | 1.8334 | 137.0600 | 9401 | 626 | 10027 | 0 | 0 | 2 | 0 | 0 |
| `chunk-300` | 41.3631 | 13.7877 | 20.7552 | 122.7900 | 21716 | 5079 | 26795 | 0 | 0 | 0 | 0 | 0 |

## Deltas vs Baseline

Speed and quality deltas are reported separately; application defaults are not modified.
Quality deltas cover only the documents that both the baseline and the variant scored.

| Variant | Changed factors | Speed gain (%) | Latency delta (s) | Tokens delta | F1 delta | FP delta | Docs compared | Classification |
|---|---|---|---|---|---|---|---|---|
| `temp-0.7` | temperature | +10.3400% | -0.7791 | -94.5000 | -0.0408 | +1.0000 | 3 / 3 | `quality_regression` |
| `max-tok-256` | max_output_tokens | +79.8000% | -6.0146 | -2484.5000 | -0.1633 | -11.0000 | 3 / 3 | `quality_regression` |
| `chunk-300` | max_chars | -82.9300% | +6.2507 | +14283.5000 | +0.0000 | +0.0000 | 3 / 3 | `quality_neutral` |

## Per variant and document

| Variant | Document | Repeat | Status | Cut | Precision | Recall | F1 | FP | FN | Seconds | Output tokens |
|---|---|--:|---|---|--:|--:|--:|--:|--:|--:|--:|
| `baseline` | `synthetic-loader` | 1 | ok | no | 0.600 | 0.900 | 0.720 | 6 | 1 | 11.4 | 1537 |
| `baseline` | `synthetic-ransomware` | 1 | ok | no | 0.643 | 0.900 | 0.750 | 5 | 1 | 10.7 | 1448 |
| `baseline` | `synthetic-no-threat` | 1 | ok | no | — | — | — | 0 | 0 | 1.9 | 114 |
| `baseline` | `synthetic-loader` | 2 | ok | no | 0.600 | 0.900 | 0.720 | 6 | 1 | 10.4 | 1560 |
| `baseline` | `synthetic-ransomware` | 2 | ok | no | 0.643 | 0.900 | 0.750 | 5 | 1 | 9.8 | 1448 |
| `baseline` | `synthetic-no-threat` | 2 | ok | no | — | — | — | 0 | 0 | 1.0 | 114 |
| `temp-0.7` | `synthetic-loader` | 1 | ok | no | 0.667 | 0.800 | 0.727 | 4 | 2 | 8.4 | 1238 |
| `temp-0.7` | `synthetic-ransomware` | 1 | ok | no | 0.529 | 0.900 | 0.667 | 8 | 1 | 10.8 | 1661 |
| `temp-0.7` | `synthetic-no-threat` | 1 | ok | no | — | — | — | 0 | 0 | 1.0 | 117 |
| `max-tok-256` | `synthetic-loader` | 1 | ok | yes | 1.000 | 0.400 | 0.571 | 0 | 6 | 1.8 | 256 |
| `max-tok-256` | `synthetic-ransomware` | 1 | ok | yes | 1.000 | 0.400 | 0.571 | 0 | 6 | 1.8 | 256 |
| `max-tok-256` | `synthetic-no-threat` | 1 | ok | no | — | — | — | 0 | 0 | 1.0 | 114 |
| `chunk-300` | `synthetic-loader` | 1 | ok | no | 0.643 | 0.900 | 0.750 | 5 | 1 | 20.8 | 2634 |
| `chunk-300` | `synthetic-ransomware` | 1 | ok | no | 0.600 | 0.900 | 0.720 | 6 | 1 | 16.8 | 2217 |
| `chunk-300` | `synthetic-no-threat` | 1 | ok | no | — | — | — | 0 | 0 | 3.8 | 228 |

## Other settings

- `LLM_JSON_SCHEMA=true`
- `VLLM_ENABLE_THINKING=false`
- `COREF_RESOLUTION=off`
- `LLM_TIMEOUT=120`
- `LLM_MAX_PROMPT_LENGTH=32000`
- `warm-up call=75.1 s, not in the tables`

## How to read the tables

- **Classification** compares the scores with no margin for chance: `quality_regression` says that a score went down on
  this run, not that the setting is worse.
- **Tokens delta** compares one pass over the documents, so the baseline, run twice, counts for half of its total.
- **`chunk-300`** cuts the text every 300 characters, then repeats up to 400 characters of the passage before, as the
  application does. A passage sent can therefore hold about 700.

## What it tells

- **An answer ceiling of 256 tokens loses more than half of the true entities.** Both threat texts were cut, and recall
  fell from 0.90 to 0.40. The perfect precision and the 80% gain in time come from the same loss.
- **Smaller passages cost time here and gave nothing.** At 300 characters the texts were read in more calls: 83% more
  time per document, the same scores.
- **Temperature 0.7 scored a little lower** (F1 0.69 against 0.73), on one pass per document. That is not enough to
  tell a real effect from the draw.
- **The first call after the model loads is not comparable.** It took 75 seconds here, against about 10 for the same
  text afterwards. The command makes it before the comparison and keeps it out of the tables.

## What it does not tell

- **Which settings to use.** Three synthetic texts are an example of the tool, not a benchmark. No default changes.
- **The rest of #1435.** Passage size, answer ceiling and parallel calls were then measured on real reports:
  [llm-inference-settings-dev-2026-12.md](llm-inference-settings-dev-2026-12.md). The comparison of servers and
  quantized models has not been run.
