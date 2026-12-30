# `top_p`, `top_k` and the thinking budget on one server (#1436)

Three optional settings add a field to the text calls sent to vLLM: `VLLM_TOP_P`, `VLLM_TOP_K` and
`VLLM_THINKING_BUDGET_TOKENS` ([configuration](../configuration.md)). This page says what one server did with these
fields, and what the first two change on annotated reports. Runs of 2026-12-29 and 2026-12-30.

**No default changes: the three settings stay unset.** The differences measured for `top_p` 0.8 and `top_k` 20 are as
small as those between two seeds. The thinking budget had no effect on this server.

## The server

`mistral-5-nano`, on a local server that answers in the OpenAI form but is not vLLM. **No vLLM server was tried.** The
fields are written as vLLM documents them. The server reports neither its quantization nor its hardware.

## Does the server follow the fields?

Direct calls, with the same short question. For `top_p` and `top_k`: temperature 1.5, five seeds. For the budget:
temperature 0.6, reasoning effort `high`, three seeds.

| Field sent | What came back | Reading |
|---|---|---|
| none | five different answers | the reference |
| `top_k` = 1 | five identical answers | followed |
| `top_p` = 0.01 | five identical answers | followed |
| `top_p` = 7 | HTTP 400 | a value out of range is refused |
| `thinking_token_budget` = 10, −5 or `"x"` | the same answers as without the field, no error | ignored |

A server can therefore ignore the budget and say nothing. This is why the run config records `sent`, and never
"applied".

## What `top_p` and `top_k` change

The comparison tool of #1435, on the 16 reports of the AnnoCTR **dev** split.

- **What is measured:** the Stage 3 extraction alone, as in
  [llm-inference-settings-dev-2026-12.md](llm-inference-settings-dev-2026-12.md): malware, threat actors, tools and
  techniques. The scores are not those of a bundle.
- **Baseline:** temperature 0.6, seed 13, a ceiling of 8,192 output tokens, one call at a time. Each line changes one
  factor and ran once. Two lines change only the seed: they show how much the score moves on its own.
- **Other settings:** `LLM_JSON_SCHEMA=true`, `COREF_RESOLUTION=off` and `VLLM_ENABLE_THINKING=false`. The qualified
  configuration ([ADR-0159](../adr/0159-mistral-5-nano-is-the-qualified-llm-configuration.md)) sets the last one to true.

| Variant | Precision | Recall | F1 | Right | Superfluous | Missing |
|---|--:|--:|--:|--:|--:|--:|
| **Baseline, seed 13** | 0.364 | 0.513 | 0.426 | 102 | 178 | 97 |
| Seed 14 | 0.382 | 0.513 | 0.438 | 102 | 165 | 97 |
| Seed 15 | 0.362 | 0.487 | 0.415 | 97 | 171 | 102 |
| `top_p` 0.8 | 0.391 | 0.497 | 0.438 | 99 | 154 | 100 |
| `top_k` 20 | 0.355 | 0.497 | 0.414 | 99 | 180 | 100 |

With the seed alone, F1 goes from 0.415 to 0.438. The two settings fall on the edges of that range, at 0.414 and 0.438.
The tool prints `quality_gain` or `quality_regression` for each line, the two seeds included: these labels compare two
numbers and know nothing of this spread.

`top_p` 0.8 has the fewest superfluous elements of the five lines, 154 against 165 to 178 for the three seeds, and three
fewer right ones than the baseline. One run cannot tell this from chance.

| Variant | Total time (s) | Slowest 5 % (s) | Tokens read | Tokens written | Cut answers |
|---|--:|--:|--:|--:|--:|
| **Baseline, seed 13** | 1,960 | 294 | 698,399 | 144,281 | 0 |
| Seed 14 | 1,949 | 299 | 698,399 | 141,831 | 0 |
| Seed 15 | 1,946 | 298 | 698,399 | 142,534 | 0 |
| `top_p` 0.8 | 2,055 | 304 | 698,399 | 142,445 | 0 |
| `top_k` 20 | 1,928 | 285 | 698,399 | 144,630 | 0 |

The 80 readings of a report were all scored, with no retry, no time-out and no unreadable answer. The first call after
the model loads, 55 s, is not in the table.

## Limits

- One server and one model. On vLLM, the budget also needs `--reasoning-parser` and `--reasoning-config`.
- One value of each setting, one run each, on the extraction alone. The verification and the technique selection also
  send these fields, and were not measured.
- The thinking budget has no quality figure, since the server ignored it.
- AnnoCTR does not annotate relationships, so nothing here speaks of them.

## Doing it again

Write a matrix with the baseline and the variants (`{"top_p": 0.8}`, `{"top_k": 20}`, `{"seed": 14}`), then:

```text
python scripts/compare_llm_inference.py --matrix matrix.json --corpus corpus.json --out-dir live --markdown
```
