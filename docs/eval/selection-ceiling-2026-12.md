# The output ceiling of a technique selection, measured again (#1219)

Stage 3f stops a selection answer at 4,096 tokens. That number came from one measurement of October
([selection-loop-2026-10.md](selection-loop-2026-10.md)), on one model. #1219 asked for a new one.

**Result: 4,096 stays.** With the model measured here no answer comes near it. The model of October needs it.

## Protocol

- **Data:** the 67 AnnoCTR **train** reports, 261 passages with candidate techniques, one selection call each. The dev
  and test splits were not read.
- **Path:** the production function (`select_chunk_ttps`), temperature 0, seed 13, thinking off, with an answer allowed
  up to 8,192 tokens so that a longer one is seen and not cut.
- **Model:** `qwen4-35b-a3b` on a local server, 2026-12-26.
- **Two runs:** with the JSON schema sent (the default) and without (`LLM_JSON_SCHEMA=false`).
- **Rule, written before the results were read:** the smallest power of two that is at least 1.25 times the longest
  answer that ends by itself. It is the rule of October.

```
LLM_MAX_OUTPUT_TOKENS=8192 python -m evaluation.selection_ceiling_1219 run --name train-schema-true --ceiling 8192
python -m evaluation.selection_ceiling_1219 report --name train-schema-true
```

## Results

| | with the schema | without the schema |
|---|--:|--:|
| Calls | 261 | 261 |
| Answers that ended by themselves | 261 | 261 |
| Answers cut at 8,192 | 0 | 0 |
| Answers restarted after a complete object | 0 | 0 |
| Median length (tokens) | 188 | 188 |
| 95th percentile | 605 | 605 |
| Longest | 856 | 856 |

- 258 of the 261 answers are the same, character for character, in both runs. The requests do differ: the schema was
  seen in one and not in the other. This model writes the asked form without being forced to.
- 14 calls failed in the first run because the server stopped answering. They were made again, and the table holds them.
- No answer reached a ceiling, so there was no cut answer to read by hand.

## Why the ceiling does not go down

By the rule, this model alone would get 2,048 (1.25 × 856 = 1,070). The number is shared by every model served through
vLLM with thinking off, and October measured longer genuine answers on another one: 3,167 tokens, then 4,011
([selection-once-2026-10.md](selection-once-2026-10.md)). A ceiling of 2,048 would cut both. A ceiling that no answer
reaches costs nothing.

## Limits

- By the same rule, the answer of 4,011 tokens would ask for 8,192. It fits under 4,096 with little room, and an answer
  that is cut keeps the choices it had finished. The ceiling was not raised for that one answer: a looping answer would
  cost twice as much, and the model of October was not run again.
- One model, one server. A model that reasons in prose before its answer can write much longer ones: set
  `TTP_SELECT_MAX_OUTPUT_TOKENS` for it.
