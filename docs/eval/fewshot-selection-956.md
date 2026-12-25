# Few-shot example selection, control arms, and leakage guard (#956)

Offline, pure-stdlib framework for evaluating few-shot demonstration selection,
explicit annotation guidelines, prompt-token budget displacement, and ADR-0060
document-leakage protection without changing runtime extraction in
[../pipeline.md](../pipeline.md) or any default in
[../support-policy.md](../support-policy.md). See [README.md](README.md) for
the evaluation protocol overview and
[../adr/0060-evaluation-protocol.md](../adr/0060-evaluation-protocol.md) for
the AnnoCTR split-separation rules.

> **Caveat:** Real LLM measurements on AnnoCTR `dev`/`test` and the in-house
> gold set were **not** executed (`real_llm_executed=False`).
> `pipeline/stage3_llm.py` is unchanged, no runtime default changed, and the
> tables below come strictly from the offline synthetic fixture in
> `pipeline/fewshot_selector.py`.

## Design rationale

Issue #956 and its 2026-11-16 state-of-the-art update combine two findings:

1. **CTINexus-style retrieval and recency placement.** Selecting examples by
   semantic/lexical proximity (`proximity`) and placing the closest example
   **last** (`ascending_proximity`) maximizes recency relevance immediately
   before the target passage. The script also evaluates `descending_proximity`
   (closest first) to isolate ordering effects.
2. ***From Retrieval to Reasoning* controls and guideline alternative.** Gains
   attributed to retrieval can arise from entity-type schema overlap rather than
   semantic similarity, or can be matched more cheaply by explicit rules derived
   from training-split error analysis. We therefore compare five arms:

| Arm | Selection rule | Guidelines text | Purpose |
|---|---|---|---|
| `proximity` | Smoothed TF-IDF cosine similarity (pure stdlib) | Empty | CTINexus-style retrieval arm |
| `random_control` | Seeded `random.Random(seed)` after sorting by `example_id` | Empty | Permutation-invariant random baseline |
| `type_overlap_control` | Jaccard overlap on normalized `entity_types` | Empty | Isolates entity-type overlap from semantic proximity |
| `explicit_guidelines` | Zero examples (`k = 0`) | Included | Tests explicit rules distilled from train errors |
| `proximity_plus_guidelines` | Same as `proximity` | Included | Hybrid retrieval + explicit rules arm |

Per the 2026-11-16 update, the default shot-count grid is `k in (1, 2, 4)`
rather than `(2, 4, 8)` to limit target-passage displacement inside tight prompt
budgets. Every example-selecting arm enforces a multi-report diversity cap
(`max_per_report = 1` by default) so `k` demonstrations are never pulled from
the same report.

## Negative example categories

Training-split banks can include explicit negative demonstrations
(`is_negative = True`) with a required non-empty `negative_kind`:

- `comparison_only`: entities mentioned solely to compare against unrelated
  prior campaigns or attribution caveats (`{"entities": [], "reason": "comparison_only"}`).
- `empty_extraction`: generic defensive advice, patching checklists, or
  marketing text with no actionable intrusion entities
  (`{"entities": [], "reason": "empty_extraction"}`).

Positive examples (`is_negative = False`) must leave `negative_kind = None`.

## Prompt-token budget displacement math

`estimate_tokens(text)` is a deterministic pure-stdlib heuristic splitting
alphanumeric/underscore runs and individual punctuation symbols. It approximates
token counts for comparative accounting and is **not** a model-specific BPE or
SentencePiece tokenizer.

Instructions and reserved output tokens are **never** truncated. If
`instruction_tokens + reserved_output_tokens > max_prompt_tokens`, selection
fails with `ValueError`. Otherwise:

- `base_available = max_prompt_tokens - instruction_tokens - reserved_output_tokens`
- `remaining_raw = base_available - guidelines_tokens - examples_tokens`
- `remaining_passage_tokens = max(0, remaining_raw)`
- `displaced_passage_tokens = max(0, min(passage_tokens_full, base_available) - min(passage_tokens_full, remaining_passage_tokens))`
- `passage_truncated = passage_tokens_full > remaining_passage_tokens`

When `remaining_raw < 0`, a warning records the exact overflow while keeping
instructions and reserved output tokens intact.

## ADR-0060 SHA-256 leakage guard

`validate_example_bank_leakage(examples, forbidden_document_sha256s)` runs
**first** and fails closed inside `select_fewshot_examples`—even for the
zero-example `explicit_guidelines` arm. It raises `ValueError` if any example:

1. has `source_split` outside `ALLOWED_SOURCE_SPLITS` (`{"annoctr_train"}`),
2. has an empty or whitespace-only `document_sha256`, or
3. has a normalized lowercase `document_sha256` matching any entry in
   `forbidden_document_sha256s` (AnnoCTR `dev`/`test` or in-house evaluation
   document fingerprints).

## Observed offline synthetic evaluation

Command executed:

```text
python scripts/eval_fewshot_selection.py
```

Parameters and leakage probe:

- `real_llm_executed`: `False`
- `stage3_llm_unchanged`: `True`
- `runtime_default_changed`: `False`
- `seed`: `956`
- Budget: `max_prompt_tokens=1024`, `instruction_tokens=400`,
  `reserved_output_tokens=300`, `base_available_for_passage=324`
- Synthetic bank: `8` examples, `7` unique reports, `2` negative examples
  (`ex-01` and `ex-02` share `train-rpt-01` to exercise `max_per_report=1`;
  `ex-06` is `comparison_only`, `ex-07` is `empty_extraction`)
- Target passage length: `76` estimated tokens
- Leakage guard probe: `caught=True` (example `ex-leak-dev-01`, disguised with
  `source_split="annoctr_train"` and a forbidden `dev` SHA-256 digest)

| Arm | k | Ordering | Selected IDs | Reports | Neg | Guide tok | Ex tok | Rem pass | Displaced | Trunc |
|---|---:|---|---|---:|---:|---:|---:|---:|---:|---|
| `proximity` | 1 | `ascending_proximity` | ex-01 | 1 | 0 | 0 | 133 | 191 | 0 | False |
| `proximity` | 1 | `descending_proximity` | ex-01 | 1 | 0 | 0 | 133 | 191 | 0 | False |
| `proximity` | 2 | `ascending_proximity` | ex-04, ex-01 | 2 | 0 | 0 | 257 | 67 | 9 | True |
| `proximity` | 2 | `descending_proximity` | ex-01, ex-04 | 2 | 0 | 0 | 257 | 67 | 9 | True |
| `proximity` | 4 | `ascending_proximity` | ex-03, ex-05, ex-04, ex-01 | 4 | 0 | 0 | 441 | 0 | 76 | True |
| `proximity` | 4 | `descending_proximity` | ex-01, ex-04, ex-05, ex-03 | 4 | 0 | 0 | 441 | 0 | 76 | True |
| `random_control` | 1 | `ascending_proximity` | ex-05 | 1 | 0 | 0 | 82 | 242 | 0 | False |
| `random_control` | 1 | `descending_proximity` | ex-05 | 1 | 0 | 0 | 82 | 242 | 0 | False |
| `random_control` | 2 | `ascending_proximity` | ex-08, ex-05 | 2 | 0 | 0 | 178 | 146 | 0 | False |
| `random_control` | 2 | `descending_proximity` | ex-05, ex-08 | 2 | 0 | 0 | 178 | 146 | 0 | False |
| `random_control` | 4 | `ascending_proximity` | ex-08, ex-03, ex-05, ex-01 | 4 | 0 | 0 | 413 | 0 | 76 | True |
| `random_control` | 4 | `descending_proximity` | ex-01, ex-05, ex-03, ex-08 | 4 | 0 | 0 | 413 | 0 | 76 | True |
| `type_overlap_control` | 1 | `ascending_proximity` | ex-04 | 1 | 0 | 0 | 124 | 200 | 0 | False |
| `type_overlap_control` | 1 | `descending_proximity` | ex-04 | 1 | 0 | 0 | 124 | 200 | 0 | False |
| `type_overlap_control` | 2 | `ascending_proximity` | ex-04, ex-08 | 2 | 0 | 0 | 220 | 104 | 0 | False |
| `type_overlap_control` | 2 | `descending_proximity` | ex-04, ex-08 | 2 | 0 | 0 | 220 | 104 | 0 | False |
| `type_overlap_control` | 4 | `ascending_proximity` | ex-03, ex-01, ex-04, ex-08 | 4 | 0 | 0 | 455 | 0 | 76 | True |
| `type_overlap_control` | 4 | `descending_proximity` | ex-04, ex-08, ex-01, ex-03 | 4 | 0 | 0 | 455 | 0 | 76 | True |
| `explicit_guidelines` | 0 | `ascending_proximity` | (none) | 0 | 0 | 102 | 0 | 222 | 0 | False |
| `explicit_guidelines` | 0 | `descending_proximity` | (none) | 0 | 0 | 102 | 0 | 222 | 0 | False |
| `proximity_plus_guidelines` | 1 | `ascending_proximity` | ex-01 | 1 | 0 | 102 | 133 | 89 | 0 | False |
| `proximity_plus_guidelines` | 1 | `descending_proximity` | ex-01 | 1 | 0 | 102 | 133 | 89 | 0 | False |
| `proximity_plus_guidelines` | 2 | `ascending_proximity` | ex-04, ex-01 | 2 | 0 | 102 | 257 | 0 | 76 | True |
| `proximity_plus_guidelines` | 2 | `descending_proximity` | ex-01, ex-04 | 2 | 0 | 102 | 257 | 0 | 76 | True |
| `proximity_plus_guidelines` | 4 | `ascending_proximity` | ex-03, ex-05, ex-04, ex-01 | 4 | 0 | 102 | 441 | 0 | 76 | True |
| `proximity_plus_guidelines` | 4 | `descending_proximity` | ex-01, ex-04, ex-05, ex-03 | 4 | 0 | 102 | 441 | 0 | 76 | True |

Key observations from the synthetic fixture:

- `max_per_report = 1` prevents `ex-02` (second example from `train-rpt-01`)
  from occupying a slot next to `ex-01`; `proximity` at `k = 2` chooses
  `ex-04` and `ex-01` across two distinct reports.
- `ascending_proximity` places the highest-scoring example (`ex-01` for
  `proximity` and `proximity_plus_guidelines`) last, while
  `descending_proximity` places it first.
- `type_overlap_control` selects `ex-04` and `ex-08` (both covering all 5
  target entity types) rather than `ex-01` at `k = 1, 2`, isolating entity-type
  overlap from lexical proximity.
- `explicit_guidelines` consumes `102` estimated tokens and leaves `222` tokens
  for the target passage with zero displacement, whereas `k = 4` exhausts the
  `324`-token non-instruction budget across every example arm.

Leakage probe error:

```text
ADR-0060 leakage guard rejected example 'ex-leak-dev-01' (report='dev-rpt-01'): document_sha256='545dfe2b9be7aea649f6582cd460b9baf2ee06987c1183d27221c0b04eaff9e3' matches a forbidden evaluation document fingerprint
```

## Not verified

- Real LLM extraction quality (F1, precision, recall, latency, cost) across the
  five arms on AnnoCTR `dev`/`test` or the in-house gold set.
- Model-specific tokenizer counts (only the deterministic whitespace/punctuation
  approximation is implemented here).
- Integration into `pipeline/stage3_llm.py`, which remains unchanged until a
  separate paired-bootstrap evaluation under ADR-0060 justifies any runtime
  change.
