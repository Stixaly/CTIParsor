# Object Property Infer Evaluation Harness (#1380)

`evaluation/object_property_infer_eval.py` and
`scripts/eval_object_property_infer.py` provide a standalone, pure-stdlib,
deterministic offline evaluation harness for [ADR-0139](../adr/0139-stix-object-properties-with-citations.md)'s
currently unwired `object_property_infer` parameter on `build_stix_bundle`.
See also [object-aliases-975.md](object-aliases-975.md),
[follow-ups-2026-12-19.md](follow-ups-2026-12-19.md),
[ADR-0132](../adr/0132-object-aliases-come-from-attack-spellings-the-report-writes.md),
and the evaluation overview in [README.md](README.md).

> **Important:** No real LLM calls were executed for #1380
> (`real_llm_executed=False`), and **no live changes** were made to
> `pipeline/*`, `api/*`, or production defaults. All numbers below come from
> the bundled deterministic synthetic offline fixture
> (`source="synthetic_offline_fixture"`, `seed=1380`).

## Static wiring observation

Read-only AST inspection (`inspect_wiring_static`) across `pipeline/`, `api/`,
and `tests/` confirms:

- **Definition:** `pipeline/stage4_stix_mapping.py:949:build_stix_bundle`
  declares `object_property_infer: Callable[[str, str, list[str]], str] | None = None`.
- **Internal forwarding:** `pipeline/stage4_stix_mapping.py:3111` forwards
  `property_infer=object_property_infer` to `collect_object_properties`.
- **Production call sites:** `0` callers in `pipeline/` or `api/` pass
  `object_property_infer=...`.
- **Test call sites:** `2` callers in `tests/` (`tests/test_issue_975.py` and
  `tests/test_issue_1255.py`) inject test doubles.

`object_property_infer` is therefore unwired in production today
(`is_wired_in_production=False`).

## Options compared

All three arms execute over the exact same fixture reports with identical
gold labels and `#1398` analyst decisions:

1. `lexicon_only` — current effective runtime default
   (`object_property_infer=None`): deterministic phrase matching on mention
   sentences only (`0` LLM calls, `0` tokens).
2. `wire_llm_default_off_mock` — models wiring the closed LLM question behind
   an opt-in flag (default off), enforcing verbatim quote and span checks
   (`>= 3` words, exact or whitespace-normalized match), STIX 2.1 open
   vocabulary validation (plus ADR-0139 producer extensions), `#1255`
   STIX-type property restrictions, and explicit concordant vs competing
   value tracking.
3. `retire_dead_parameter` — models removing the unused parameter while keeping
   the deterministic lexicon-only, traceable, analyst-editable contract.

## Source provenance and `#1398` rebuild persistence

Every property candidate or decision is recorded with explicit provenance
(`source` in `lexicon`, `llm_inferred`, `analyst_override`, `analyst_rejected`),
its quote/note, character span (`[span_start, span_end)` when located), and
disposition:

- **Concordant values** (`concordant_lexicon_won`): both lexicon and mock LLM
  produce the same value; deduplicated with lexicon provenance kept.
- **Competing conflicts** (`competing_kept_lexicon`): on scalar properties
  (`primary_motivation`, `sophistication`), lexicon and mock LLM disagree;
  lexicon wins by default and the competing pair is recorded in `conflicts`.
- **Rejections**: fabricated/unlocatable quotes (`rejected_unlocatable_quote`),
  quotes shorter than 3 words (`rejected_short_quote`), out-of-vocabulary values
  (`rejected_out_of_vocab`), and `#1255` type-disallowed properties on
  `intrusion-set` (`rejected_disallowed_type`) are explicitly dropped and
  counted.
- **Rebuild persistence (`#1398` boundary)**:
  - Values previously marked `analyst_rejected` MUST NOT reappear from either
    the lexicon or `object_property_infer` on rebuild (`reappearance_free=True`).
  - Values marked `analyst_override` survive rebuild (`overrides_preserved=True`).
  - Lexicon values retain verbatim quote + span and remain editable/rejectable
    even under `retire_dead_parameter` (`lexicon_editable_and_traceable=True`).

## Synthetic baseline results

Output from `python scripts/eval_object_property_infer.py`
(`real_llm_executed=False`, `is_annotated_eval=False`, `seed=1380`, 6 reports,
7 entities):

| Arm | TP | FP | FN | Precision | Recall | F1 | Net additions | Unsupported quotes | OOV | Type #1255 | Concordant | Conflicts | Calls | Tokens | Rebuild OK |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| `lexicon_only` | 8 | 1 | 7 | 0.8889 | 0.5333 | 0.6667 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | yes |
| `wire_llm_default_off_mock` | 15 | 1 | 0 | 0.9375 | 1.0000 | 0.9677 | 7 | 2 | 1 | 2 | 4 | 1 | 7 | 2947 | yes |
| `retire_dead_parameter` | 8 | 1 | 7 | 0.8889 | 0.5333 | 0.6667 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | yes |

Per-property breakdown (`wire_llm_default_off_mock`):

| Property | TP | FP | FN | Precision | Recall | F1 | Net add | Unsupported | OOV | Type #1255 | Concordant | Conflicts | Suppressed | Overrides |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `threat_actor_types` | 2 | 1 | 0 | 0.6667 | 1.0000 | 0.8000 | 0 | 1 | 1 | 1 | 1 | 0 | 2 | 0 |
| `primary_motivation` | 4 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 | 0 | 0 | 0 | 0 | 1 | 1 | 0 | 1 |
| `sophistication` | 1 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 | 1 | 1 | 0 | 1 | 0 | 0 | 0 | 0 |
| `malware_types` | 3 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 | 1 | 0 | 0 | 0 | 2 | 0 | 0 | 0 |
| `goals` | 5 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |

Notes:

- `threat_actor_types` has 1 lexicon FP (`spy` triggered by `"espionage group"`
  on `synth_actor_basic`), faithfully demonstrating how a lexicon regex false
  positive persists across all three arms until analyst review.
- `primary_motivation` logs `1` competing conflict (`espionage` vs
  `financial-gain` on `synth_actor_basic`), resolved in favor of the
  deterministic lexicon.
- `synth_analyst_rebuild_1398` blocks `activist` from both the lexicon and the
  mock LLM (`1/1` unique rejected rule suppressed, `2` block events in
  `wire_llm_default_off_mock`, `0` reappearances) and preserves the analyst
  override (`primary_motivation=financial-gain`) in every arm.

## Decision rubric

Thresholds:

- `precision >= 0.80` (aligned with ADR-0139 point 9 `PRECISION_MIN`)
- `net_valid_additions_beyond_lexicon >= 1`
- `conflict_rate <= 0.25` (competing conflicts divided by emitted values)
- `rebuild_persistence_gate_met == True` (`#1398` invariants)

Outcome mapping:

- When `is_annotated_eval=True` and `real_llm_executed=True`:
  - All gates met -> `wire_behind_flag`
  - `net_valid_additions <= 0` or `precision < 0.60` -> `retire_parameter`
  - Otherwise -> `keep_off_until_annotated_eval`
- When running on synthetic offline fixtures (`is_annotated_eval=False` or
  `real_llm_executed=False`): **always** recommends
  `keep_off_until_annotated_eval` per ADR-0139's 2026-12-27 amendment ("no
  measure, no default"), while exposing `hypothetical_annotated_verdict`
  (`wire_behind_flag` on the synthetic fixture).

## CLI usage

```bash
python scripts/eval_object_property_infer.py
python scripts/eval_object_property_infer.py --json
python scripts/eval_object_property_infer.py --seed 42 --input path/to/eval.json --json-out /tmp/eval.json --markdown-out /tmp/eval.md
```

Flags:

- `--input <path>`: optional JSON replay or annotated evaluation file (defaults
  to the built-in synthetic fixtures).
- `--seed <int>`: deterministic report ordering seed (default: `1380`).
- `--json`: print JSON report to stdout instead of Markdown.
- `--json-out <path>`: write JSON report to disk.
- `--markdown-out <path>`: write Markdown report to disk.

Invalid input files or malformed JSON exit with code `2`.

## Limitations

- Synthetic offline fixtures only (`real_llm_executed=False`); no live LLM was
  called and `#933` annotated property gold is not yet available.
- Token counts are deterministic per-entity estimates, not provider telemetry.
- Live `pipeline/*` and `api/*` code and defaults are unchanged.
- Rebuild persistence is verified as an offline contract simulation rather than
  against a live database migration.
