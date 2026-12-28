# Pre-Merge Alias Conflict Guard Evaluation Harness (#1384)

`evaluation/alias_conflict_guard_eval.py` and
`scripts/eval_alias_conflict_guard.py` provide a standalone, deterministic,
offline evaluation harness for flagging alias merges when a report describes
converging names as distinct entities. It aligns with
[ADR-0132](../adr/0132-object-aliases-come-from-attack-spellings-the-report-writes.md),
the ATT&CK object-alias measurements in
[object-aliases-975.md](object-aliases-975.md), and the `#1389` French
comparison/distinction conflict signals in
[french-negation-aliases-1389.md](french-negation-aliases-1389.md). See also
the evaluation overview in [README.md](README.md).

> **Important:** No live changes were made to `pipeline/*`, `api/*`, or
> production defaults, and no real LLM calls were executed
> (`real_llm_executed=False`, `live_pipeline_modified=False`). All numbers
> below come from bundled deterministic offline synthetic scenarios
> (`source="synthetic_offline_fixture"`).

## Evaluation Arms

Both arms run on identical scenarios, entity mentions, and sentence spans:

1. `baseline_blind_canonical` — merges every pair of surface forms that
   resolve to the same canonical object, mirroring Stage 4's
   `alias_canonical` behavior in `pipeline/stage4_stix_mapping.py`.
2. `guarded_alias_conflict_check` — detects converging pairs *before* merge,
   preserves exact original surface forms and sentence citations, inspects
   sentence-level equivalence vs distinction/lineage/negated-equivalence cues,
   cross-references `pipeline.stage2g_alias_list.extract_alias_comparison_signals`,
   checks ADR-0132 exportability, and separates report-local splits from
   shared-dictionary review candidates.

## Design Invariants

- **Sentence-level linkage:** Using `pipeline.evidence_span.sentence_bounds`,
  a cue triggers a conflict decision only when the exact sentence containing
  the marker also contains *both* candidate surface forms as whole words.
  Isolated markers are recorded under `isolated_markers` with
  `linked_both_names=False` and never trigger a split or hold.
- **Negated equivalence precedence:** Negated patterns (such as
  `"is not an alias of"`, `"not to be confused with"`, `"n'est pas un alias de"`)
  are matched before positive equivalence patterns so embedded substrings
  like `"alias of"` are suppressed on overlapping character spans.
- **No hardcoded entity-name exceptions:** Decisions rely strictly on
  canonical convergence (`pipeline.aliases` or fixture-local maps), ATT&CK
  ambiguity/type-family checks, sentence-level cue linkage, and ADR-0132
  export rules.
- **Contradictory affirmations:** When one sentence links a pair with an
  equivalence cue and another sentence links it with a distinction, lineage,
  or negated-equivalence cue, the guard returns `hold_for_review` with
  `reason="contradictory_cues"`.
- **Local split vs shared dictionary:** Decisions distinguish
  `local_split` from `shared_dictionary_review_candidate` when a scenario
  marks a shared-dictionary entry as suspect. In all cases,
  `shared_dictionary_modified` remains `False`.
- **ADR-0132 exportable alias rules:** Report-claimed aliases unknown to
  ATT&CK, withheld/denied names, cross-family type conflicts, ambiguous
  multi-ID ATT&CK spellings (e.g., `Snake`), and conflict-flagged pairs are
  never marked exportable (`is_exportable_alias_adr0132=False`).
- **Deterministic replay and STIX ID stability:** Every scenario is executed
  twice plus once with reversed entity input order. Exact-duplicate
  deduplication sorts canonically so representative casing, decisions, and
  `pipeline.stix_ids.named_object_id` UUIDv5 STIX IDs remain invariant.

## Synthetic Scenario Suite

`build_synthetic_scenarios()` covers 13 deterministic offline scenarios:

- `true_alias_attack_equiv`: `APT29` / `Cozy Bear` (`G0016`) with explicit
  equivalence cue (`merge_allow`, ADR-0132 exportable).
- `true_alias_unmarked_default`: `OilRig` / `APT34` (`G0049`) across sentences
  with no conflict cue (`merge_allow`, ADR-0132 exportable).
- `generic_inspired_by_distinct`: invented pair `Kestrel` / `Kestrelite`
  linked by `"inspired by"` (`flag_split`, `local_split`).
- `empire_empyre_like_gazetteer`: synthetic paraphrase mirroring the
  `#1365`/`#1384` `Empire` / `EMPYRE` (`S0363`) collision resolved via
  `pipeline.aliases`, with no hardcoded name exception (`flag_split`).
- `french_inspired_by_stage2g`: French `"inspiré de"` pair `Aube` / `AubeX`
  cross-referenced with `#1389` `stage2g` signals (`flag_split`,
  `stage2g_signal_matched=True`).
- `homonym_ambiguous_attack_snake`: `Snake` (`G0010`, `S0022`) paired with
  `Turla` (`hold_for_review`, `ambiguous_attack_homonym`).
- `contradictory_separate_sentences`: `Vesper` / `Vespera` with equivalence in
  sentence 1 and `"derived from"` / `"distinct codebase"` in sentence 2
  (`hold_for_review`, `contradictory_cues`).
- `isolated_marker_false_positive`: `APT29` / `Cozy Bear` with an unrelated
  `"inspired by"` sentence (`merge_allow`, `isolated_markers=1`).
- `negated_equivalence`: `Orion` / `Orionis` linked by `"is not an alias of"`
  (`flag_split`, `negated_equivalence_cue`).
- `local_vs_shared_dictionary_review`: `Zephyr` / `Zephyr2` marked as a
  suspect shared-dictionary entry (`flag_split`,
  `shared_dictionary_review_candidate`, `shared_dictionary_modified=False`).
- `relation_endpoint_integrity`: preserves distinct STIX IDs for `Kestrel` and
  `Kestrelite` endpoints instead of collapsing both relations onto `Kestrel`.
- `duplicate_exact_dedup`: case-insensitive duplicates `APT29` / `apt29`
  collapse cleanly as exact duplicates without inflating conflict pairs.
- `adr0132_non_attack_alias`: `APT29` / `PhantomBear` (not in ATT&CK) stays
  non-exportable under ADR-0132 (`is_exportable_alias_adr0132=False`).

## Baseline Synthetic Results

Output from `python scripts/eval_alias_conflict_guard.py`
(`real_llm_executed=False`, `live_pipeline_modified=False`):

| Metric | Value |
|---|---:|
| Scenarios evaluated | 13 |
| Converging candidate pairs | 13 |
| Baseline improper merges | 8 |
| Avoided improper merges (guard) | 8 |
| Unjustified splits (guard) | 0 |
| Review load count (`flag_split` + `hold_for_review`) | 8 |
| Review load rate | 0.6154 |
| Binary conflict TP / FP / FN / TN | 8 / 0 / 0 / 5 |
| Conflict precision / recall | 1.0000 / 1.0000 |
| Exact 3-class accuracy | 1.0000 (13/13) |
| Exact duplicate merges | 1 |
| Unexpected duplicate STIX IDs (baseline / guard) | 0 / 0 |
| Relation endpoint integrity (baseline / guard) | 0.6667 / 1.0000 |
| Replay decision determinism | 1.0000 |
| Reversed-order decision determinism | 1.0000 |
| STIX ID stability across replay | 1.0000 |
| Shared dictionary mutations | 0 |
| Gold scenario checks passed | 13/13 |

## CLI Usage

```bash
python scripts/eval_alias_conflict_guard.py
python scripts/eval_alias_conflict_guard.py --json
python scripts/eval_alias_conflict_guard.py --json-out /tmp/alias-1384.json --markdown-out /tmp/alias-1384.md
python scripts/eval_alias_conflict_guard.py --input path/to/scenarios.json --json-out /tmp/custom.json
```

Flags:

- `--input <path>`: optional JSON replay file (defaults to built-in synthetic
  scenarios).
- `--json`: emit JSON instead of Markdown on stdout.
- `--json-out <path>`: write the full JSON report to disk.
- `--markdown-out <path>`: write the Markdown summary report to disk.

## Limitations

- Offline synthetic scenarios only; no live LLM calls or archived private
  reports were executed.
- No production Stage 4 code or shared ATT&CK gazetteer entries were modified.
- Rule-based sentence matching does not resolve cross-sentence coreference
  (e.g., pronouns referring back to an entity named in an earlier sentence).
- Shared-dictionary review candidates require explicit maintainer confirmation
  before modifying `pipeline/data/gazetteer.json`.
