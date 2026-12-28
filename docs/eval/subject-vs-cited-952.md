# Subject vs. Cited Mention Evaluation Harness (#952)

`evaluation/subject_vs_cited_eval.py` and `scripts/eval_subject_vs_cited.py`
provide a standalone, pure-stdlib offline evaluation harness for distinguishing
the subject of a CTI report from entities that are only cited for comparison,
reference, or historical context under
[ADR-0060](../adr/0060-evaluation-protocol.md) and
[ADR-0134](../adr/0134-confidence-score-policy.md). See also
[annotation-guide.md](annotation-guide.md),
[chunk-signal-filter-971.md](chunk-signal-filter-971.md), and the evaluation
overview in [README.md](README.md).

> **Important:** No real LLM calls were executed for #952
> (`real_llm_executed=False`), and **no live changes** were made to
> `pipeline/*`, `api/*`, `frontend/*`, or production defaults. All numbers
> below come from the bundled deterministic synthetic offline fixture
> (`source="synthetic_offline_fixture"`, `seed=952`).

## Role taxonomy and gold-field alignment

The harness classifies every extracted entity into a 3-way role aligned with
`evaluation/gold_fields.py` (`ENTITY_ROLES`):

| Harness role | `gold_fields.ENTITY_ROLES` | Meaning |
|---|---|---|
| `report_subject` | `subject` | Primary actor, malware, campaign, or tool the report investigates. |
| `secondary_actor` | `secondary` | Distinct entity actively participating in the reported incident alongside the subject. |
| `cited_mention` | `mention` | Real, correctly typed entity named only for `comparison`, `reference`, or `historical` context. |

## Non-LLM rule-based signals

`classify_entity_role()` evaluates each entity deterministically using:

- **Mention frequency and share:** raw count and fraction of total entity
  mentions in the report.
- **Section dispersion:** distinct section count divided by total report
  sections.
- **Title / summary presence:** explicit `in_title_or_summary` flag or
  optional `title` / `summary` section type.
- **Asserted relation participation:** count of active `asserted` edges
  touching the entity (excluding `comention` and `graph_completion` edges).
- **Bilingual local-clause cue patterns (English and French):**
  - Comparison: `unlike`, `similar to`, `comparable to`, `in contrast to`,
    `resembles`, `as opposed to`, `differs from`, `distinct from`,
    `modeled after`, `contrairement à`, `similaire à`, `comparable à`,
    `à la différence de`, `à l'instar de`, `ressemble à`, `se distingue de`.
  - Reference: `referenced in`, `cited in`, `see also`, `according to`,
    `reported by`, `documented by`, `published by`, `described in`,
    `analysis tool`, `security vendor`, `telemetry provided by`,
    `reverse-engineered using`, `référencé dans`, `cité dans`, `voir aussi`,
    `selon`, `rapporté par`, `publié par`, `décrit dans`, `outil d'analyse`,
    `éditeur de sécurité`.
  - Historical: `previously observed`, `historically`, `past campaign`,
    `formerly attributed`, `first seen in`, `legacy campaign`,
    `prior incident`, `earlier wave`, `years ago`, `précédemment observé`,
    `historiquement`, `campagne passée`, `par le passé`,
    `anciennement attribué`, `incident antérieur`, `vague précédente`.
- **Directional cue scoping:** cues are checked inside the local clause
  around the entity name; target-oriented cues (for example `similar to`,
  `reverse-engineered using`, `contrairement à`, `similaire à`) apply only when
  they precede the entity name, preventing cues from bleeding onto the clause
  subject.
- **Optional `#965` section-type tags:** `EntityMention.section_type` is
  optional (`None` or `"unknown"` when absent). The harness reports a
  with-vs-without ablation alongside every run.

## Explicit boundaries

- **`#965` (section classification):** section-type tags are optional metadata;
  the harness remains runnable without them and quantifies the delta when
  supplied.
- **`#971` (chunk signal filtering):** chunk filtering
  (`evaluation/chunk_signal_filter.py`) decides whether a chunk enters Stage 3
  extraction. Issue #952 operates strictly downstream on already-extracted
  entity mentions and never imports or modifies chunk filtering logic.
- **`pipeline/stage4_stix_mapping.py` multi-actor guard:** the harness mirrors
  `_single_actor` / `AMBIGUOUS_ACTOR` read-only to measure how many
  single-subject reports falsely trigger the multi-actor guard when cited
  comparison or reference groups are exported at the same rank as active
  actors.

## Synthetic scenarios

`build_synthetic_scenarios()` covers eight deterministic offline scenarios
(`27` entities total, `seed=952`):

1. `scen_01_single_subject_comparison` — single active actor and malware plus
   one comparison intrusion set (`"Unlike APT-Compare, APT-Prime..."`).
2. `scen_02_multi_actor_campaign` — joint active campaign with primary actor,
   secondary affiliate, shared malware, and comparison malware.
3. `scen_03_vendor_tool_mention` — active intrusion plus cited security vendor
   and legitimate analysis tool.
4. `scen_04_historical_reference` — active intrusion plus a past campaign in a
   `history` section (with an intentional annotator disagreement to exercise
   inter-annotator kappa).
5. `scen_05_section_scoped_references` — reference-list entities carrying no
   lexical cue phrases, isolated via optional `#965` section tags.
6. `scen_06_french_comparison_phrase` — French narrative using
   `"Contrairement à ..."` and `"similaire à ..."`.
7. `scen_07_isolated_cue_false_positive` — active subject actor and malware
   that each carry one isolated historical sentence alongside active mentions
   and asserted relations.
8. `scen_08_history_and_active_incident` — actor and tool appearing in both a
   `history` section and the active incident, alongside a history-only malware.

## Synthetic baseline results

Output from `python scripts/eval_subject_vs_cited.py`
(`real_llm_executed=False`, `seed=952`, `8` scenarios, `27` entities):

- **Rule-based agreement vs. gold:** exact accuracy `0.9630` (`26/27`),
  Cohen's kappa `0.9346`, macro F1 `0.9218`, cited subtype accuracy `1.0000`.
- **Inter-annotator agreement (synthetic pair):** exact accuracy `0.9630`,
  Cohen's kappa `0.9338` (`n=27`).

| Role | Support | Predicted | TP | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|
| `report_subject` | 15 | 14 | 14 | 1.0000 | 0.9333 | 0.9655 |
| `secondary_actor` | 2 | 3 | 2 | 0.6667 | 1.0000 | 0.8000 |
| `cited_mention` | 10 | 10 | 10 | 1.0000 | 1.0000 | 1.0000 |

### Annotation & export convention comparison

| Convention | Exported | Role-tagged cited | Omitted cited | Bundle P | Bundle R | Bundle F1 | All-entity coverage | Co-mention elim. | Graph-comp. elim. | Multi-actor false triggers |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `baseline_flat_rank` | 27 | 0 | 0 | 0.6296 | 1.0000 | 0.7727 | 1.0000 | 0/5 | 0/5 | 3 |
| `keep_with_role_metadata` | 27 | 10 | 0 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 5/5 | 5/5 | 0 |
| `omit_cited_from_bundle` | 17 | 0 | 10 | 1.0000 | 1.0000 | 1.0000 | 0.6296 | 5/5 | 5/5 | 0 |

Both role-aware conventions lift subject-focused bundle F1 from `0.7727` to
`1.0000`, eliminate `5/5` spurious co-mention and `5/5` graph-completion edges,
and reduce false multi-actor guard triggers from `3` to `0`.
`keep_with_role_metadata` preserves `1.0000` coverage of all real-world
entities mentioned in the report, whereas `omit_cited_from_bundle` drops
coverage to `0.6296`.

### Optional `#965` section-tag ablation

- **With section tags:** accuracy `0.9630`, kappa `0.9346`.
- **Without section tags:** accuracy `0.9259`, kappa `0.8717`.
- **Changed entity (`1`):** `scen_05_section_scoped_references:e_bib_group`
  (`APT-Archive` appears twice in bibliography entries with no lexical cue
  phrase, so it falls into `secondary_actor` without section tags).

## CLI usage

```bash
python scripts/eval_subject_vs_cited.py
python scripts/eval_subject_vs_cited.py --json
python scripts/eval_subject_vs_cited.py --seed 952 --json-out /tmp/eval_952.json --markdown-out /tmp/eval_952.md
python scripts/eval_subject_vs_cited.py --input path/to/scenarios.json --json
```

Flags:

- `--input <path>`: optional JSON replay file (defaults to the 8 synthetic
  offline scenarios).
- `--seed <int>`: optional deterministic seed (default `952`).
- `--json`: write JSON instead of Markdown to stdout.
- `--json-out <path>`: write JSON report to disk.
- `--markdown-out <path>`: write Markdown report to disk.

Invalid input files, malformed JSON, unknown roles/types, or non-integer seeds
print an error to stderr and exit with code `2`.

## Limitations

- Synthetic offline scenarios only (`real_llm_executed=False`); no live LLM was
  called.
- Curated English and French cue patterns do not cover every phrasing found in
  real CTI reports; replay on annotated internal and AnnoCTR reports remains
  pending.
- On `scen_07_isolated_cue_false_positive`, `VaultLock` is conservatively
  downgraded from `report_subject` to `secondary_actor` (not `cited_mention`)
  because it lacks title/summary presence and carries one isolated historical
  cue sentence.
- Live pipeline code (`pipeline/*`, `api/*`, `frontend/*`) and production
  defaults are unchanged by #952.
