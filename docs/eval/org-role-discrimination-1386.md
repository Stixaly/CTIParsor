# Organization Role Discrimination Evaluation Harness (#1386)

`evaluation/org_role_discrimination_eval.py` and
`scripts/eval_org_role_discrimination.py` provide a standalone, pure-stdlib
offline evaluation harness for distinguishing victim organizations from report
authors, hosting or managed-service vendors, cited references, and anonymous
unnamed targets under [ADR-0060](../adr/0060-evaluation-protocol.md) and
[ADR-0134](../adr/0134-confidence-score-policy.md). See also
[subject-vs-cited-952.md](subject-vs-cited-952.md),
[annotation-guide.md](annotation-guide.md), and the evaluation index in
[README.md](README.md).

> **Important:** No real LLM calls were executed for #1386
> (`real_llm_executed=False`), and **no live changes** were made to
> `pipeline/*`, `api/*`, `frontend/*`, `contract/*`, or production defaults.
> All numbers below come from the bundled deterministic synthetic bilingual
> offline fixture (`source="synthetic_offline_fixture"`, `seed=1386`).

## Problem framing

In CTI prose, multiple organizations frequently share a sentence while holding
different roles:

> *"Le laboratoire Azur rapporte que le groupe Boréal a ciblé la clinique
> Serein, hébergée par Nacre."*

Only `clinique Serein` is an explicit victim target. Neither the report author
(`laboratoire Azur`) nor the hosting provider (`Nacre`) may be promoted to a
victim by co-occurrence. If a subsequent, **separate** passage reports that
`Nacre` itself was compromised, only that separate passage may emit a victim
role and `targets` edge for `Nacre`.

## Seven-role per-passage taxonomy

Every organization mention is classified **per passage** (never collapsed
globally before review) while preserving its exact quote, character span,
source provenance, optional `#952` report-role tag, optional `#965`
section-type tag, and TLP dissemination marking:

| Role | Meaning |
|---|---|
| `explicit_victim` | Named organization explicitly stated as targeted or hit. |
| `targeted_attempt` | Named organization targeted unsuccessfully or by an attempted intrusion. |
| `compromised` | Named organization explicitly breached, infiltrated, or exfiltrated. |
| `report_author` | Organization publishing or reporting the intelligence (must not become a victim by co-occurrence). |
| `hosting_vendor` | Cloud, hosting, or managed-service provider mentioned alongside a victim (must not become a victim in that passage). |
| `cited_reference` | Organization cited for historical/comparison context, negated targeting, bare sector label, or without active victim evidence. |
| `anonymous_unnamed_target` | Unnamed victim designation (for example `"a European hospital"` or `"un hôpital européen"`); never fabricated into a named STIX `identity`. |

## Strict invariants

- **Separated `targets` edge emission:** emitting a candidate `targets` edge
  requires an explicit active actor and an explicit non-anonymous, non-negated
  victim organization inside the **same local clause** with an active targeting
  predicate. Zero Cartesian `actor x org` products are emitted.
- **No anonymous fabrication:** unnamed designations keep `org_id=None` and
  role `anonymous_unnamed_target`; validation rejects fabricated `org_id`
  values.
- **No author/vendor co-occurrence promotion:** reporting and hosting cues are
  clause-scoped and fail closed when no active victim evidence exists.
- **Negation guard:** English and French negation cues (`did not target`,
  `never targeted`, `n'a pas ciblé`, `aucune preuve`) keep mentions in
  `cited_reference` with zero `targets` edges.
- **Sector homonym boundary:** bare sector labels (aligned read-only with
  `pipeline/stage2e_gliner.py`, which maps `"targeted sector"` to
  `EntityType.IDENTITY`) stay distinct from named victim organizations.
- **TLP monotonicity and ceiling:** each victim organization inherits the
  **strictest** TLP marking across all supporting passages, and propagates that
  strictest marking to every candidate `targets` edge referencing it so no
  dangling edge leaks when an organization exceeds `export_max_tlp`.
- **Human review gate & rebuild stability:** newly proposed victim
  `identity(organization)` objects and `targets` edges default to `pending`.
  Pre-review exports emit `0` new victims or edges; after review, only
  `accepted` items (within the TLP ceiling) export, `rejected` and `pending`
  items remain suppressed, and deterministic rebuilds under shuffled scenario
  and passage order yield identical SHA-256 export digests.

## Synthetic bilingual scenarios

`build_synthetic_scenarios()` bundles 10 deterministic EN/FR scenarios
(`19` passages, `32` organization mentions, `seed=1386`):

1. `scen_01_azur_boreal_serein_nacre_fr` — Exact issue #1386 French example.
2. `scen_02_en_author_vendor_victim` — English mirror with compromised victim.
3. `scen_03_multi_actor_selective_targets` — Two actors and two victims in
   separate clauses (no Cartesian cross-edges).
4. `scen_04_anonymous_target_no_fabrication` — EN/FR unnamed hospital targets.
5. `scen_05_vendor_targeted_separate_passage` — `Nacre` is `hosting_vendor` in
   `p_host` and `compromised` in separate passage `p_direct`.
6. `scen_06_negated_targeting_en_fr` — EN/FR negated targeting statements.
7. `scen_07_homonymous_sector_vs_org` — Bare `"healthcare"` sector label vs.
   named `"HealthGrid Corp"`.
8. `scen_08_cited_reference_and_attempt` — EN/FR cited historical banks vs.
   targeted attempts.
9. `scen_09_tlp_dissemination_restriction` — Mixed `TLP:GREEN` and
   `TLP:AMBER+STRICT` evidence under a `TLP:GREEN` export ceiling.
10. `scen_10_review_gate_and_rebuild_stability` — Accepted, rejected, and
    pending items across pre-review, reviewed, and shuffled rebuild states.

## Synthetic baseline results

Output from `scripts/eval_org_role_discrimination.py`
(`real_llm_executed=False`, `seed=1386`, `10` scenarios, `19` passages,
`32` organization mentions):

- **Organization role exact accuracy:** `1.0000`
- **Organization role macro F1:** `1.0000`

| Role | Support | Predicted | TP | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|
| `explicit_victim` | 8 | 8 | 8 | 1.0000 | 1.0000 | 1.0000 |
| `targeted_attempt` | 2 | 2 | 2 | 1.0000 | 1.0000 | 1.0000 |
| `compromised` | 5 | 5 | 5 | 1.0000 | 1.0000 | 1.0000 |
| `report_author` | 6 | 6 | 6 | 1.0000 | 1.0000 | 1.0000 |
| `hosting_vendor` | 4 | 4 | 4 | 1.0000 | 1.0000 | 1.0000 |
| `cited_reference` | 5 | 5 | 5 | 1.0000 | 1.0000 | 1.0000 |
| `anonymous_unnamed_target` | 2 | 2 | 2 | 1.0000 | 1.0000 | 1.0000 |

### `targets` edge emission vs. naive co-occurrence baseline

| System | TP | FP | FN | Precision | Recall | F1 | Author/Vendor as victim | Cartesian `actor x org` | Anonymous fabricated |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `role_aware_harness` | 15 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 | 0 | 0 | 0 |
| `naive_cooccurrence_baseline` | 15 | 17 | 0 | 0.4688 | 1.0000 | 0.6383 | 9 | 17 | 2 |

On the naive baseline, `false_author_as_victim_count=5`,
`false_vendor_as_victim_count=4`, `sector_homonym_as_named_victim_count=1`,
and `unreviewed_exported_count=32`.

### Safety invariants and human review lifecycle

- `false_author_as_victim_count`: `0`
- `false_vendor_as_victim_count`: `0`
- `cartesian_actor_org_count`: `0`
- `anonymous_fabrication_count`: `0`
- `negated_promoted_as_victim_count`: `0`
- `sector_homonym_as_named_victim_count`: `0`
- `tlp_violation_count`: `0`
- `span_quote_mismatch_count`: `0`
- `human_gate_compliant`: `True`
- `rebuild_stable`: `True`
- `order_invariant`: `True`
- Pre-review exported victims / targets: `0` / `0`
- Accepted exported victims / targets: `10` / `10`
- Pending held back victims / targets: `1` / `1`
- Rejected suppressed victims / targets: `1` / `1`
- TLP suppressed victims / targets: `2` / `3`
- Stable export SHA-256 digest (both ordered and shuffled):
  `0930ab72c179596f39ac5fc55032162436996a37c16988858ed07a95a6017397`

## CLI usage

```bash
python scripts/eval_org_role_discrimination.py
python scripts/eval_org_role_discrimination.py --json
python scripts/eval_org_role_discrimination.py --seed 1386 --json-out /tmp/eval_1386.json --markdown-out /tmp/eval_1386.md
python scripts/eval_org_role_discrimination.py --input path/to/scenarios.json --json
```

Flags:

- `--input <path>`: optional JSON replay file (defaults to the 10 synthetic
  bilingual scenarios).
- `--seed <int>`: optional deterministic seed for shuffled rebuild checks
  (default `1386`).
- `--json`: print JSON to stdout instead of Markdown.
- `--json-out <path>`: write JSON report to disk.
- `--markdown-out <path>`: write Markdown report to disk.

Invalid paths, malformed JSON, fabricated anonymous IDs, mismatched spans, or
unknown roles/TLP markings print an error to stderr and exit with code `2`.

## Limitations

- Synthetic offline bilingual EN/FR scenarios only (`real_llm_executed=False`);
  no live LLM was executed.
- Deterministic lexical and clause-scoping rules do not cover every phrasing
  found in real CTI reports; replay on annotated internal corpora remains
  pending.
- Live pipeline code (`pipeline/*`, `api/*`, `frontend/*`, `contract/*`) and
  production defaults are unchanged by #1386.
