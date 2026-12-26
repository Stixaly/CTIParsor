# Campaign F1 Funnel Diagnostics (#1366)

`evaluation/campaign_f1_diag.py` and `scripts/diag_campaign_f1.py` provide a
standalone, pure-stdlib offline harness for diagnosing campaign F1 losses,
unmatched predicted campaigns, STIX actor/activity type drift, and
multi-campaign review/rebuild parity under
[ADR-0060](../adr/0060-evaluation-protocol.md),
[ADR-0092](../adr/0092-one-type-per-name-before-stage-4-by-source-rank.md),
[ADR-0109](../adr/0109-the-funnel-accounts-losses-and-noise-per-stage.md), and
[ADR-0142](../adr/0142-intrusion-set-vs-threat-actor.md). See also
[campaign-fp-936.md](campaign-fp-936.md) and [README.md](README.md).

> **Important:** This harness runs **offline** only. Its default synthetic
> baseline sets `source="synthetic_offline_fixture"` and
> `real_llm_executed=False`. No live LLM calls were executed, no pipeline
> defaults were changed, and no thresholds or prompts were tuned on the
> internal evaluation set (ADR-0060).

## Commands

Run the bundled synthetic offline fixture and print Markdown:

```bash
python scripts/diag_campaign_f1.py
```

Emit JSON and write both artifacts:

```bash
python scripts/diag_campaign_f1.py --json --out-json /tmp/campaign_f1.json --out-md /tmp/campaign_f1.md
```

Run against an archived trace/comparison JSON file (for example, exported
`#1377` outputs):

```bash
python scripts/diag_campaign_f1.py --input path/to/archived_campaign_trace.json --json
```

Invalid or malformed input files print a concise message to `stderr` and exit
with code `1`.

## Funnel stage taxonomy

Each expected campaign occurrence is traced across ten ordered stages. The
harness records the **first divergence stage** in pipeline order:

1. `ingestion`
2. `chunk_selection`
3. `model_proposal`
4. `chunk_vote`
5. `source_rank_elimination`
6. `typing`
7. `merge`
8. `filtering`
9. `stix_build`
10. `matching`

When stage trace data is missing before any recorded failure, or when an
unmatched occurrence reports `pass` on every stage, the occurrence is classified
as `insufficient_trace` rather than guessed.

## Distinct campaign names vs per-document occurrences

Campaign metrics are always reported separately for two units:

- **Per-document occurrences:** every `(doc_id, campaign)` entry counts once.
- **Distinct campaign names:** normalized canonical names are deduplicated
  across documents.

This prevents double-counting or ambiguity when the same campaign names repeat
across document versions. For example, in the bundled synthetic fixture,
**6 distinct expected campaign names repeated across 2 versions of a report
equal 12 expected occurrences**, mirroring the `#1366` audit accounting.

## Unmatched prediction classification

Every unmatched predicted campaign is assigned to exactly one category:

- `alias`
- `wrong_type`
- `annotation_gap_933`
- `no_evidence`
- `publication_title_false_positive`
- `cited_only_952`
- `other`
- `insufficient_trace`

Both explicit categories and deterministic flag-based classification are
supported. Missing upstream evidence/trace signals classify as
`insufficient_trace`.

## STIX actor/activity type separation

Expected and predicted counts explicitly separate:

- `campaign`
- `intrusion-set`
- `threat-actor`

This aligns with the `#977` / `#1372` mapping context and
[ADR-0142](../adr/0142-intrusion-set-vs-threat-actor.md). Whenever an annotated
campaign carries an emitted STIX type other than its expected type (for
example, `malware` or `threat-actor`), the harness records an explicit
`retyping_observations` entry naming the report, campaign, expected type,
emitted type, stage, and reason.

## Multi-campaign review/rebuild parity contract

`compare_campaign_review_rebuild()` verifies pre-review vs post-review/rebuild
state for multi-campaign cases in both modes:

- `same_passage` — two campaigns anchored to the same passage ID.
- `different_passages` — two campaigns anchored to distinct passage IDs.

For each case, the harness checks five invariants:

1. `campaign_names_preserved` (detects dropped secondary campaigns or unexpected additions)
2. `quotes_preserved` (normalized supporting evidence quotes per campaign)
3. `relations_preserved` (normalized `(source, type, target)` triples per campaign)
4. `rejections_preserved` (per-campaign `rejected` flag and state-level rejections)
5. `legacy_campaign_name_preserved` (legacy `campaign_name` field preserved on state/records)

`parity_ok` is `true` only when all five checks pass.

## Synthetic offline baseline summary

The values below come strictly from `synthetic-campaign-diag-v1`
(`evaluator_version="campaign_f1_diag/1.0"`, `real_llm_executed=false`) and
validate the diagnostic harness itself rather than live model accuracy.

| Unit | Expected | Predicted | Matched | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|
| Per-document occurrences | 12 | 11 | 3 | 0.2727 | 0.2500 | 0.2609 |
| Distinct campaign names | 6 | 10 | 2 | 0.2000 | 0.3333 | 0.2500 |

Denominators in the synthetic run:

- Funnel first-divergence denominator: **12 expected campaign occurrences**
  (3 matched, 9 unmatched across `chunk_vote`, `source_rank_elimination`,
  `typing`, `merge`, `filtering`, `stix_build`, and `insufficient_trace`).
- Unmatched prediction denominator: **8 unmatched predicted occurrences** (one
  in each taxonomy category out of 11 total predicted occurrences).
- Review/rebuild parity: **2 synthetic cases** (`same_passage_two_campaigns`
  and `different_passages_two_campaigns`), both reporting `parity_ok=true`.

## Limitations and follow-up scope

- Synthetic offline harness only: `real_llm_executed=false` and no production
  code paths (`pipeline/stage3_llm.py`, `pipeline/orchestrator.py`,
  `api/worker.py`) are modified by this change.
- Real-data replay on archived `#1377` runs, live multi-campaign review/rebuild
  changes in `api/worker.py`, cited-only filtering (`#952`), annotation gaps
  (`#933`), and actor/activity mapping alignment (`#977` / `#1372`) remain
  tracked separately.
- **ADR-0060:** This internal evaluation tooling measures and diagnoses; it
  does not tune thresholds, prompts, or pipeline defaults on the internal set.
