# Offline Multi-Report CTI Dossier Evaluation (#1426)

`evaluation/multi_report_dossier_eval.py` and
`scripts/eval_multi_report_dossier.py` provide a standalone, pure-stdlib,
deterministic evaluation harness for read-only grouping of multiple independent,
copied, translated, and contradictory CTI reports inside a dossier without
mutating source reports or any ADR-0090 baseline bundle. See
[ADR-0060](../adr/0060-evaluation-protocol.md),
[ADR-0090](../adr/0090-enriching-an-existing-stix-bundle.md),
[ADR-0111](../adr/0111-reviewed-only-export-and-bundle-verdict.md),
[ADR-0154](../adr/0154-relationship-score-and-review.md),
[ADR-0156](../adr/0156-opposite-assertions-are-not-merged.md),
[related-reports-694.md](related-reports-694.md),
[relation-review-1364.md](relation-review-1364.md), and
[external-evidence-verifier-1425.md](external-evidence-verifier-1425.md).

## Scope and lineage model

The harness preserves two distinct dates on every claim (`event_date` and
`publication_date`), per-source polarity (`affirmed`, `denied`, `hedged`), TLP
marking, and an explicit lineage class:

- `documented_lineage` — explicit citation, verbatim copy, translation, or
  third-party relay referencing an upstream claim.
- `probable_repost` — near-identical claim fingerprint without explicit citation.
- `independent_observation` — distinct direct observation or telemetry.
- `unknown_origin` — provenance cannot be established; never counted as an
  independent confirmation under `claim_origin_grouping`.

It compares three aggregation modes:

1. `naive_count` — treats every report or mention as an independent vote.
2. `documentary_dedup` — deduplicates exact copies and declared translations
   only, leaving relayed claims, probable reposts, and unknown-origin mentions
   counted.
3. `claim_origin_grouping` — counts only distinct `independent_observation`
   claim origins, keeping `unknown_origin` separate from confirmations.

## Synthetic portable suite

The default suite (`issue-1426-synthetic-dossier-v1`, `seed=1426`) contains
6 synthetic reports, 5 object mentions, and 21 claims:

- `rpt-alpha` (`NorthWatch`, `en`, `TLP:AMBER`, baseline-locked) — initial
  report describing `Glass Harbor`, attributing it to `APT-North-7`, reporting
  `CVE-2026-41001` and `dns-tunnel-v2`, plus an unattributed `CobaltMock` tip
  (`unknown_origin`) and a generic `ShadowFox` mention.
- `rpt-beta` (`MeridianCERT`, `en`, `TLP:AMBER`) — describes `HarborSweep`
  (linked by shared strong identifiers), contradicts attribution with
  `APT-East-4`, denies `APT-North-7`, relays `CVE-2026-41001`
  (`documented_lineage`), repeats `dns-tunnel-v2` (`probable_repost`), and
  mentions a distinct `ShadowFox` actor sharing only the common name.
- `rpt-gamma` (`HarborDefense`, `en`, `TLP:RED`, restricted) — describes
  `Blue Quay`, adds a third conflicting attribution (`APT-South-2`),
  independently confirms `CVE-2026-41001`, and relays an `unknown_origin`
  `CobaltMock` mention.
- `rpt-alpha-copy` (`FeedMirror`, `en`, `TLP:AMBER`) — verbatim copy of
  `rpt-alpha`.
- `rpt-beta-fr` (`MeridianCERT-FR`, `fr`, `TLP:AMBER`) — French translation of
  `rpt-beta`.
- `rpt-meridian-followup` (`MeridianCERT`, `en`, `TLP:AMBER`) — same publisher
  relays NorthWatch's `APT-North-7` attribution (`documented_lineage`) **and**
  adds a new independent observation (`198.51.100.209`).

## Hard invariants verified

- Common name alone (`ShadowFox`) never merges objects (`uncertain_match`,
  `common_name_false_merges=0`).
- Verbatim copies and translations never inflate independent confirmation count
  or confidence under `documentary_dedup` or `claim_origin_grouping`.
- `unknown_origin` claims never count as independent confirmations under
  `claim_origin_grouping`.
- Zero relations are created merely by co-presence in the dossier
  (`co_presence_relations_created=0`).
- Conflicting attributions and opposite polarities are preserved with per-source
  rationales.
- Removing `rpt-beta` leaves zero orphaned evidence
  (`orphaned_evidence_after_removal=0`) and flags upstream links from
  `rpt-beta-fr`.
- Unauthorized analysts are denied access to `TLP:RED` report `rpt-gamma`
  (`restricted_source_denied=True`), and `export_dossier_view()` re-checks
  permissions on every call (`export_permission_rechecked=True`,
  `export_denied_for_unauthorized_analyst=True`).
- The ADR-0090 baseline bundle and all source reports remain byte-for-byte
  unchanged (`baseline_mutated=False`, `source_reports_mutated=False`).
- Automated matching cost and analyst review cost proxies are reported
  separately.

## Synthetic baseline results

Output of `python3 scripts/eval_multi_report_dossier.py` (`seed=1426`):

| Mode | Grouped pairs | Abusive / Declared | Abusive rate | Contradictions | Novel info | Provenance retained | Orphans | Co-presence rels | Copy inflates conf. | Unknown as conf. | Match cost | Review cost | Order inv. |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---|---|---:|---:|---|
| `naive_count` | 10/10 (1.0000) | 13/21 | 0.6190 | 2/2 | 6/6 | 17/17 | 0 | 0 | True | True | 31 | 24 | True |
| `documentary_dedup` | 10/10 (1.0000) | 5/13 | 0.3846 | 2/2 | 6/6 | 17/17 | 0 | 0 | False | True | 52 | 16 | True |
| `claim_origin_grouping` | 10/10 (1.0000) | 0/8 | 0.0000 | 2/2 | 6/6 | 17/17 | 0 | 0 | False | False | 52 | 4 | True |

## CLI usage

```bash
python3 scripts/eval_multi_report_dossier.py
python3 scripts/eval_multi_report_dossier.py --json --seed 1426
python3 scripts/eval_multi_report_dossier.py --input suite.json --json-out out.json --markdown-out out.md
```

The CLI exits `0` on success and `2` on invalid JSON or schema input.

## Limits

- This harness evaluates deterministic dossier semantics on synthetic offline
  fixtures; it does not modify live API routes, database schemas, or pipeline
  extraction stages.
- Cross-lingual semantic paraphrase detection beyond declared translations and
  exact fingerprints is out of scope for the pure-stdlib baseline.
- Analyst review cost is a structural item-count proxy rather than measured
  wall-clock human review time.
