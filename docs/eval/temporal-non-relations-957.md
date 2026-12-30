# Non-Relation Temporal Evaluation Harness (#957)

`evaluation/temporal_non_relation_eval.py` and
`scripts/eval_temporal_non_relations.py` provide a standalone, pure-stdlib,
deterministic offline evaluation harness for temporal assertions outside STIX
relationship objects (SROs). Related context:
[ADR-0060](../adr/0060-evaluation-protocol.md),
[ADR-0061](../adr/0061-bundle-view-and-mapping-ledger.md),
[ADR-0063](../adr/0063-relationship-dates-keep-what-the-source-said.md), and
[README.md](README.md).

> **Offline only:** Default runs evaluate bundled synthetic scenarios using
> RFC 5737/2606 identifiers and synthetic CVE IDs with
> `source="synthetic_offline_fixture"` and `real_llm_executed=False`. No
> network requests, live LLM calls, or changes to `pipeline/temporal.py`,
> Stage 3, Stage 4, or API defaults are made.

## Scope beyond ADR-0063 and `annoctr_time.py`

Under ADR-0063, `pipeline/temporal.py` handles relationship dates with strict
EDTF precision preservation and deterministic quote/anchor verification. Three
non-relation categories remain unmapped in the live pipeline:

1. **Object-level bounds** (`first_seen` / `last_seen`) on `malware`,
   `campaign`, `intrusion-set`, `infrastructure`, and `threat-actor`.
2. **Report-stated sightings** (`sighting_observed`), strictly guarded so
   ADR-0061's removed `ObservedData` processing-time anti-pattern is never
   revived.
3. **Vulnerability dates** (`disclosure_date`, `patch_date`,
   `exploited_in_wild_date`) explicitly bound to their CVE or advisory.

`evaluation/annoctr_time.py` scores bare TimeML `TIMEX3` spans (detection,
EDTF normalization, precision, and DCT-anchored relative resolution). It does
not evaluate temporal role attribution, object binding, sighting grounding,
negation suppression, publication-date separation, inverted-bound anomalies,
or faithful export gating.

## Core invariants

- **Never invent precision.** Year-only expressions (`"active since 2019"`) stay
  `"2019"` (`precision="year"`). Month-only expressions (`"first observed in
  March 2023"`, `"observé dès mars 2023"`) stay `"2023-03"`
  (`precision="month"`). Missing month/day components are never padded.
- **Faithful export by default.** Under `faithful` mode, only accepted,
  verified, non-negated, unqualified instants with an explicit timezone offset
  populate native STIX timestamp fields. Under `day` mode, verified unqualified
  days may project to UTC day bounds; months and years are never projected.
- **ADR-0061 sighting guard.** Only explicitly observed, non-negated,
  text-grounded observations become `report_stated` sightings. Processing-time
  timestamps, `ObservedData` wrappers, and implied mentions are rejected.
- **Publication-date separation.** A report header date (`"Published:
  2024-06-15"`) may anchor relative expressions (`"two weeks earlier"`), but
  is rejected if misattributed as an object's `first_seen`.
- **Weak-anchor safety.** Relative expressions under `file_metadata` anchors
  stay `unresolved` / `weak_anchor`.
- **Coarse equality vs inverted bounds.** Equal coarse bounds (`first_seen="2022"`,
  `last_seen="2022"`) are compatible. Strictly inverted bounds (`first_seen="2024-06"`,
  `last_seen="2024-03"`) flag `inverted_first_last` with `status="conflict"`
  and withhold native export.

## Bundled synthetic scenarios

The default suite (`synthetic-temporal-non-relations-v1`) includes 12 offline
scenarios:

1. `sc-01-year-only-first-seen` — year-only `active since 2019` on `malware`.
2. `sc-02-month-only-first-seen` — month-only `first observed in March 2023` on `intrusion-set`.
3. `sc-03-relative-two-weeks-earlier` — `two weeks earlier` anchored to publication date `2024-06-15`.
4. `sc-04-explicit-sighting` — explicitly observed indicator sighting.
5. `sc-05-implied-mention-no-sighting` — implied mention and `ObservedData` wrapper rejected.
6. `sc-06-pubdate-not-first-seen` — report `Published:` date blocked from becoming malware `first_seen`.
7. `sc-07-cve-disclosure-patch-exploited` — CVE disclosure, patch, and in-the-wild dates.
8. `sc-08-negated-temporal-claim` — negated `first_seen` and negated sighting suppressed.
9. `sc-09-inverted-last-before-first` — `last_seen < first_seen` flagged as `conflict`.
10. `sc-10-french-date-phrasing` — French `observé dès mars 2023`, `le 14 avril 2024`, and `il y a deux semaines`.
11. `sc-11-instant-offset-faithful-export` — offset-aware instant exported to UTC under `faithful`.
12. `sc-12-weak-anchor-and-coarse-equality` — `file_metadata` weak anchor withheld; equal year bounds accepted.

## 3-dimension end-to-end scoring

Every expectation is scored across three independent dimensions:

1. `date_value_normalization` — exact EDTF value and exact precision.
2. `role_attribution` — exact temporal role (`first_seen`, `last_seen`,
   `sighting_observed`, `disclosure_date`, `patch_date`,
   `exploited_in_wild_date`, `publication_date`).
3. `assertion_object_binding` — exact `object_id` and `object_type`.

Key tracked invariants on the bundled suite:

- `precision_preservation_rate`: `1.0000`
- `fabricated_padding_count`: `0`
- `ungrounded_sighting_count`: `0`
- `pubdate_confusion_count`: `0`
- `order_invariant`: `True`

## CLI usage

```bash
python scripts/eval_temporal_non_relations.py
python scripts/eval_temporal_non_relations.py --seed 42 --json
python scripts/eval_temporal_non_relations.py --export-mode day --json-out out.json --markdown-out out.md
python scripts/eval_temporal_non_relations.py --input archived_cases.json
```

Exit code is `0` on success and `2` on invalid input.
