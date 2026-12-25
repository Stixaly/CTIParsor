# Manual vs Assisted STIX Production Pilot (#1423)

> **Caveat:** `source=synthetic_pilot_fixture`, `human_pilot_executed=False`.
> **No real human pilot has been executed.** Every numeric table below comes
> from the bundled synthetic pilot fixture
> (`evaluation.assisted_vs_manual.default_synthetic_pilot_fixture()`), which
> exists solely to validate the protocol checker, telemetry schema, bootstrap
> confidence intervals, and CLI output.

This document specifies the pre-registered study protocol and evaluation
harness for comparing manual STIX 2.1 bundle authoring against
CTIParsor-assisted production. It complements the evaluation overview in
[README.md](README.md), the decision-journal effort measurement in
[review-effort.md](review-effort.md), and the product promises in
[../support-policy.md](../support-policy.md).

## Pre-registered pilot protocol

The validator (`validate_pilot_protocol` in `evaluation/assisted_vs_manual.py`)
checks comparability and hygiene constraints before interpreting any delta:

1. **Identical deliverables.** Both `manual` and `assisted` sessions must
   target the same `deliverables_spec` (non-empty). In the fixture protocol:
   validated STIX 2.1 bundle covering entities, IoCs, TTPs, and relationships
   with supporting report citations.
2. **Identical annotation rules.** Both modes share the same
   `annotation_rules_version` (non-empty; `inhouse-guide-v1` in the fixture).
3. **Explicit stop conditions.** Both modes share the same `stop_conditions`
   (non-empty): maximum 60 minutes active review per report, stop once all
   extracted objects are decided and one verification pass finds no remaining
   omission.
4. **Unseen reports only (no contamination).** `allowed_report_ids` must be
   non-empty and disjoint from `prior_annotated_report_ids`. Any session whose
   `report_id` is blank, outside `allowed_report_ids`, or present in
   `prior_annotated_report_ids` is rejected (`valid=False`).
5. **No duplicate sessions.** Duplicate `session_id` values and duplicate
   `(report_id, mode)` pairs are rejected.
6. **AB/BA crossover counterbalancing.** Each batch is expected to follow a
   consistent order across its reports (`AB` = manual first, assisted second;
   `BA` = assisted first, manual second). The validator marks
   `counterbalanced=True` only when both `AB` and `BA` batches appear in equal
   numbers and match `crossover_batches` declarations; otherwise it emits a
   warning.
7. **Single-analyst limitation.** When the count of unique `analyst_id` values
   is strictly below `required_min_analysts` (default `2`), the validator sets
   `single_analyst_bias_risk=True` and emits a warning. Single-analyst runs
   cannot separate tooling effects from individual speed or familiarity.

Unpaired reports (a `report_id` missing either `manual` or `assisted`, or
carrying duplicates) are excluded from paired deltas and recorded in
`excluded_unpaired_reports`.

## Time and action telemetry taxonomy

Each `PilotSessionRecord` records one `SessionTelemetry` object with strict
non-negative validation (and finite floating-point checks for durations):

| Field | Unit | Meaning |
| --- | --- | --- |
| `active_human_seconds` | seconds | Time the analyst actively reads, extracts, edits, or decides objects. |
| `machine_wait_seconds` | seconds | Wall-clock time waiting for CTIParsor extraction/finalization (`0.0` in manual mode). |
| `pause_seconds` | seconds | Idle gaps/breaks separated from active work (cf. pause threshold in [review-effort.md](review-effort.md)). |
| `total_elapsed_seconds` | seconds | Derived sum: `active_human_seconds + machine_wait_seconds + pause_seconds`. |
| `accepted_count` | count | Suggested items accepted as-is. |
| `corrected_count` | count | Suggested items modified before acceptance. |
| `rejected_count` | count | Suggested items rejected as false positives. |
| `manual_added_count` | count | Objects added manually from scratch (all objects in manual mode, missed objects in assisted mode). |
| `bulk_decided_count` | count | Suggested items decided via bulk actions (`0` in manual mode). |

Per-layer quality counts (`LayerCounts`) store `tp`, `fp`, and `fn` per STIX
layer (`entities`, `iocs`, `ttps`, `relationships`). `compute_layer_scores`
computes precision, recall, and F1, returning `0.0` when a denominator is zero.

## Bootstrap confidence interval parameters

Paired deltas are defined as `assisted - manual` per paired `report_id` for
both `active_human_seconds` and `total_elapsed_seconds` (negative values mean
assisted mode took less time). `bootstrap_confidence_interval` uses pure
stdlib `random.Random(seed)` percentile resampling:

- Default `seed`: `1423`
- Default `iterations`: `2000`
- Default `alpha`: `0.05` (two-sided 95% percentile CI, linear interpolation)
- Schema version: `ctiparsor-assisted-vs-manual/1`

## Running the harness

```bash
python scripts/eval_assisted_vs_manual.py
python scripts/eval_assisted_vs_manual.py --json --out-json /tmp/pilot-1423.json --out-md /tmp/pilot-1423.md
python scripts/eval_assisted_vs_manual.py --seed 1423 --iterations 2000
```

## Observed synthetic pilot CLI output

The tables below were produced directly by
`scripts/eval_assisted_vs_manual.py` with default arguments
(`--seed 1423 --iterations 2000`). **They reflect synthetic fixture data only
(`human_pilot_executed=False`).**

### Protocol validation

- Protocol ID: `pilot-1423-synthetic-v1`
- Schema version: `ctiparsor-assisted-vs-manual/1`
- Valid: `True`
- Unique analysts: `2` (required min: `2`)
- Single-analyst bias risk: `False`
- Counterbalanced (AB/BA): `True`
- Paired reports: `4`
- Excluded unpaired reports: `[]`

### Time separation (total seconds across sessions)

| Mode | Active human (s) | Machine wait (s) | Pause (s) | Total elapsed (s) |
| --- | ---: | ---: | ---: | ---: |
| manual | 9240.0 | 0.0 | 690.0 | 9930.0 |
| assisted | 4980.0 | 560.0 | 420.0 | 5960.0 |

### Paired time deltas (assisted - manual, 95% bootstrap CI)

| Metric | Mean delta (s) | CI low (s) | CI high (s) | Iterations | Seed |
| --- | ---: | ---: | ---: | ---: | ---: |
| active_human_seconds | -1065.0 | -1200.0 | -930.0 | 2000 | 1423 |
| total_elapsed_seconds | -992.5 | -1120.0 | -865.0 | 2000 | 1423 |

### Analyst action totals

| Mode | Accepted | Corrected | Rejected | Manual added | Bulk decided |
| --- | ---: | ---: | ---: | ---: | ---: |
| manual | 0 | 0 | 0 | 163 | 0 |
| assisted | 128 | 23 | 20 | 27 | 51 |

### Per-layer quality comparison

| Layer | Manual P | Manual R | Manual F1 | Assisted P | Assisted R | Assisted F1 | Delta F1 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| entities | 0.8525 | 0.8125 | 0.8320 | 0.8923 | 0.9062 | 0.8992 | +0.0672 |
| iocs | 0.9167 | 0.8571 | 0.8859 | 0.9351 | 0.9351 | 0.9351 | +0.0492 |
| relationships | 0.7674 | 0.6875 | 0.7253 | 0.8333 | 0.8333 | 0.8333 | +0.1081 |
| ttps | 0.7000 | 0.6562 | 0.6774 | 0.8125 | 0.8125 | 0.8125 | +0.1351 |

## Limitations

- **No real human pilot was executed (`human_pilot_executed=False`).** Do not
  cite the synthetic fixture tables as empirical productivity or accuracy
  claims about CTIParsor.
- **Small sample size (`n=4` paired reports).** Even on a real pilot of four
  reports, percentile bootstrap intervals are illustrative and wide.
- **Order and analyst effects.** A real execution requires at least two
  analysts and counterbalanced `AB`/`BA` batches on previously unseen reports.
