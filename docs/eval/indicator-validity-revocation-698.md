# Indicator Validity vs. Revocation Offline Evaluation Harness (#698)

`evaluation/indicator_validity_revocation_eval.py` and
`scripts/eval_indicator_validity_revocation.py` provide a standalone,
pure-stdlib, deterministic offline evaluation harness for optional STIX
`Indicator` validity policies under issue #698. Related repository context:
[ADR-0060](../adr/0060-evaluation-protocol.md),
[ADR-0063](../adr/0063-relationship-dates-keep-what-the-source-said.md),
[ADR-0067](../adr/0067-quoted-yara-rules-ship-only-if-they-compile.md),
[ADR-0090](../adr/0090-enriching-an-existing-stix-bundle.md),
[ADR-0120](../adr/0120-report-published-is-the-source-date.md), and
[README.md](README.md).

> **Offline only:** Default runs evaluate the bundled synthetic fixture suite
> (`synthetic-indicator-validity-revocation-v1`) with
> `opencti_behavior_verified=False`, `live_env_executed=False`,
> `real_llm_executed=False`, and `default_duration_recommended=False`. No
> live `pipeline/`, `api/`, `frontend/`, or `contract/` behavior is changed,
> and no OpenCTI consumer behavior is claimed as verified.

## Repository grounding

In the current codebase:

- `pipeline/stage4_stix_mapping.py` emits IoC Indicators
  (`pattern_type="stix"`, ledger origin `ioc_indicator`) and embedded
  detection-rule Indicators (`yara`, `suricata`, `snort`, `sigma`, ledger
  origin `embedded_rule`) with `valid_from` set to the report publication time
  (or build time fallback), and without setting `valid_until` or `revoked`.
- `pipeline/bundle_lint.py` rule `L07` requires `valid_until` to be strictly
  after `valid_from` on every `indicator` object.
- [ADR-0090](../adr/0090-enriching-an-existing-stix-bundle.md) preserves
  baseline-received objects verbatim; enriching a bundle must never overwrite
  or re-anchor their temporality.

## Policies evaluated

No arbitrary default duration is imposed by this harness. The
`30`-day IoC and `365`-day rule figures used in
`explicit_fixed_duration_by_kind` are **purely illustrative fixture
parameters** (`parameters_are_illustrative=True`) chosen to exercise
kind-differentiated behavior and anchor edge cases, not recommended defaults.

| Policy | Semantics |
| --- | --- |
| `off` | Default semantics preserved: no synthetic `valid_until`, existing timestamps and `revoked` preserved verbatim, baseline indicators preserved verbatim. |
| `baseline_preserve` | Explicitly enforces ADR-0090 verbatim preservation on baseline-received indicators while preserving non-baseline input semantics without synthesizing `valid_until`. |
| `explicit_fixed_duration_by_kind` | Differentiates IoC (`ioc`) vs. behavioral/detection-rule (`rule`) indicators using an explicit caller-supplied anchor (`event_date`, `publication_date`, or `valid_from`). Never overwrites an existing `valid_until`, never mutates baseline indicators, never fabricates a date when the chosen anchor is missing, and fails closed if computed `valid_until <= valid_from`. |

## Hard invariants verified

1. **Expiration never implies revocation:** `valid_until <= as_of` never sets
   `revoked=True`.
2. **Revocation remains distinct and preserved:** `revoked=True` stays revoked
   whether unexpired (`revoked`) or also past `valid_until`
   (`expired_and_revoked`).
3. **TLP independence:** Changing only `tlp_marking` across `None`,
   `TLP:CLEAR`, `TLP:GREEN`, `TLP:AMBER`, `TLP:AMBER+STRICT`, and `TLP:RED`
   never changes `valid_from`, `valid_until`, `revoked`, or status.
4. **Strict timezone and interval validation:** Accepts UTC `Z`/`z`, positive
   and negative offsets (`+02:00`, `-05:00`), DST transitions (`-05:00` to
   `-04:00`), and millisecond precision. Rejects naive timestamps and
   `valid_until <= valid_from` (including cross-offset equal UTC instants)
   fail-closed.
5. **No date fabrication:** Missing anchors leave `valid_until` unset;
   future-dated indicators (`valid_from > as_of`) classify as `not_yet_valid`.
6. **Baseline temporality preserved verbatim:** Baseline indicators are never
   re-anchored or given synthetic `valid_until` values under any policy.
7. **IoC vs. rule separation and honest scope:** Metrics are split by
   `indicator_kind` (`ioc` vs. `rule`), with explicit
   `opencti_behavior_verified=False` and `live_env_executed=False` flags.
8. **Separation from #702:** Reputation/feedback signals
   (`reputation_signal="disputed"`) never alter `revoked` or `valid_until`
   (`distinct_from_issue_702=True`).

## Bundled synthetic suite (`synthetic-indicator-validity-revocation-v1`)

The default suite contains 20 deterministic cases (`ioc=15`, `rule=5`,
`baseline=3`, `expected_rejections=4`) covering active UTC IoCs, historical
expired non-revoked indicators, revoked unexpired indicators, expired and
revoked indicators, future-dated `valid_from`, `+02:00` exact-boundary expiry,
`-05:00` millisecond precision, US spring-forward DST duration (`01:30-05:00`
to `03:30-04:00` = 1 hour), missing anchors, ADR-0090 baseline indicators (with
and without `valid_until`, active and revoked), #702 reputation signal
separation, `sigma`/`yara`/`suricata`/`snort` rules, anchor inversion guard
(`event_date + 365d <= valid_from`), naive timestamps, cross-timezone equal
instants, and a 1 ms reversed rule interval.

## Measured offline results (seed `698`)

Run command:

```bash
python scripts/eval_indicator_validity_revocation.py
```

- Hard invariants passed: `True`
- TLP independence passed: `True` (`150` comparisons)
- Order invariance passed: `True` (`5` policies)
- Honesty flags: `opencti_behavior_verified=False`, `live_env_executed=False`,
  `real_llm_executed=False`, `default_duration_recommended=False`,
  `distinct_from_issue_702=True`

| Policy | Accepted | Rejected | Valid | Expired | Not Yet Valid | Revoked | Exp+Rev | Synthetic `valid_until` | Missing Anchor | Baseline Preserved | Violations |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `off` | 16 | 4 | 8 | 5 | 1 | 3 | 1 | 0 | 0 | 3/3 | 0 |
| `baseline_preserve` | 16 | 4 | 8 | 5 | 1 | 3 | 1 | 0 | 0 | 3/3 | 0 |
| `explicit_fixed_duration_by_kind:valid_from(ioc=30d,rule=365d)` | 16 | 4 | 8 | 5 | 1 | 3 | 1 | 6 | 0 | 3/3 | 0 |
| `explicit_fixed_duration_by_kind:publication_date(ioc=30d,rule=365d)` | 16 | 4 | 8 | 5 | 1 | 3 | 1 | 5 | 1 | 3/3 | 0 |
| `explicit_fixed_duration_by_kind:event_date(ioc=30d,rule=365d)` | 15 | 5 | 7 | 5 | 1 | 3 | 1 | 4 | 1 | 3/3 | 0 |

### Breakdown by indicator kind (`ioc` vs. `rule`)

| Policy | Kind | Total | Accepted | Rejected | Expired | Revoked | Synthetic `valid_until` | Missing Anchor | Baseline Preserved |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `off` | `ioc` | 15 | 12 | 3 | 4 | 2 | 0 | 0 | 2/2 |
| `off` | `rule` | 5 | 4 | 1 | 1 | 1 | 0 | 0 | 1/1 |
| `baseline_preserve` | `ioc` | 15 | 12 | 3 | 4 | 2 | 0 | 0 | 2/2 |
| `baseline_preserve` | `rule` | 5 | 4 | 1 | 1 | 1 | 0 | 0 | 1/1 |
| `explicit_fixed_duration_by_kind:valid_from(ioc=30d,rule=365d)` | `ioc` | 15 | 12 | 3 | 4 | 2 | 4 | 0 | 2/2 |
| `explicit_fixed_duration_by_kind:valid_from(ioc=30d,rule=365d)` | `rule` | 5 | 4 | 1 | 1 | 1 | 2 | 0 | 1/1 |
| `explicit_fixed_duration_by_kind:publication_date(ioc=30d,rule=365d)` | `ioc` | 15 | 12 | 3 | 4 | 2 | 3 | 1 | 2/2 |
| `explicit_fixed_duration_by_kind:publication_date(ioc=30d,rule=365d)` | `rule` | 5 | 4 | 1 | 1 | 1 | 2 | 0 | 1/1 |
| `explicit_fixed_duration_by_kind:event_date(ioc=30d,rule=365d)` | `ioc` | 15 | 12 | 3 | 4 | 2 | 3 | 1 | 2/2 |
| `explicit_fixed_duration_by_kind:event_date(ioc=30d,rule=365d)` | `rule` | 5 | 3 | 2 | 1 | 1 | 1 | 0 | 1/1 |

## Key observation

Choosing `event_date` as the anchor causes one additional fail-closed
rejection (`sc-16-rule-snort-old-event-anchor`): a historical Snort rule
republished later produces a computed `valid_until` earlier than `valid_from`,
which would violate `bundle_lint` rule `L07` if emitted blindly. Meanwhile,
`publication_date` and `event_date` both leave `sc-09-ioc-missing-anchors`
without a fabricated `valid_until`.

## CLI usage

```bash
python scripts/eval_indicator_validity_revocation.py
python scripts/eval_indicator_validity_revocation.py --seed 42 --json
python scripts/eval_indicator_validity_revocation.py --json-out out.json --markdown-out out.md
python scripts/eval_indicator_validity_revocation.py --input custom_cases.json
```

Exit code is `0` on success and `2` on invalid input (missing file, malformed
JSON, invalid schema, unknown policy/anchor/TLP value, or invalid `as_of`).
