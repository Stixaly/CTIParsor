# Indicator Suppression Reason Evaluation Harness (#673)

`evaluation/indicator_suppression_reason_eval.py` and
`scripts/eval_indicator_suppression_reason.py` provide a standalone,
pure-stdlib, deterministic offline evaluation harness for exposing structured
Indicator suppression reasons without declaring non-benign or non-representable
observables universally benign. Related context:
[ADR-0061](../adr/0061-bundle-view-and-mapping-ledger.md),
[ADR-0090](../adr/0090-enriching-an-existing-stix-bundle.md),
[ADR-0111](../adr/0111-reviewed-only-export-and-bundle-verdict.md),
[ADR-0119](../adr/0119-the-assertion-status-of-a-relationship.md),
[ADR-0139](../adr/0139-stix-object-properties-with-citations.md),
[ioc-role-transitions-1400.md](ioc-role-transitions-1400.md), and
[README.md](README.md).

> **Offline only:** Default runs evaluate 14 bundled RFC 5737/2606 synthetic
> scenarios with `source="synthetic_offline_fixture"`,
> `live_opencti_executed=False`, and `real_llm_executed=False`. No network
> requests, live OpenCTI imports, LLM calls, or changes to `pipeline/`, `api/`,
> `frontend/`, or `contract/` are made.

## Problem modeled

In the existing pipeline, `pipeline/benign.py` returns `no_ioc_type:guid`,
`no_ioc_type:device`, and `no_ioc_type:messenger_handle` alongside true
allowlist matches (`non_routable`, `public_dns`, `legitimate_file:*`,
`legitimate_registry_key`), and `pipeline/stage4_stix_mapping.py` records all
of them under `no_indicator="benign"`. Absence of a STIX detection pattern,
technical filtering, contextual non-malicious roles, uncertain roles, human
refusals, and missing legacy provenance are distinct from a global benignity
judgment.

## Structured suppression reason and scope schema

| Reason code | Scope | `implies_global_benignity` | Typical legacy Stage 4 mapping |
| --- | --- | --- | --- |
| `benign_allowlisted` | `global_allowlist` | `True` (only with allowlist rule) | `benign` with `non_routable`, `public_dns`, `reference_site:*`, `popular_domain:*`, `legitimate_file:*`, `legitimate_registry_key` |
| `non_representable_pattern` | `technical_pipeline` | `False` | `no_pattern`, and `benign` with `no_ioc_type:*` (flagged as legacy conflation) |
| `non_benign_suppressed` | `report_local` | `False` | `role:victim`, `role:neutralized`, `role:reference`, `role:legitimate_abused` |
| `uncertain_role` | `report_local` | `False` | `role:undetermined` (`held_for_review`) |
| `technical_filter` | `technical_pipeline` | `False` | `out_of_scope` |
| `human_refusal` | `human_review` | `False` | `rejected_by_analyst` (mandatory non-empty rationale) |
| `missing_historical_provenance` | `historical_unknown` | `False` | `None` (explicitly flagged, never fabricated) |

## Separate checks and cross-issue boundaries

- **Diverging roles (#1400 cross-reference):** Scenarios `sc-06-diverging-roles-emitted`
  and `sc-07-diverging-roles-neutralized-suppressed` keep the emit-or-suppress
  decision, applied rule, and supporting assertions separate without leaking
  `#1400` chronology inference or `#698` validity-duration/expiry fields into
  suppression metadata.
- **Uncertain role (a):** `sc-08-uncertain-role-undetermined` stays
  `held_for_review` with `implies_global_benignity=False`.
- **Technical filter (b):** `sc-09-technical-filter-out-of-scope` and
  `sc-10-technical-filter-rule-compile` are scoped to `technical_pipeline`.
- **Human refusal (c):** `sc-11-human-refusal-with-rationale` requires
  `actor="analyst"` and a non-empty `rationale`.
- **Missing historical provenance (d):**
  `sc-12-missing-historical-provenance-legacy` preserves
  `historical_provenance_missing=True` and `provenance_fabricated=False`.
- **Ledger reconstruction preservation (e):**
  `sc-13-ledger-reconstruction-and-timestamps` verifies decision metadata
  survives reconstruction unchanged.
- **Baseline immutability (f, ADR-0090 I2):**
  `sc-14-baseline-received-immutability` ensures objects with
  `origin="baseline_received"` never mutate status or custom `x_*` properties.
- **Volatile timestamp invariance (g):**
  `semantic_equal_ignoring_timestamps()` strips volatile timestamp fields
  (`created`, `modified`, `decided_at`, `build_timestamp`, `generated_at`,
  `timestamp`, `volatile_timestamp`).
- **OpenCTI `x_*` property-loss audit (h):**
  `build_opencti_property_audit_table()` separates 5 core STIX 2.1 fields from
  12 custom `x_*` fields (including the proposed
  `x_ctiparsor_suppression_reason`), marking all 12 custom `x_*` fields as
  `guaranteed_in_opencti=False`.

## Measured offline metrics (synthetic suite)

Measured with `python scripts/eval_indicator_suppression_reason.py --seed 673`:

| Metric | Value |
| --- | --- |
| Compliant scenarios | `14/14` (`1.0000`) |
| Reason classification accuracy | `14/14` (`1.0000`) |
| Non-benign scoped `implies_global_benignity=False` | `11/11` |
| Benignity overclaims | `0` |
| Legacy benign/non-representable conflations detected | `2` |
| Diverging role scenarios verified | `2/2` |
| Uncertain role checks | `1/1` |
| Technical filter checks | `2/2` |
| Human refusal checks | `1/1` |
| Missing historical provenance checks | `1/1` |
| Fabricated provenance count | `0` |
| Ledger reconstruction preserved | `1/1` |
| Baseline immutability preserved (ADR-0090) | `1/1` |
| Baseline mutation violations | `0` |
| Semantic timestamp invariance | `1/1` |
| Cross-issue leaks (#1400/#698) | `0` |
| Order invariance (`seed=673`) | `True` |
| OpenCTI audit fields (core / custom `x_*` / non-guaranteed `x_*`) | `5 / 12 / 12` |

## CLI usage

```bash
python scripts/eval_indicator_suppression_reason.py
python scripts/eval_indicator_suppression_reason.py --seed 42 --json
python scripts/eval_indicator_suppression_reason.py --json-out /tmp/eval_673.json --markdown-out /tmp/eval_673.md
python scripts/eval_indicator_suppression_reason.py --input custom_scenarios.json
```

Exit code is `0` on success and `2` on invalid input.
