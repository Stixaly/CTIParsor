# Offline External STIX Relation Evidence Verifier (#1425)

`evaluation/external_evidence_verifier.py` and
`scripts/verify_stix_relation_evidence.py` provide a standalone, pure-stdlib,
deterministic verifier and evaluation harness for auditing STIX 2.1 relationship
evidence **outside CTIParsor**, with no database access, no internal API calls,
and no optional runtime dependencies. See [stix-output.md](../stix-output.md),
[ADR-0060](../adr/0060-evaluation-protocol.md),
[ADR-0061](../adr/0061-bundle-view-and-mapping-ledger.md),
[ADR-0073](../adr/0073-tlp-fail-closed-and-amber-strict-as-opencti-defines-it.md),
[ADR-0093](../adr/0093-context-in-stix-descriptions.md),
[ADR-0111](../adr/0111-reviewed-only-export-and-bundle-verdict.md),
[ADR-0119](../adr/0119-the-assertion-status-of-a-relationship.md),
[ADR-0134](../adr/0134-confidence-score-policy.md),
[ADR-0151](../adr/0151-ioc-associations-need-evidence.md),
[ADR-0156](../adr/0156-opposite-assertions-are-not-merged.md),
[ioc-batch-overflow-1408.md](ioc-batch-overflow-1408.md), and [README.md](README.md).

> **Epistemological invariant:** Every relation audit result and report carries
> `mechanical_pass_not_analyst_validation=True`. Locating a verbatim quote
> verifies textual presence only; it never validates attribution, causality, or
> semantic support. Pure mechanical verification therefore reports
> `supported=0` in its support-label counts and marks relations
> `pending_human_review` (or `blocked_restricted_source` under `TLP:RED`).

## Progressive verification modes

1. `bundle_only` — structural checks available from the STIX bundle alone:
   `source_ref` / `target_ref` resolution, `x_inferred_from` premise DAG
   traversal (missing premises and cycles), and `TLP:RED` restriction detection.
   Inline quotes cannot be checked without the source text and report
   `source_absent`.
2. `bundle_plus_source` — adds exact and tolerant quote localization against
   the provided UTF-8 source text, multi-occurrence ambiguity detection,
   deterministic negation-cue polarity comparison, and endpoint binding checks.
3. `bundle_plus_normalized_text_with_offset_map` — locates quotes inside a
   normalized source representation (for example PDF extraction output with
   ligatures or end-of-line hyphenation) and recovers original character offsets,
   pages, sections, and table-cell coordinates (`table_id`, `row`, `col`,
   `cell_id`) via an explicit offset map.

## Verification outcomes

| Outcome | Meaning | Mechanical support hint |
|---|---|---|
| `evidence_found_exact` | Quote matched verbatim at one location with consistent polarity and bound endpoints | `unknown` (awaiting human review) |
| `evidence_found_tolerant` | Quote matched uniquely after PDF/Markdown normalization with consistent checks | `unknown` (awaiting human review) |
| `ambiguous_passage` | Identical quote matched at two or more distinct locations; all candidate locations are returned | `mixed` |
| `source_absent` | Source text unavailable (`bundle_only`), quote absent/too short (< 3 words), or quote not located | `insufficient` |
| `source_restricted_tlp` | `TLP:RED` or explicit restriction marker present; quote and source excerpt are redacted fail-closed | `unknown` |
| `broken_reference` | `source_ref` or `target_ref` does not resolve inside the bundle | `insufficient` |
| `missing_premise` | `x_inferred_from` references a missing premise ID or forms a DAG cycle | `insufficient` |
| `polarity_mismatch` | Declared `x_assertion_polarity` (`affirmed`/`denied`) disagrees with negation cues in the located sentence | `contradicted` |
| `endpoint_mismatch` | Expected endpoint missing from passage (often replaced by another object) or swapped around an asymmetric verb | `contradicted` |

## TLP:RED fail-closed redaction

When a relationship, one of its endpoints, its enclosing report, or the source
flag carries `TLP:RED` (`marking-definition--5e57c739-391a-4eb3-b6be-7d15ca92d5ed`,
a `marking-definition` with `definition.tlp == "red"` or `name == "TLP:RED"`,
or `x_source_restricted: true`), the verifier emits `source_restricted_tlp`
with `excerpt_redacted=True` and `source_text_included=False`. No quote text,
source excerpt, or candidate offset is included in JSON/Markdown outputs, and
`evidence_key` hashes the quote instead of storing normalized text.

## Synthetic portable baseline

Output of `python scripts/verify_stix_relation_evidence.py`
(`source="synthetic_offline_fixture"`, `seed=1425`, 11 portable RFC 5737/2606
scenarios, 13 relationships, `mechanical_pass_not_analyst_validation=True`):

### Metrics by verification mode

| Mode | Scenarios | Rels | Exact cit. | Tolerant cit. | Any cit. | Dedup P | Dedup R | Dedup F1 | Completeness | Attr. acc. | Binding acc. | Outcome acc. | TLP leaks | Invariant |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| `bundle_only` | 11 | 13 | 0 (0.0000) | 0 (0.0000) | 0 (0.0000) | n/a | 0.0000 | 0.0000 | 1.0000 | 1.0000 | 1.0000 | 0.2308 | 0 | yes |
| `bundle_plus_source` | 11 | 13 | 9 (0.6923) | 0 (0.0000) | 9 (0.6923) | 1.0000 | 0.8889 | 0.9412 | 1.0000 | 1.0000 | 1.0000 | 0.9231 | 0 | yes |
| `bundle_plus_normalized_text_with_offset_map` | 11 | 13 | 9 (0.6923) | 1 (0.0769) | 10 (0.7692) | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 0 | yes |

### Outcome breakdown by mode

| Outcome | `bundle_only` | `bundle_plus_source` | `bundle_plus_normalized_text_with_offset_map` |
|---|---:|---:|---:|
| `evidence_found_exact` | 0 | 5 | 5 |
| `evidence_found_tolerant` | 0 | 0 | 1 |
| `ambiguous_passage` | 0 | 1 | 1 |
| `source_absent` | 10 | 1 | 0 |
| `source_restricted_tlp` | 1 | 1 | 1 |
| `broken_reference` | 1 | 1 | 1 |
| `missing_premise` | 1 | 1 | 1 |
| `polarity_mismatch` | 0 | 1 | 1 |
| `endpoint_mismatch` | 0 | 2 | 2 |

### Support label counts (mechanical only)

| Support label | `bundle_only` | `bundle_plus_source` | `bundle_plus_normalized_text_with_offset_map` |
|---|---:|---:|---:|
| `supported` | 0 | 0 | 0 |
| `contradicted` | 0 | 3 | 3 |
| `insufficient` | 12 | 3 | 2 |
| `mixed` | 0 | 1 | 1 |
| `unknown` | 1 | 6 | 7 |

### Dual-reader agreement scaffold

The harness includes `compute_inter_reader_agreement()` for pairing two
independent readers over the support taxonomy (`supported`, `contradicted`,
`insufficient`, `mixed`, `unknown`). On the bundled synthetic scaffold
(`scaffold_only=True`):

- Paired items: `11`
- Agreements: `9`
- Raw agreement rate: `0.8182`
- Cohen's kappa: `0.7528`
- Disagreements: 2 items (the ambiguous repeated quote and one duplicate-SRO
  relation)

## Bundled scenarios

1. `exact_quote_valid_endpoints` — verbatim quote present once, bound endpoints
2. `repeated_identical_quote` — identical quote at two distinct locations (`ambiguous_passage`)
3. `negated_relation_vs_affirmed_quote` — `x_assertion_polarity="denied"` vs affirmed quote (`polarity_mismatch`)
4. `swapped_endpoints` — reversed `source_ref` / `target_ref` relative to verb (`endpoint_mismatch`)
5. `changed_single_endpoint` — `Group-Alpha` in bundle vs `Group-Beta` in source (`endpoint_mismatch`)
6. `missing_inference_premise` — transitive edge citing an absent premise ID (`missing_premise`)
7. `tlp_red_restricted_source` — `TLP:RED` relation/source redacted fail-closed (`source_restricted_tlp`)
8. `normalized_text_offset_map_recovery` — ligature and hyphenated line break recovered via offset map (`evidence_found_tolerant`)
9. `broken_source_target_ref` — missing `target_ref` object (`broken_reference`)
10. `table_cell_localization` — table-row quote mapped to `table-ioc-1:r2c2` on page 5 (`evidence_found_exact`)
11. `bundle_only_limits_and_dedup` — duplicate SROs sharing one quote (deduplication + `bundle_only` limits)

## CLI usage

```bash
# Run the full 3-mode synthetic evaluation harness (Markdown to stdout)
python scripts/verify_stix_relation_evidence.py

# Write JSON and Markdown reports
python scripts/verify_stix_relation_evidence.py --json-out /tmp/eval_1425.json --markdown-out /tmp/eval_1425.md

# Audit an external STIX 2.1 bundle directly without CTIParsor DB access
python scripts/verify_stix_relation_evidence.py --bundle bundle.json --mode bundle_only
python scripts/verify_stix_relation_evidence.py --bundle bundle.json --source report.txt --mode bundle_plus_source
python scripts/verify_stix_relation_evidence.py --bundle bundle.json --source normalized.txt --offset-map offset_map.json --json

# Evaluate a custom JSON scenario suite
python scripts/verify_stix_relation_evidence.py --input suite.json --seed 1425 --json
```

Exit codes: `0` on success, `2` on invalid arguments or malformed input files.

## Limitations

- Mechanical checks verify object resolution, quote presence, offset/cell
  mapping, and premise DAG integrity only; they do not replace analyst
  validation of attribution or semantic support.
- Negation-cue and endpoint-order checks are deterministic heuristics and may
  miss implicit coreference, passive voice, or complex discourse structure.
- `TLP:RED` and explicitly restricted sources are redacted fail-closed and never
  copied into exported verification reports.
- Bundled synthetic scenarios and dual-reader annotations are an offline
  scaffold, not a live human inter-annotator study.
- No changes were made to `pipeline/*`, `api/*`, `frontend/`, or production
  defaults.
