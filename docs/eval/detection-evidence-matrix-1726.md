# Offline L1-L5 Detection Evidence Matrix Prototype (#1726)

`evaluation/detection_evidence_matrix.py` and
`scripts/eval_detection_evidence.py` implement a read-only, offline, pure-stdlib
prototype for evaluating detection-rule evidence across five independent
dimensions (**L1–L5**). Existing artifact-level coverage scores remain untouched:
[ADR-0016](../adr/0016-report-derived-sigma-synthesis.md),
[ADR-0025](../adr/0025-evidence-keyed-detection-coverage.md), and
[ADR-0030](../adr/0030-evidence-gated-coverage-and-corroboration-scoring.md)
are unchanged. See also [README.md](README.md) and
[qualified-summary.md](qualified-summary.md).

> **Important:** Bundled outputs use synthetic offline fixtures only
> (`real_env_connected=False`, `real_llm_executed=False`). No live SIEM,
> sensor, LLM, or network endpoint is contacted.

## Record Key and Score Preservation

Each record is keyed by:

`(procedure_ref, rule_id, rule_revision, pseudonymized_env, as_of_date)`

Every record carries `artifact_coverage_score` strictly as a pass-through
field. The matrix evaluates and reports L1–L5 evidence alongside the existing
score without modifying or re-weighting it.

## Independent Dimensions (L1–L5)

Each dimension stores an explicit `DimensionEvidence` entry with `state` in
`{"yes", "no", "unknown", "not_applicable"}`, `justification`, `evidence_date`,
`valid_days`, `rule_revision_tested`, `positive_detection_passed`,
`negative_control_passed`, `false_alert_count`, `expired`, `revision_mismatch`,
and `notes`.

| Dimension | Meaning |
|---|---|
| `L1` | Shared ATT&CK technique ID between procedure and rule. |
| `L2` | Behavioral compatibility with the rule logic (may be `"yes"` even when `L1 == "no"` or `"not_applicable"`). |
| `L3` | Required log source, fields, and preconditions are present in the scoped environment. |
| `L4` | Rule is installed and active in the scoped environment inventory. |
| `L5` | Attested controlled lab test tied to the exact same `rule_revision`, including positive-detection and negative-control checks. |

## Core Invariants

1. **No cross-level inference.** No dimension is inferred from any other. An
   active rule (`L4="yes"`) with no lab attestation keeps `L5="unknown"`. An
   untagged rule (`L1="no"`) can still carry `L2="yes"`. `"unknown"` is never
   conflated with `"no"`.
2. **Expiration check.** If `as_of_date - evidence_date > valid_days`, the
   dimension reverts to `"unknown"` with `expired=True` and an audit note.
3. **Revision-mismatch check.** If `L5.rule_revision_tested != rule_revision`,
   prior `L5` attestation (`"yes"` or `"no"`) is invalidated back to `"unknown"`
   with `revision_mismatch=True`.
4. **Pseudonymized export.** `redact_matrix_export()` strips raw hostnames and
   environment labels (`raw_hostname`, `raw_env_label`, `hostname`, `host`,
   `fqdn`, `env_label`, `environment_name`, `ip_address`, `username`) and hashes
   any non-pseudonymized `pseudonymized_env` value locally with SHA-256. Zero
   network calls are made.

## Comparison Views and Ablations

Every evaluation computes metrics over three views and three ablations across
`sigma`, `suricata`, and `yara` records:

| Name | Kind | Positive Claim Rule |
|---|---|---|
| `artifact_score_only` | View | `artifact_coverage_score >= threshold` (`0.5`). |
| `score_plus_declared_prereqs` | View | Score threshold **and** `L3 == "yes"`. |
| `dated_evidence_matrix` | View | `L2 == "yes"`, `L3 == "yes"`, `L4 == "yes"`, and valid `L5 == "yes"` (expiration, revision-match, positive detection, and negative control enforced). |
| `no_expiration_check` | Ablation | Same as `dated_evidence_matrix`, without reverting expired evidence. |
| `no_dedup` | Ablation | Same as `dated_evidence_matrix`, retaining duplicate and obsolete rules. |
| `no_inventory` | Ablation | Same as `dated_evidence_matrix`, masking `L4` to `"unknown"`. |

Metrics reported per view/ablation (empty denominators return `null` in JSON
and `not_measurable` in Markdown / `measurable_flags`):

- `contradicted_positive_rate`
- `unsupported_positive_rate`
- `unknown_share_by_dimension` (`L1`..`L5`)
- `l2_precision` and `l2_recall` (on adjudicated pairs)
- `tested_procedure_share` (procedures with attested `L5` `"yes"` or `"no"`)
- `demonstrated_detection_share` (procedures with valid demonstrated `L5` `"yes"`)
- `positive_detection_count` and `negative_control_false_alert_count`

## CLI Usage

```bash
# Show help
python scripts/eval_detection_evidence.py --help

# Run on bundled synthetic fixtures (Markdown to stdout)
python scripts/eval_detection_evidence.py

# Override reference date for expiration checks and emit redacted JSON
python scripts/eval_detection_evidence.py --as-of 2026-12-01 --json

# Write both redacted JSON and Markdown reports
python scripts/eval_detection_evidence.py --out-json /tmp/matrix.json --out-md /tmp/matrix.md

# Evaluate an external JSON input file
python scripts/eval_detection_evidence.py --input path/to/evidence.json --json
```

Exit codes: `0` on success, `1` on input, JSON, schema validation, or I/O
error.

## Limitations

- `real_env_connected=False` and `real_llm_executed=False` for all bundled
  synthetic fixtures.
- Prototype only: no production pipeline, API, database, or UI integration was
  added.
- Existing coverage scoring and rule synthesis ADRs (`ADR-0016`, `ADR-0025`,
  `ADR-0030`) remain unchanged.
