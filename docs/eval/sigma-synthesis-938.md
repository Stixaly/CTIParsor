# Offline Sigma Synthesis Evaluation (#938)

`evaluation/sigma_synthesis_eval.py` and `scripts/eval_sigma_synthesis.py`
provide a pure-stdlib, read-only, deterministic evaluation harness for issue
#938 (*should `pipeline/detection/synth_sigma.py` be wired behind an
experimental analyst opt-in or retired as unused code?*).

Related decisions:
[ADR-0016](../adr/0016-report-derived-sigma-synthesis.md),
[ADR-0067](../adr/0067-quoted-yara-rules-ship-only-if-they-compile.md), and
[ADR-0070](../adr/0070-quoted-sigma-suricata-snort-rules-ship-only-if-opencti-parses-them.md).
See also [README.md](README.md).

> **Decision-support only:** This harness does not wire, modify, or remove
> `pipeline/detection/synth_sigma.py`. All bundled scenario evaluations run
> offline on RFC 2606/5737 synthetic fixtures (`real_llm_executed=False`,
> `real_env_connected=False`).

## 1. Read-Only AST Call-Site Audit

Measured across the worktree checkout (`1368` Python files scanned, skipping
`.git`, `.venv`, `node_modules`, caches, `data`, and vendored
`opencti_snort`):

- Target module: `pipeline/detection/synth_sigma.py` (`synthesize_sigma`
  defined at line `371`)
- Current size: `514` total lines / `442` non-empty lines (note: the
  2026-09-02 status review in ADR-0016 still cites 488 lines)
- Production callers: **`0`**
- Production imports: **`0`**
- Evaluation AST findings: **`0`**
- Test AST findings: **`57`** across 3 test files (`831` total lines:
  `547` lines across the 2 pre-existing test files plus `284` lines in
  `tests/test_issue_938.py`, which checks parser parity against
  `synthesize_sigma`)

| File | Category | Total lines | Non-empty lines |
|---|---|---:|---:|
| `pipeline/detection/synth_sigma.py` | `self` | 514 | 442 |
| `tests/test_detection_issues_898_904.py` | `test` | 175 | 124 |
| `tests/test_issue_938.py` | `test` | 284 | 252 |
| `tests/test_synth_sigma.py` | `test` | 372 | 309 |

`tests/test_unicode_word_digit.py` references the module path as a string
literal for a regex check rather than importing or calling `synthesize_sigma`,
so the AST audit properly excludes it from caller counts.

## 2. Draft Governance & OpenCTI Import-Safety Checks

To evaluate what wiring Option A requires safely, `validate_sigma_draft()`
checks every draft against both ADR-0016 / ADR-0067 / ADR-0070 import-safety
rules and workflow governance gates using a pure-stdlib Sigma YAML subset
parser:

1. **YAML & schema integrity**: rejects empty rules (#434/#898), raw control
   characters and Unicode line breaks (#899), missing required Sigma keys
   (`title`, `id`, `status`, `logsource`, `detection`, `level`), invalid UUIDs,
   invalid `level`, invalid `logsource`, empty selections, and broken
   `detection.condition` expressions referencing unknown selections (which would
   cause OpenCTI's `SigmaCollection.from_yaml` / `pysigma` check to refuse the
   Indicator).
2. **Explicit analyst opt-in trigger**: rejects `trigger_mode != "explicit_analyst_opt_in"`.
   Automatic pipeline synthesis is forbidden.
3. **Experimental status & provenance**: enforces `status: experimental`,
   non-empty `report_ref`, non-empty `author` (both scenario metadata and YAML
   `author`), and linkage to at least one ATT&CK TTP ID or observable.
4. **Telemetry-untested honesty**: rejects unbacked claims of live telemetry
   validation (ignoring explicit negations such as *"not validated on live
   telemetry"*) and requires an untested/experimental disclosure (or
   `falsepositives: [Unknown]` on an `experimental` rule).
5. **Accepted-only bundle inclusion**: allows `bundle_eligible=True` only when
   `review_status == "accepted"` and every schema and governance check passes.
   Unaccepted drafts (`pending`, `rejected`, `draft`) leaked into a bundle are
   blocked with `unaccepted_draft_in_bundle`.

### Bundled Synthetic Scenarios

| Scenario | Expected outcome | Primary check |
|---|---|---|
| `valid_ttp_linked_accepted` | Valid, bundle-eligible | Explicit opt-in TTP-linked draft (`T1059.001`) |
| `valid_observable_linked_accepted` | Valid, bundle-eligible | Observable-linked `dns_query` draft matching `synth_sigma.py` layout |
| `automatic_trigger_violation` | Blocked | `automatic_trigger_forbidden` |
| `missing_status_experimental` | Blocked, OpenCTI-unsafe | `missing_status_experimental` |
| `broken_detection_condition` | Blocked, OpenCTI-unsafe | `invalid_detection_condition` |
| `malformed_yaml_control_char` | Blocked, OpenCTI-unsafe | `yaml_parse_error` (#899 raw form feed) |
| `unaccepted_draft_excluded` | Valid, excluded | Pending draft kept out of bundle |
| `unaccepted_draft_leaked_into_bundle` | Blocked | `unaccepted_draft_in_bundle` |
| `accepted_draft_included_with_provenance` | Valid, bundle-eligible | Accepted `process_hash` draft with full provenance |
| `telemetry_untested_false_claim` | Blocked | `telemetry_claim_without_evidence`, `missing_telemetry_disclaimer` |

Result on the bundled suite: `10 / 10` (`100.0%`) expectations matched,
`4` valid / `6` blocked, `7` OpenCTI import-safe / `3` unsafe,
`3` bundle-eligible, `0` false accepts, `0` false rejects,
`order_invariant=True` under deterministic permutation (`seed=938`).

## 3. Option A vs Option B Decision Rubric

| Criterion | Weight | Option A (`wire_experimental_opt_in`) | Option B (`retire_dead_module`) |
|---|---:|---:|---:|
| `analyst_usefulness` | 0.25 | 4 (1.00) | 1 (0.25) |
| `maintenance_burden_efficiency` | 0.25 | 2 (0.50) | 5 (1.25) |
| `opencti_import_safety` | 0.20 | 4 (0.80) | 5 (1.00) |
| `telemetry_honesty_risk` | 0.15 | 4 (0.60) | 5 (0.75) |
| `reversibility_and_sunk_cost` | 0.15 | 4 (0.60) | 3 (0.45) |
| **Total weighted score** | **1.00** | **3.50 / 5.00** | **3.70 / 5.00** |

### Interpretation

- Under neutral default weights and zero current production callers,
  **Option B (`retire_dead_module`, 3.70/5.00)** edges out **Option A
  (`wire_experimental_opt_in`, 3.50/5.00)** because eliminating maintenance cost
  and import/telemetry risk dominates in the absence of verified analyst demand.
- **Sensitivity**: if confirmed analyst demand raises the weight of
  `analyst_usefulness` to `>= 0.35` (shifting weight from
  `maintenance_burden_efficiency`), Option A overtakes Option B.
- **If Option A is chosen**: wiring must enforce explicit analyst-only opt-in
  (never automatic), `status: experimental`, report and author provenance,
  ADR-0070 validation via `pipeline/detection/pattern_check.py` (`pysigma`),
  and accepted-only bundle inclusion.
- **If Option B is chosen**: remove `pipeline/detection/synth_sigma.py` and its
  dedicated tests in a separate PR, and mark ADR-0016 superseded.

## 4. CLI Usage

```bash
# Default synthetic evaluation + AST audit (Markdown to stdout)
python scripts/eval_sigma_synthesis.py

# Machine-readable JSON to stdout
python scripts/eval_sigma_synthesis.py --json

# Custom root, external scenarios JSON, and artifact outputs
python scripts/eval_sigma_synthesis.py \
  --root . \
  --input path/to/scenarios.json \
  --seed 938 \
  --json-out /tmp/eval_938.json \
  --markdown-out /tmp/eval_938.md
```

Exit codes: `0` on success, `2` on invalid input, missing root, malformed JSON,
or I/O error.

## 5. Limitations

- The pure-stdlib YAML validator checks a strict Sigma subset and does not
  replace `pysigma` (`SigmaCollection.from_yaml`) in production per ADR-0070.
- Synthetic scenarios test governance and schema logic, not analyst workflow
  adoption or live SIEM/EDR detection efficacy (`real_env_connected=False`,
  `real_llm_executed=False`).
