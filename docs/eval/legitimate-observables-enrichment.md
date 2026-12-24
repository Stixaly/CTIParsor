# Reviewed Enrichment Proposals for Legitimate Observables (#674)

CTIParsor keeps system files and standard registry keys that appear on every
host out of STIX `Indicator` objects while preserving their observables
([ADR-0095](../adr/0095-a-legitimate-observable-is-never-an-indicator.md),
[pipeline](../pipeline.md), [support policy](../support-policy.md)).  Issue #674
adds a review-only workflow that turns analyst refusal logs into versioned
enrichment proposals for `pipeline/data/legitimate_observables.json` without
mutating the shipped list automatically.

## Why a single analyst refusal is not enough

An analyst rejecting an extracted file or registry key during triage of one
report does **not** prove that the observable is globally benign:

- The report may describe a dual-use living-off-the-land binary (LOLBin) in a
  staging or writable directory such as `C:\Users\Public\` or `/tmp/`.
- The analyst may be dismissing a documentation placeholder (`<user>`,
  `example.exe`) that belongs in neither the benign list nor detections.
- The entry may be a hashed sample or a protected store (`HKLM\SAM`,
  `HKLM\SECURITY`, `HKLM\SYSTEM`, `ntds.dit`, `shadow`, `lsass.dmp`) whose
  theft is itself an indicator of compromise.

Consequently, every enrichment proposal sets `auto_apply_allowed` to `false`
and requires explicit human review before any edit to
`pipeline/data/legitimate_observables.json`.

## Classification taxonomy

Each observation is evaluated and assigned one of four dispositions:

| Classification | Meaning | Eligible for proposal? |
| --- | --- | --- |
| `legitimate_artifact` | Standard OS binary, library, Unix system file, or normalised registry key present on every system of its kind. | Only when all safety guards pass and corroborated by multiple reports. |
| `documentation_example` | Placeholder or example value (`<user>`, `<username>`, `example.exe`, `sample.dll`, `foo.exe`, `bar.dll`, `test.exe`, `placeholder`). | No (`documentation_example_not_global`). |
| `malicious_abuse_of_legitimate_tool` | Legitimate binary or key used in an attack context (e.g., credential dumping, DLL hijacking, persistence subkey, non-standard directory). | No (`attack_context_detected` / `non_standard_directory`). |
| `unknown` | Ambiguous, incomplete, or conflicting observations whose global status cannot be established. | No (`ambiguous_candidate` / `conflicting_dispositions`). |

## Safety guards and invariants

`pipeline/benign_candidates.py` enforces deterministic checks before any
candidate can enter a proposal:

1. **`never_listed` protection:** Registry keys matching
   `never_listed.windows_registry_keys` (normalised via `registry_path`,
   stripping hive prefixes, `WOW6432Node`, and `ControlSetNNN`) and filenames
   matching `never_listed.files` (case-insensitive basename match for
   `ntds.dit`, `shadow`, `lsass.dmp`) are always rejected with
   `never_listed_protected`.
2. **Supported entity types and hashless files only:** Only `file` and
   `registry_key` observations without cryptographic hashes are accepted;
   hashed files fail with `hashed_file_forbidden` and other types (IPs,
   domains, URLs) fail with `unsupported_entity_type`.
3. **Complete provenance:** Every observation must carry non-empty
   `context_excerpt`, `analyst_reason`, and `source` fields
   (`missing_provenance_or_context`).
4. **Attack and non-standard directory guards:** Suspicious directories
   (`\Users\Public\`, `\Temp\`, `%TEMP%`, `%APPDATA%`, `/tmp/`, `/var/tmp/`,
   `/dev/shm/`, UNC shares `\\server\share`) and explicit attack cues reject
   the candidate. Bare filenames without directory context are rejected with
   `missing_standard_directory`.
5. **No conflicts and multi-report corroboration:** Disagreements between
   observations of the same canonical candidate produce
   `conflicting_dispositions`. Valid `legitimate_artifact` candidates must
   come from at least `min_distinct_reports` distinct `report_id` values
   (default: `2`), otherwise they are rejected with
   `insufficient_report_support`.
6. **Already-listed deduplication:** Candidates already present in the base
   list for the exact `(name, target_dir)` or normalised registry key are
   reported under `already_listed` without duplication.

## Corpus provenance and versioned patch workflow

Each proposal conforms to `legitimate-observables-proposal/1` and records:

- `base_list_version` and `base_list_sha256` of the input base list,
- `proposed_version` for the candidate patch,
- `corpus_provenance` (`corpus_id`, `corpus_version`, `source_description`,
  `generated_at`, `reviewer_required: true`),
- `auto_apply_allowed: false`,
- `candidates`, `already_listed`, and `rejected_candidates` with codes and
  reasons,
- an in-memory `proposed_list` with exact directory merging and sorted unique
  normalised `windows_registry_keys`,
- a `unified_diff` comparing the formatted base and proposed JSON files.

## Non-regression verification

`verify_proposal_non_regression()` evaluates `proposed_list` purely in memory
without writing to disk or mutating `pipeline/benign.py` caches:

- `never_listed_ok`: no protected registry key or filename appears in the
  proposed list.
- `unique_entries_ok`: every `(name, dir)` pair appears exactly once in
  `windows_files` and `unix_files`.
- `sorted_registry_keys_ok`: `windows_registry_keys` is sorted, unique, and in
  canonical `registry_path` form.
- `positive_regressions`: observables that **must** keep an `Indicator`
  (protected hives, masquerades, near misses, stolen files) remain unsuppressed.
- `negative_regressions`: existing legitimate observables continue to match.

## CLI usage

```bash
python scripts/propose_legitimate_observables.py \
  --input observations.jsonl \
  --corpus-id analyst-triage \
  --corpus-version 2026-12-24 \
  --source-description "Anonymised triage refusals from two review batches" \
  --proposed-version 2026-12-24 \
  --out-json out/proposal.json \
  --out-md out/proposal.md \
  --out-diff out/proposal.diff
```

The CLI accepts `.json` (array or `{"observations": [...]}`) and `.jsonl`
inputs, optionally takes `--verify-fixtures fixtures.json`, and refuses to
overwrite `pipeline/data/legitimate_observables.json` (or `--base-list`). It
exits `0` only when the proposal is valid and non-regression verification
passes, and `1` otherwise.

## Scope limits

- No proposal is ever auto-applied.
- `pipeline/benign.py` and `pipeline/data/legitimate_observables.json` are
  unchanged by this workflow.
- Updating the shipped list remains a separate, human-reviewed change that must
  pass `tests/test_legitimate_observables.py`.
