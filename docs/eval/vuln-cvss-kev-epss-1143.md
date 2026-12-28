# Vulnerability CVSS/OpenCTI, KEV, and EPSS Offline Evaluation (#1143)

`evaluation/vuln_cvss_kev_epss_eval.py` and `scripts/eval_vuln_cvss_kev_epss.py`
provide a standalone, pure-stdlib offline evaluation harness for issue `#1143`
(exporting CVSS scores under OpenCTI-compatible properties while preserving
existing `x_cvss_v3_*` fields, then adding offline CISA KEV and FIRST EPSS
enrichment). Related references: [ADR-0060](../adr/0060-evaluation-protocol.md)
and [README.md](README.md).

> **Offline only:** Default runs execute against bundled synthetic scenarios
> with `network_calls_executed=0` and `real_llm_executed=False`. No live
> pipeline files (`pipeline/stage4_stix_mapping.py`,
> `pipeline/stage2f_cve_enrichment.py`) are modified.

## Read-only Stage 4 surface check

`inspect_stage4_vulnerability_surface()` parses `pipeline/stage4_stix_mapping.py`
with the stdlib `ast` module without importing `pipeline` or making network
calls. At the baseline commit:

- Emitted today: `x_cvss_v3_score`, `x_cvss_v3_vector` (only when non-null).
- Not yet emitted: `x_opencti_cvss_base_score`,
  `x_opencti_cvss_base_severity`, `x_opencti_cvss_vector_string`,
  `x_opencti_cisa_kev`, `x_ctiparsor_epss_score`,
  `x_ctiparsor_epss_percentile`.

## Design invariants

1. **Legacy compatibility:** Existing `x_cvss_v3_score` and `x_cvss_v3_vector`
   values are preserved verbatim alongside `x_opencti_cvss_base_score`,
   `x_opencti_cvss_base_severity`, and `x_opencti_cvss_vector_string`. Absent
   vectors are omitted rather than written as `null`.
2. **Strict tri-state semantics:** Every enrichment result distinguishes:
   - `matched`: snapshot loaded, fresh, and CVE present (or valid positive score).
   - `absent_from_kev` / `absent_from_epss`: snapshot loaded and fresh, CVE not listed.
   - `source_not_loaded`: offline / no local snapshot file supplied (`kev_in_catalog=None`).
   - `score_zero`: valid numeric `0.0` (never collapsed into missing / `None`).
   - `stale_snapshot`: snapshot older than `max_age_days` relative to `--as-of`.
3. **Provenance separation:** Every enriched STIX property carries an entry in
   `x_ctiparsor_enrichment_provenance` with `origin="external_enrichment"`,
   `source` (`circl_nvd`, `cisa_kev`, or `first_epss`), and `snapshot_date`.
   Enriched metadata is never presented as `report_extracted`.
4. **GHSA-only boundary (`#1401`):** Advisories such as `GHSA-2222-3333-4444`
   are classified as `ghsa`, excluded from KEV/EPSS queries
   (`excluded_non_cve`), and never given fabricated CVE IDs or NVD CVE URLs.
5. **Offline dated snapshots only:** KEV JSON and EPSS JSON/CSV files are loaded
   locally with explicit `snapshot_date` / `score_date` metadata. Malformed
   feeds, missing files, booleans, `NaN`/`Inf`, and out-of-range scores fail
   closed with exit code `2`.

## Synthetic scenario matrix

| Scenario | Purpose |
| --- | --- |
| `full_cvss_kev_epss_match` | Critical CVSS v3.1 (`9.8` / `CRITICAL`) with fresh KEV and EPSS matches. |
| `cvss_only_absent_from_kev` | Fresh catalogs loaded, CVEs explicitly `absent_from_kev` (with and without vector / EPSS). |
| `genuine_score_zero` | Valid numeric `0.0` CVSS (`NONE`) and `0.0` EPSS (`score_zero`). |
| `offline_no_file_mode` | No KEV/EPSS files loaded (`source_not_loaded`, `kev_in_catalog=None`). |
| `stale_snapshot_warning` | Snapshots older than `max_age_days` flagged `stale_snapshot` with warnings. |
| `ghsa_only_boundary` | `GHSA-2222-3333-4444` (`excluded_non_cve`) and placeholder `CVE-0000-1234` (`invalid_id`). |

## CLI usage

```bash
python scripts/eval_vuln_cvss_kev_epss.py \
  --as-of 2026-12-28 \
  --max-age-days 30 \
  --seed 1143 \
  --json-out /tmp/eval_1143.json \
  --markdown-out /tmp/eval_1143.md
```

Optional flags: `--input`, `--kev-file`, `--epss-file`, and `--json`. Invalid
inputs or malformed snapshot files write an error to stderr and exit with code
`2`.

## Limitations

- Measures offline contract, tri-state semantics, provenance tagging, GHSA
  exclusion, and bundle validity on synthetic or supplied local files only.
- Does not query live CIRCL, NVD, CISA KEV, or FIRST EPSS endpoints.
- Does not modify live Stage 2 or Stage 4 pipeline behavior.
