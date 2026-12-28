# Table-Row File/Hash Grouping Evaluation Harness (#1387)

`evaluation/table_file_hash_eval.py` and `scripts/eval_table_file_hash.py`
provide a standalone, pure-stdlib offline harness for evaluating row-local
grouping of filenames and cryptographic hashes into STIX 2.1 `file` observables
under [ADR-0060](../adr/0060-evaluation-protocol.md) and
[ADR-0095](../adr/0095-a-legitimate-observable-is-never-an-indicator.md). See
also [domain-and-file-shapes-1374.md](domain-and-file-shapes-1374.md) and
[README.md](README.md).

> **Important:** This harness runs **offline** only. No Stage 2 or Stage 4
> pipeline code is executed (`real_pipeline_executed=False`). No threshold,
> heuristic, prompt, or pipeline default was tuned or modified (ADR-0060).

## Context

In the current pipeline (read-only reference):

- `pipeline/stage4_stix_mapping.py` emits separate `stix2.File` SCOs for
  `EntityType.FILE`, `EntityType.MD5`, `EntityType.SHA1`, `EntityType.SHA256`,
  and `EntityType.SHA512`, even when all values originate from the same
  unambiguous table row (`Name | MD5 | SHA-256`).
- `pipeline/stage4_stix_mapping.py` builds one STIX Indicator pattern per
  `file` SCO using priority order `SHA-256 > SHA-1 > MD5 > SHA-512 > name`.
- `pipeline/stage2_extraction.py` validates exact hex digest lengths
  (`32`/`40`/`64`/`128`), excludes non-file fingerprint labels (`imphash`,
  `ja3`, `ja3s`, `ja4`, `commit`, `guid`, `uuid`, `ssdeep`, `tlsh`), and
  disambiguates wrapped hashes under `#1375`.
- X.509 certificate thumbprints are excluded from file observables under the
  `#1379` boundary.

## Grouping rules and abstention policy

The harness groups a row into a single STIX 2.1 `file` SCO only when:

1. `reliable_table=True` (unreliable/broken PDF layouts abstain with
   `unreliable_table_layout`).
2. All non-empty hash cells pass strict hex and exact-length validation
   (`MD5`: 32, `SHA-1`: 40, `SHA-256`: 64, `SHA-512`: 128) and agree with
   their column header (`header_algorithm_mismatch` otherwise).
3. Truncated or wrapped incomplete digests abstain
   (`wrapped_incomplete_hash`, `truncated_hash_value`, `invalid_hash_length`,
   `invalid_hex_digest`) without fabricating missing characters.
4. There are no contradictory filenames (`contradictory_name_columns`) and no
   conflicting digests for the same algorithm (`conflicting_same_algo_hash`).
5. Certificate columns (`certificate_thumbprint_excluded`, `#1379`) and non-file
   fingerprints (`non_file_fingerprint_excluded`) are excluded from
   `file.hashes`.

Cross-row merging by filename alone is **never** performed: two rows sharing
`svchost.exe` with different hashes always remain distinct STIX `file` SCOs.
Every emitted SCO records per-cell provenance (`source_file`, `sheet_or_page`,
`row_index`, `col_index`, `header`, verbatim `raw_written_form`, and
`was_wrapped`).

## Synthetic fixture results

Running `scripts/eval_table_file_hash.py` with the default bundled synthetic
fixture dataset (`synthetic-table-file-hash-v1`, `seed=13`) produces:

| Metric | Value |
|---|---:|
| Total rows | 20 |
| Labelled rows | 20 |
| Correct groupings | 12 |
| Improper groupings | 0 |
| Missed groupings | 0 |
| Correct separations | 7 |
| Certificate exclusions (#1379) | 1 |
| Duplicate-name groups checked | 1 |
| Duplicate-name improper merges | 0 |
| Grouping precision | 1.000 |
| Grouping recall | 1.000 |
| Baseline `file` SCO count | 43 |
| Grouped `file` SCO count | 25 |
| Object reduction | 18 (0.419) |
| Observable-value recall (baseline) | 1.000 |
| Observable-value recall (grouped) | 1.000 |
| Single-pattern Indicator count (baseline) | 43 |
| Single-pattern Indicator count (grouped) | 25 |
| Orphan ref count | 0 |
| Rebuild unstable count | 0 |
| Shuffled-order stability | `True` |

### Breakdown by source format

| Format | Rows | Correct | Improper | Missed | Separated | Cert excl. | Baseline SCOs | Grouped SCOs |
|---|--:|--:|--:|--:|--:|--:|--:|--:|
| `csv` | 9 | 4 | 0 | 0 | 4 | 1 | 15 | 10 |
| `xlsx` | 6 | 5 | 0 | 0 | 1 | 0 | 17 | 8 |
| `pdf` | 5 | 3 | 0 | 0 | 2 | 0 | 11 | 7 |

### Indicator pattern projection trade-off

Grouping preserves every valid observable value (`name` and all `hashes`) on
the grouped `file` SCO (`observable-value recall = 1.000`). However, because
`pipeline/stage4_stix_mapping.py` currently emits a single Indicator pattern
per `file` SCO in priority order (`SHA-256 > SHA-1 > MD5 > SHA-512 > name`),
naive grouping reduces single-pattern Indicator coverage from `43` to `25`
(`-18`). Any production implementation of `#1387` should decide explicitly
whether secondary hashes and names on a grouped `file` SCO also receive
Indicator patterns or compound `OR` patterns.

## Reproduction

```bash
python scripts/eval_table_file_hash.py
python scripts/eval_table_file_hash.py --json --json-out eval_1387.json --markdown-out eval_1387.md
python scripts/eval_table_file_hash.py --input path/to/rows.json --seed 13
```

The CLI exits `0` on success and `2` on invalid or unreadable input.
