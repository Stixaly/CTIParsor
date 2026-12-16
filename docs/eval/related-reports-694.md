# Related reports (#694): performance and corpus counts

## Synthetic workloads

PostgreSQL 17.11, disposable schemas in the feature database, 24 ordinary
entities per report, plus a hostile report with 10,000 extra entities and a
500,000-byte value. For each size and source, the measurement made one warm-up
and 20 production comparisons on an open connection. Times include SQL,
normalization and ranking, and exclude HTTP transport and authentication.

| Reports | Source | Median (ms) | p95 (ms) | Max (ms) |
|---:|---|---:|---:|---:|
| 10 | Ordinary | 4.54 | 6.16 | 7.67 |
| 10 | Hostile | 10.17 | 19.91 | 123.09 |
| 500 | Ordinary | 4.47 | 5.61 | 5.75 |
| 500 | Hostile | 9.29 | 11.26 | 11.52 |
| 5,000 | Ordinary | 5.17 | 6.14 | 6.61 |
| 5,000 | Hostile | 9.68 | 10.98 | 11.35 |

The machine ran faster in this run than in the earlier ones: the baseline
without a shared value dropped from 11.4 to 7.8 ms in the worst-case table, so
the absolute figures move between runs. The 10-report hostile maximum has been
between 123 and 158 ms across runs; the other maxima varied by a few
milliseconds.

Each comparison issues seven `execute` calls (BEGIN, two `set_config` calls
for the 750 ms statement timeout and `plan_cache_mode`, the source read, the
match, the candidate read and the filename read) and a commit. The count was
seven in every synthetic case. The plans of the measured statements include
`idx_entities_job` (source), `idx_entities_value_lower` (spelling lookups),
`idx_jobs_parent` and `jobs_pkey` (family and candidates). No index was added.

The typed alias checks passed in both directions at 10, 500 and 5,000 reports
(`APT34` and `OilRig` share a report pair; the typed-alias unit test covers a
different type with the same literal).

### Limits

- **256 source rows:** with the source cap raised to 1,024 at 5,000 reports,
  the hostile median rose from 9.68 to 15.32 ms, and the comparison covered
  256 instead of 126 values. This is a latency and coverage tradeoff on large
  reports.
- **256 rows per spelling lookup:** raising it to 2,048 at 5,000 reports moved
  the hostile median from 9.68 to 10.92 ms and left the number of values
  compared at 126.
- **1,024 UTF-8 bytes per value:** the hostile 500,000-byte value is excluded
  as `oversized` in every hostile run. The 781 comparable corpus rows had a
  maximum of 224 bytes and no size exclusions. The value shown as evidence is
  the stored value, with only the ASCII letters of a URL's scheme and host
  lower-cased; its byte length is therefore the stored one. At the contract
  maximum of 20 reports and five previews, evidence values hold at most
  20 x 5 x 1,024 bytes (100 KiB) before JSON framing.
- **Frequency:** filtering starts at 20 analysed reports. A value is common at
  max(floor, ceil(min(analysed, 1,000) / 10)) documents, with floor 10 for
  strong evidence and 5 for medium and weak. The cutoffs are therefore 50 for
  strong and medium at 500 reports, and 100 for both at 5,000 reports. In the
  synthetic stores the rare alias and IoC matches survive, and the common value
  is excluded (`common` = 1 at 500 and 5,000 reports).
- **Spellings per comparison:** see the next section.
- **750 ms per SQL statement:** a work bound for the statements, not a service
  level objective for transport or connection establishment. The worst case
  measured below stays under 150 ms in this run.
- **10 default / 20 maximum reports, five evidence previews:** contract bounds
  on the page and evidence. The preview holds the five most discriminating
  values; the counts cover every shared value. Filenames are limited to 240
  characters for display.

## Worst case: actor names with many spellings

The source has 256 threat-actor values: the 177 groups of the shipped
gazetteer, which have up to 16 ATT&CK spellings each (673 spellings in all),
and literal names for the rest. The store has 5,000 reports with 24 domains
each. For `copies` = N, every spelling of every actor is also held by N more
reports, so a spelling held by the source itself has N + 1 rows.

| Case | Median (ms) | p95 (ms) | Max (ms) | Values compared | `probe_limited` | `common` |
|---|---:|---:|---:|---:|---:|---:|
| No spelling held elsewhere, budget 256 | 7.8 | 8.8 | 9.4 | 88 | 168 | 0 |
| 200 rows per spelling, budget 256 | 111.2 | 118.9 | 120.6 | 24 | 168 | 64 |
| 255 rows per spelling (256 rows, not capped), budget 256 | 143.6 | 146.5 | 148.5 | 24 | 168 | 64 |
| 255 rows per spelling (256 rows, not capped), no budget | 357.2 | 375.6 | 378.4 | 24 | 0 | 232 |

Without the budget, the worst case reached 378 ms, which is too close to the
750 ms statement timeout. The 256-spelling budget keeps it below 150 ms in this
run. Values whose spellings do not fit the remaining budget are counted in
`probe_limited`. At 255 rows per spelling, 232 values were removed as common
after their lookups had run (no budget), so the lookups are spent before the
frequency rule applies.

## Offline corpus

Eight in-house reports and all 16 AnnoCTR dev reports were ingested in a
separate measured schema. The offline inputs were Stage 1 text, Stage 2
deterministic extraction and Stage 2b gazetteer matches. Extracted rows were
stored as shipping pending rows; this was not a human review or a run of the
model-assisted extraction and verification stages.

For each source the production comparison requested up to 20 suggestions.
Pairs were deduplicated without regard to direction and grouped by their
strongest shared evidence. After the URL, non-ASCII and document-frequency rules
were tightened, the counts were the same as before.

| Pair category | Strong | Medium | Weak alone |
|---|---:|---:|---:|
| In-house ↔ in-house | 3 | 8 | 0 |
| AnnoCTR dev ↔ AnnoCTR dev | 1 | 10 | 0 |
| Cross-corpus | 0 | 5 | 0 |
| **Total** | **4** | **23** | **0** |

Before the thresholds were split by strength (floor 10 for every strength),
the same corpus gave 66 pairs: 4 strong and 62 medium. Turning frequency
filtering off also gives 66 pairs. With the current rule (floor 10 for strong,
5 for medium and weak) the corpus gives 27 pairs, and 14 source/value
combinations are excluded as common. A floor of 5 for every strength also gives
27 pairs.

No source, lookup or result page hit its cap.

The pair list with the shared values of each pair and the reproduction script
are kept locally and are not published with the repository. These counts
describe the suggestions produced, not the number of correct or false links.
That distinction needs human review; no precision is published.
