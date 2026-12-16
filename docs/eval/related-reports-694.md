# Related reports (#694): performance and corpus counts

## Synthetic workloads

PostgreSQL 17.11, disposable schemas in the feature database, 24 ordinary
entities per report, plus a hostile report with 10,000 extra entities and a
500,000-byte value. For each size and source, the measurement made one warm-up
and 20 production comparisons on an open connection. Times include SQL,
normalization and ranking, and exclude HTTP transport and authentication.

| Reports | Source | Median (ms) | p95 (ms) | Max (ms) |
|---:|---|---:|---:|---:|
| 10 | Ordinary | 8.41 | 11.90 | 13.69 |
| 10 | Hostile | 18.93 | 21.91 | 24.48 |
| 500 | Ordinary | 9.25 | 24.08 | 230.98 |
| 500 | Hostile | 19.05 | 23.99 | 24.97 |
| 5,000 | Ordinary | 15.82 | 18.91 | 19.63 |
| 5,000 | Hostile | 19.83 | 22.90 | 23.32 |

Five explicit SQL calls in each comparison: `BEGIN`, the local statement
timeout, and three reads. The transaction also commits. `EXPLAIN (ANALYZE,
BUFFERS)` showed `idx_entities_job` for the source, `idx_entities_value_lower`
for exact lookups, and `idx_jobs_parent` plus `jobs_pkey` for the family.
Typed alias checks passed both ways at all three volumes with a different
entity type sharing the same literal as a negative control. No new index was
needed for these workloads.

The 10-report store retained its shared values. The 500- and 5,000-report
stores both kept their rare match, discarded one common value by the frequency
rule, and discarded one saturated lookup by the raw row cap. Every hostile
source reported its source cap and skipped its overlong value.

### Limits

- **256 source rows:** with the source cap raised to 1,024 at 5,000 reports,
  the hostile median rose from 19.83 to 63.44 ms, examining 894 instead of 126
  distinct eligible values and producing the same page. This is a latency
  and coverage tradeoff on large reports. No source was capped on the
  offline corpus.
- **256 rows per exact spelling:** increasing this to 2,048 at 5,000 reports
  raised the hostile median to 22.67 ms and left the displayed page unchanged.
  The cap also bounds repeated rows within one report, where a document count
  alone may stay low. A saturated spelling discards its normalized value and
  exposes the limit in the response.
- **1,024 UTF-8 bytes per value:** enough to show complete evidence without
  sending large command lines or dismembered values. PostgreSQL discards the
  tested 500,000-byte input before reading it into the comparison. The
  781 comparable corpus rows had a maximum value of 224 bytes and no size
  exclusions. At the contract maximum of 20 reports and five previews,
  evidence values contain at most 100 KiB of unescaped UTF-8 before JSON framing.
- **Frequency:** disable filtering below 20 analysed reports. At larger sizes,
  start discarding at 10% of the analysed store, with a floor of 10 reports
  and a denominator capped at 1,000. This gives cutoffs of 50 and 100 at
  the 500- and 5,000-report measurements and preserves the two-report alias
  and IoC matches. The ceiling bounds both the cohort read and the number
  of suggestions a single surviving value can support.
- **750 ms per SQL statement:** a margin above the observed latency, exercised
  with a real conflicting PostgreSQL lock. This is a work bound for SQL, not
  a transport or connection-establishment service-level objective.
- **10 default / 20 maximum reports and five evidence previews:** contract
  bounds on the page and evidence. The preview has a count of the full
  evidence found by the comparison. Filenames are limited to 240 characters
  for display.

## Offline corpus

Eight in-house reports and all 16 AnnoCTR dev reports were ingested in a
separate measured schema. The offline inputs were Stage 1 text, Stage 2
deterministic extraction and Stage 2b gazetteer matches. Extracted rows were
stored as shipping pending rows; this was not a human review or a run of
the model-assisted extraction and verification stages.

For each source the production comparison requested up to 20 suggestions.
Pairs were deduplicated without regard to direction and grouped by their
strongest shared evidence.

| Pair category | Strong | Medium | Weak alone |
|---|---:|---:|---:|
| In-house ↔ in-house | 3 | 14 | 0 |
| AnnoCTR dev ↔ AnnoCTR dev | 1 | 21 | 0 |
| Cross-corpus | 0 | 27 | 0 |
| **Total** | **4** | **62** | **0** |

No source, lookup or result page hit its cap. Turning off frequency filtering
also returned 66 pairs. Lowering its floor from 10 to five returned 27 pairs
(4 strong, 23 medium), excluding 14 source/value combinations; the current
floor retains the additional possible leads for analysts in this small corpus.
The local pair list and
reproduction script are `measure_694.tsv` and `measure_694.py` in the wave's
coordination folder. These counts describe the suggestions produced, not the
number of correct or false links. That distinction needs human review.
