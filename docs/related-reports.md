# Related reports

Open **Related reports** from a report's review toolbar. A suggestion shows
the values the two reports share. This is a way to find evidence to inspect;
sharing values does not establish attribution.

## API

`GET /api/jobs/{job_id}/related?limit=10` requires `reader` when authentication
is enabled. Reports are shared within the team (ADR-0097). `limit` is an
integer from 1 to 20, default 10. The rate limit is 120 requests per minute
per socket address, as for search; clients behind the same reverse proxy
share a bucket. The route answers 429 if the bucket is exceeded.

A successful response contains:

| Field | Meaning |
|---|---|
| `state` | `matches`, `no_matches` (compared values, no qualified match), or `nothing_to_compare` (no value remained eligible). |
| `reports` | Ranked reports, each with `job_id`, plain-text `filename`, `counts` by strength, and an `evidence` preview of up to five `{entity_type, value, strength}` objects. Counts include values outside the preview. |
| `truncated` | There are additional qualified reports beyond the page. No exact total is calculated for the response. |
| `source_limited` | The report exceeded the source comparison limit. |
| `compared_values` | Number of distinct typed values after exclusions. Weak values count here even if they cannot propose a report on their own. |
| `excluded` | Counts for `benign`, `common`, `oversized`, `blank`, `probe_limited`, `reruns`, and `identical_imports`. No excluded values are returned. |

Malformed and unknown IDs answer 404. A report that has not reached
`for_review`, `reviewing`, or `completed` answers 409. A failed or timed-out
comparison answers 503; an unavailable comparison is never returned as an
empty success. Invalid limits answer 422.

## How suggestions are ranked

Only entities satisfying `pipeline.decisions.SHIPS` on both sides contribute:
an accepted row or a pending row without a hold reason. A review decision
can change the next comparison without waiting for a bundle rebuild.
Comparisons use whole stored values (the extractor stores IoCs refanged).
They use PostgreSQL lowercase for ordinary values and preserve the case of
URLs, mutexes and command lines. Actor and malware names use typed ATT&CK
aliases; a name that cannot be resolved uniquely stays literal. Campaign names
stay literal because the current gazetteer does not define campaign aliases.
Stored entity types are kept distinct.

- **Strong:** hashes, domains, IPs, URLs, email addresses, registry keys,
  mutexes and command lines.
- **Medium:** actors, intrusion sets, malware, campaigns and CVEs.
- **Weak:** tools and techniques. Weak evidence alone cannot propose a report.

Reports are ordered by descending counts of strong, medium, then weak values,
then increasing sum of the values' document frequencies, then job ID.
Evidence is ordered by strength, increasing frequency, type, then value.
Identical source fingerprints and members of the source's rerun family are
excluded. Family takes precedence if both rules apply. These counts include
only candidates with at least one usable strong or medium value. Imports
stored before fingerprints were introduced have no fingerprint match.

## Comparison limits

The route examines up to 256 source rows ordered by strength and entity ID.
It skips values above 1,024 UTF-8 bytes and blank values; those two exclusions
count rows. Benign, common and lookup-limit exclusions count distinct typed
values. An indexed exact spelling lookup accepts up to 256 rows: if another
row exists for any spelling, the entire normalized value is skipped and
reported as `probe_limited`. Rejected rows still count towards that raw
lookup limit, but do not count as evidence or towards document frequency.
Filenames are capped at 240 characters with an ellipsis.

`benign_reason` excludes recognised benign values. Frequency filtering starts
at 20 analysed reports. A value is common when it appears in at least
`max(10, ceil(min(analysed_reports, 1000) / 10))` distinct analysed reports.
This stops a widespread value from proposing arbitrary matches while
preserving a two-report match in a small store. Counts include the source and
are calculated before excluding reruns and identical imports. PostgreSQL
has a 750 ms statement timeout during comparison; client connection settings
still govern establishing a database connection. See the [evaluation](eval/related-reports-694.md)
for the measured cost and limitations.
