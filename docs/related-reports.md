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
| `state` | `matches`; `no_matches` (values were compared, none qualified); or `nothing_to_compare` (no distinct value was left to compare: the report had none, or every one was excluded). |
| `reports` | At most `limit` ranked reports, each with `job_id`, plain-text `filename`, `counts` by strength, and an `evidence` preview of up to five `{entity_type, value, strength}` objects. Counts include values outside the preview. |
| `truncated` | More reports qualify than `limit`. It is decided from the ranking before the filenames are read, so a report deleted in between does not hide the others. No exact total is calculated. |
| `source_limited` | The report has more than 256 typed, shipped entity rows of the three strengths; only the first 256 rows (strongest first) were read. Rows are counted, not distinct values: 257 rows of one value set this flag. |
| `compared_values` | Distinct typed values compared, after the benign, common and lookup-limit exclusions (the spelling budget included). Weak values count here even though they cannot propose a report on their own. |
| `excluded` | Counts for `benign`, `common`, `oversized`, `blank`, `probe_limited`, `reruns` and `identical_imports`. No excluded value is returned. |

Malformed and unknown IDs answer 404. The ID may be written in upper case, with
or without hyphens, or as a `urn:uuid:` string; it is read as the same report.
A report that has not reached `for_review`, `reviewing` or `completed` answers
409. Invalid limits answer 422.

A comparison that cannot be completed answers 503 with
`Could not compute related reports`. It means one of two things: the database
raised an error (for example it is unreachable, or a lock was not granted in
time), or a statement of the comparison ran longer than 750 ms and was
cancelled. It never means that nothing is related: an empty list is always a
completed comparison.

## How suggestions are ranked

Only entities satisfying `pipeline.decisions.SHIPS` on both sides contribute:
an accepted row, or a pending row without a hold reason. A rejected or held
row is never evidence. A review decision changes the next comparison without
waiting for a bundle rebuild.

Values are compared as stored, with these rules:

- **Most values** (domains, email addresses, registry keys, literal names,
  tools, techniques and the like): ASCII letters are compared without case.
  The evidence shows them in lower case. Other letters are compared exactly, so `İ.invalid` and `i.invalid` are
  different values, and so are a KELVIN SIGN and a `k`.
- **URLs:** the scheme and host are compared without ASCII case, when the host
  is plainly a host: letters, digits, dots, hyphens, underscores, an optional
  port, or an IPv6 address in brackets. The user info, the path, the query and
  the fragment are exact. The authority ends at the first `/`, `?`, `#` or
  backslash, and everything from there on is exact, so `evil.com\Payload.exe`
  and `evil.com\payload.exe` are different. A URL is compared exactly as a whole
  when it has no scheme, when its scheme, user info or host is not plain ASCII,
  or when its host is not plainly a host. The evidence shows the scheme and host
  in lower case and the rest as stored.
- **Mutexes and command lines:** exact, including case.
- **Actor and malware names:** typed ATT&CK aliases. A name whose alias
  resolves to the same ATT&CK identity is compared with all its spellings. A
  name that cannot be resolved uniquely stays literal. An ATT&CK alias is shown
  under its canonical name when that name resolves to the same identity, and
  under its ATT&CK identifier otherwise. The shipped gazetteer has no non-ASCII
  alias spelling.
- **Campaign names:** literal. The shipped gazetteer does not define campaign
  aliases.

Stored entity types are kept distinct: the same literal under two types is not
evidence (for example an actor and a malware with the same name).

- **Strong:** hashes, domains, IPs, URLs, email addresses, registry keys,
  mutexes and command lines.
- **Medium:** actors, intrusion sets, malware, campaigns and CVEs.
- **Weak:** tools and techniques. Weak evidence alone cannot propose a report.

Reports are ordered by descending counts of strong, then medium, then weak
values, then increasing sum of the values' document frequencies, then job ID.
Evidence is ordered by strength, increasing document frequency, type, then
value. Only candidates with at least one strong or medium shared value are
proposed.

**Document frequency** counts distinct documents, and it is the frequency used
for the common-value rule, the ranking's sum and the evidence order. The source,
its rerun family and its identical imports are one document (the source's).
Every other candidate holding the value counts as the document its fingerprint
(`source_sha256`) identifies, or as its own document when it has no fingerprint.
A rerun copies its parent's fingerprint, so several runs of one report, and
several identical imports of it, count once.

**Known limit.** Several runs of one candidate report are still listed as
separate suggestions. They count as one document only when they carry a
fingerprint. Imports stored before fingerprints were introduced (schema version
31) have none, and neither do the runs of such a report, so each of those counts
on its own. A value shared only by such runs can therefore become common. Seen
from that report its runs are one family, and seen from another report they are
several documents: near the threshold, the link can show in one direction only.

**Reruns and identical imports** are not related reports. A candidate in the
source's rerun family (`parent_job_id`, in either direction, recursively) is
counted as `reruns`. A candidate with the same `source_sha256` as the source is
counted as `identical_imports`. Family takes precedence if both apply. Imports
stored before fingerprints were introduced cannot match on one. These two counts
include only candidates that shared a strong or medium value.

## Comparison limits and exclusions

The route reads up to 256 source entity rows ordered by strength and entity ID.
It skips values above 1,024 UTF-8 bytes (`oversized`) and blank values
(`blank`); both count rows. `benign` (recognised by `benign_reason`), `common`
and `probe_limited` count distinct typed values.

Each value is looked up through an indexed lookup of its lower-cased spelling.
A lookup reads up to 256 rows of any type and review state; a spelling with more
rows is skipped and its value is counted in `probe_limited`. Rejected rows count
towards that raw limit but are not evidence and do not count towards document
frequency.

The route also looks up at most 256 spellings per comparison, strongest values
first. A value whose spellings do not fit the remaining budget is skipped and
counted in `probe_limited`; a smaller value after it can still be looked up.

**Common values.** Frequency filtering starts at 20 analysed reports. A value is
common when its document frequency reaches the larger of a floor and one tenth
of the analysed cohort, rounded up:

- floor 10 for strong evidence;
- floor 5 for medium and weak evidence.

The cohort is the analysed reports, read sequentially from `jobs` up to 1,000
rows, so a value held by 100 analysed reports is common however large the store
is. Common values are counted in `common` and do not propose reports. The
evidence for an excluded value is not shown.

Filenames are capped at 240 characters, the last being an ellipsis.

## Known limits

- **Lookup limit.** Copies of a report, identical imports and rejected rows all
  count towards the 256-row limit of a spelling. When more than 256 rows hold one
  spelling, a true link through that value is hidden. The answer shows it only
  as one more `probe_limited`, without the value.
- **Shared-value reports.** A report written to share values with many others is
  proposed beside each of them. The comparison does not judge intent.
- **Common values.** A value held by 100 analysed reports is common however large
  the store is, because the cohort is capped at 1,000 reports.
- **Runs.** See the document frequency paragraph above.

The comparison runs in one transaction with a 750 ms PostgreSQL statement
timeout, and with `plan_cache_mode` set to `force_custom_plan`; both settings
are local to that transaction. Each comparison issues seven statements (BEGIN,
two `set_config`, the source read, the match, the candidate read and the
filename read) and a commit. The number of statements does not depend on the
size of the report; the measurement counted seven in every synthetic case.
Client connection settings still govern establishing a database connection.
See the [evaluation](eval/related-reports-694.md) for the measured cost and
limitations.
