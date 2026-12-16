# #975 — Object alias replay

The local audit replays 8 in-house reports and the 16 AnnoCTR dev texts through
Stage 4 using cached extraction rows. In-house inputs come from
`inhouse-bundle-0.6.0`; AnnoCTR rows come from `nerswap-e2e-base`. Stage 1 reads
the in-house source files, and both sets are refanged. The replay makes no
model calls and uses identical inputs for the feature and Windows `git archive`
of `origin/main` (`76976f84`). It uses the Stage 4 reference harness's
canonicalization of random IDs and build times. The report texts, audit
sentences, and full replay bundles stay local.

| Decision | In-house (8) | AnnoCTR dev (16) |
|---|---:|---:|
| Emitted (ATT&CK, attested in text) | 7 | 8 |
| Refused: ambiguous ATT&CK form | 1 | 0 |
| Refused: review snapshot unavailable | 2 | 2 |
| Refused: generic or short | 7 | 7 |
| Refused: fragment is not a name | 1 | 0 |
| Refused: other object owns the name | 9 | 2 |

With an explicitly empty withheld-name snapshot for a second, offline audit,
the four candidates held for lack of a snapshot gain aliases. The remaining
counts are unchanged; no novel text-only alias ships on these inputs. The
explicit-name guard refused a competing object name and an explanatory fragment.
The ordinary-word policy excluded incidental terms. Multiple objects claiming
an ATT&CK spelling (including software in both the malware and tool lists)
blocked that spelling on both objects.

Compared with `origin/main`, only `aliases` changed in the 24 replay bundles
(4,215 objects): 12 objects gained aliases with the normal caller behavior,
16 with the audit snapshot. The ledger gained only `object_aliases`.
Of the seven reference bundles, only `apt_report` gained an alias and a
corresponding ledger entry.

The shipped gazetteer contains at most 16 spellings per ATT&CK identity,
including the canonical name; its longest spelling is 31 characters. The
generated alias list is capped at 16 values, and explicit candidates over
64 characters are refused. Tests exercise 17 and 1,000 candidate names and
overlong inline candidates. For 10 KB, 100 KB and 1 MB of repeated hostile alias
lists, the alias pass took median 12.3 ms, 119.1 ms and 1.151 s, respectively
(five samples per size under WSL). This measures the new pass in isolation.

The replay has no authoritative set of names already in OpenCTI. It measures
what would be sent; OpenCTI import and deduplication are checked separately.
