# #975 — Object alias replay (lot 1)

The local audit replays 8 in-house reports and the 16 AnnoCTR dev texts through
Stage 4 with cached extraction rows. In-house inputs come from
`inhouse-bundle-0.6.0`; AnnoCTR rows come from `nerswap-e2e-base`. Stage 1 reads
the in-house source files, and both sets are refanged. The replay makes no model
calls and gives identical inputs to the feature (uncommitted working tree of
`feat/975-object-aliases`, on `76976f84`) and to `origin/main` (`76976f84`,
through `git archive`). It uses the Stage 4 reference harness's canonicalization
of random IDs and build times. The report texts, audit sentences, and full replay
bundles stay local, and so does the list of published aliases, which was read
locally: each is an ATT&CK spelling of its object's own identifier.

The production caller does not yet pass `withheld_entity_names`, so the replay
measures two states: `None` (unknown snapshot, the production default today) and
an empty mapping (the snapshot of a job that has no rejected or held row). The
counts are numbers of ledger entries in `object_aliases`.

`None` (spellings carried by a row publish; others are `not_checked`):

| Decision | In-house (8) | AnnoCTR dev (16) |
|---|---:|---:|
| Emitted, written in the report | 8 | 7 |
| Emitted, carried by a shipping row | 0 | 1 |
| Refused: generic or short | 8 | 6 |
| Refused: other object owns the name | 4 | 2 |
| Refused: not checked (no snapshot) | 5 | 1 |
| Refused: inside a URL | 0 | 1 |
| Refused: part of another object's name | 0 | 1 |
| Refused: ambiguous ATT&CK form | 0 | 0 |

Empty mapping (a complete snapshot with no such row):

| Decision | In-house (8) | AnnoCTR dev (16) |
|---|---:|---:|
| Emitted, written in the report | 13 | 8 |
| Emitted, carried by a shipping row | 0 | 1 |
| Refused: generic or short | 8 | 6 |
| Refused: other object owns the name | 4 | 2 |
| Refused: inside a URL | 0 | 1 |
| Refused: part of another object's name | 0 | 1 |
| Refused: ambiguous ATT&CK form | 0 | 0 |

The six spellings that the `None` state refuses as not checked (five in-house, one
AnnoCTR) are the ones the empty mapping publishes. Nothing else changes between
the two states.
No ambiguous ATT&CK form was written in these reports, so that reason never
occurs here; the 23 ambiguous gazetteer forms are covered by tests.

Compared with `origin/main`, only `aliases` changed in the 24 replay bundles
(4,215 objects): 13 objects gained aliases in the `None` state and 17 with the
empty mapping. The ledger gains only `object_aliases`. Of the seven reference
bundles, only `apt_report` gains an alias and its ledger entry.

The shipped gazetteer's largest ATT&CK identity has 16 spellings including its
name, so the cap of 16 aliases is not reached by the shipped data. The test
lowers the constant to exercise it. For 10 KB, 100 KB and 1 MB of repeated hostile
text, the alias pass took a median 4.7 ms, 51.1 ms and 549 ms (five samples per
size, under WSL, the Python of the CI image). This measures the new pass alone.

The replay has no authoritative set of names already in OpenCTI. It measures what
would be sent; OpenCTI import and deduplication are checked separately.
