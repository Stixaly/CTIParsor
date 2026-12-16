# #975 — Object aliases: replay, timing, OpenCTI check (lot 1)

## Replay of the 24 reports

The local audit replays 8 in-house reports and the 16 AnnoCTR dev texts through
Stage 4 with cached extraction rows. In-house inputs come from
`inhouse-bundle-0.6.0`; AnnoCTR rows come from `nerswap-e2e-base`. Stage 1 reads
the in-house source files, and both sets are refanged. The replay makes no model
calls. Its base is `origin/main` (`76976f84`, through `git archive`); the current
state is the worktree. Both use the Stage 4 reference harness's canonicalization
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

Totals: 16 aliases on 13 objects with `None`; 22 aliases on 17 objects with the
empty mapping. These are the counts measured before this round (16 and 22): the
round changes no alias in these 24 reports. The row cleaning, the wider key and
the shorter ledger sentence do not add or remove a spelling here. The six
spellings that `None` refuses as not checked (five in-house, one AnnoCTR) are the
ones the empty mapping publishes. Nothing else changes between the two states.

No ambiguous ATT&CK form was written in these reports, so that reason never
occurs here; the ambiguous gazetteer forms are covered by tests.

Compared with `origin/main`, only `aliases` changed in the 24 replay bundles
(4,215 objects): 13 objects gained aliases in the `None` state and 17 with the
empty mapping. The ledger gains only `object_aliases`. Of the seven reference
bundles, only `apt_report` gains an alias and its ledger entry.

The in-house report `apt44-mandiant-2024` gives the same two aliases (`EMPYRE`,
`PowerShell Empire`) to the malware and to the tool both named `Empire` in the
empty-mapping state. They share one ATT&CK identifier, so the rule allows it; it
is listed here for a reader to check, not checked by hand.

The shipped gazetteer's largest ATT&CK identity has 16 spellings including its
name, so the cap of 16 aliases is not reached by the shipped data. The test
lowers the constant to exercise it.

## Timing of the alias pass

Input: one sentence of hostile text with no `. ` and no blank line. The form
`Cozy Bear` is an ATT&CK alias of APT29; each unit is one occurrence of a longer
name `Cozy Bear Loader NNN` (an object of the bundle) followed by four bare
`Cozy Bear`. The text is cut at 10 KB, 100 KB and 1 MB, with one blocker name, or
with 300 (the units cycle over them). Figures are the median of 3 runs of
`collect_object_aliases` alone, under WSL with the CI Python 3.14.

| Text | 1 blocker, `HEAD` | 1 blocker, now | 300 blockers, `HEAD` | 300 blockers, now |
|---|---:|---:|---:|---:|
| 10 KB | 0.0080 s | 0.0049 s | 0.0556 s | 0.0114 s |
| 100 KB | 0.376 s | 0.0542 s | 0.883 s | 0.0687 s |
| 1 MB | 32.6 s | 0.693 s | 46.6 s | 0.796 s |

The ratio between the 2,000-name and 500-name runs of the review's probe
(`_blocker_run`, 4x the text) is 12.5 at `HEAD` and 4.2 now.

Ledger size. Each `object_aliases` entry keeps a window of at most 300
characters on each side of its spelling (`SENTENCE_CAP`, the review's mention
window). A report of 1,200 characters with 29 entries gives a ledger of 26,883
characters (44,137 at `HEAD`, which kept whole sentences). The bound is per
entry, `2 x 300 + the spelling + 6`, and does not depend on the report's size;
a bound of five times the report cannot hold for a short, dense sentence with
one window per entry.

These are measurements of this input on this machine, not a bound: `HEAD` grew
about 87 times for 10 times the text (1 blocker), the new pass about 13 times. The earlier
figures of this file (4.7 ms, 51.1 ms, 549 ms) came from another input and are
withdrawn.

## OpenCTI check (point 7)

Instance: the throwaway stack of `docker/opencti-test`, running platform
`7.260930.0`. Its `compose.yaml` pins `7.261210.0`: the running stack is not the
pinned one, and the results below are for `7.260930.0`. Client: pycti
`7.260930.0`, the venv that matches the running platform. With pycti
`7.261210.0` every object was refused (`customFieldValues` is an unknown field).

Bundles: invented names, one malware and one threat actor per step, each with one
alias, plus an identity and a Report (the protocol of `scripts/opencti_import_bundle.py`
requires one). Imports go through that script, which imports the way the worker
does and imports a second time. Names carry a numeric suffix (2002, 3003, 4004)
and stay on the throwaway instance.

1. **Nothing there before.** `Velkarn Ossuary 2002` (malware) with alias
   `Pell Marrowind 2002`; `Ondrel Sable 2002` (threat actor) with alias
   `Ketch Halcyon 2002`. One object of each name, with its alias. The second
   import adds no object. All checks passed.
2. **Only an object named like the alias exists.** Before the step: malware
   `Pell Marrowind 3003` and threat actor `Ketch Halcyon 3003`. The bundle has
   `Velkarn Ossuary 3003` (alias `Pell Marrowind 3003`) and `Ondrel Sable 3003`
   (alias `Ketch Halcyon 3003`). OpenCTI **renamed** each existing object to the
   bundle's name and kept its old name as an alias: `Velkarn Ossuary 3003` with
   alias `Pell Marrowind 3003`, and likewise for the threat actor. No object was
   added; the second import adds none. All checks passed.
3. **Both exist separately.** Before the step: malware `Velkarn Ossuary 4004` and
   `Pell Marrowind 4004`, threat actors `Ondrel Sable 4004` and `Ketch Halcyon 4004`.
   After the import the two malware objects are still separate, and the bundle's
   alias is not added to the object named `Velkarn Ossuary 4004`; the same for the
   threat actors. The protocol's check reports "two objects match the bundle's
   name or alias": that is these two separate objects, and the check fails on
   purpose.

**What this means.** OpenCTI matches objects on import by name and alias. A wrong
alias could therefore rename an existing object (step 2) into the bundle's name,
and the object's old name would then sit in its aliases. It cannot be undone by
the bundle. This is why only ATT&CK spellings of the object's own identifier are
accepted, and why a name of another object of the bundle refuses the alias.

Not measured here: the relationships of a renamed object, and an ATT&CK alias
imported into this instance (the probes used invented names).

## Open points

- The instance runs `7.260930.0`, while `docker/opencti-test/compose.yaml` and
  `requirements/requirements-opencti.txt` pin `7.261210.0`. Not changed here: it
  belongs to the OpenCTI check, not to this feature.
- A row whose name has inner runs of spaces (`Cozy   Bear`) does not attach to
  its ATT&CK object in Stage 4: its name lookup strips and lowercases only, so it
  ships as a separate object with those spaces. That is a pre-existing behaviour
  of Stage 4's naming, left alone because the expected change is aliases only.
  The collapse of inner spaces applies when the caller passes the names itself.
- With the snapshot unknown (`None`), a spelling the report writes that no
  shipping row carries is refused as `not_checked`. The worker does not pass the
  snapshot yet (its wiring waits for the Mistral merges).
