# #975 — Object aliases: measurements and checks

## Replay of the 24 reports

The replay runs 8 in-house reports and 16 AnnoCTR dev texts through Stage 4,
using cached extraction rows; no model is called. The base is `origin/main`
(`76976f84`, read with `git archive`); the current state is the working tree.
Both use the Stage 4 reference harness, which canonicalises random IDs and build
times. Report texts, sentences and full bundles stay local, and so does the list
of published aliases. Each published alias is an ATT&CK spelling of its object's
own identifier.

The replay calls Stage 4 directly with the two shapes of names a caller can pass:
`None` (the names are unknown; the pipeline run and the finalize never pass it)
and an empty mapping (a job with no row kept out and no deny row). The counts are
entries of `object_aliases` in the mapping ledger.

`None` (a spelling carried by a row publishes; others are `not_checked`):

| Decision | In-house (8) | AnnoCTR dev (16) |
|---|---:|---:|
| Emitted, written in the report | 8 | 7 |
| Emitted, carried by a shipping row | 0 | 1 |
| Refused: generic or short | 8 | 6 |
| Refused: other object owns the name | 4 | 2 |
| Refused: not checked (names unknown) | 5 | 1 |
| Refused: inside a URL | 0 | 1 |
| Refused: part of another object's name | 0 | 1 |
| Refused: ambiguous ATT&CK form | 0 | 0 |

Empty mapping:

| Decision | In-house (8) | AnnoCTR dev (16) |
|---|---:|---:|
| Emitted, written in the report | 13 | 8 |
| Emitted, carried by a shipping row | 0 | 1 |
| Refused: generic or short | 8 | 6 |
| Refused: other object owns the name | 4 | 2 |
| Refused: inside a URL | 0 | 1 |
| Refused: part of another object's name | 0 | 1 |
| Refused: ambiguous ATT&CK form | 0 | 0 |

Totals: **16 aliases on 13 objects** with `None`, **22 aliases on 17 objects**
with the empty mapping. The six spellings refused as not checked with `None`
(five in-house, one AnnoCTR) are the ones the empty mapping publishes; nothing
else differs between the two states. No ambiguous ATT&CK form occurs in these
reports; the ambiguous gazetteer forms are covered by tests.

Compared with `origin/main`, only `aliases` changes in the 24 bundles (4,215
objects): 13 objects gain aliases with `None`, 17 with the empty mapping. The
ledger gains only `object_aliases`. Of the seven reference bundles, only
`apt_report` gains an alias and its ledger entry.

In the empty-mapping state, the in-house report `apt44-mandiant-2024` gives the
same two aliases (`EMPYRE`, `PowerShell Empire`) to the malware and to the tool
both named `Empire`. They share one ATT&CK identifier, so the rule allows it; a
reader should check it.

The largest ATT&CK identity in the shipped gazetteer has 16 spellings including
its name, so the cap of 16 aliases is not reached by the shipped data.

## Timing

Input: one sentence of hostile text, with no `. ` and no blank line. The form
`Cozy Bear` is an ATT&CK alias of APT29. Each unit holds one occurrence of a
longer name `Cozy Bear Loader NNN` (an object of the bundle) and four bare
`Cozy Bear`. The text is cut at 10 KB, 100 KB and 1 MB, with one blocker name or
with 300 (the units cycle over them). Figures are medians of three runs of
`collect_object_aliases` alone, under WSL with the CI Python 3.14.

| Text | 1 blocker | 300 blockers |
|---|---:|---:|
| 10 KB | 0.0040 s | 0.0107 s |
| 100 KB | 0.0432 s | 0.0677 s |
| 1 MB | 0.551 s | 0.689 s |

Time grows with the text: ten times more text takes 10 to 13 times as long. An
earlier version of the pass was quadratic in the number of occurrences; these
figures are for the current pass. They describe this input on this machine and
are not a bound.

Ledger size: each entry keeps a window of at most 300 characters on each side of
its spelling (`SENTENCE_CAP`, the window the review uses for a mention). A
report of 1,200 characters with 29 entries gives a ledger of 26,883 characters.
The bound is per entry, `2 x 300 + the spelling + 6`, and does not depend on the
size of the report. A bound of five times the report cannot hold for a short,
dense sentence with one window per entry.

## OpenCTI import

The check ran on a throwaway OpenCTI instance, platform `7.260930.0`, with the
client pycti `7.260930.0`, using the project's import script
(`scripts/opencti_import_bundle.py`). That script imports the bundle the way the
worker does, reads the platform back, and imports a second time.

Bundles hold invented names: one malware and one threat actor per step, each
with one alias, an identity and a Report. The names carry a numeric suffix
(2002, 3003, 4004) and remain on that instance.

1. **Nothing there before.** `Velkarn Ossuary 2002` (malware) with alias
   `Pell Marrowind 2002`, and `Ondrel Sable 2002` (threat actor) with alias
   `Ketch Halcyon 2002`. One object of each name carries its alias. The second
   import adds no object. All checks passed.
2. **Only an object named like the alias exists.** Before the step: malware
   `Pell Marrowind 3003` and threat actor `Ketch Halcyon 3003`. After importing
   `Velkarn Ossuary 3003` (alias `Pell Marrowind 3003`) and `Ondrel Sable 3003`
   (alias `Ketch Halcyon 3003`), each existing object was **renamed** to the
   bundle's name, and its old name became its alias. No object was added, and the
   second import adds none. All checks passed.
3. **Both exist separately.** Before the step: malware `Velkarn Ossuary 4004` and
   `Pell Marrowind 4004`, threat actors `Ondrel Sable 4004` and `Ketch Halcyon 4004`.
   After the import the two malware stay separate, and the bundle's alias is not
   added to the object named `Velkarn Ossuary 4004`; the same holds for the threat
   actors. The protocol's check reports "two objects match the bundle's name or
   alias": these are the two separate objects, and the check fails by design.

A wrong alias could therefore rename an existing object, which is why only ATT&CK
spellings are accepted. Not measured here: the relationships of a renamed object,
and ATT&CK aliases imported into this instance (the probes use invented names).

## Open points

- A row whose name has inner runs of spaces (`Cozy   Bear`) does not attach to
  its ATT&CK object in Stage 4, whose name lookup strips and lowercases only. It
  ships as a separate object with those spaces. This is Stage 4's existing naming,
  left as it is; only aliases change in this feature.
- A caller that passes no names (`None`: scripts, the replay) refuses a spelling
  that no shipping row carries as `not_checked`. The pipeline run and the finalize
  pass the names of the rows they keep out, and the active deny rows.
