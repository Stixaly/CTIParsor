# First trial of the review with a person: the results (issue #946)

Sessions of 2026-12-29, read on 2026-12-30. The rules were fixed the day before, in
[review-pilot-protocol.md](review-pilot-protocol.md). One reviewer, the maintainer. Three reports, one session each.

## In short

- **The review removes wrong names well.** The names that are not in the annotation fall from 19 to 5, from 24 to 12
  and from 31 to 8 (Danfoss, Wiz, Sekoia, here and below).
- **It adds nothing.** No entity was added and none was retyped, although 10, 17 and 21 annotated elements were still
  missing at the end. Most of them had no card on the page.
- **It lets the automatic decisions through.** Nearly all the wrong techniques left had been accepted automatically.
- **On relationships it finds more and lets more noise in.** The annotated relationships shipped go from 0 to 1, from 3
  to 4 and from 7 to 14. The others go from 16 to 16, from 3 to 6 and from 48 to 99: the reviewer accepted 103 cards that
  the page was holding back.

## Conditions

| | |
|---|---|
| Code | `a4b98d96743274d27f2b71bbbf56266942cdd4a8` |
| Model | `mistral-5-nano` on a local vLLM server, the configuration of ADR-0159: temperature 0.6, seed 13, reasoning on |
| Other settings | default, automatic acceptance included |
| Annotation | version 3 of the guide, ATT&CK 19.2; the same files before and after (same hash) |
| Exported bundles | validated, mode `all`, up to date with the review |

**What differs from the rules:**

- The order was the reverse of the one planned: Sekoia, then Wiz, then Danfoss. The longest report is therefore the one
  where the reviewer learned the page.
- The reviewer has not given the times noted by hand, nor what took the longest. The times below come from the journal.
- The three texts are longer than the protocol says: 16,379, 22,102 and 39,476 characters once extracted.
- The extraction ran with the small spaCy model and without `google-re2`, which the shipped image has.

## Time and actions

| | Sekoia | Wiz | Danfoss |
|---|---:|---:|---:|
| First recorded change to last rebuild of the bundle (min) | 19.2 | 7.9 | 6.0 |
| Active time, first to last decision (min) | 18.4 | 7.2 | 4.8 |
| Pauses of more than 5 minutes | 0 | 0 | 0 |
| Same time without the gaps of more than 1 minute | 10.6 | 4.2 | 3.5 |
| Cards on the page | 365 | 233 | 143 |
| Decisions, automatic ones included | 318 | 171 | 103 |
| Operations of the reviewer | 210 | 71 | 86 |
| Share of the reviewer's decisions written as bulk | 11.4 % | 0 % | 10.5 % |
| Decided one by one | 177 | 67 | 74 |
| Decided only in bulk | 17 | 0 | 9 |
| Entities accepted automatically, never decided by the reviewer | 104 | 97 | 16 |
| Entities refused | 57 | 27 | 17 |
| Entities added | 0 | 0 | 0 |
| Names or types edited | 0 | 0 | 0 |
| Relationships left without a decision | 2 | 32 | 16 |

The journal starts at the first decision: what was read before it is not counted. The time in the journal is a minimum.
The choice of the pause matters: with 1 minute instead of 5, the longest session loses almost half of its time.
Its relationships then take 4.1 minutes, less than its entities.

**Where the time goes.** The gap before each decision, added up over the sessions, is the only cost the journal gives.
It also holds the reading of the report. Per session: entities 6.6, 6.1 and 3.9 minutes, relationships 11.8, 1.1 and
0.9 minutes (Sekoia, Wiz, Danfoss). A relationship took 1.5 to 2.2 seconds at the median, an entity 1.5 to 3.1 seconds.
Most cards were decided at a glance, without time to read the passage again.

**What was refused.** Refusals written in the journal, those undone later included:

| | Sekoia | Wiz | Danfoss |
|---|---:|---:|---:|
| Infrastructure | 22 | 11 | 5 |
| Malware | 19 | 9 | 4 |
| Location | 8 | 2 | 1 |
| Identity | 5 | 2 | 3 |
| Threat actor | 3 | 1 | 4 |
| Technique | 3 | 2 | 1 |
| IPv4 address, tool, campaign | 0 | 3 | 2 |
| Relationships, lines deleted included | 19 | 8 | 0 |

## Before and after

Each cell reads right / superfluous / missing, against the annotation.

| | Sekoia before | Sekoia after | Wiz before | Wiz after | Danfoss before | Danfoss after |
|---|---|---|---|---|---|---|
| Indicators | 40 / 13 / 1 | 40 / 13 / 1 | 74 / 4 / 0 | 74 / 4 / 0 | 3 / 28 / 0 | 3 / 28 / 0 |
| Names (actor, malware, tool, campaign) | 5 / 31 / 3 | 5 / 8 / 3 | 2 / 24 / 7 | 2 / 12 / 7 | 4 / 19 / 2 | 4 / 5 / 2 |
| Techniques (parent) | 18 / 10 / 9 | 17 / 9 / 10 | 16 / 2 / 9 | 16 / 1 / 9 | 7 / 5 / 4 | 6 / 5 / 5 |
| Relationships written in the report | 7 / 48 / 14 | 14 / 99 / 7 | 3 / 3 / 2 | 4 / 6 / 1 | 0 / 16 / 4 | 1 / 16 / 3 |

"Superfluous" means not annotated, which is not always wrong. The annotation leaves out the victims (`targets`) and the
reading of other runs found that [more than half of the relationships counted as wrong were right](relation-readings-1022.md).
Without the victims, the superfluous relationships go from 29 to 76, from 1 to 6 and from 10 to 15.

## What is left after the review

For each element left, whether the page had a card for it, and who decided. The counts are those of the "after" columns.

| Superfluous, still shipped | Sekoia | Wiz | Danfoss |
|---|---:|---:|---:|
| Accepted by the reviewer | 64 | 14 | 41 |
| Accepted automatically or by default, never touched | 53 | 9 | 13 |
| Shipped without a card of its own | 12 | 0 | 0 |

| Missing | Sekoia | Wiz | Danfoss |
|---|---:|---:|---:|
| No card at the end | 17 | 11 | 6 |
| Proposed under another type or direction | 2 | 6 | 3 |
| Refused by the reviewer, although annotated | 2 | 0 | 1 |

- **Techniques.** 14 of the 15 superfluous ones were accepted automatically. The review refused two annotated techniques
  that the bundle had, one in Sekoia and one in Danfoss.
- **Names.** Eight names are annotated as another type than their card (a tool shown as malware in six cases). The
  reviewer never changed the type of a card, and most of these had been accepted automatically.
- **Indicators.** Not one of them changed. In Danfoss, the 28 superfluous ones are IPv4 addresses and AS numbers of the report that the
  annotation does not call malicious. The reviewer accepted them all.
- **Relationships.** The page holds back a relationship it doubts, and says why. The reviewer accepted 103 of them and
  refused 16. Nine of the 103 are annotated as they are, and 17 more link the right two objects with another type.
  Two reasons cover just over half of the 103: STIX does not list the verb for these two types, or the model gave no
  precise relationship. These ship as `related-to`.
- **Lost by the review.** Two annotated `uses` relationships of Sekoia were in the bundle before the review and are not
  in it after. They count above as having no card at the end.

## What it says for the next work

These are leads from three sessions, not proofs. No threshold and no setting changes because of this trial.

1. **What is missing has to be shown.** A reviewer who works through the cards does not look for what has none. The marks
   on the passages that gave nothing (#1381) came after these sessions, and were not on the page.
2. **The automatic acceptance deserves a look for techniques**, since nobody reads them again.
3. **The reason for holding a relationship back does not weigh enough.** 87 % of the held relationships that got a
   decision were accepted (#667 and #1153 deal with the same relationships).
4. **Changing a type must be as quick as accepting.** It was never done.

## Limits

- One person, three reports: nothing here holds for analysts in general.
- The reviewer had settled the doubtful cases of the annotation, so they had already seen a part of the answers. A real
  review is harder.
- There is no session without the aids (automatic acceptance, sorting). This trial cannot say what the aids bring.
- The journal does not say which cards were read and left as they were.
- An AI, which also wrote these annotations, prepared the list of the errors left. It ran on a hosted service, not on
  the machine of the installation. The three reports are public.

## Doing it again

```text
python -m evaluation review-effort --bundle after.json --doc <report> --gold data/eval/inhouse --json after-score.json
python -m evaluation review-effort --db <store> --job <id> --json effort.json
```

The bundles, the scores and a copy of the store stay on the maintainer's machine: they hold the text of the reports.
