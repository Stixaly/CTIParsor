# First trial of the review with a person: the rules, fixed beforehand (issue #946)

Written on 2026-12-28, before any session. The results are in
[review-pilot-results-946.md](review-pilot-results-946.md). A change to these rules after the first
session is written here with its date and its reason.

## What the trial answers

1. How long does a person take to turn an extracted report into a bundle they would send?
2. What does the review correct, and what is still wrong after it?
3. Which types of object and relationship are corrected the most?

It is a first point of reference. It does not compare two versions of the product, and one person says nothing about
analysts in general.

## The reports

| Order | Report | Size of the text | Why |
|---|---|---:|---|
| 1 | `danfoss-cold-chain-2026` | 13,000 characters | short, few relationships |
| 2 | `wiz-agentic-attacks-2026` | 20,000 characters | many indicators |
| 3 | `sekoia-apt29-watering-holes-2026` | 34,000 characters | indicators, techniques and relationships |

The order goes from the shortest to the longest. The first one is therefore also the one where the person learns the
page: its time is given apart.

**The reviewer has seen a part of the annotations.** An AI annotated these reports, and the maintainer, who is the only
reviewer available, settled the doubtful cases. This makes the review easier than a real one, and the page of the
results must say it.

## Before the session

Whoever prepares the session, not the reviewer, does this for each report:

1. Load the report with the model and settings that the qualification (#944) kept, on one commit. The page of the
   results names the three. The other settings stay at their default.
2. Name the file after the report, for example `danfoss-cold-chain-2026.pdf`. Every file of the annotated set is
   called `source`, and the table of the store finds the annotation by the name.
3. When the extraction is over, download the bundle and score it:

```text
python -m evaluation review-effort --bundle before-danfoss.json --doc danfoss-cold-chain-2026 \
    --gold data/eval/inhouse --json before-danfoss-score.json
```

4. Start only if the command printed the scores and the score file says `"guide_version": "3"`. The command stops with
   an error when the annotation is not found, or when the bundle cannot be read, was not validated or leaves the
   pending cards out. The state before the review cannot be rebuilt afterwards: an edited name replaces the former one.

**No session starts before these three reports are in `data/eval/inhouse`, with their source file and version 3 of the
annotation.** On the day of writing they are not: an older version is in another folder, and it would give other
figures without a warning. The score file keeps the hash of the annotation and the ATT&CK release: both must be the
same before and after.

## The session

One session per report, without the annotation at hand. The instruction is:

> Make this bundle one that you would send to a colleague. Refuse what the report does not say, correct what is badly
> named or typed, add what is missing if you see it. Stop when you would send it, or after 45 minutes.

- The person notes the time when they open the report and the time when they stop. The journal only starts at the first
  decision, so the reading before it is not in it.
- They may accept in bulk.
- They say in one or two sentences what took them the longest.
- A session cut by something else is kept, with the cut noted.

## After the session

1. Finalize the report and wait until its status is "completed" and the page no longer says that the bundle is older than
   the review. Then download the bundle from the page, which refuses an old one, and run the same command with other
   file names.
2. Read the journal: `python -m evaluation review-effort --db <store> --job <id> --json effort-danfoss.json`.
3. List what is still wrong or missing in the bundle after the review, against the annotation. For each error, look in
   the store whether the page had a card for it: an error with a card was left by the review, one without a card was
   lost before it. An AI prepares the list. If it does not run on the machine, the page of the results says so.

## What is measured

| Measure | Source |
|---|---|
| Time between opening and stopping | noted by the person |
| Active time, pauses of more than 5 minutes | journal of the decisions |
| Refusals and edits by type, entities added with or without a passage | `corrections_par_type`, `ajouts` |
| Decisions, operations, share written as bulk | journal of the decisions |
| Cards decided one by one | journal: a minimum, a card read and left as it is leaves no trace |
| Precision and recall before and after: indicators, entities by type, techniques, relationships | the two bundles |
| Errors left after the review | the list above |

Three limits of the journal, known beforehand:

- Renaming or retyping a card that is still pending, and adding an entity, are no decisions. The audit log counts
  them, but the operations and the active time do not. The time noted by the person is therefore the one to quote.
- Correcting one card that was accepted automatically is written as bulk. The share in bulk is then too high.
- The counts by type say what was corrected, not how long each correction took.

## What makes a result usable

- The three sessions are published, also when the review does not improve the bundle.
- Each figure is given per report. No average over three reports is given as a result.
- No threshold and no setting changes because of this trial.
- The commands above send nothing out. The extraction sends the text of the report to the configured model.
