# First trial of the review with a person: the rules, fixed beforehand (issue #946)

Written on 2026-12-28, before any session. The results go to another page. A change to these rules after the first
session is written here with its date and its reason.

## What the trial answers

1. How long does a person take to turn an extracted report into a bundle they would send?
2. What does the review correct, and what is still wrong after it?
3. Which kinds of error take the most operations?

It is a first point of reference. It does not compare two versions of the product, and one person says nothing about
analysts in general.

## The reports

Three reports, extracted once with the qualified configuration and not touched since:

| Order | Report | Size of the text | Why |
|---|---|---:|---|
| 1 | `danfoss-cold-chain-2026` | 13,000 characters | short, few relationships |
| 2 | `wiz-agentic-attacks-2026` | 20,000 characters | many indicators |
| 3 | `sekoia-apt29-watering-holes-2026` | 34,000 characters | indicators, techniques and relationships |

The order goes from the shortest to the longest. The first one is therefore also the one where the person learns the
page: its time is given apart.

**The reviewer has seen a part of the annotations.** An AI annotated these reports, and the maintainer, who is the only
reviewer available, settled the doubtful cases. They did not annotate the reports themselves. This makes the review
easier than a real one, and the page of the results must say it.

## Before the session

- The default settings: automatic acceptance from 0.90, no filter chosen in advance.
- `python -m evaluation review-effort --db <store> --gold <gold> --json before.json`: the field `livre` is the quality
  of what would ship without a review. An edited name replaces the former one in the store, so this cannot be computed
  afterwards.

## The session

One session per report, without the annotation at hand. The instruction is:

> Make this bundle one that you would send to a colleague. Refuse what the report does not say, correct what is badly
> named or typed, add what is missing if you see it. Stop when you would send it, or after 45 minutes.

- The person notes the time when they open the report and the time when they stop. The journal only starts at the first
  decision, so the reading before it is not in it.
- They may accept in bulk. It counts as one operation, and never as cards read one by one.
- They say in one or two sentences what took them the longest.
- A session cut by something else is kept, with the cut noted.

## What is measured

| Measure | Source |
|---|---|
| Time between opening and stopping | noted by the person |
| Active time, pauses of more than 5 minutes | journal of the decisions |
| Operations, decisions, share decided in bulk | journal of the decisions |
| Cards decided one by one | journal: a minimum, a card read and left as it is leaves no trace |
| Refusals and edits by type, additions with or without a passage | journal and audit log |
| Precision and recall before and after, entities and relationships | `livre` in the two reports of the command |
| Errors left after the review | each one read: was it visible on the page, or not? |

`python -m evaluation review-effort` gives all but the first and the last. The scores use the annotation of these
reports, prepared with an AI. The types it does not cover are not scored.

## What makes a result usable

- The three sessions are published, also when the review does not improve the bundle.
- Each figure is given per report. No average over three reports is given as a result.
- No threshold and no setting changes because of this trial.
- Nothing leaves the installation: the store is local and the command only reads it.
