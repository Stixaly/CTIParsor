# ADR-0156: A statement and a denial of one relationship are not merged

**Status:** Accepted (2026-12-26, the maintainer's choice, #1406)

**Date:** 2026-12-26

**Deciders:** maintainer

**Relates to:** [ADR-0063](0063-relationship-dates-keep-what-the-source-said.md) (dates, §6 the merge),
[ADR-0119](0119-the-assertion-status-of-a-relationship.md) (the assertion status),
[ADR-0082](0082-what-the-model-could-not-decide-waits-for-an-analyst.md) (the held state),
[ADR-0154](0154-relationship-score-and-review.md) (the reasons to wait for review)

## Context

> Orion used Nacre in 2022.
>
> In 2025, researchers established that Orion had not used Nacre that year.

Both sentences give the same source, verb and target. Up to now, the merge of the chunks grouped relationships by those
three values. It kept the copy with the longer quote, then gave it the dates of both. The bundle could say that Orion did not
use Nacre in 2022, or that it did in 2025. The report says neither. Which one came out depended on the length of the
quotes, and on the order of the passages when they were equal.

## Decision

1. **The polarity is part of what makes two relationships copies of one claim.** Copies that agree are merged as before:
   the better quote, and the dates of all. A statement and a denial never exchange a quote, a date or a status.
2. **When the report says both, the statement ships and the denial waits for review.** The statement keeps its own dates.
   The denial is stored pending with its quote, its dates and the reason `another passage states this relationship`
   (ADR-0082). Neither the order of the passages nor the length of the quotes changes the result.
3. **A denial that nothing contradicts ships, marked `denied`**, as ADR-0119 decided. A statement that the verification
   could not decide does not count as a contradiction: it waits for review with its own reason, and the verified denial ships.
4. **The pipeline draws no chronology from the two.** It does not turn "used in 2022, not in 2025" into an end date.
5. **To export the denial, the analyst rejects the statement and accepts the denial.** With both accepted, the statement
   ships: one bundle carries one relationship for one triple.
6. **Stage 4, the alias merge (4b) and the merge with a STIX bundle the analyst supplied (ADR-0090) follow the same rule.** Two rows can name one threat differently: a passage states
   a relationship of APT29 and another denies it of Cozy Bear. Both rows resolve to one object. The denial is then left
   out, whatever the order of the rows, and gives the statement neither its dates nor its quote. The mapping ledger lists
   it as `dropped`, reason `opposite_polarity`.

7. **The same goes for two passages that differ in certainty, or in who says it** (added on 2026-12-27, to be confirmed by
   the maintainer). "Orion uses Nacre" and "Orion may use Nacre" are no longer merged. One relationship ships: the
   certain one before the probable one, then the hypothetical one; at equal certainty, what the report says itself
   before what it attributes to a third party. It keeps its own quote and dates. The other is stored pending with the reason
   `another passage says this with more certainty`. In Stage 4 and the alias merge, the ledger reason is `weaker_assertion`.

The rule holds whether the two passages carry disjoint dates, the same date or none: a missing date does not say that the
periods are the same.

## Options considered

| Option | Why not |
|---|---|
| Export both relationships | Nothing is hidden. But two relationships have the same source, verb and target: their identifier, computed from those three values, would have to change, and OpenCTI would receive two opposite links between the same objects |
| Keep the one with the better quote | The length of a quote does not say which passage is right |
| Hold both | A report that states a relationship would lose it from the bundle because of one denial, which the model may have misread |

## Consequences

- The denial is not in the bundle while the statement is. The review lists it with its quote, and the number of held denials is counted
  in the run's statistics (`rel_opposite_assertion_held`, and `rel_weaker_assertion_held` for rule 7).
- Rule 7 adds a review card each time a report repeats a claim with less certainty, or first attributes it to someone.
  How often is not measured.
- A claim that the verification could not decide used to disappear when another chunk verified the same triple. It now disappears
  only when the verified claim has the same polarity, and is as sure or surer.
- The denials that the evaluation counts in a bundle (`negatives_v2`, #1407) no longer include those that the report
  also contradicts: the bundle carries the statement. The effect on the in-house set is not measured.
- No table, column or STIX property changes. Reports already processed keep their rows.

## Not covered

- **A denial left out in Stage 4 is not put back in review.** The merge of the chunks compares names as written. A
  denial under another name of the same threat is therefore an ordinary row: only the ledger, and the graph that reads
  it, say why it is not in the bundle.
- **A target built from the report's lists.** A country or sector the report lists gives a `targets` relationship with no
  quote. A denial of it that has a quote still replaces it, as any quoted row does.
- **Bundles already built** are not reported as out of date: the registry of bundle changes has no line for this one yet.
- **The period, and two third parties.** A current and a past claim are still merged, with the dates of both and the
  period of the better quote. So are the same claims of two named third parties: the name kept is that of the better quote.
- **A STIX bundle the analyst supplied.** Its relationships carry no status, so a doubtful claim still joins them.
- **Whether the model reads a polarity correctly.** This rule changes what is done with it, not how it is read.
