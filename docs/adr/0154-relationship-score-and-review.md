# ADR-0154: The score of a relationship does not decide its review

**Status:** Accepted (2026-12-24, the maintainer's choice, #1509: in service, measured on recorded bundles (#1364))

**Date:** 2026-12-23

**Deciders:** maintainer

**Relates to:** [ADR-0134](0134-confidence-score-policy.md) (what a confidence is, and its cap),
[ADR-0082](0082-what-the-model-could-not-decide-waits-for-an-analyst.md) (the held state),
[ADR-0146](0146-retain-llm-related-to.md) (generic `related-to`),
[ADR-0151](0151-ioc-associations-need-evidence.md) (indicators the report links to nothing),
[ADR-0060](0060-evaluation-protocol.md) (no tuning on the in-house set)

## Context

A relationship that the report states keeps the score the model gave it, most often 90 to 100. In the bundles of 1.1, 28 %
of those are right. #1364 asks whether a relationship should wait for review because of its score, of the quote it lacks
or of the way it was produced, once #1153 and #1144 have done their part.

[The measurement](../eval/relation-review-1364.md) replays nine candidate rules, fixed before any result was read, on
the bundles of 1.1 and on a new run of `main`. A threshold on the score lowers the F1 in both, and the score does not even mean
the same from one to the other. On the bundles of 1.1 a high score is right more often (88 of 180 at 90 or more, 28 of 126 below); on `main` the relationships
that the report states are right more often from 80 to 89 (50 of 87) than at 90 or more (72 of 172).

## Decision

1. **The score is a producer's score.** It says how sure the step that wrote the relationship was, not the chance that
   the relationship is right (ADR-0134). The card shows it, and the STIX
   `confidence` of the export comes from it: the same value when the relationship quotes its sentence, at most 89 when it
   does not.
2. **A relationship never waits for review because of its score.** No threshold is added, and none becomes a setting.
3. **It waits for a reason that can be read**, and only these:

   | Reason | Decided by |
   |---|---|
   | The verification (Stage 3d) gave no usable answer, or its quote is not in the text | ADR-0082 |
   | The quoted sentence is not a statement of the link: a recommendation, a generic example, what a third party says, a partial negation, a modality the sentence does not have, a context the verification does not give | #670, `REL_HELD_REASONS` |
   | A link the model only wrote as `related-to` | ADR-0146 |
   | The quoted sentence says "the group" (or another such expression) where two entities are possible, and names neither end it could mean; only with `COREF_RESOLUTION` on | #951, `AMBIGUOUS_REFERENCE_REASON` |
   | An indicator that no row, title or sentence of the report links to the threat | ADR-0151 |

   The card shows the reason and the quoted sentence.
4. **The review decision and the exported value are two things.** Accepting a relationship does not raise its
   confidence, and a low confidence does not hold it. Two decisions win over any reason to hold, at the run and at
   each rebuild: the one of an analyst, and a relationship received in the analyst's own bundle. A rule pinned by the
   operator releases a generic `related-to` only. It does not bring back a relationship that the verification or #1144
   holds: that one waits for its card (ADR-0013, amendment of 2026-10-26).
5. **The card says so.** The percentage carries a tooltip: it is a score, not the chance that the link is right.
6. **No default changes.**

## Alternatives considered

- **Hold what scores below 90** (rejected): the F1 goes from 0.372 to 0.352 on 1.1 and from 0.389 to
  0.293 on `main`, for 16 to 17 cards more per report.
- **Hold what has no quoted sentence** (not adopted): on `main` it raises the F1 from 0.389 to 0.420 and holds no right
  relationship. But 34 of the 50 it holds link a YARA rule to the malware in its title, which the annotation does not
  cover: they count as wrong without having been judged. The other 16 are transitive links, 13 of them counted wrong, too
  few to change a default. An operator who does not want the transitive ones sets
  `transitive` to false in the `completion` block of the relationship policy (ADR-0013).
- **Hold the verb `targets`** (not adopted): none was right, but the annotation holds a single one in 320.
- **Hold every relationship** (rejected): 40 cards more per report. The reviewed-only export (ADR-0111) already gives
  that to whoever wants it.

## Consequences

- The bundles do not change.
- Precision has to come from the extraction and the verification of relationships, not from a threshold.
- `python -m evaluation.relation_review_1364` measures a new candidate rule on any recorded run in under a minute.
