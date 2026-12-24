# ADR-0151: An IoC association needs a sentence, a row or a title of the report

**Status:** Accepted (2026-12-24, the maintainer's choice, #1509: in service, delivered with #1144 and measured)
**Date:** 2026-12-23
**Deciders:** maintainer
**Relates to:** [ADR-0082](0082-what-the-model-could-not-decide-waits-for-an-analyst.md) (the held state this
reuses), [ADR-0146](0146-retain-llm-related-to.md) (undecided `related-to`), ADR-0116 (the role of an observable),
ADR-0095 (legitimate values), ADR-0060 (measure before and after)

## Context

The model links observables to threats in its `ioc_associations` list, without a quote. Stage 4 shipped each of them
as an `indicates` relationship. On the recorded 1.1 run ([the measurement](../eval/ioc-layout-1144.md)), 144 of the 183 were wrong, and nothing told the analyst
which words the link came from.

In a report the link is often the page itself: a table row that holds a hash and a malware name, or a list under a
title that names one malware. There is no sentence to quote.

## Decision

1. **Stage 3i** runs after Stage 3 and before Stage 3r. It calls no model, so it also runs when Stage 3 did not. It
   can be turned off like the others (`PIPELINE_DISABLED_STAGES=3i`): the associations then ship as before.
2. **An association is kept with its evidence**: the sentence, else the row, else the title that holds both names.
   The exported `indicates` carries that text in `x_evidence_text`. The mapping ledger records what it is
   (`basis`) and its line in the report.
3. **A row or a title that names one threat gives the association** when the model left it out. The threat is one the
   run extracted: malware, threat actor or campaign.
4. **Nothing is deduced** when the row or the title names several threats, when two rows of the value disagree, or
   when the name only stands inside a value (`nikowiper.exe`). The stage report lists these cases with their line.
5. **An association without evidence is held** (ADR-0082): stored pending with its reason, out of the bundle until an
   analyst accepts it. The observable and its Indicator still ship.
6. **The role of the observable and the list of legitimate values keep the last word.** Stage 4 applies them to
   every association, whatever its evidence.
7. **Words that deny are no evidence.** A sentence, a row or a title that holds a negation, in English or in French,
   supports nothing, nor does a pair the model read as denied: the association is held. A sentence is evidence whatever
   it says otherwise, and on the recorded run the six associations a sentence supports are wrong; they ship with it.
8. **The evidence is never asked of the model.** The three fields are left out of the answer schema, and ignored in
   an answer that carries them.

## Consequences

- On the recorded run: 53 `indicates` instead of 183, 31 right instead of 39. Precision goes from 0.21 to 0.58 and
  recall from 0.64 to 0.51.
- The review queue grows by the held associations. A row that gives the same link takes it out of the queue.
- An association an analyst accepts ships without `x_evidence_text`: nothing in the report links the two, and the
  decision is the reason. Rejected, it stays out of every rebuild. Its Indicator ships in both cases.
- A report analysed before this decision keeps its associations when its bundle is rebuilt: they carry no evidence,
  and only a new analysis looks for it.
- The strings and the metadata of a detection rule are code, not rows: the hashes of a YARA rule named after a malware
  give no link, and the model's association is held.

## Alternatives considered

- **Ask the model for a quote per association.** There is no sentence to quote in a table, and the list of values in
  a prompt is bounded (#1408).
- **Drop the associations without evidence.** 19 of the 152 were right: an analyst can still accept them.
