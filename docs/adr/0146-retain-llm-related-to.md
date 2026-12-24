# ADR-0146: A generic `related-to` that nobody decided waits for review

**Status:** Accepted (2026-12-24, the maintainer's choice, #1509: in service, delivered with #1153 and measured)
**Date:** 2026-12-23
**Deciders:** maintainer
**Relates to:** [ADR-0082](0082-what-the-model-could-not-decide-waits-for-an-analyst.md) (the held state this
reuses), [ADR-0058](0058-decision-provenance.md) (who decided a row),
[ADR-0013](0013-graph-completion.md) (a held triple is not built back),
[ADR-0090](0090-enriching-an-existing-stix-bundle.md) (the analyst's own bundle),
[ADR-0111](0111-reviewed-only-export-and-bundle-verdict.md) (the export modes)

## Context

`related-to` says that two objects have a link, and not which one. STIX 2.1 allows it between any two objects, so it is
what Stage 4 writes when it has nothing better. A row ends as `related-to` in three ways:

| Origin | What happened |
|---|---|
| `asked` | the model answered `related-to` itself |
| `unknown_verb` | the model wrote a verb STIX does not have |
| `not_suggested` | the model's verb exists, but STIX does not list it for these two types |

Counted on a recorded run of version 1.1 ([the measurement](../eval/related-to-1153.md)), these relationships are wrong
95 times in 100: 9 right and 193 wrong, 38 % of all the false relationships. No origin is much better than another
(7 of 75 `asked`, 2 of 127 `not_suggested`), so none deserves to ship by default.

## Decision

1. **Held, for the three origins.** A row that ends as `related-to` and that nobody decided is held for review
   (ADR-0082): stored pending, with its quote, the verb the model wrote and one of three reasons
   (`pipeline/generic_relations.py`). It is neither deleted nor shipped.
2. **What still ships.** A `related-to`:
   - accepted or created by an analyst, or copied from the decision of an earlier run;
   - set by an enabled pinned rule of the relationship policy, which is the operator's decision;
   - received in the analyst's own STIX bundle (ADR-0090).

   Kept by default (`default`) or by the auto-accept policy (`auto_policy`) is not a decision. A `legacy` acceptance
   may be an analyst's, so it stands.
3. **Stage 4 decides.** The final verb depends on the types the two ends resolve to and on the policy, and only Stage 4
   knows both. It leaves the row out, records it in the mapping ledger (`dropped`, `held_for_review`, the reason in
   `detail`) and returns it to its caller. The run and the rebuild both pass a `GenericReview` that names the rows
   somebody decided; a caller that passes none, a benchmark for instance, holds nothing.
4. **The rows say what the bundle holds.** The job store receives the rows before Stage 4 runs. What Stage 4 held is
   written to them in the transaction that publishes the bundle, so Review never shows as shipped a row that did not
   ship. An export on demand publishes nothing and writes nothing.
5. **A rebuild applies the rule to older reports.** Their undecided `related-to` go back to review the first time their
   bundle is rebuilt. A stored bundle does not change until then.
6. **A held row is judged again at each rebuild.** When a rule written since, or a corrected entity type, names the
   link, the row ships again without a click.
7. **One gesture to correct it.** Choosing a precise verb on the card accepts the row (`human_bulk`, as any
   correction). The card offers the verbs STIX lists for the two types; a verb STIX refuses for them still ships as a
   `related-to`, as every correction does, since somebody read it. Accepting the card as it is ships a
   `related-to`. A group can be rejected at once; a group accept still skips held rows, as ADR-0082 decided.
8. **The long-distance step proposes no `related-to`** (Stage 4c, off by default). Its edges have no row to review, so
   the proposal is refused in the ledger with the reason `generic_link`, unless a pinned rule sets the verb.

## Alternatives considered

- **Delete them** (rejected): 9 were right, and the 127 that lost their verb often name a real pair.
- **Remove `related-to` from the prompt** (rejected here): the model would pick a precise verb it has no evidence for,
  and the two other origins would remain. It can be measured later.
- **Ship them with a low confidence** (rejected): OpenCTI imports a relationship whatever its confidence.
- **Hold by a threshold tuned on the measurement** (rejected): the in-house set measures, it does not tune (ADR-0060).
  The rule follows from what the verb means.
- **A migration that marks the stored rows** (rejected): the final verb is not in the row, and SQL cannot compute it.

## Consequences

- Bundles hold fewer relationships: about 25 fewer per report on the measured set, up to 49.
- Review has as many cards more. The relationship rail counts them, filters them and rejects them in one click.
- A right `related-to` is lost until someone accepts it.
- With fewer edges, more groups of objects are unconnected: when it is enabled, the long-distance step has more
  questions to ask the model.
- The reasons are matched as text. Changing one leaves the rows already held under the old wording out of points 6
  and 7.
