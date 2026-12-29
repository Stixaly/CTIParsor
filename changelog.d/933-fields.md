- **The in-house gold can carry more fields, all optional (#933).** The role of an indicator or of a named entity, dates,
  the status of a relation, the sentence that gives a type, and a relation stated through "the group" or "it".
  `python -m evaluation.gold_fields` checks them, says what is left to annotate and compares two annotators. A field that
  nobody annotated has no score, never zero.
- **How to rebuild the in-house set on another machine (#933):** the fingerprint of each source, what may not be shared,
  and a check of the files.
- **`inhouse-score --from bundle` gives a score to each optional field (#933)**, under `fields`: the four words of the status
  of a relationship, its start and end, and whether an IoC becomes an Indicator as its role says. Beside it, what the
  usual value alone would get. A field that nobody annotated, or that the bundle does not hold, has a null score and the reason.
- **A gold that an AI prepared is no longer called `human` by `python -m evaluation agreement` (#933)**, once it says
  `"prepared_by": "ai"`: its side reads `ai-assisted`.
