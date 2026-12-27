- **The in-house gold can carry more fields, all optional (#933).** The role of an indicator or of a named entity, dates,
  the status of a relation, the sentence that gives a type, and a relation stated through "the group" or "it".
  `python -m evaluation.gold_fields` checks them, says what is left to annotate and compares two annotators. A field that
  nobody annotated has no score, never zero.
- **How to rebuild the in-house set on another machine (#933):** the fingerprint of each source, what may not be shared,
  and a check of the files.
