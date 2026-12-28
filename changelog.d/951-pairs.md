- **A reference such as "the group" is also read in French (#951).** With `COREF_RESOLUTION` on, "ce groupe", "le
  maliciel" and "il" are resolved, and "the group", when the model leaves it out between two possible names, is kept as
  ambiguous. An empty "it" ("it is reported that") no longer sends a relationship to review. The option stays off by
  default: a test on 68 annotated relationships shows no gain.
