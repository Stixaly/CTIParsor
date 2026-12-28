- **A reference such as "the group" is also read in French (#951).** With `COREF_RESOLUTION` on, "ce groupe", "le
  maliciel" and "il" are resolved, and a reference that the model leaves out between two possible names is kept as
  ambiguous. The option stays off by default: a test on 68 annotated relationships shows no gain.
