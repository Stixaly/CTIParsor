- **The role of an observable, the commands and the properties of the objects have a first measure (#958, #974, #975).**
  `python -m evaluation.annotated_fields` runs each rule alone against the optional annotations of the in-house
  reports. The annotations are provisional, decided by an AI and read by a person on a sample. No default changes: no
  property reaches the precision of 0.80 that ADR-0139 asks for, and 3 commands out of 46 are found.
