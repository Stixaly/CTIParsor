- **Two blind readings of the relationships counted as wrong (#1022).** Two AI models read the reports for the 222
  relationships that the in-house annotation does not hold. 132 of them are right for a reader, mostly victims, detection
  rules and other spellings of a name. The precision a reader sees is about 0.69, where the published measure gives 0.36.
  The page `docs/eval/relation-readings-1022.md` gives the agreement, the verdicts by class and the limits.
  `python -m evaluation.relation_readings_1022` computes the figures again. No score and no default changes.
