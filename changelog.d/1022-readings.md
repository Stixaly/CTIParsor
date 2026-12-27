- **Every relationship of a run read in its report (#1022).** Two AI models read the 346 relationships of an in-house run.
  Of the 222 that the annotation does not hold, 131 are right for a reader, mostly victims, detection rules and other
  spellings of a name. The precision a reader sees is 0.70, where the published measure gives 0.36. The page
  `docs/eval/relation-readings-1022.md` gives the agreement, the verdicts by class and the limits.
  `python -m evaluation.relation_readings_1022` computes the figures again. No score and no default changes.
