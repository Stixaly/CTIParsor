- **Why the shipped relationships are wrong, on four runs and two models (#1022).** For two AI models that read the reports,
  66 to 73 % of them are right, where the annotation alone says 32 to 39 %. Two causes hold 61 to 73 % of the errors in every
  run: the wrong type of a name, and a name that is no entity. About one transitive link in five is right.
  `python -m evaluation.relation_readings_1022 --run` applies the readings to any in-house run. Nothing changes in the
  product.
