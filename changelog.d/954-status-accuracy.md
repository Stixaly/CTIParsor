- **The status of a claim has a first measure of its accuracy (#954).** `python -m evaluation.assertion_accuracy`
  compares the statuses of an exported bundle with the annotated ones. On five archived runs, 37 of the 270 claims
  shipped as "past" are annotated so: the model takes the past tense for the past. The behaviour does not change yet.
