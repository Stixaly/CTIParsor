- **No estimator is shown to sort the relationships better than the shipped score (#934).**
  `python -m evaluation.selective_export_934` compares the score with Platt, isotonic and logistic fits on events they
  never saw, and simulates export, review and rejection. Read by two AI models, 80 % of the relationships scored 90 or
  more are right, 63 % from 80 to 89, and nearly none below. With the shipped score, an aim of 90 % exports 4
  relationships of 346, 2 of them right. The scores and the defaults do not change.
  `docs/eval/selective-export-934.md` gives the reliability, the intervals and the number of reports each promise would
  take.
