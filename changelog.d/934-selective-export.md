- **No estimator sorts the relationships better than the shipped score (#934).**
  `python -m evaluation.selective_export_934` compares the score with Platt, isotonic and logistic fits on reports they
  never saw, and simulates export, review and rejection. Read by two AI models, 82 % of the relationships scored 90 or
  more are right, 70 % from 80 to 89, and nearly none below. An aim of 90 % reaches 67 % on new reports. The scores and
  the defaults do not change. `docs/eval/selective-export-934.md` gives the curves, the intervals and the number of
  reports each promise would take.
