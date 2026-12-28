- **The checks of a relationship are measured together, and a failed call is no longer counted as a refusal (#960).**
  `python -m evaluation.verifier_arms_960` compares no check, each check alone and the checks one after the other, on
  the same candidates, with the calls and the time. The candidates can also be the relationships of a run that readers
  judged. In `verifier-bench`, an answer that is missing or unreadable is shown as an error, and a relationship
  that Stage 3d marks denied or hypothetical no longer counts as kept.
  The bench also sent the prompts of long reports cut at 32,000 characters, without the question; it no longer does.
