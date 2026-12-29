- **The checks of a relationship are measured together, and a failed call is no longer counted as a refusal (#960).**
  `python -m evaluation.verifier_arms_960` compares no check, each check alone and the checks one after the other, on
  the same candidates, with the calls and the time. The candidates can also be the relationships of a run that readers
  judged. In `verifier-bench`, an answer that is missing or unreadable is shown as an error, and a relationship
  that Stage 3d marks denied or hypothetical no longer counts as kept.
  First figures in `docs/eval/relation-checks-960.md`: on judged relationships no check, alone or with
  the others, is shown to raise the precision.
  The check 3b of the bench now finds an address that the report writes "evil[.]com", as the product does.
  The bench also sent the prompts of long reports cut at 32,000 characters, without the question; it no longer does.
