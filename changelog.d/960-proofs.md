- **What the proof of a relationship looks like is counted (#960).** `python -m evaluation.proof_forms_960` sorts the
  annotated quotes by the names they hold: 260 of 383 do not hold both. `negative_cases --llm auto` asked a real
  model about the negative cases of #670: the gain of `STIX_VERIFY_HOLD_NON_STATEMENT`, simulated before, is not found.
