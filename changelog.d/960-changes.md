- **A bench changes one thing in a sentence and looks at what Stage 3d makes of it (#960).**
  `python -m evaluation.assertion_changes_960` changes the date, the certainty, the source or the group that a sentence
  names, and leaves the relationship as it is. Stage 3d sees denials, sources and "the latter", but it takes a use that is
  over for a denial. Figures in `docs/eval/relation-checks-960.md`.
  A test now follows a relationship that rests on "the group" from the text to the rebuilt bundle (#951, #1332).
