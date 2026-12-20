- **CI: a new commit on a pull request cancels the runs of the commit it
  replaces.** The CI, CodeQL and Fuzzing workflows no longer queue checks for
  commits nobody will merge. Runs on `main`, scheduled runs and releases are
  never cancelled.
