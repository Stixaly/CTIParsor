- **Each change has its own changelog file, `changelog.d/<issue>.md`.** Every pull request used to add its
  entry at the same place in `CHANGELOG.md`, so each merge put the others in conflict.
  `scripts/release.py prepare` moves the files into the release's section and deletes them.
