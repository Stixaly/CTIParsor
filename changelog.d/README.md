# Changelog entries

One file per change, named after its issue: `1234.md`. Two pull requests then
never write the same line, so merging one does not put the other in conflict.
Do not edit `CHANGELOG.md`: `scripts/release.py prepare` moves these entries
into the release's section and deletes the files
([docs/releasing.md](../docs/releasing.md)).

The file holds the entry as it will read in the changelog:

```markdown
- **What changed, in one sentence (#1234).** What it means for someone who
  runs CTIParsor. Continuation lines are indented by two spaces.
```

- It opens with a bullet; every other line is a bullet or indented under one.
- The bold title is what the release notes list when they are too long.
- No relative link: it would break once in `CHANGELOG.md`. Write the full URL,
  or name the file.
- A second entry for the same issue is a second bullet, or `1234-detail.md`.

`python scripts/release.py unreleased` prints what the next release would ship,
and fails on a malformed file; `tests/test_release.py` checks it in CI.
