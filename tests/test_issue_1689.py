"""scripts/release.py changelog_fragments (#1689): an entry whose name does not
match changelog.d/*.md is refused, not left out of the release without a word."""
from __future__ import annotations

import pytest

from scripts.release import ReleaseError, changelog_fragments


def _fragments(root, *names):
    (root / "changelog.d").mkdir(parents=True, exist_ok=True)
    for name in names:
        if name.endswith("/"):
            (root / "changelog.d" / name.rstrip("/")).mkdir(exist_ok=True)
        else:
            (root / "changelog.d" / name).write_text("- **Entry (#7).** Text.\n", encoding="utf-8")


@pytest.mark.parametrize("name", ["1234.MD", "1234.md.bak", "sub/", "notes.txt"])
def test_an_entry_that_is_not_a_md_file_is_refused(tmp_path, name):
    _fragments(tmp_path, "7.md", name)

    with pytest.raises(ReleaseError, match=name.rstrip("/")):
        changelog_fragments(tmp_path)


def test_the_readme_and_the_conforming_entries_are_read(tmp_path):
    _fragments(tmp_path, "README.md", "7.md", "no-issue.md")

    assert sorted(changelog_fragments(tmp_path)) == ["changelog.d/7.md", "changelog.d/no-issue.md"]


def test_no_changelog_folder_means_no_fragments(tmp_path):
    assert changelog_fragments(tmp_path) == {}
