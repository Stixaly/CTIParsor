"""scripts/check_doc_links.py (#1611): a link whose destination is in angle brackets
and holds a space is read, so a broken one is reported."""
from __future__ import annotations

from scripts.check_doc_links import check_text


def test_an_angle_bracket_link_with_a_space_is_checked(tmp_path):
    links, problems = check_text("docs/a.md", "[x](<b c.md>)\n", {"docs/a.md"}, tmp_path)

    assert links == 1
    assert problems == [(1, "b c.md", "no such tracked file")]


def test_an_angle_bracket_link_to_a_tracked_file_passes(tmp_path):
    links, problems = check_text("docs/a.md", "[x](<b c.md>)\n", {"docs/a.md", "docs/b c.md"}, tmp_path)

    assert (links, problems) == (1, [])


def test_a_plain_link_is_still_read(tmp_path):
    links, problems = check_text("docs/a.md", "[x](b.md)\n", {"docs/a.md"}, tmp_path)

    assert links == 1
    assert problems == [(1, "b.md", "no such tracked file")]
