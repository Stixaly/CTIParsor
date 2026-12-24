"""Every ADR has one row in docs/adr/README.md, with the status its own file gives (#1509)."""
from __future__ import annotations

import re
from collections import Counter
from pathlib import Path

ADR_DIR = Path(__file__).resolve().parents[1] / "docs" / "adr"
_ROW = re.compile(r"^\| \[(\d{4})\]\(([^)]+)\) \|.*\| ([^|]+) \|$", re.MULTILINE)
_STATUS = re.compile(r"^\*{0,2}Status:?\*{0,2}:? *(.+)$", re.MULTILINE)
_WORDS = ("Accepted", "Proposed", "Rejected", "Superseded", "Deprecated")


def _files() -> dict[str, Path]:
    return {path.name[:4]: path for path in sorted(ADR_DIR.glob("[0-9][0-9][0-9][0-9]-*.md"))}


def _rows() -> list[tuple[str, str, str]]:
    return _ROW.findall((ADR_DIR / "README.md").read_text(encoding="utf-8"))


def _word(status: str) -> str:
    """The decision a status line starts with."""
    return next((word for word in _WORDS if status.strip().lstrip("*").startswith(word)), status)


def test_no_number_is_used_twice():
    numbers = Counter(path.name[:4] for path in ADR_DIR.glob("[0-9][0-9][0-9][0-9]-*.md"))
    assert [number for number, count in numbers.items() if count > 1] == []


def test_every_adr_has_one_row_that_links_its_file():
    listed = [(number, link) for number, link, _ in _rows()]
    assert sorted(listed) == [(number, path.name) for number, path in _files().items()]


def test_the_index_gives_the_status_of_the_file():
    wrong = {}
    for number, _, listed in _rows():
        text = _files()[number].read_text(encoding="utf-8")
        found = _STATUS.search(text)
        assert found, f"ADR-{number} has no Status line"
        if _word(found.group(1)) != _word(listed):
            wrong[number] = (found.group(1)[:80], listed[:80])
    assert wrong == {}
