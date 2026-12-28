"""Issue #1791 — an inline base64 image, one word of 133 376 characters, reached GLiNER whole and took 14.7 GB."""
from __future__ import annotations

import pytest

from pipeline import stage2e_gliner
from tests.test_issue_1245 import _FakeTokenizer, _tokens

BLOB = "![](data:image/jpeg;base64," + "Zq7/" * 33_000 + ")"
PROSE = "The group sent a lure to the ministry. " * 60


def _windows(text: str) -> list[tuple[str, int]]:
    return list(stage2e_gliner._iter_chunks(text, _FakeTokenizer()))


def test_no_window_passes_the_budget_when_a_word_does():
    windows = _windows(f"{PROSE}{BLOB} {PROSE}")
    assert max(_tokens(_FakeTokenizer(), t) for t, _ in windows) <= stage2e_gliner._CHUNK_TOKENS


def test_the_long_word_is_still_read_in_full_with_an_overlap():
    text = f"{PROSE}{BLOB} {PROSE}"
    windows = _windows(text)
    assert all(text[offset:offset + len(t)] == t for t, offset in windows)
    end = 0
    for t, offset in windows:
        assert not text[end:offset].strip()                 # nothing but spaces between two windows
        end = max(end, offset + len(t))
    assert end >= len(text.rstrip())
    inside = [offset for _, offset in windows if len(PROSE) < offset < len(PROSE) + len(BLOB)]
    size = max(len(t) for t, _ in windows)
    assert all(b - a < size for a, b in zip(inside, inside[1:], strict=False))


def test_a_name_across_the_cut_of_a_text_without_spaces_is_whole_in_one_window():
    """Chinese and Japanese prose has no spaces: the whole paragraph is one word."""
    first = _windows("报" * 5000)[0][0]
    text = "报" * (len(first) - 3) + "海莲花组织" + "告" * 4000
    assert any("海莲花组织" in t for t, _ in _windows(text))


def test_a_text_without_a_long_word_keeps_its_windows(monkeypatch):
    expected = _windows(PROSE * 5)

    def refuse(*args):
        raise AssertionError("no word of this text is too long")

    monkeypatch.setattr(stage2e_gliner, "_pieces", refuse)
    assert _windows(PROSE * 5) == expected and len(expected) > 5


@pytest.mark.parametrize("overlap", [0, 320, 5000])
def test_any_overlap_setting_ends(monkeypatch, overlap):
    monkeypatch.setattr(stage2e_gliner, "_OVERLAP_TOKENS", overlap)
    monkeypatch.setattr(stage2e_gliner, "_CHUNK_TOKENS", 20)
    assert _windows("x" * 400)[-1][0].endswith("x")
