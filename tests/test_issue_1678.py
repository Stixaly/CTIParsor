"""#1678 — the furniture filter matches the box of an image, not its bytes.

The comment on REPEAT_PAGE_LIMIT said "an image whose bytes repeat"; find_figures never reads
the bytes before its triage, so the repeat key is (width, height, left edge).  These tests pin
what the code does: one box on three pages is dropped whatever the figures show, and the same
box on two pages, or another box on three, is kept.  A content hash would change that; the
choice is open (see the issue).
"""
from __future__ import annotations

from types import SimpleNamespace

import pytest

from pipeline import stage1f_figures

BOX = {"x0": 100.0, "x1": 400.0, "top": 100.0, "bottom": 400.0}


class _Pdf:
    def __init__(self, boxes_per_page):
        self.pages = [SimpleNamespace(width=595.0, height=842.0, images=list(boxes))
                      for boxes in boxes_per_page]

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def _find(monkeypatch, boxes_per_page):
    monkeypatch.setattr(stage1f_figures.pdfplumber, "open", lambda path: _Pdf(boxes_per_page))
    return stage1f_figures.find_figures("report.pdf")


def test_one_box_on_three_pages_is_furniture_whatever_it_shows(monkeypatch):
    assert _find(monkeypatch, [[BOX], [BOX], [BOX]]) == []


def test_one_box_on_two_pages_is_kept(monkeypatch):
    assert len(_find(monkeypatch, [[BOX], [BOX], []])) == 2


@pytest.mark.parametrize("shifted", [{"x0": 101.0, "x1": 401.0}, {"x0": 100.0, "x1": 420.0}])
def test_another_box_on_three_pages_is_kept(monkeypatch, shifted):
    other = {**BOX, **shifted}

    assert len(_find(monkeypatch, [[BOX], [other], [BOX]])) == 3
