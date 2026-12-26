"""#1682 — two figures with the same box on the same page keep the order find_figures gave them.

read_figures sorts its results on (page, top, x0); two candidates with an identical box tie, and
the sort is stable, so their order was the order their reads finished in.  The ordinals of the
injected figures follow that order.  Here the first candidate's read finishes last, and the
result must still list it first.
"""
from __future__ import annotations

import pytest

from pipeline import stage1f_figures
from pipeline.stage1f_figures import FigureCandidate, read_figures
from pipeline.vlm import FigureRead


def _read() -> FigureRead:
    return FigureRead(kind="screenshot", verbatim_text=["line"], edges=[], iocs=[],
                      provider="fake", model="m", elapsed_s=0.0, error=None)


class _Backend:
    name = "fake"
    model = "m"
    max_concurrency = 2

    def available(self) -> bool:
        return True

    def read_figure(self, png: bytes, prompt: str = "") -> FigureRead:
        return _read()


@pytest.fixture()
def same_box(monkeypatch):
    first = FigureCandidate(page=1, bbox=(10, 10, 110, 110), area_ratio=0.1)
    second = FigureCandidate(page=1, bbox=(10, 10, 110, 110), area_ratio=0.1)
    monkeypatch.setattr(stage1f_figures, "find_figures", lambda path: [first, second])
    monkeypatch.setattr(stage1f_figures, "render_crop",
                        lambda path, cand, dpi=150: b"png-first" if cand is first else b"png-second")
    # The reads are handed back in the reverse order of the candidates, whatever the threads do.
    monkeypatch.setattr(stage1f_figures.concurrent.futures, "as_completed", lambda futures: reversed(list(futures)))
    monkeypatch.setattr(stage1f_figures, "_context_bands", lambda path, cands: {})
    return first, second


def test_identical_boxes_keep_the_order_of_find_figures(same_box):
    first, second = same_box

    results = read_figures("fake.pdf", _Backend())

    # Identity, not equality: the two candidates have the same fields.
    assert len(results) == 2
    assert results[0][0] is first and results[1][0] is second
