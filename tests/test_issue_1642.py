"""Issue #1642 — whether a name lies in a URL is read in one pass over the text.

Each "://" starts a URL that ends at the next blank, or at a closing bracket the URL
does not open. Read again from every "://" and for every name, a long run without a
blank took a time that grows with the square of its length.
"""
import pytest

from pipeline import gazetteer_context
from pipeline.gazetteer_context import embedded


def _embedded(text: str, name: str) -> bool:
    start = text.index(name)
    return embedded(text, start, start + len(name))


@pytest.mark.parametrize("text, inside", [
    ("see https://example.com/?q=Silence today", True),
    ("see https://example.com/x)Silence today", False),
    ("(see https://example.com/a(b)-Silence)", True),
    ("https://example.com/a(b))-Silence", False),
    ("http://a.example/(www.b.example)-Silence", True),    # the inner URL has ended, not the outer
    ('"https://example.com/","Silence"', False),
    ("https://example.com\u2028Silence", False),
    ("https://example.com) http://b.example/?Silence", True),
    ("Silence at https://example.com/", False),
])
def test_a_name_is_in_the_url_that_runs_over_it(text, inside):
    assert _embedded(text, "Silence") is inside


def test_many_names_and_many_urls_in_one_run_are_read_once(monkeypatch):
    marks = 0
    pattern = gazetteer_context._URL_MARK

    class Counting:
        @staticmethod
        def finditer(text):
            nonlocal marks
            for mark in pattern.finditer(text):
                marks += 1
                yield mark

    monkeypatch.setattr(gazetteer_context, "_URL_MARK", Counting)
    text = "a://" * 2000 + ")" + "(play)" * 2000
    starts = [i + 1 for i in range(len(text)) if text.startswith("(play)", i)]
    assert not any(embedded(text, start, start + 4) for start in starts)
    assert marks == 2000 + 1 + 2 * 2000
