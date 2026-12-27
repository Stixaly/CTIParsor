"""#1759 — a word that a PDF cuts at the end of a line is one word for the citation checks."""
import time

import pytest

from pipeline.evidence_span import locate, stated_in, words

HYPHENS = ("\u2010", "\u2011", "\u00ad")
QUOTE = "The report was written with threat intelligence companies in May"


def _cut(hyphen: str, end: str = "\n") -> str:
    return f"Intro.\nThe report was written with threat intelligence com{hyphen}{end}panies in May. The end."


@pytest.mark.parametrize("hyphen", HYPHENS)
@pytest.mark.parametrize("end", ["\n", " \n  ", "\r\n"])
def test_an_exact_quote_of_a_cut_word_is_found_and_located(hyphen, end):
    text = _cut(hyphen, end)
    assert stated_in(QUOTE, words(text))
    span = locate(QUOTE, text)
    assert span.exact and text[span.start:span.end] == text[text.index("The report"):text.index(". The end")]


@pytest.mark.parametrize("compound", ["third-party", "third party"])
def test_each_cut_of_a_sentence_is_read_on_its_own(compound):
    text = "Kits.\nThe two com\u2011\npanies and a third\u2011\nparty vendor sell the ex\u2011\nploit. End."
    quote = f"The two companies and a {compound} vendor sell the exploit."
    assert stated_in(quote, words(text))
    span = locate(quote, text)
    assert span.exact and text[span.start:span.end] == text[6:-5]


def test_a_quote_with_one_wrong_word_is_located_by_its_right_part():
    text = "The two com\u2011\npanies and a third\u2011\nparty vendor sell the ex\u2011\nploit in Asia."
    span = locate("The two companies and a third-party vendor sell the exploit in Europe", text)
    assert not span.exact and text[span.start:span.end].endswith("ploit in")


def test_a_hostile_text_and_quote_stay_cheap():
    text = "a\u2011\n" * 40_000
    start = time.perf_counter()
    assert not stated_in("a " * 300 + "b", words(text))
    assert time.perf_counter() - start < 5


def test_a_quote_that_copies_the_cut_is_still_found():
    assert stated_in("threat intelligence com\u2011\npanies in May", words(_cut("\u2011")))


@pytest.mark.parametrize("quote", [
    "The report was not written with threat intelligence companies in May",
    "The report was written with threat intelligence company in May",
])
def test_a_quote_the_report_does_not_say_stays_refused(quote):
    assert not stated_in(quote, words(_cut("\u2011")))


def test_a_text_without_a_cut_word_has_one_reading():
    assert words("A third\u2011party kit, 2\u2011\n3 files.") == " a third party kit 2 3 files "
