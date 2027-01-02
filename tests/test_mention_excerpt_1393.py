"""The sentence quoted for a mention holds the value, however long the sentence (#1393)."""
from __future__ import annotations

import time

import pytest

from pipeline.entity_negation import hold_denied_names
from pipeline.markdown_text import collapse_whitespace
from pipeline.object_mentions import _MENTION_SENTENCE_MAX as LIMIT
from pipeline.object_mentions import MentionIndex, find_mentions
from pipeline.stage3_llm import LLMEnrichmentResult


def _quote(text: str, value: str) -> str:
    start = text.index(value)
    return MentionIndex(text).sentence_of(start, start + len(value))


def _held(text: str) -> bool:
    """Does the run hold Emotet as denied?  It reads the report, as api/worker.py does."""
    llm = LLMEnrichmentResult(malware_families=["Emotet"])
    hold_denied_names([], llm, text, "denied")
    return llm.malware_families == []


def test_a_sentence_within_the_limit_is_quoted_whole():
    assert _quote("First one. The  host\nevil.example.com was seen. Last.", "evil.example.com") \
        == "The host evil.example.com was seen."


def test_a_value_before_the_cut_keeps_the_start_of_the_sentence():
    text = "Emotet " + "word " * 200
    assert _quote(text, "Emotet") == collapse_whitespace(text)[:LIMIT].rstrip() + "…"


@pytest.mark.parametrize("gap", ["\n", "\r\n", "\n   "])
def test_every_value_of_a_list_is_in_its_quote(gap):
    values = [f"https://demo.example.com/a/{i}" for i in range(100)]
    text = "Indicators" + "".join(f"{gap}- {v}" for v in values)
    flat = collapse_whitespace(text)
    for value in values:
        start = flat.index(value) if value.endswith("/99") else text.index(value + gap)
        start = text.rindex(value) if value.endswith("/99") else start
        quote = MentionIndex(text).sentence_of(start, start + len(value))
        words = quote.strip("…").split()
        assert value in words                      # whole, not the start of a longer one
        assert " ".join(words) in flat             # the report's own words
        assert len(quote) <= LIMIT + 2


def test_the_cut_never_shows_half_a_neighbour():
    values = [f"host{i:03d}.example.com" for i in range(100)]
    quote = _quote("\n".join(values), values[60])
    assert quote.startswith("…") and quote.endswith("…")
    assert set(quote.strip("…").split()) <= set(values)


def test_the_last_value_has_no_ellipsis_after_it():
    values = [f"host{i:03d}.example.com" for i in range(100)]
    quote = _quote("\n".join(values), values[-1])
    assert quote.startswith("…") and quote.endswith(values[-1])


def test_a_value_across_the_cut_is_whole():
    for pad in range(LIMIT - 30, LIMIT + 3):
        assert "evil.example.com" in _quote("a" * pad + " evil.example.com " + "b " * 300, "evil.example.com")


def test_a_value_longer_than_the_limit_is_quoted_from_its_start():
    url = "https://demo.example.com/" + "x" * 900
    assert _quote("word " * 100 + url + " end", url) == "…" + url[:LIMIT] + "…"


def test_a_passage_over_two_sentences_is_quoted_by_its_first():
    text = "The loader calls evil.example.com. Then Orion came back."
    start = text.index("evil")
    assert MentionIndex(text).sentence_of(start, text.index(" came")) == "The loader calls evil.example.com."


def test_a_long_neighbour_without_blanks_is_left_out():
    quote = _quote("x" * 1000 + " evil.example.com " + "y" * 1000, "evil.example.com")
    assert quote == "…evil.example.com…"


def test_a_value_longer_than_the_limit_stays_on_one_line():
    value = "https://demo.example.com/" + "\n".join(["x" * 150] * 4)
    assert "\n" not in _quote("word " * 100 + value + " end", value)


def test_a_description_past_the_cut_holds_the_name():
    hosts = [f"host{i:03d}.example.com" for i in range(60)]
    [quote] = find_mentions("Indicators " + ", ".join(hosts), {"x": [hosts[-1]]})["x"]
    assert quote.startswith("…") and quote.endswith(hosts[-1]) and len(quote) <= LIMIT + 2
    [head] = find_mentions("Indicators " + ", ".join(hosts), {"x": [hosts[0]]})["x"]
    assert head.startswith("Indicators host000.example.com") and head.endswith("…")


def test_a_denial_past_the_cut_is_read():
    text = "Notes " + "filler word " * 60 + "and we did not observe Emotet in the intrusion."
    assert _held(text)


_FILLER = "the regional banks and utilities across several sectors were hit by loaders and droppers " * 5


@pytest.mark.parametrize("text", [
    f"Until 2021 the group ran campaigns {_FILLER}we did not observe Emotet in the intrusion.",
    f"Notes {_FILLER}we did not observe Emotet in the intrusion {_FILLER}until 2021.",
    f"We did not observe Emotet in the intrusion {_FILLER}until 2021.",
])
def test_the_words_an_excerpt_leaves_out_still_undo_the_denial(text):
    assert not _held(text)


def test_a_denial_in_a_list_too_long_to_read_whole_holds_nothing():
    assert not _held("We did not observe Emotet in the intrusion\n" + "- host.example.com\n" * 400)


def test_a_list_of_ten_thousand_values_is_quoted_quickly():
    values = [f"host{i:05d}.example.com" for i in range(10_000)]
    text = "\n".join(values)
    index = MentionIndex(text)
    width = len(values[0]) + 1
    begin = time.perf_counter()
    quotes = [index.sentence_of(i * width, i * width + width - 1) for i in range(len(values))]
    assert time.perf_counter() - begin < 5
    assert all(v in q for v, q in zip(values, quotes, strict=True))
