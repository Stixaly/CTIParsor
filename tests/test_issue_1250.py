# tests/test_issue_1250.py
"""#1250 — a name containing "İ" (U+0130, LATIN CAPITAL LETTER I WITH DOT
ABOVE) was never found: the needle was lowered with `str.lower()` ("İ" →
"i" + U+0307, TWO characters) while the sentence is lowered one character at
a time, keeping "İ" — so the needle and the text never met, and the object
left Stage 4 without a sentence or proof.  The needle must be lowered with
the SAME per-character expression as the text."""
from pipeline.object_mentions import find_mentions


def test_name_with_i_with_dot_is_found_in_the_text():
    text = "The group İstanbul ransomware acted."
    assert find_mentions(text, {"g1": ["İstanbul"]}) == {"g1": [text]}


def test_i_dot_name_matches_whatever_the_case_of_the_rest_of_the_word():
    text = "İSTANBUL hit the news. istanbul fell."
    assert find_mentions(text, {"g1": ["İstanbul"]}) == {"g1": ["İSTANBUL hit the news."]}


def test_i_dot_name_is_still_a_whole_word():
    text = "xİstanbul ran. (İstanbul) struck."
    assert find_mentions(text, {"g1": ["İstanbul"]}) == {"g1": ["(İstanbul) struck."]}


def test_cased_i_dot_name_still_needs_an_initial_capital():
    # The cased set is compared with the same lowering as the needle: a cased
    # form written "İSTANBUL" marks "İstanbul" as cased, and "İ" counts as the
    # initial capital.
    text = "İSTANBUL ran. İstanbul struck."
    assert find_mentions(text, {"g1": ["İstanbul"]}, cased={"İSTANBUL"}) == {
        "g1": ["İSTANBUL ran.", "İstanbul struck."]}


def test_offsets_stay_aligned_with_sharp_s_and_ligatures():
    # No regression on offsets: "ẞ" lower-cases to ONE character ("ß") and the
    # "ﬁ" ligature lower-cases to itself, so the cased capital of "Silence" is
    # still read at its own offset in the original sentence.
    text = "ẞﬁ Silence ran. silence fell."
    assert find_mentions(text, {"m1": ["Silence"]}, cased={"silence"}) == {"m1": ["ẞﬁ Silence ran."]}


def test_two_i_dot_names_share_a_sentence():
    text = "İstanbul hit İstanbul Corp."
    assert find_mentions(text, {"g1": ["İstanbul"], "g2": ["İstanbul Corp"]}) == {
        "g1": [text], "g2": [text]}
