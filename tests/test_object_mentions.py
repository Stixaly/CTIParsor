# tests/test_object_mentions.py
import pytest

from pipeline.object_mentions import (
    MENTION_TYPES,
    find_mentions,
    mention_description,
    quote_key,
    technique_description,
)


def test_attack_pattern_is_a_mention_type():
    # ADR-0107: the report's sentences that name a technique justify it.
    assert "attack-pattern" in MENTION_TYPES


def test_name_matches_regardless_of_case():
    text = "EMOTET was used. emotet came back."
    assert find_mentions(text, {"m1": ["Emotet"]}) == {"m1": ["EMOTET was used.", "emotet came back."]}

def test_name_must_be_a_whole_word():
    text = "Emotets grew. xEmotet ran. Emotet, the loader, ran. The (Emotet) family."
    assert find_mentions(text, {"m1": ["Emotet"]}) == {"m1": ["Emotet, the loader, ran.", "The (Emotet) family."]}

def test_alias_is_a_name_too():
    text = "Geodo spreads banking trojans."
    assert find_mentions(text, {"m1": ["Emotet", "Geodo"]}) == {"m1": ["Geodo spreads banking trojans."]}

def test_limit_keeps_the_first_sentences_in_document_order():
    text = "Emotet one. Emotet two. Emotet three. Emotet four."
    assert find_mentions(text, {"m1": ["Emotet"]}, limit=2) == {"m1": ["Emotet one.", "Emotet two."]}
    assert find_mentions(text, {"m1": ["Emotet"]}) == {"m1": ["Emotet one.", "Emotet two.", "Emotet three."]}

def test_repeated_sentence_is_shown_once():
    text = "Emotet spreads\nfast. Emotet spreads fast. Emotet drops files."
    assert find_mentions(text, {"m1": ["Emotet"]}) == {"m1": ["Emotet spreads fast.", "Emotet drops files."]}

def test_name_shorter_than_three_characters_is_ignored():
    text = "The US and C2 servers were tracked."
    assert find_mentions(text, {"m1": ["US", " C2 "]}) == {}

def test_name_is_stripped_before_matching():
    assert find_mentions("Emotet ran.", {"m1": [" Emotet "]}) == {"m1": ["Emotet ran."]}

def test_long_sentence_is_cut_with_an_ellipsis():
    text = "Emotet " + "a" * 500 + "."
    assert find_mentions(text, {"m1": ["Emotet"]}, max_chars=20) == {"m1": ["Emotet " + "a" * 13 + "…"]}

def test_cut_leaves_no_space_before_the_ellipsis():
    assert find_mentions("Emotet spreads fast.", {"m1": ["Emotet"]}, max_chars=7) == {"m1": ["Emotet…"]}

def test_sentence_within_max_chars_is_unchanged():
    assert find_mentions("Emotet ran.", {"m1": ["Emotet"]}, max_chars=11) == {"m1": ["Emotet ran."]}

def test_pdf_line_breaks_are_merged():
    text = "The Emotet\nloader is\nspread by mail. Other text."
    assert find_mentions(text, {"m1": ["Emotet"]}) == {"m1": ["The Emotet loader is spread by mail."]}

def test_name_broken_across_lines_still_matches():
    text = "The Lazarus\nGroup ran it. Lazarus   Group again."
    expected = {"a1": ["The Lazarus Group ran it.", "Lazarus Group again."]}
    assert find_mentions(text, {"a1": ["Lazarus Group"]}) == expected

def test_object_without_a_mention_is_absent():
    assert find_mentions("Emotet ran.", {"m1": ["Emotet"], "m2": ["Trickbot"]}) == {"m1": ["Emotet ran."]}

def test_two_objects_can_share_a_sentence():
    text = "Emotet was delivered by TA542."
    assert find_mentions(text, {"m1": ["Emotet"], "m2": ["TA542"]}) == {"m1": [text], "m2": [text]}

def test_boundary_holds_when_lowercasing_changes_the_length():
    # "İ" lower-cases to two characters: the boundary is read from the same copy the search ran on.
    text = "İ Emotets grew. İ Emotet, ok."
    assert find_mentions(text, {"m1": ["Emotet"]}) == {"m1": ["İ Emotet, ok."]}


def test_a_cased_name_counts_only_with_an_initial_capital():
    # "silence" is an ordinary word: only the capitalised uses name the actor
    text = "The group went into silence. Silence used a loader. SILENCE struck again. silence fell."
    assert find_mentions(text, {"m1": ["Silence"]}, cased={"silence"}) == {
        "m1": ["Silence used a loader.", "SILENCE struck again."]}


@pytest.mark.parametrize("cased", [{"silence"}, {"Silence"}])
def test_cased_names_are_compared_lower_cased(cased):
    text = "The group went into silence. Silence used a loader."
    assert find_mentions(text, {"m1": ["Silence"]}, cased=cased) == {"m1": ["Silence used a loader."]}


def test_a_name_outside_cased_matches_whatever_its_case():
    text = "The group went into silence. emotet ran. EMOTET again."
    assert find_mentions(text, {"m1": ["Silence", "Emotet"]}, cased={"silence"}) == {
        "m1": ["emotet ran.", "EMOTET again."]}


def test_the_capital_check_reads_past_a_character_whose_lower_case_is_longer():
    # "İ" lower-cases to two characters: the capital of "Silence" is read at its own offset.
    text = "İ went into silence. İ Silence used a loader."
    assert find_mentions(text, {"m1": ["Silence"]}, cased={"silence"}) == {"m1": ["İ Silence used a loader."]}


def test_description_names_the_report_and_quotes_each_sentence():
    assert mention_description("APT report", ["Emotet ran.", "It drops files."]) == (
        "Mentioned in *APT report*:\n\n> Emotet ran.\n\n> It drops files."
    )

def test_description_without_a_report_name():
    assert mention_description("  ", ["Emotet ran."]) == "Mentioned in the report:\n\n> Emotet ran."

def test_report_name_is_escaped():
    assert mention_description("APT*report", ["Emotet ran."]) == "Mentioned in *APT\\*report*:\n\n> Emotet ran."

def test_sentence_starting_with_a_hash_is_not_a_heading():
    assert mention_description("APT report", ["# Emotet ran."]) == "Mentioned in *APT report*:\n\n> \\# Emotet ran."

def test_no_sentence_gives_no_description():
    assert mention_description("APT report", []) is None


def test_technique_description_quotes_then_marks_the_model_summary():
    assert technique_description("APT report", ["Emotet ran PowerShell."], "Commands ran.") == (
        "Mentioned in *APT report*:\n\n> Emotet ran PowerShell.\n\n**Model summary:** Commands ran."
    )

def test_technique_description_without_summary_is_the_mention_alone():
    assert technique_description("APT report", ["Emotet ran."]) == (
        "Mentioned in *APT report*:\n\n> Emotet ran.")

def test_technique_description_without_quote_is_the_summary_alone():
    assert technique_description("APT report", [], "Commands ran.") == "**Model summary:** Commands ran."

def test_technique_description_without_anything_is_none():
    assert technique_description("APT report", [], "") is None
    assert technique_description("APT report", ["  "], "  ") is None

def test_technique_description_deduplicates_and_limits_quotes():
    sentences = ["Same sentence.", "Same sentence.", "Another one.", "Third.", "Fourth."]
    out = technique_description("APT report", sentences, limit=3)
    assert out == ("Mentioned in *APT report*:\n\n> Same sentence.\n\n> Another one.\n\n> Third.")

def test_quote_key_ignores_trailing_punctuation_and_whitespace():
    assert quote_key("Ran fast.") == quote_key("Ran fast") == quote_key("  Ran   fast… ")
    assert quote_key("Ran fast.") != quote_key("Ran fast now.")

def test_technique_description_deduplicates_a_quote_that_differs_only_by_its_final_period():
    # The extractor's quote can end without the final period the report's sentence has.
    out = technique_description("APT report", ["Emotet ran.", "Emotet ran", "It dropped files!"])
    assert out == "Mentioned in *APT report*:\n\n> Emotet ran.\n\n> It dropped files!"

def test_technique_description_cuts_a_long_quote_with_an_ellipsis():
    out = technique_description("APT report", ["PowerShell " + "a" * 500 + "."], max_chars=20)
    assert out == "Mentioned in *APT report*:\n\n> PowerShell " + "a" * 9 + "…"

def test_technique_description_escapes_the_quote_and_the_summary():
    out = technique_description("APT report", ["# ran http://evil.test"], "Model *stars* kept.")
    assert "\\# ran hxxp://evil.test" in out
    assert out.endswith("**Model summary:** Model \\*stars\\* kept.")

def test_a_hostile_model_summary_cannot_inject_html_or_a_javascript_link():
    # Security review of #976: the model can copy hostile report content into its
    # summary; the summary is escaped and defanged like the report's own text.
    summary = '<img src=x onerror=alert(1)> [x](javascript:alert(1)) http://evil.test'
    out = technique_description("APT report", [], summary)
    assert out == ("**Model summary:** "
                   "\\<img src\\=x onerror\\=alert(1)\\> \\[x\\](javascript:alert(1)) hxxp://evil.test")

def test_technique_summary_is_bounded_like_a_quote():
    out = technique_description("APT report", [], "a" * 500, max_chars=400)
    assert out == "**Model summary:** " + "a" * 400 + "…"
