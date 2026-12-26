"""Issue #1637 — a repeated canonical is still judged by the gazetteer policy.

Stage 2b claimed the span of every repeated occurrence of a canonical before the
policy looked at it. In apply mode a lowercase "barium" that the policy withholds
(case_mismatch) still became a mention of APT41, and it was never traced.
"""
import pytest

import pipeline.stage2b_gazetteer as gaz
from pipeline import gazetteer_context
from tests import test_gazetteer_policy

matcher = test_gazetteer_policy.matcher     # both matcher paths, as the policy tests run them

pytestmark = pytest.mark.skipif(not gaz.available(), reason="gazetteer.json not built")

TEXT = "Barium operators struck first.  A barium meal followed."


def test_shadow_traces_each_occurrence_and_still_emits_all_of_them(matcher):
    off, _ = gaz.match_gazetteer_traced(TEXT, policy_mode="off")
    shadow, trace = gaz.match_gazetteer_traced(TEXT, policy_mode="shadow")
    assert [e.model_dump() for e in shadow] == [e.model_dump() for e in off]
    assert [i["start"] for i in trace if i["reason"] == "case_mismatch"] == [TEXT.index("barium")]


def test_a_paragraph_is_read_once_however_often_a_name_is_repeated(matcher):
    text = "He used ping -t host and a page.\n" * 300        # one display-wrapped paragraph
    gazetteer_context._sentence_ends.cache_clear()
    gazetteer_context._plain_runs.cache_clear()
    _, trace = gaz.match_gazetteer_traced(text, policy_mode="shadow")
    assert len(trace) >= 300
    assert gazetteer_context._plain_runs.cache_info().misses == 1
    assert gazetteer_context._sentence_ends.cache_info().misses == 1


@pytest.mark.parametrize(("text", "name", "sentence"), [
    ("One. The tool\nSnake was\nseen. Three.", "Snake", "The tool\nSnake was\nseen."),
    ("# Title\nThe Snake\ntool.\n- item", "Snake", "The Snake\ntool."),
    ("Before\n- the Snake. Tool\nafter", "Snake", "- the Snake."),
    ("Before\n\nSnake\n\nafter", "Snake", "Snake"),
    ("- item\nSnake", "Snake", "Snake"),
])
def test_the_unit_is_the_sentence_across_wrapped_lines_only(text, name, sentence):
    start = text.index(name)
    u0, u1 = gazetteer_context.unit(text, start, start + len(name))
    assert text[u0:u1] == sentence


def test_apply_traces_a_repeated_occurrence_it_lets_through(matcher):
    text = "Barium operators struck first.  Later, Barium operators came back."
    entities, trace = gaz.match_gazetteer_traced(text, policy_mode="apply")
    [apt41] = [e for e in entities if e.mitre_id == "G0096"]
    assert len(apt41.mentions) == 2
    assert [i["outcome"] for i in trace if i["surface"] == "Barium"] == ["resolved", "resolved"]


def test_apply_withholds_a_repeated_case_form_from_the_mentions(matcher):
    entities, trace = gaz.match_gazetteer_traced(TEXT, policy_mode="apply")
    [apt41] = [e for e in entities if e.mitre_id == "G0096"]
    assert [(m.start, m.end) for m in apt41.mentions] == [(0, 6)]
    assert [i["start"] for i in trace if i["reason"] == "case_mismatch"] == [TEXT.index("barium")]
