"""The arithmetic of the 3f ceiling measurement (#1219)."""
from __future__ import annotations

from evaluation.selection_ceiling_1219 import first_object_closes, summary


def _call(tokens: int, **kw) -> dict:
    return {"doc_id": "d", "tokens": tokens, "at_ceiling": False, "failed": False, "seconds": 1.0,
            "chars": 10, "first_object_chars": 10, **kw}


def test_only_an_answer_that_ends_by_itself_sets_the_ceiling():
    got = summary([_call(500), _call(3167), _call(8192, at_ceiling=True, first_object_chars=None),
                   _call(0, failed=True)])
    assert (got["longest"], got["ceiling_by_the_rule"]) == (3167, 4096)
    assert (got["cut"], got["cut_after_a_complete_object"], got["failed"]) == (1, 0, 1)
    assert summary([_call(3300)])["ceiling_by_the_rule"] == 8192     # 1.25 x 3,300 = 4,125
    assert summary([])["ceiling_by_the_rule"] is None


def test_the_first_complete_answer_is_found_in_prose_and_before_a_restart():
    answer = '{"selected": [{"attack_id": "T1059", "reason": "a } in a string"}]}'
    assert first_object_closes(answer) == len(answer)
    assert first_object_closes("Let me think {x}. " + answer + answer) == len("Let me think {x}. " + answer)
    assert first_object_closes('{"selected": [{"attack_id": "T10') is None
