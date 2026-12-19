"""Issue #1242 — a complete JSON object in the prose *before* the real answer
(an example, a schema reminder) must not be taken for the answer, and an
object carrying no key of LLMEnrichmentResult must not count as a read
(empty) result.

`_parse_llm_response` used to stop at the first non-empty decodable dict:
since every field of LLMEnrichmentResult has a default, `{"note": "x"}`
validated as an empty result and the chunk was counted `extraction_ok`
with `_answer.parsed = True` — the real answer after it was lost.
"""
from __future__ import annotations

from pipeline import stage3_llm as s3


def test_an_example_object_before_the_real_answer_is_not_taken_for_it():
    raw = (
        'Exemple : {"threat_actors": []}\n'
        'Réponse : {"threat_actors": ["APT29"], "malware_families": ["SUNBURST"], '
        '"tools": ["Mimikatz"]}'
    )
    result = s3._parse_llm_response(raw)
    assert result is not None
    assert result.threat_actors == ["APT29"]
    assert result.malware_families == ["SUNBURST"]
    assert result.tools == ["Mimikatz"]


def test_an_object_without_any_known_key_is_unreadable_not_an_empty_result():
    assert s3._parse_llm_response('{"note": "x"}') is None
    assert s3._parse_llm_response('Here is the answer: {"note": "x"}') is None


def test_a_prologue_object_with_a_known_but_empty_key_still_loses_to_the_answer():
    raw = (
        'Format attendu : {"threat_actors": [], "malware_families": []}\n'
        '{"threat_actors": ["APT29"]}'
    )
    result = s3._parse_llm_response(raw)
    assert result is not None
    assert result.threat_actors == ["APT29"]


def test_the_later_object_wins_when_both_carry_content():
    raw = (
        'Exemple : {"threat_actors": ["EXAMPLE"]}\n'
        'Réponse : {"threat_actors": ["APT29"]}'
    )
    result = s3._parse_llm_response(raw)
    assert result is not None
    assert result.threat_actors == ["APT29"]


def test_a_single_legitimate_answer_is_still_read():
    result = s3._parse_llm_response('{"threat_actors": ["APT29"]}')
    assert result is not None
    assert result.threat_actors == ["APT29"]


def test_an_all_empty_but_known_answer_is_still_a_read_empty_result():
    # A real "nothing found" answer carries a known key: it stays an empty
    # result, not an unreadable response.
    result = s3._parse_llm_response('{"threat_actors": []}')
    assert result is not None
    assert result.threat_actors == []


def test_an_unknown_key_object_does_not_shadow_a_truncated_answer():
    raw = (
        '{"note": "x"} '
        '{"threat_actors": ["APT29"], "malware_families": ["SUN'
    )
    result = s3._parse_llm_response(raw)
    assert result is not None
    assert result.threat_actors == ["APT29"]


def test_prose_braces_and_empty_objects_before_the_answer_are_still_skipped():
    raw = 'Fields {as requested}: {} then {"threat_actors": ["APT29"]}'
    result = s3._parse_llm_response(raw)
    assert result is not None
    assert result.threat_actors == ["APT29"]
