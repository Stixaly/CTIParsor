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
from pipeline.llm_parse import parse_blind_answers, parse_numbered_claims
from pipeline.stage4c_long_distance import _parse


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


# ── Claim verification: parse_numbered_claims and parse_blind_answers ────────

def test_an_example_array_before_the_claims_is_not_taken_for_the_answer():
    raw = ('Format: [{"n": 1, "verified": true, "quote": "exact sentence"}]\n'
           'Answer: [{"n": 1, "verified": false}, {"n": 2, "verified": true}]')
    assert parse_numbered_claims(raw, 2) == {1: {"n": 1, "verified": False},
                                             2: {"n": 2, "verified": True}}


def test_the_later_claim_array_wins_a_tie_and_the_fuller_one_otherwise():
    tie = '[{"n": 1, "verified": true}] then [{"n": 1, "verified": false}]'
    assert parse_numbered_claims(tie, 2) == {1: {"n": 1, "verified": False}}
    fuller = '[{"n": 1, "verified": true}, {"n": 2, "verified": true}] e.g. [{"n": 1, "verified": false}]'
    assert set(parse_numbered_claims(fuller, 2)) == {1, 2}
    assert parse_numbered_claims(fuller, 2)[1]["verified"] is True


def test_two_arrays_that_disagree_on_a_claim_report_a_conflict():
    raw = ('[{"n": 1, "verified": false}, {"n": 2, "verified": true}]\n'
           'Correction: [{"n": 1, "verified": true}, {"n": 2, "verified": true}]')
    conflicts: set[int] = set()
    assert parse_numbered_claims(raw, 2, conflicts=conflicts)[1]["verified"] is True
    assert conflicts == {1}
    classes = '[{"n": 1, "verdict": "denied"}] [{"n": 1, "verdict": "supported"}]'
    conflicts = set()
    parse_numbered_claims(classes, 1, conflicts=conflicts)
    assert conflicts == {1}


def test_two_arrays_that_agree_report_no_conflict():
    raw = ('[{"n": 1, "verified": "False", "quote": "a"}, {"n": 2, "verdict": " Supported"}] '
           '[{"n": 1, "verified": false, "quote": "b"}, {"n": 2, "verdict": "supported"}]')
    conflicts: set[int] = set()
    parse_numbered_claims(raw, 2, conflicts=conflicts)
    assert conflicts == set()


def test_a_shorter_draft_before_the_full_answer_flags_only_what_it_contradicts():
    raw = ('Draft: [{"n": 1, "verified": true}]\n'
           '[{"n": 1, "verified": false}, {"n": 2, "verified": true}]')
    conflicts: set[int] = set()
    result = parse_numbered_claims(raw, 2, conflicts=conflicts)
    assert result == {1: {"n": 1, "verified": False}, 2: {"n": 2, "verified": True}}
    assert conflicts == {1}


def test_a_claim_array_is_kept_when_what_follows_it_is_too_costly_to_scan():
    raw = '[{"n": 1, "verified": true}] ' + "[" * 100_000
    assert parse_numbered_claims(raw, 2) == {1: {"n": 1, "verified": True}}


def test_a_wrapped_or_nested_claim_array_is_still_read():
    row = {1: {"n": 1, "verified": True}}
    assert parse_numbered_claims('{"results": [{"n": 1, "verified": true}]}', 2) == row
    assert parse_numbered_claims('[[{"n": 1, "verified": true}], [{"n": 2}]]', 2) == row


def test_an_example_array_before_the_blind_answers_is_not_taken_for_them():
    raw = ('Example: [{"q": 1, "target": "EXAMPLE"}]\n'
           '[{"q": 1, "target": "SUNBURST"}, {"q": 2, "target": "Mimikatz"}]')
    result = parse_blind_answers(raw, 2)
    assert result is not None
    assert [r["target"] for r in result[1]] == ["SUNBURST"]
    assert [r["target"] for r in result[2]] == ["Mimikatz"]
    tie = parse_blind_answers('[{"q": 1, "target": "A"}] [{"q": 1, "target": "B"}]', 1)
    assert [r["target"] for r in tie[1]] == ["B"]


# ── Stage 3f ─────────────────────────────────────────────────────────────────

def _verified_ids(raw: str) -> list[str]:
    from pipeline.stage3_llm import LLMEnrichmentResult, TTPExtracted
    from pipeline.stage3f_ttp_verify import verify_ttps

    result = LLMEnrichmentResult(ttps=[TTPExtracted(technique_name="Phishing", mitre_id="T1566")])
    checked = verify_ttps("The group sent emails.", result, llm_fn=lambda s, u: raw, enabled=True)
    return [t.mitre_id for t in checked.ttps] + [f"review {t.attack_id}" for t in checked.ttp_review]


def test_contradictory_answers_hold_the_technique_in_3f():
    real = '[{"n": 1, "verified": false}]'
    example = '[{"n": 1, "verified": true, "quote": "exact sentence"}]'
    assert _verified_ids(real) == []
    assert _verified_ids(f"{real} Format was: {example}") == ["review T1566"]
    assert _verified_ids(f"Format: {example} {real}") == ["review T1566"]


# ── Stage 4c ─────────────────────────────────────────────────────────────────

def test_an_example_object_before_the_4c_answer_is_not_taken_for_it():
    raw = ('The format is {"related": true, "source": "a", "verb": "uses", "quote": "q"}.\n'
           '{"related": false, "source": null, "verb": null, "quote": null}')
    assert _parse(raw) == {"related": False, "source": None, "verb": None, "quote": None}
    assert _parse('Note {"note": "x"} {"related": false}') == {"related": False}


def test_a_4c_object_without_the_answer_keys_does_not_shadow_it():
    assert _parse('{"related": true, "verb": "uses"} {"note": "done"}') == {"related": True, "verb": "uses"}
    # A single object is returned as before, whatever its keys.
    assert _parse('{"note": "x"}') == {"note": "x"}
    assert _parse("{}") == {}
    assert _parse("no object") is None
