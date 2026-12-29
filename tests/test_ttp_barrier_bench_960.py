"""#960: the pairs of the Stage 3f bench are what they say, and each decision is counted once."""
import json

import pytest

from evaluation import ttp_barrier_bench as bench


def _technique(tid, name, tactics, description):
    return {"id": tid, "name": name, "tactics": tactics, "description": description, "domain": "enterprise-attack"}


CATALOGUE = bench.Catalogue({t["id"]: t for t in [
    _technique("T1059", "Command Interpreter", ["execution"], "adversaries abuse command script interpreters"),
    _technique("T1059.001", "PowerShell", ["execution"], "adversaries abuse powershell commands and scripts"),
    _technique("T1059.003", "Windows Shell", ["execution"], "adversaries abuse the windows command shell"),
    _technique("T1204", "User Execution", ["execution"], "a user opens a malicious file"),
    _technique("T1486", "Data Encrypted", ["impact"], "adversaries encrypt data on target systems"),
    _technique("T1048", "Exfiltration", ["exfiltration"], "adversaries steal data over another protocol"),
]})

QUOTE = "The loader started a hidden PowerShell process to fetch the next stage."
OTHER = "At the end the group encrypted every file share of the victim network."
DENIED = "No exfiltration of customer data was seen during the investigation."
TEXT = QUOTE + " Filler sentence about the sector." * 60 + " " + OTHER + " More filler text here." * 60 + " " + DENIED
GOLD = {"techniques": [{"id": "T1059.001", "quote": QUOTE}, {"id": "T1486", "quote": OTHER}],
        "negatives": [{"kind": "technique", "id": "T1048", "quote": DENIED, "why": "negated"},
                      {"kind": "relation", "triple": ["a", "uses", "b"], "quote": DENIED}]}


def test_each_rule_makes_its_pair():
    passages, skipped = bench.build([("r1", GOLD, TEXT)], CATALOGUE)
    assert skipped == {"quote_not_found": 0, "technique_not_in_attack": 0}
    first = passages[0].pairs
    assert first["T1059.001"] == "true"
    assert first["T1059"] == "parent_or_sub"
    assert first["T1059.003"] == "near"
    assert first["T1486"] == "elsewhere"
    assert [c for c in first.values()].count("other_tactic") == 1
    assert passages[-1].pairs == {"T1048": "not_stated"}


def test_a_false_pair_is_never_a_technique_of_the_report():
    passages, _ = bench.build([("r1", GOLD, TEXT)], CATALOGUE)
    stated = {t["id"] for t in GOLD["techniques"]}
    for passage in passages:
        made = {tid for tid, c in passage.pairs.items() if c not in ("true", "elsewhere", "not_stated")}
        assert not made & stated


def test_a_quote_that_is_not_in_the_text_is_counted_and_not_guessed():
    gold = {"techniques": [{"id": "T1486", "quote": "A sentence that this report never wrote anywhere."},
                           {"id": "T9999", "quote": QUOTE}]}
    passages, skipped = bench.build([("r1", gold, TEXT)], CATALOGUE)
    assert passages == [] and skipped == {"quote_not_found": 1, "technique_not_in_attack": 1}


def test_a_passage_never_starts_or_ends_inside_a_word():
    text = "alpha " * 300 + QUOTE + " omega" * 300
    start, end = bench.find_passage(text, QUOTE)
    assert set(bench._window(text, start, end).replace(QUOTE, "").split()) == {"alpha", "omega"}


def _passage():
    return bench.Passage("r1", TEXT, {"T1059.001": "true", "T1204": "near", "T1048": "other_tactic"})


def test_select_keeps_refuses_and_sends_to_review():
    answer = {"selected": [{"attack_id": "T1059.001", "evidence_quote": QUOTE, "reason": "r"},
                           {"attack_id": "T1204", "evidence_quote": "words the text does not have", "reason": "r"}]}
    decisions = bench.judge_select(_passage(), CATALOGUE, lambda s, u: json.dumps(answer))
    assert decisions == {"T1059.001": "kept", "T1204": "review", "T1048": "refused"}


def test_verify_keeps_only_what_a_quote_supports():
    passage = _passage()
    order = bench.shuffled(passage)

    def llm(system, user):
        return json.dumps([{"n": n, "verified": tid == "T1059.001", "quote": QUOTE if tid == "T1059.001" else None}
                           for n, tid in enumerate(order, start=1)])

    decisions = bench.judge_verify(passage, CATALOGUE, llm)
    assert decisions == {"T1059.001": "kept", "T1204": "refused", "T1048": "refused"}
    silent = json.dumps([{"n": order.index("T1048") + 1, "verified": False, "quote": None}])
    assert bench.judge_verify(passage, CATALOGUE, lambda s, u: silent) == {
        "T1059.001": "review", "T1204": "review", "T1048": "refused"}


@pytest.mark.parametrize("judge", [bench.judge_select, bench.judge_verify])
@pytest.mark.parametrize("answer", ["", "no json here"])
def test_a_failed_call_is_an_error_and_not_a_decision(judge, answer):
    assert set(judge(_passage(), CATALOGUE, lambda s, u: answer).values()) == {"error"}


def test_the_table_leaves_errors_out_of_the_share():
    one, two = _passage(), bench.Passage("r2", TEXT, {"T1059.001": "true"})
    rows = bench.table([(one, {"T1059.001": "kept", "T1204": "refused", "T1048": "error"}),
                        (two, {"T1059.001": "refused"})])
    assert (rows["true"]["pairs"], rows["true"]["kept_share"]) == (2, 0.5)
    assert (rows["other_tactic"]["error"], rows["other_tactic"]["kept_share"]) == (1, None)
    assert rows["not_stated"]["pairs"] == 0
    assert bench.interval([("r1", True)]) is None
    assert bench.interval([("greyvibe-x", True), ("greyvibe-y", False)]) is None       # one event, two reports


def test_a_revoked_id_never_reaches_the_stage():
    from pipeline.stage3_llm import TTPExtracted
    from pipeline.stage3f_ttp_select import llm_proposals_as_candidates

    found, _, _ = llm_proposals_as_candidates([TTPExtracted(technique_name="PowerShell", mitre_id="T1086")])
    assert [c.attack_id for c in found] == ["T1059.001"]


def test_a_quote_found_in_part_makes_its_technique_true():
    quote = QUOTE + " Filler sentence about the sector." * 3 + " Footer"
    passages, skipped = bench.build([("r1", {"techniques": [{"id": "T1059.001", "quote": quote}]}, TEXT)], CATALOGUE)
    assert skipped["quote_not_found"] == 0 and passages[0].pairs["T1059.001"] == "true"
