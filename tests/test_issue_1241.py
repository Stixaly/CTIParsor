"""Issue #1241: a non-empty `selected` list of raw id strings was read as an
abstention (OK, nothing selected, nothing in review), and without the ATT&CK
index the LLM's proposed ids were accepted on their shape alone (T9999).

Every LLM call is a fake; no API key or model is needed.
"""
from __future__ import annotations

import json

from pipeline import stage3c_mitre
from pipeline import stage3f_ttp_select as sel
from pipeline.stage3_llm import TTPExtracted
from pipeline.ttp_retrieval import TtpCandidate

TEXT = ("The actor sent emails with malicious Word attachments to finance staff. "
        "Once opened, the macro ran PowerShell to download a second-stage loader.")

CHOICE = {"attack_id": "T1059.001", "evidence_quote": "the macro ran PowerShell to download",
          "reason": "PowerShell run by the macro"}


def _cands(*ids):
    return [TtpCandidate(attack_id=i, name=f"name {i}", sources=["dense"], passage="p") for i in ids]


# ── 1. `{"selected": [<strings>]}` is unparseable, not an abstention ──────────

def test_selected_of_raw_id_strings_is_not_an_abstention_issue_1241():
    assert sel.parse_selection('{"selected": ["T1059"]}') is None


def test_select_ttps_sends_every_candidate_to_review_on_id_strings_issue_1241():
    # A provider without structured output answers with bare ids: nothing is
    # validated, so every candidate goes to review (the module's contract) —
    # not a silent OK with no technique and no review.
    raw = '{"selected": ["T1059", "T1566.001"]}'
    out = sel.select_ttps(TEXT, _cands("T1059", "T1566.001"), lambda s, u: raw)
    assert out.status == sel.UNPARSED
    assert out.selected == []
    assert sorted(r.attack_id for r in out.review) == ["T1059", "T1566.001"]


def test_empty_selected_stays_an_abstention_issue_1241():
    assert sel.parse_selection('{"selected": []}') == []
    out = sel.select_ttps(TEXT, _cands("T1059"), lambda s, u: '{"selected": []}')
    assert out.status == sel.OK
    assert out.selected == [] and out.review == []


# ── Limit cases ──────────────────────────────────────────────────────────────

def test_a_bare_list_of_strings_is_already_unparseable_issue_1241():
    assert sel.parse_selection('["T1059"]') is None


def test_a_mixed_list_keeps_its_dict_choices_issue_1241():
    raw = json.dumps({"selected": ["T1059", CHOICE]})
    assert sel.parse_selection(raw) == [CHOICE]


def test_a_string_list_after_a_real_answer_does_not_win_issue_1241():
    raw = json.dumps({"selected": [CHOICE]}) + ' {"selected": ["T1059"]}'
    assert sel.parse_selection(raw) == [CHOICE]


# ── 2. Without the ATT&CK index, LLM proposals are not validated ──────────────

def test_no_attack_index_drops_every_llm_proposal_issue_1241(monkeypatch):
    monkeypatch.setattr(stage3c_mitre, "_load_index", lambda: None)
    ttps = [TTPExtracted(technique_name="Command and Scripting Interpreter", mitre_id="T1059",
                         evidence_text="ran PowerShell"),
            TTPExtracted(technique_name="Invented behaviour", mitre_id="T9999",
                         evidence_text="did something")]
    cands, labels, no_id = sel.llm_proposals_as_candidates(ttps)
    # Even a well-formed id is not validated without the index: counted in no_id
    # (the caller counts it: `proposals_without_id` in the 3f stage report), not a candidate.
    assert cands == [] and labels == {}
    assert no_id == 2


def test_with_an_index_only_known_ids_become_candidates_issue_1241(monkeypatch):
    index = {"t1059": {"id": "T1059", "name": "Command and Scripting Interpreter", "url": ""}}
    monkeypatch.setattr(stage3c_mitre, "_load_index", lambda: index)
    ttps = [TTPExtracted(technique_name="Command and Scripting Interpreter", mitre_id="T1059",
                         evidence_text="ran PowerShell"),
            TTPExtracted(technique_name="Invented behaviour", mitre_id="T9999",
                         evidence_text="did something")]
    cands, _, no_id = sel.llm_proposals_as_candidates(ttps)
    assert [c.attack_id for c in cands] == ["T1059"]
    assert no_id == 1
