"""#1219 point 3 — a bare list cut off inside itself keeps its complete choices.

Before the fix, `salvage_selection` only recovered the object form
`{"selected": [...]}`: a truncated bare list — a form `parse_selection` accepts
when whole — returned None, and every complete choice written before the cut
went to review with the rest."""
from __future__ import annotations

import json

from pipeline import stage3f_ttp_select as sel
from pipeline.ttp_retrieval import TtpCandidate

TEXT = ("The actor sent emails with malicious Word attachments to finance staff. "
        "Once opened, the macro ran PowerShell to download a second-stage loader.")

CHOICE = {"attack_id": "T1059.001", "evidence_quote": "the macro ran PowerShell to download",
          "reason": "PowerShell run by the macro"}


def _cands(*ids):
    return [TtpCandidate(attack_id=i, name=f"name {i}", sources=["dense"], passage="p") for i in ids]


def test_a_bare_list_cut_inside_itself_keeps_its_complete_choices():
    raw = ("Here are my choices:\n["
           + json.dumps(CHOICE)
           + ', {"attack_id": "T1566.001", "evidence_quo')
    assert sel.salvage_selection(raw) == [CHOICE]


def test_a_bare_list_cut_before_its_first_choice_salvages_nothing():
    raw = '[{"attack_id": "T1566.001", "evid'
    assert sel.salvage_selection(raw) == []


def test_the_salvaged_bare_list_flows_through_select_ttps():
    raw = ("["
           + json.dumps(CHOICE)
           + ', {"attack_id": "T1566.001", "evidence_quo')
    out = sel.select_ttps(TEXT, _cands("T1059.001", "T1566.001"), lambda s, u: raw)
    assert out.status == sel.TRUNCATED
    assert [t.mitre_id for t in out.selected] == ["T1059.001"]
    assert [r.attack_id for r in out.review] == ["T1566.001"]


def test_a_complete_bare_list_is_not_salvaged():
    """An answer that closed is `parse_selection`'s, not the salvage's."""
    assert sel.salvage_selection(json.dumps([CHOICE])) is None


def test_the_object_form_still_salvages():
    """No regression on the form the salvage already handled."""
    raw = ('{"selected": ['
           + json.dumps(CHOICE)
           + ', {"attack_id": "T1566.001", "evidence_quo')
    assert sel.salvage_selection(raw) == [CHOICE]
