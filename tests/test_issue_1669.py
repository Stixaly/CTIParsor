"""_is_advisory_noise keeps a narrative sentence that opens with a capitalised noun:
"Use of stolen credentials ..." is not the advice "Use multi-factor ..." (#1669)."""
from __future__ import annotations

import pytest

import pipeline.stage2c_ttp_semantic as s2c


@pytest.fixture(autouse=True)
def _gate_on(monkeypatch):
    monkeypatch.delenv("TTP_ADVISORY_GATE", raising=False)


@pytest.mark.parametrize(("sentence", "excluded"), [
    ("Use of stolen credentials enabled lateral movement.", False),
    ("Use multi-factor authentication for all administrator accounts.", True),
    ("Use of legacy protocols: Disable SMBv1 on every host.", True),
    ("Audit of privileged accounts is recommended.", False),       # advice, but worded as a noun: let through
    ("", False),
    ("   ", False),
])
def test_a_capitalised_verb_followed_by_of_is_not_advice(sentence, excluded):
    assert s2c._is_advisory_noise(sentence) is excluded
