"""#1196: a `target*` keyword that governs ANOTHER noun of the sentence must not
class the value `victim` — a non-malicious role drops its Indicator — and the
attacker's action words must win over a distant `target*`.

Repro on BASE (`role_from_context`, window 60 chars before / 80 after the
mention, `pipeline/ioc_role.py`):
- "Targeted organisations were lured to login-portal.example.com to enter their
  credentials." → role `victim`, expected malicious ("targeted" governs
  "organisations", not the domain; "lured to" was not a malicious keyword);
- "The group targeted the ministry and beaconed to 198.51.100.7." → role
  `victim`, expected malicious ("targeted" governs "the ministry"; "beaconed"
  was not recognised, only "beacon(s)").

The fix: a `target*` followed by a non-function word before the value does not
fire `victim` — it returns `undetermined` (review) instead — and
beacon(ed|ing)?, "lured to", "redirected to" and a bare "phishing" are malicious
keywords, which beat any softer role in the same window.  Invariant: never a
lost detection — both sentences above keep their Indicator.
"""
from __future__ import annotations

import pytest

from models.schemas import EntityType, RawEntity
from pipeline import ioc_role
from pipeline import stage4_stix_mapping as s4
from pipeline.bundle_ledger import MappingLedger
from pipeline.stage3_llm import LLMEnrichmentResult

T = EntityType


def _vp(sentence: str, value: str) -> int | None:
    if not value:
        return None
    pos = sentence.lower().find(value.lower())
    return pos if pos >= 0 else None


def _role(sentence: str, value: str, section: str = "Technical Analysis") -> str | None:
    d = ioc_role.role_from_context(sentence, section, value=value, value_pos=_vp(sentence, value))
    return d.role if d else None


# ── The two sentences of the issue keep their Indicator ──────────────────────

ISSUE_CASES = [
    ("Targeted organisations were lured to login-portal.example.com to enter their credentials.",
     "login-portal.example.com", T.DOMAIN, "[domain-name:value = 'login-portal.example.com']"),
    ("The group targeted the ministry and beaconed to 198.51.100.7.",
     "198.51.100.7", T.IPV4, "[ipv4-addr:value = '198.51.100.7']"),
]


@pytest.mark.parametrize("sentence, value, etype, pattern", ISSUE_CASES)
def test_issue_sentence_role_is_not_victim(sentence, value, etype, pattern):
    # unit level: the role is malicious (or no rule fires), never a
    # non-malicious one that would hold the Indicator back
    decision = ioc_role.role_from_context(sentence, "Technical Analysis", value=value,
                                          value_pos=_vp(sentence, value), entity_type=etype)
    assert decision is None or decision.role not in ioc_role.NON_MALICIOUS_ROLES


# 198.51.100.7 is a TEST-NET-2 documentation address: the benign list refuses
# it (non_routable_address) whatever its role, so the bundle-level check uses
# the same sentence with a routable IP.
@pytest.mark.parametrize("sentence, value, etype, pattern", [
    ("Targeted organisations were lured to login-portal.example.com to enter their credentials.",
     "login-portal.example.com", T.DOMAIN, "[domain-name:value = 'login-portal.example.com']"),
    ("The group targeted the ministry and beaconed to 45.77.12.9.",
     "45.77.12.9", T.IPV4, "[ipv4-addr:value = '45.77.12.9']"),
])
def test_issue_sentence_keeps_its_indicator(sentence, value, etype, pattern):
    text = "# Analysis\n\n" + sentence + "\n"
    ledger = MappingLedger()
    bundle = s4.build_stix_bundle([RawEntity(value=value, entity_type=etype)],
                                  LLMEnrichmentResult(), "r", report_text=text, ledger=ledger)
    patterns = {o["pattern"] for o in bundle.objects if o["type"] == "indicator"}
    assert pattern in patterns
    assert not any(info.get("role") for info in ledger.to_dict()["objects"].values())


def test_role_for_entity_on_the_issue_sentence():
    text = ("# Analysis\n\nTargeted organisations were lured to login-portal.example.com "
            "to enter their credentials.\n")
    ctx = ioc_role.ReportContext(text)
    decision = ioc_role.role_for_entity(
        RawEntity(value="login-portal.example.com", entity_type=T.DOMAIN), ctx)
    assert decision is not None and decision.role == ioc_role.MALICIOUS


# ── The new malicious keywords beat a distant target* ────────────────────────

@pytest.mark.parametrize("sentence, value", [
    ("The group targeted the ministry and beaconed to 198.51.100.7.", "198.51.100.7"),
    ("The malware beaconed to 198.51.100.7 last night.", "198.51.100.7"),
    ("The malware is beaconing to 198.51.100.7 now.", "198.51.100.7"),
    ("The group targeted the ministry and redirected to 198.51.100.7.", "198.51.100.7"),
    ("Victims were lured to login-portal.example.com to enter their credentials.",
     "login-portal.example.com"),
    ("Users were redirected to login-portal.example.com by the mail.", "login-portal.example.com"),
    ("A phishing kit was hosted at kit.example.com.", "kit.example.com"),
    ("The phishing operation used login-portal.example.com.", "login-portal.example.com"),
])
def test_an_action_keyword_beats_a_distant_target(sentence, value):
    assert _role(sentence, value) == ioc_role.MALICIOUS


# ── Edge cases of the target* rule ───────────────────────────────────────────

@pytest.mark.parametrize("sentence, value, expected", [
    # targeted followed by the value itself: still a victim mention
    ("APT29 targeted contoso.example.", "contoso.example", "victim"),
    # singular "target" directly before the value
    ("The target 198.51.100.7 was hit by the actor.", "198.51.100.7", "victim"),
    # the value sits in the noun phrase that follows "targeted" (function
    # words only in between) — inside the 60-char window
    ("targeted " + "the " * 10 + "198.51.100.7.", "198.51.100.7", "victim"),
    # same shape, but the keyword stands beyond the 60-char window edge:
    # no phrase rule fires, the default (malicious) stays
    ("targeted " + "the " * 30 + "198.51.100.7.", "198.51.100.7", None),
    # keyword after the value: not a victim mention
    ("198.51.100.7 was targeted by the group.", "198.51.100.7", None),
    # target* governing another noun, no malicious keyword: review, not victim
    ("Targeted organisations were contacted from 198.51.100.7.", "198.51.100.7", "undetermined"),
    # another noun between "targeted" and the value, function words only
    # around it: the keyword governs that noun
    ("The group targeted the ministry, 198.51.100.7 was seen.", "198.51.100.7", "undetermined"),
])
def test_target_keyword_edge_cases(sentence, value, expected):
    assert _role(sentence, value) == expected


def test_a_misfired_target_under_an_ioc_section_stays_malicious():
    # The section rule speaks after the phrases: an IOC section is malicious,
    # the misfired "target*" must not hold the Indicator back.
    sentence = "Targeted organisations were contacted from 45.77.12.9."
    d = ioc_role.role_from_context(sentence, "Indicators of Compromise",
                                   value="45.77.12.9", value_pos=_vp(sentence, "45.77.12.9"),
                                   entity_type=T.IPV4)
    assert d is not None and d.role == ioc_role.MALICIOUS


def test_a_genuine_victim_mention_still_gets_no_indicator():
    # regression guard: "APT29 targeted contoso.example" is still a victim
    text = "# Analysis\n\nAPT29 targeted contoso.example.\n"
    ledger = MappingLedger()
    bundle = s4.build_stix_bundle([RawEntity(value="contoso.example", entity_type=T.DOMAIN)],
                                  LLMEnrichmentResult(), "r", report_text=text, ledger=ledger)
    patterns = {o["pattern"] for o in bundle.objects if o["type"] == "indicator"}
    assert "[domain-name:value = 'contoso.example']" not in patterns
    roles = {info.get("role") for info in ledger.to_dict()["objects"].values() if info.get("role")}
    assert roles == {"victim"}
