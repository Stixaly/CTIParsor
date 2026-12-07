"""#958 part 1: an observable's role in the sentence that cites it, decided by
rules (phrase + section title) before any Indicator is built.

An Indicator is a detection.  A report also names the victim's server, a
public service the malware checks through, a domain a researcher sinkholed,
a reference link — Stage 2 extracts them all, the list filter
(`pipeline/benign.py`) refuses some, and `pipeline/ioc_role.py` reads the rest
in their own words.  A non-malicious role means no Indicator; the SCO ships and
the mapping ledger says the role and why (ADR-0095's shape, ADR-0082's reason).

The rules are built so a wrong firing costs a false hold, never a lost
detection: every mention of the value is evaluated and the most malicious role
wins, a malicious keyword beats a softer one in the same window, negated
keywords never fire, and without the mention's position the before-only rules
stay silent (reviewer repros of 2026-12-06 included as tests).
"""
from __future__ import annotations

import pytest

from models.schemas import EntityType, RawEntity
from pipeline import ioc_role
from pipeline import stage4_stix_mapping as s4
from pipeline.bundle_ledger import MappingLedger
from pipeline.stage2_extraction import extract_entities
from pipeline.stage3_llm import IoCAssociation, LLMEnrichmentResult, RelationshipExtracted

T = EntityType


def _vp(sentence: str, value: str) -> int | None:
    if not value:
        return None
    pos = sentence.lower().find(value.lower())
    return pos if pos >= 0 else None


# ── The rules, phrase by phrase ──────────────────────────────────────────────

@pytest.mark.parametrize("sentence, section, role, value", [
    # neutralized (no standalone malicious keyword in the window: it would win)
    ("The domain c2.evil.example was sinkholed by a researcher.",
     "Indicators of Compromise", "neutralized", "c2.evil.example"),
    ("The registrar seized the domain seized.evil.example.",
     "Indicators of Compromise", "neutralized", "seized.evil.example"),
    ("The infrastructure was taken down by law enforcement.", "2. IOCs", "neutralized", ""),
    # victim (the keyword stands before the value)
    ("The victim's mail server mail.contoso.example was compromised.",
     "Technical Analysis", "victim", "mail.contoso.example"),
    ("APT29 targeted contoso.example.", "Executive Summary", "victim", "contoso.example"),
    ("Victims included 193.17.47.10.", "Victimology", "victim", "193.17.47.10"),
    # reference
    ("See https://blog.cti.example/apt29 for more information.",
     "Analysis", "reference", "https://blog.cti.example/apt29"),
    ("As described by Mandiant, the domain evil.example was abused.", "Analysis", "reference", "evil.example"),
    ("For further details, see the appendix.", "Analysis", "reference", ""),
    # legitimate abused
    ("The malware checks its connectivity with check.evil.example before acting.",
     "IOCs", "legitimate_abused", "check.evil.example"),
    ("The service svc.example was abused by the attacker.", "IOCs", "legitimate_abused", "svc.example"),
    # malicious, spelled out — the same role as the default
    ("The malware beacons to 45.77.12.9 every 60 seconds.", "Indicators of Compromise", "malicious", "45.77.12.9"),
    ("The payload was hosted at payload.evil.example.", "IOCs", "malicious", "payload.evil.example"),
    # nothing fires: None, the caller keeps the default (malicious)
    ("Listed below: 45.148.10.99.", "Technical Analysis", None, "45.148.10.99"),
])
def test_a_phrase_decides_the_role(sentence, section, role, value):
    decision = ioc_role.role_from_context(sentence, section, value=value, value_pos=_vp(sentence, value),
                                          entity_type=T.DOMAIN)
    assert (decision.role if decision else None) == role


@pytest.mark.parametrize("section, role", [
    ("References", "reference"),
    ("3. References", "reference"),
    ("Acknowledgements", "reference"),
    ("Victimology", "victim"),
    ("2.2 Targeted organisations", None),   # ambiguous title: the phrase decides, not the section
    ("Indicators of Compromise", "malicious"),
    ("IOC", "malicious"),
    # reviewer repro: a combined heading is an IoC section, not a reference one
    ("References and IOCs", "malicious"),
    ("Technical Analysis", None),
])
def test_a_section_title_decides_the_role(section, role):
    decision = ioc_role.role_from_context("The value is listed here.", section,
                                          value="x.example", value_pos=18, entity_type=T.DOMAIN)
    assert (decision.role if decision else None) == role


def test_section_rules_never_apply_to_a_hash():
    # A hash names content: no References/Victimology section makes it either.
    for section in ("References", "Victimology"):
        decision = ioc_role.role_from_context("The value is listed here.", section,
                                              value="e3b0c442", value_pos=18, entity_type=T.SHA256)
        assert decision is None


def test_a_victim_section_does_not_make_a_bare_dropped_file_a_victim():
    # greyvibe repro: "starter.ps1" is a script the malware drops, cited under a
    # list line that mentions the victim — not a victim mention.
    decision = ioc_role.role_from_context("The script drops starter.ps1 on disk.", "Victimology",
                                          value="starter.ps1", value_pos=18, entity_type=T.FILE)
    assert decision is None or decision.role == "malicious"
    # a victim's own path is a victim mention
    decision = ioc_role.role_from_context("The file is listed.", "Victimology",
                                          value="C:\\Users\\bob\\doc.txt", value_pos=18, entity_type=T.FILE)
    assert decision is not None and decision.role == "victim"


def test_a_numbered_list_item_is_not_a_heading():
    assert ioc_role.heading_title("4. Victim's phone number associated with each slotted SIM card") is None
    assert ioc_role.heading_title("2.1 Indicators of compromise (IOC)") == "Indicators of compromise (IOC)"


def test_a_sinkholed_c2_in_an_ioc_section_is_neutralized_not_malicious():
    decision = ioc_role.role_from_context(
        "c2.evil.example, sinkholed since March.", "Indicators of Compromise",
        value="c2.evil.example", value_pos=_vp("c2.evil.example, sinkholed since March.", "c2.evil.example"))
    assert decision is not None and decision.role == "neutralized"


# ── Reviewer repros (2026-12-06): a rule must never take a true IoC's Indicator ──

def test_mentions_are_whole_words():
    text = "Contact notevil.com or evil.com.evil.org today."
    ctx = ioc_role.ReportContext(text)
    assert ctx.mention_positions("evil.com") == []
    text = "See evil.com now, and 45.77.12.9 too."
    ctx = ioc_role.ReportContext(text)
    assert ctx.mention_positions("evil.com") == [text.index("evil.com")]
    assert ctx.mention_positions("45.77.12.9") == [text.index("45.77.12.9")]
    # inside a longer address: not a mention of the shorter one
    ctx = ioc_role.ReportContext("Beacons to 45.77.12.90.")
    assert ctx.mention_positions("45.77.12.9") == []
    # "c2" inside the domain c2.evil.example is the value, not a C2 keyword
    decision = ioc_role.role_from_context(
        "The domain c2.evil.example was sinkholed by a researcher.", "IOCs",
        value="c2.evil.example", value_pos=12, entity_type=T.DOMAIN)
    assert decision is not None and decision.role == "neutralized"


def test_contradictory_mentions_keep_the_most_malicious_role():
    text = ("# References\n\nSee the blog: evil.com\n\n"
            "## IOCs\n\nC2 evil.com beacons hourly.\n")
    ctx = ioc_role.ReportContext(text)
    decision = ioc_role.role_for_entity(RawEntity(value="evil.com", entity_type=T.DOMAIN), ctx)
    assert decision is not None and decision.role == "malicious"


def test_a_combined_heading_is_not_a_reference_section():
    decision = ioc_role.role_from_context("evil.com is listed.", "References and IOCs",
                                          value="evil.com", value_pos=0, entity_type=T.DOMAIN)
    assert decision is not None and decision.role == "malicious"


@pytest.mark.parametrize("sentence, value", [
    ("The domain evil.com was NOT sinkholed by anyone.", "evil.com"),
    ("The domain evil.com is no longer seized.", "evil.com"),
    ("not a victim: evil.com was attacked", "evil.com"),
])
def test_a_negated_keyword_never_fires(sentence, value):
    decision = ioc_role.role_from_context(sentence, "Indicators of Compromise",
                                          value=value, value_pos=_vp(sentence, value),
                                          entity_type=T.DOMAIN)
    assert decision is None or decision.role == "malicious"


def test_before_only_rules_stay_silent_without_a_position():
    # No mention position known: "victim" before the value cannot be told
    # apart from a keyword that governs another noun — no victim role.
    decision = ioc_role.role_from_context(
        "the victim's mail server mail.contoso.example was used",
        "Analysis", value="mail.contoso.example", value_pos=None, entity_type=T.DOMAIN)
    assert decision is None or decision.role == "malicious"


def test_the_window_stops_at_the_mentions_line():
    text = "- evil.com listed here\n- the victim clicked the link\n"
    ctx = ioc_role.ReportContext(text)
    pos = ctx.locate("evil.com")
    assert pos is not None
    window = ctx.mention_window(pos)
    assert "evil.com" in window and "victim" not in window


def test_a_malicious_keyword_beats_a_softer_role_in_the_same_window():
    sentence = "the victim host 45.77.12.9 beacons out"
    decision = ioc_role.role_from_context(sentence, "Victimology", value="45.77.12.9",
                                          value_pos=_vp(sentence, "45.77.12.9"), entity_type=T.IPV4)
    assert decision is not None and decision.role == "malicious"


def test_an_unrecognized_subheading_inherits_its_recognized_parent():
    text = "## 2. Indicators of Compromise\n\n### 2.1 C2 domains\n\nevil.com beacons\n"
    ctx = ioc_role.ReportContext(text)
    pos = ctx.locate("evil.com")
    assert ctx.section_at(pos) == "2. Indicators of Compromise"


def test_a_keyword_after_the_value_is_not_a_victim_mention():
    # "X redirected victims to …": the attacker acts on the victims, X is the
    # attacker's fake domain, not a victim.
    decision = ioc_role.role_from_context(
        "the fake domain lapas.live redirected victims to lapas.lv/ru",
        "Analysis", value="lapas.live", value_pos=17, entity_type=T.DOMAIN)
    assert decision is None or decision.role == "malicious"


def test_a_keyword_before_the_value_is_a_victim_mention():
    decision = ioc_role.role_from_context(
        "the victim's mail server mail.contoso.example was used",
        "Analysis", value="mail.contoso.example", value_pos=26, entity_type=T.DOMAIN)
    assert decision is not None and decision.role == "victim"


def test_a_legitimate_word_after_the_value_governs_another_noun():
    # "the fake domain X redirected victims to a page under the legitimate
    # domain Y": "legitimate" says what Y is, not what X is.
    decision = ioc_role.role_from_context(
        "the fake LAPAS domain (lapas.live) redirected victims to a page "
        "under the legitimate domain (lapas.lv/ru)",
        "Analysis", value="lapas.live", value_pos=26, entity_type=T.DOMAIN)
    assert decision is None or decision.role == "malicious"


@pytest.mark.parametrize("line, title", [
    ("## Indicators of Compromise", "Indicators of Compromise"),
    ("2.1 Indicators of compromise (IOC)", "Indicators of compromise (IOC)"),
    ("3) Victimology:", "Victimology:"),
    ("Victimology:", "Victimology"),
    ("INDICATORS OF COMPROMISE", "INDICATORS OF COMPROMISE"),
    ("The malware beacons to the C2 server every hour.", None),
    # too long / too wordy to be a heading (reviewer: resserrer heading_title)
    ("Example of command used to download and execute PhantomRelayLite:", None),
    ("THE MALWARE BEACONS TO THE C2 SERVER EVERY MINUTE", None),
])
def test_heading_detection(line, title):
    assert ioc_role.heading_title(line) == title


# ── Locating the mention in the report ────────────────────────────────────────

REPORT = """# Executive Summary

The actor targeted Contoso. The victim's mail server mail.contoso.example was compromised.

## 2. Indicators of Compromise

The malware beacons to 45.77.12.9. The domain c2.evil.example was sinkholed by a researcher.

## Victimology

Customer A (193.17.47.10).

## References

See the WithSecure analysis blog: https://blog.cti.example/apt29
"""


def test_the_mention_is_located_and_read_in_its_sentence_and_section():
    ctx = ioc_role.ReportContext(REPORT)
    sentence, section, vpos = ctx.context_for(RawEntity(value="mail.contoso.example", entity_type=T.DOMAIN))
    assert "victim" in sentence and "mail.contoso.example" in sentence
    assert vpos is not None and vpos >= 0
    assert section == "Executive Summary"
    sentence, section, _ = ctx.context_for(RawEntity(value="c2.evil.example", entity_type=T.DOMAIN))
    assert "sinkholed" in sentence
    assert section == "2. Indicators of Compromise"
    sentence, section, _ = ctx.context_for(RawEntity(value="193.17.47.10", entity_type=T.IPV4))
    assert "Customer A" in sentence
    assert section == "Victimology"
    sentence, section, _ = ctx.context_for(RawEntity(value="https://blog.cti.example/apt29", entity_type=T.URL))
    assert section == "References"


def test_a_defanged_mention_is_still_located():
    ctx = ioc_role.ReportContext("Contact hxxp://evil[.]example/payload for the payload.")
    pos = ctx.locate("http://evil.example/payload")
    assert pos is not None and pos >= 0
    sentence, _, _ = ctx.context_for(RawEntity(value="http://evil.example/payload", entity_type=T.URL))
    assert "hxxp://evil[.]example/payload" in sentence


def test_the_filter_can_be_turned_off(monkeypatch):
    monkeypatch.setenv("IOC_ROLE_FILTER", "false")
    ctx = ioc_role.ReportContext(REPORT)
    assert ioc_role.role_for_entity(
        RawEntity(value="c2.evil.example", entity_type=T.DOMAIN), ctx) is None


def test_stage2_keeps_the_citing_sentence_as_context():
    entities = extract_entities("The victim host 45.77.12.9 was compromised by the actor.")
    [ip] = [e for e in entities if e.value == "45.77.12.9"]
    assert "victim" in ip.context and "45.77.12.9" in ip.context


# ── Consequences in the bundle ────────────────────────────────────────────────

def _build(entities, llm=None, report_text=REPORT):
    ledger = MappingLedger()
    bundle = s4.build_stix_bundle(entities, llm or LLMEnrichmentResult(), "r",
                                  report_text=report_text, ledger=ledger)
    return bundle, ledger.to_dict()


ROLE_ENTITIES = [
    RawEntity(value="45.77.12.9", entity_type=T.IPV4),               # beacons → malicious
    RawEntity(value="c2.evil.example", entity_type=T.DOMAIN),        # sinkholed → neutralized
    RawEntity(value="mail.contoso.example", entity_type=T.DOMAIN),   # victim's server → victim
    RawEntity(value="193.17.47.10", entity_type=T.IPV4),             # under Victimology → victim
    RawEntity(value="https://blog.cti.example/apt29", entity_type=T.URL),  # reference link
]


def test_non_malicious_roles_get_no_indicator_and_a_ledger_reason():
    bundle, ledger = _build(ROLE_ENTITIES)
    patterns = {o["pattern"] for o in bundle.objects if o["type"] == "indicator"}
    # only the beaconing C2 keeps its Indicator
    assert patterns == {"[ipv4-addr:value = '45.77.12.9']"}
    # every observable still ships as an SCO
    values = {o.get("value") for o in bundle.objects if o["type"] in ("ipv4-addr", "domain-name", "url")}
    assert {"45.77.12.9", "c2.evil.example", "mail.contoso.example", "193.17.47.10",
            "https://blog.cti.example/apt29"} <= values
    marked = {info["no_indicator"]: info for info in ledger["objects"].values() if info.get("role")}
    assert set(marked) == {"role:neutralized", "role:victim", "role:reference"}
    by_role = {info["no_indicator"]: info for info in marked.values()}
    assert by_role["role:neutralized"]["role_reason"] == "sinkholed"
    assert by_role["role:victim"]["role_section"] in ("Executive Summary", "Victimology")
    assert by_role["role:reference"]["role_section"] == "References"


def test_contradictory_mentions_in_the_report_keep_the_indicator():
    # Reviewer repro at bundle level: "See evil.com" under References AND
    # "C2 evil.com beacons" under IOCs → the most malicious role wins → Indicator.
    text = ("# References\n\nSee the blog: evil.com\n\n"
            "## IOCs\n\nC2 evil.com beacons hourly.\n")
    llm = LLMEnrichmentResult(malware_families=["BlackLoader"], ioc_associations=[
        IoCAssociation(ioc_value="evil.com", malware_name="BlackLoader")])
    bundle, ledger = _build([RawEntity(value="evil.com", entity_type=T.DOMAIN)], llm, report_text=text)
    patterns = {o["pattern"] for o in bundle.objects if o["type"] == "indicator"}
    assert "[domain-name:value = 'evil.com']" in patterns
    assert not any(info.get("role") for info in ledger["objects"].values())


def test_an_association_with_a_role_held_value_builds_no_indicator():
    llm = LLMEnrichmentResult(malware_families=["BlackLoader"], ioc_associations=[
        IoCAssociation(ioc_value="c2.evil.example", malware_name="BlackLoader"),
        IoCAssociation(ioc_value="45.77.12.9", malware_name="BlackLoader")])
    bundle, ledger = _build([RawEntity(value="c2.evil.example", entity_type=T.DOMAIN),
                             RawEntity(value="45.77.12.9", entity_type=T.IPV4)], llm)
    indicators = [o for o in bundle.objects if o["type"] == "indicator"]
    assert {o["pattern"] for o in indicators} == {"[ipv4-addr:value = '45.77.12.9']"}
    [entry] = [e for e in ledger["entities"]
               if e["value"] == "c2.evil.example" and e["outcome"] == "dropped"]
    assert entry["reason"] == "role:neutralized" and entry["input"] == "ioc_association"
    assert entry["role"] == "neutralized" and entry["role_reason"] == "sinkholed"


def test_a_claim_routed_to_a_role_held_value_says_why_it_was_dropped():
    llm = LLMEnrichmentResult(malware_families=["BlackLoader"], relationships=[RelationshipExtracted(
        source_value="BlackLoader", relationship_type="uses", target_value="c2.evil.example",
        confidence=0.8, evidence_text="BlackLoader uses c2.evil.example.")])
    _, ledger = _build([RawEntity(value="c2.evil.example", entity_type=T.DOMAIN)], llm)
    [rel] = [r for r in ledger["relationships"] if r["target_value"] == "c2.evil.example"]
    assert rel["outcome"] == "dropped" and rel["reason"] == "role_observable"


def test_coverage_counts_role_held_values_as_held_not_missing():
    bundle, _ = _build(ROLE_ENTITIES)
    cov = s4.verify_ioc_coverage(ROLE_ENTITIES, bundle, report_text=REPORT)
    assert cov["ok"] and cov["with_indicator"] == 1
    assert cov["missing_indicator"] == []
    held = {(h["value"], h["role"]) for h in cov["held_by_role"]}
    assert held == {("c2.evil.example", "neutralized"), ("mail.contoso.example", "victim"),
                    ("193.17.47.10", "victim"), ("https://blog.cti.example/apt29", "reference")}


def test_the_role_filter_can_be_turned_off(monkeypatch):
    monkeypatch.setenv("IOC_ROLE_FILTER", "false")
    bundle, ledger = _build(ROLE_ENTITIES)
    patterns = {o["pattern"] for o in bundle.objects if o["type"] == "indicator"}
    assert "[domain-name:value = 'c2.evil.example']" in patterns
    assert not any(info.get("role") for info in ledger["objects"].values())
