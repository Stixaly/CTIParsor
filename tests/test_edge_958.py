"""Edge-case regression tests for #958 part 1 (pipeline/ioc_role.py), reviewer list.

Each test pins one edge case of the role rules so that no true malicious IoC
loses its Indicator (the gravest error in this direction, #958): a C2 under a
References/Victimology/combined heading, contradictory mentions of one value,
word boundaries, negations, unknown mention position, line-clamped windows,
keyword boundaries, heading shapes, document edges, no heading, unlocatable
defangs, schemed vs defanged mentions, and the IOC_ROLE_FILTER=off switch.

Unit level through `ioc_role.role_for_entity` / `role_from_context` (indexed
like Stage 4 unless said otherwise); bundle level through
`stage4_stix_mapping.build_stix_bundle`, asserting on the Indicator patterns.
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


def _role(text: str, value: str, etype: EntityType = T.DOMAIN,
          indexed: bool = True, context: str = "") -> str | None:
    """The role `role_for_entity` gives `value` in `text` (None = default
    malicious), indexed like Stage 4 unless `indexed=False`."""
    ctx = ioc_role.ReportContext(text)
    if indexed:
        ctx.index_values([value])
    decision = ioc_role.role_for_entity(
        RawEntity(value=value, entity_type=etype, context=context), ctx)
    return decision.role if decision else None


def _build(entities: list[RawEntity], report_text: str):
    ledger = MappingLedger()
    bundle = s4.build_stix_bundle(entities, LLMEnrichmentResult(), "r",
                                  report_text=report_text, ledger=ledger)
    return bundle, ledger.to_dict()


def _patterns(bundle) -> set[str]:
    return {o["pattern"] for o in bundle.objects if o["type"] == "indicator"}


# ── 1. A true C2 under a soft or combined heading stays malicious ────────────

@pytest.mark.parametrize("heading", ["# References", "# Victimology", "# References and IOCs"])
def test_edge01_true_c2_under_a_soft_or_combined_heading_is_malicious(heading):
    text = heading + "\n\nThe C2 domain evil.com beacons hourly to the actor."
    assert _role(text, "evil.com") == "malicious"


@pytest.mark.parametrize("heading", ["# References", "# Victimology", "# References and IOCs"])
def test_edge01_bundle_a_true_c2_under_those_headings_keeps_its_indicator(heading):
    text = heading + "\n\nThe C2 domain evil.com beacons hourly to the actor."
    bundle, _ = _build([RawEntity(value="evil.com", entity_type=T.DOMAIN)], text)
    assert "[domain-name:value = 'evil.com']" in _patterns(bundle)


# ── 2. Contradictory mentions of one value: the most malicious role wins ─────

def test_edge02_contradictory_mentions_keep_the_most_malicious_role():
    # IOC mention first, reference mention after: order does not matter.
    text = "## IOCs\n\nC2 evil.com beacons hourly.\n\n# References\n\nSee evil.com blog post."
    assert _role(text, "evil.com") == "malicious"


def test_edge02_bundle_contradictory_mentions_keep_the_indicator():
    text = "## IOCs\n\nC2 evil.com beacons hourly.\n\n# References\n\nSee evil.com blog post."
    bundle, ledger = _build([RawEntity(value="evil.com", entity_type=T.DOMAIN)], text)
    assert "[domain-name:value = 'evil.com']" in _patterns(bundle)
    assert not any(info.get("role") for info in ledger["objects"].values())


# ── 3. Word boundaries: evil.com is not a mention inside feeds.evil.com ──────

def test_edge03_word_boundaries_are_not_substrings():
    text = "C2 feeds.evil.com beacons and evil.com.evil.org too."
    ctx = ioc_role.ReportContext(text)
    assert ctx.mention_positions("evil.com") == []
    assert ctx.mention_positions("feeds.evil.com") == [text.index("feeds.evil.com")]
    assert ctx.mention_positions("evil.com.evil.org") == [text.index("evil.com.evil.org")]
    # the parent domain is not located: default malicious (never held)
    assert _role(text, "evil.com") is None
    assert _role(text, "feeds.evil.com") == "malicious"


def test_edge03_bundle_an_unmentioned_parent_domain_keeps_its_indicator():
    text = "C2 feeds.evil.com beacons hourly."
    bundle, _ = _build([RawEntity(value="evil.com", entity_type=T.DOMAIN)], text)
    assert "[domain-name:value = 'evil.com']" in _patterns(bundle)


# ── 4. Negations never fire ──────────────────────────────────────────────────

@pytest.mark.parametrize("sentence", [
    "The domain evil.com was NOT sinkholed by anyone.",
    "The domain evil.com is no longer seized.",
    "The infra was never taken down; evil.com is still active.",
    "evil.com isn't sinkholed.",
    "not a victim: evil.com was attacked",
])
def test_edge04_a_negated_keyword_never_fires(sentence):
    assert _role(sentence, "evil.com") in (None, "malicious")


def test_edge04_bundle_a_negated_sinkhole_keeps_the_indicator():
    text = "## IOCs\n\nThe domain evil.com was NOT sinkholed by anyone."
    bundle, _ = _build([RawEntity(value="evil.com", entity_type=T.DOMAIN)], text)
    assert "[domain-name:value = 'evil.com']" in _patterns(bundle)


# ── 5. value_pos=None: the before-only rules stay silent ────────────────────

def test_edge05_without_a_position_the_before_only_rules_are_mute():
    for sentence in ("APT29 targeted evil.com in 2026.",
                     "The victim's mail server evil.com was hit.",
                     "As described by Mandiant, evil.com was abused."):
        decision = ioc_role.role_from_context(sentence, "Analysis", value="evil.com",
                                              value_pos=None, entity_type=T.DOMAIN)
        assert decision is None or decision.role == "malicious"
    # with the position known, the same first sentence says victim
    sentence = "APT29 targeted evil.com in 2026."
    decision = ioc_role.role_from_context(sentence, "Analysis",
                                          value="evil.com", value_pos=_vp(sentence, "evil.com"),
                                          entity_type=T.DOMAIN)
    assert decision is not None and decision.role == "victim"


# ── 6. The window does not cross lines ───────────────────────────────────────

def test_edge06_the_window_stops_at_the_mentions_line():
    text = "- 45.77.12.9\n- c2.evil.example was sinkholed by a researcher\n"
    ctx = ioc_role.ReportContext(text)
    pos = ctx.locate("45.77.12.9")
    assert pos is not None
    window = ctx.mention_window(pos)
    assert "45.77.12.9" in window and "sinkholed" not in window
    # the IP on line 1 keeps the default (malicious); the domain on line 2 is neutralized
    assert _role(text, "45.77.12.9", T.IPV4) is None
    assert _role(text, "c2.evil.example") == "neutralized"


def test_edge06_bundle_a_bullet_list_ip_keeps_its_indicator():
    text = "- 45.77.12.9\n- c2.evil.example was sinkholed by a researcher\n"
    entities = [RawEntity(value="45.77.12.9", entity_type=T.IPV4),
                RawEntity(value="c2.evil.example", entity_type=T.DOMAIN)]
    bundle, _ = _build(entities, text)
    assert _patterns(bundle) == {"[ipv4-addr:value = '45.77.12.9']"}
    cov = s4.verify_ioc_coverage(entities, bundle, report_text=text)
    assert cov["ok"] and cov["missing_indicator"] == []
    assert [(h["value"], h["role"]) for h in cov["held_by_role"]] == [("c2.evil.example", "neutralized")]


# ── 7. A malicious keyword beats softer roles; keyword boundaries in the value ─

@pytest.mark.parametrize("sentence, value, etype", [
    ("the victim host 45.77.12.9 beacons out", "45.77.12.9", T.IPV4),
    ("c2.evil.example was sinkholed but still beacons out", "c2.evil.example", T.DOMAIN),
    ("see the report, 45.77.12.9 is the exfiltration endpoint", "45.77.12.9", T.IPV4),
])
def test_edge07_a_malicious_keyword_beats_softer_roles_in_the_window(sentence, value, etype):
    decision = ioc_role.role_from_context(sentence, "Victimology", value=value,
                                          value_pos=_vp(sentence, value), entity_type=etype)
    assert decision is not None and decision.role == "malicious"


def test_edge07_the_value_its_own_parts_are_not_keywords():
    # "c2" inside c2.evil.example and "payload" inside payload.bin are the
    # VALUE, not a keyword: in a neutral section nothing fires.
    assert ioc_role.role_from_context("c2.evil.example is mentioned here.", "Technical Analysis",
                                      value="c2.evil.example", value_pos=0,
                                      entity_type=T.DOMAIN) is None
    assert ioc_role.role_from_context("the payload.bin file was dropped", "Technical Analysis",
                                      value="payload.bin", value_pos=9,
                                      entity_type=T.FILE) is None
    # the same words standing alone are keywords
    assert ioc_role.role_from_context("the c2 server is up", "Technical Analysis").role == "malicious"
    assert ioc_role.role_from_context("the payload was dropped", "Technical Analysis").role == "malicious"


# ── 8. Heading shapes: ALL-CAPS, generic "…:" lines, nested headings ────────

def test_edge08_allcaps_section_titles():
    assert _role("INDICATORS OF COMPROMISE\n\n45.77.12.9 listed", "45.77.12.9", T.IPV4) == "malicious"
    assert _role("REFERENCES\n\nSee evil.com for the writeup.", "evil.com") == "reference"


def test_edge08_an_unrecognized_subheading_inherits_its_ioc_parent():
    text = "# IOCs\n\nWE CONFIRM C2 BEACONS\n\n45.77.12.9 beacons out."
    ctx = ioc_role.ReportContext(text)
    pos = ctx.locate("45.77.12.9")
    assert ctx.section_at(pos) == "IOCs"
    text = "## 2. Indicators of Compromise\n\n### Details:\n\nevil.com listed"
    ctx = ioc_role.ReportContext(text)
    pos = ctx.locate("evil.com")
    assert ctx.section_at(pos) == "2. Indicators of Compromise"


def test_edge08_a_top_level_generic_colon_line_matches_no_section_rule():
    text = "Details:\n\n45.77.12.9 listed"
    ctx = ioc_role.ReportContext(text)
    pos = ctx.locate("45.77.12.9")
    assert ctx.section_at(pos) == "Details"
    assert _role(text, "45.77.12.9", T.IPV4) is None     # default malicious
    # a long ALL-CAPS prose line is body text, not a heading
    assert ioc_role.heading_title("WE CONFIRM C2 BEACONS HOURLY FROM THE LAB") is None


# ── 9. IoC at the very start / end of the document (window clamped) ──────────

def test_edge09_the_window_is_clamped_at_the_document_edges():
    text = "45.77.12.9 beacons to the C2 every hour"
    ctx = ioc_role.ReportContext(text)
    pos = ctx.locate("45.77.12.9")
    assert pos == 0 and ctx.mention_span(pos)[0] == 0
    assert _role(text, "45.77.12.9", T.IPV4) == "malicious"
    text = "The actor beacons to 45.77.12.9"
    ctx = ioc_role.ReportContext(text)
    pos = ctx.locate("45.77.12.9")
    assert ctx.mention_span(pos)[1] == len(text)
    assert _role(text, "45.77.12.9", T.IPV4) == "malicious"
    # the same clamping holds for a soft role at the edges
    assert _role("Sinkholed: c2.evil.example is down", "c2.evil.example") == "neutralized"
    assert _role("The researchers sinkholed c2.evil.example", "c2.evil.example") == "neutralized"


def test_edge09_bundle_an_ioc_at_document_start_keeps_its_indicator():
    bundle, _ = _build([RawEntity(value="45.77.12.9", entity_type=T.IPV4)],
                       "45.77.12.9 beacons to the C2 every hour")
    assert "[ipv4-addr:value = '45.77.12.9']" in _patterns(bundle)


# ── 10. No heading at all: the default stays malicious ───────────────────────

def test_edge10_without_any_heading_the_default_is_malicious():
    assert _role("Listed below: 45.148.10.99", "45.148.10.99", T.IPV4) is None
    bundle, _ = _build([RawEntity(value="45.148.10.99", entity_type=T.IPV4)],
                       "Listed below: 45.148.10.99")
    assert "[ipv4-addr:value = '45.148.10.99']" in _patterns(bundle)


# ── 11. An unlocatable defang defaults to malicious (safe) ───────────────────

def test_edge11_evil_dot_com_is_not_located_and_defaults_to_malicious():
    assert _role("Contact evil[dot]com for the C2 details", "evil.com") is None
    bundle, _ = _build([RawEntity(value="evil.com", entity_type=T.DOMAIN)],
                       "Contact evil[dot]com for the C2 details")
    assert "[domain-name:value = 'evil.com']" in _patterns(bundle)
    # contrast: the bracket defang evil[.]com IS located (non-indexed lookup)
    ctx = ioc_role.ReportContext("Contact evil[.]com for the C2 details")
    assert ctx.locate("evil.com") is not None


# ── 12. Schemed vs defanged mentions of the same URL ─────────────────────────

def test_edge12_a_defanged_only_mention_of_a_true_c2_keeps_its_indicator():
    text = "The C2 is hxxp://evil[.]example/x and it beacons hourly"
    assert _role(text, "http://evil.example/x", T.URL, indexed=False) == "malicious"
    # indexed (the Stage 4 path) locates the defanged mention too, via the
    # normalised-text index: the role is explicitly malicious
    assert _role(text, "http://evil.example/x", T.URL, indexed=True) == "malicious"
    bundle, _ = _build([RawEntity(value="http://evil.example/x", entity_type=T.URL)], text)
    assert "[url:value = 'http://evil.example/x']" in _patterns(bundle)


def test_edge12_mixed_mentions_the_schemed_malicious_one_wins():
    text = "hxxp://evil[.]example/x was sinkholed.\nThe C2 https://evil.example/x beacons hourly"
    assert _role(text, "https://evil.example/x", T.URL) == "malicious"
    bundle, _ = _build([RawEntity(value="https://evil.example/x", entity_type=T.URL)], text)
    assert "[url:value = 'https://evil.example/x']" in _patterns(bundle)


def test_edge12_mixed_mentions_the_defanged_malicious_one_must_win():
    # The schemed mention is the soft one ("was sinkholed") and the defanged one
    # carries the malicious keywords: both mentions are evaluated (exact +
    # defanged, via the normalised-text scan/index) and the most malicious role
    # wins, so the true C2 keeps its Indicator.
    text = "https://evil.example/x was sinkholed.\nThe C2 hxxp://evil[.]example/x still beacons hourly"
    assert _role(text, "https://evil.example/x", T.URL) == "malicious"
    bundle, _ = _build([RawEntity(value="https://evil.example/x", entity_type=T.URL)], text)
    assert "[url:value = 'https://evil.example/x']" in _patterns(bundle)


# ── 13. IOC_ROLE_FILTER=off: the bundle is the pre-feature one ───────────────

EDGE_REPORT = """# Executive Summary

The actor targeted Contoso. The victim's mail server mail.contoso.example was compromised.

## 2. Indicators of Compromise

The malware beacons to 45.77.12.9. The domain c2.evil.example was sinkholed by a researcher.

## Victimology

Customer A (193.17.47.10).

## References

See the WithSecure analysis blog: https://blog.cti.example/apt29
"""

EDGE_ENTITIES = [
    RawEntity(value="45.77.12.9", entity_type=T.IPV4),
    RawEntity(value="c2.evil.example", entity_type=T.DOMAIN),
    RawEntity(value="mail.contoso.example", entity_type=T.DOMAIN),
    RawEntity(value="193.17.47.10", entity_type=T.IPV4),
    RawEntity(value="https://blog.cti.example/apt29", entity_type=T.URL),
]


def test_edge13_filter_off_every_observable_gets_its_indicator_and_no_role(monkeypatch):
    monkeypatch.setenv("IOC_ROLE_FILTER", "false")
    bundle, ledger = _build(EDGE_ENTITIES, EDGE_REPORT)
    assert _patterns(bundle) == {
        "[ipv4-addr:value = '45.77.12.9']",
        "[domain-name:value = 'c2.evil.example']",
        "[domain-name:value = 'mail.contoso.example']",
        "[ipv4-addr:value = '193.17.47.10']",
        "[url:value = 'https://blog.cti.example/apt29']",
    }
    assert not any(info.get("role") for info in ledger["objects"].values())
    cov = s4.verify_ioc_coverage(EDGE_ENTITIES, bundle, report_text=EDGE_REPORT)
    assert cov["ok"] and cov["with_indicator"] == 5
    assert cov["held_by_role"] == [] and cov["missing_indicator"] == []
