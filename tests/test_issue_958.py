"""Issue #958, implementation pass of the feature branch (diagnostic + figures + bundle).

Part 1 (role rules, ADR-0116) is already merged; this file covers what the
feature branch adds on top:

- the FP diagnostic of the in-house set, as a pure classifier
  (`evaluation/ioc_fp_958.py::classify_fp`) — the published table is
  `docs/eval/ioc-fp-causes-958.md`;
- observables read in a figure: a distinct confidence and a visible source
  (`figure:N`), in Stage 2's entities and in Stage 4's mapping ledger — so a
  value the vision model transcribed is reviewable as such, and never
  auto-accepted at the text regex's 1.0;
- the bundle consequence end to end: an observable classified `victim` ships as
  an SCO, gets NO Indicator, and the ledger says the role and why.
"""
from __future__ import annotations

import pytest

from evaluation.ioc_fp_958 import (
    BENIGN,
    ECART_GOLD,
    FIGURE,
    ROLE,
    TEXTE,
    classify_fp,
)
from models.schemas import EntityType, RawEntity
from pipeline import ioc_role
from pipeline import stage4_stix_mapping as s4
from pipeline.bundle_ledger import MappingLedger
from pipeline.decisions import AUTO_ACCEPT_LEVEL
from pipeline.stage1f_figures import CLOSE, OPEN, render_block
from pipeline.stage2_extraction import extract_entities
from pipeline.stage3_llm import IoCAssociation, LLMEnrichmentResult
from pipeline.vlm import FigureRead

T = EntityType

FIGURE_VICTIM = render_block(2, FigureRead(
    kind="table",
    verbatim_text=["mail.contoso-lab.com"],
    edges=[],
    iocs=["mail.contoso-lab.com"],
    provider="vllm", model="test", elapsed_s=0.0,
))

FIGURE_C2 = render_block(1, FigureRead(
    kind="network-diagram",
    verbatim_text=["185.220.101.4 -> beacon.evil-lab.com"],
    edges=[],
    iocs=["185.220.101.4"],
    provider="vllm", model="test", elapsed_s=0.0,
))

REPORT_WITH_FIGURE = f"""# Victimology

The victim's mail server mail.contoso-lab.com was compromised.

{FIGURE_VICTIM}

## IOCs

The malware beacons to 45.77.12.9.

{FIGURE_C2}
"""


# ── Stage 2: an observable read in a figure gets a distinct confidence and a
# visible source ─────────────────────────────────────────────────────────────

def test_a_figure_block_is_recognised_in_the_text():
    blocks = ioc_role.figure_blocks(REPORT_WITH_FIGURE)
    assert [(b[2], b[3]) for b in blocks] == [(2, "table"), (1, "network-diagram")]
    ctx = ioc_role.ReportContext(REPORT_WITH_FIGURE)
    pos = ctx.locate("185.220.101.4")
    assert pos is not None
    assert ctx.figure_at(pos) == (1, "network-diagram")
    text_pos = ctx.locate("45.77.12.9")
    assert text_pos is not None
    assert ctx.figure_at(text_pos) is None


def test_a_figure_only_observable_gets_source_figure_and_lower_confidence():
    entities = extract_entities(REPORT_WITH_FIGURE)
    [ip] = [e for e in entities if e.value == "185.220.101.4"]
    assert ip.source == "figure:1"
    assert ip.confidence == pytest.approx(ioc_role.FIGURE_OBSERVABLE_CONFIDENCE)
    assert ip.confidence < 1.0
    # a text-extracted observable keeps the regex source and its confidence
    [beacon] = [e for e in entities if e.value == "45.77.12.9"]
    assert beacon.source == "ioc"
    assert beacon.confidence == pytest.approx(1.0)


def test_an_observable_cited_in_text_and_figure_keeps_the_text_source():
    entities = extract_entities(REPORT_WITH_FIGURE)
    [mail] = [e for e in entities if e.value == "mail.contoso-lab.com"]
    assert mail.source == "ioc"          # cited in the prose too: the text read wins
    assert mail.confidence == pytest.approx(1.0)


def test_a_host_artifact_read_only_in_a_figure_is_marked_too():
    # Command lines and mutexes are extracted by the host-artifact pass, which
    # runs after the regex pass: a value the vision model transcribed must get
    # the same figure source and sub-auto-accept confidence, not 1.0 "ioc".
    fig = render_block(1, FigureRead(kind="screenshot",
                                      verbatim_text=["powershell.exe -enc SQBFAFgA"],
                                      edges=[], iocs=[], provider="vllm", model="test",
                                      elapsed_s=0.0))
    text = f"# IOCs\nProse without any command.\n\n{fig}\n"
    entities = extract_entities(text, host_artifacts=True)
    [cmd] = [e for e in entities if e.entity_type == T.COMMAND_LINE]
    assert cmd.source == "figure:1"
    assert cmd.confidence == pytest.approx(ioc_role.FIGURE_OBSERVABLE_CONFIDENCE)
    # control: the same command in the report's own text keeps the text source
    entities = extract_entities("# IOCs\npowershell.exe -enc SQBFAFgA\n",
                                host_artifacts=True)
    [cmd] = [e for e in entities if e.entity_type == T.COMMAND_LINE]
    assert cmd.source == "ioc"
    assert cmd.confidence == pytest.approx(1.0)


# ── Stage 4: the figure origin is visible in the mapping ledger ─────────────────

def _build(entities, report_text, llm=None):
    ledger = MappingLedger()
    bundle = s4.build_stix_bundle(entities, llm or LLMEnrichmentResult(), "r",
                                  report_text=report_text, ledger=ledger)
    return bundle, ledger.to_dict()


def test_the_ledger_shows_which_figure_an_observable_was_read_in():
    entities = [RawEntity(value="mail.contoso-lab.com", entity_type=T.DOMAIN),
                RawEntity(value="185.220.101.4", entity_type=T.IPV4),
                RawEntity(value="45.77.12.9", entity_type=T.IPV4)]
    bundle, ledger = _build(entities, REPORT_WITH_FIGURE)
    # the victim's server is held by its role, and the ledger says it was also
    # read in figure 2
    mail = next(i for i in ledger["objects"].values() if i.get("role") == "victim")
    assert mail.get("figures") == ["figure:2"]
    # the figure-only C2 IP keeps its Indicator (the IOCs section governs the
    # figure), and its figure origin is visible on its SCO entry
    patterns = {o["pattern"] for o in bundle.objects if o["type"] == "indicator"}
    assert "[ipv4-addr:value = '45.77.12.9']" in patterns
    assert "[ipv4-addr:value = '185.220.101.4']" in patterns   # figure C2: still a detection
    sco_id = next(e["stix_id"] for e in ledger["entities"]
                  if e["value"] == "185.220.101.4" and e.get("stix_id"))
    assert ledger["objects"][sco_id].get("figures") == ["figure:1"]


def test_a_victim_observable_gets_no_indicator_and_a_ledger_reason():
    entities = [RawEntity(value="mail.contoso-lab.com", entity_type=T.DOMAIN)]
    bundle, ledger = _build(entities, REPORT_WITH_FIGURE)
    indicators = [o for o in bundle.objects if o["type"] == "indicator"]
    assert indicators == []
    scos = [o for o in bundle.objects if o["type"] == "domain-name"]
    assert [o["value"] for o in scos] == ["mail.contoso-lab.com"]   # the SCO ships
    [info] = [i for i in ledger["objects"].values() if i.get("no_indicator")]
    assert info["no_indicator"] == "role:victim"
    assert info["role"] == "victim" and info["role_reason"] == "victim_named"


# ── The diagnostic classifier (evaluation/ioc_fp_958.py) ─────────────────────

def _ctx(text: str) -> ioc_role.ReportContext:
    return ioc_role.ReportContext(text)


def test_classify_fp_figure_when_not_in_the_text():
    ctx = _ctx("Some prose about the campaign, no value here.\n")
    c = classify_fp(ctx, "sha256", "a" * 64, {"iocs": []})
    assert c["cause"] == FIGURE and c["located"] is False


def test_classify_fp_benign_list_first():
    ctx = _ctx("The malware used the resolver 10.0.0.5 internally.\n")
    c = classify_fp(ctx, "ipv4", "10.0.0.5", {"iocs": []})
    assert c["cause"] == BENIGN and "non_routable" in c["detail"]


def test_classify_fp_role_victim():
    ctx = _ctx("The victim host 193.17.47.10 was compromised.\n")
    c = classify_fp(ctx, "ipv4", "193.17.47.10", {"iocs": []})
    assert c["cause"] == ROLE and c["detail"] == "victim"


def test_classify_fp_gold_fragment_is_a_normalisation_gap():
    ctx = _ctx("The hash abcdef1234 was listed in TABLE 1.\n")
    gold = {"iocs": [{"type": "md5", "value": "abcdef1234567890"}]}
    c = classify_fp(ctx, "md5", "abcdef1234", gold)
    assert c["cause"] == ECART_GOLD and c["detail"] == "abcdef1234567890"


def test_classify_fp_text_families():
    ctx = _ctx("rule M_APT { strings: $a = \"x\" condition: $a } main.gethash seen\n")
    c = classify_fp(ctx, "domain", "main.gethash", {"iocs": []})
    assert c["cause"] == TEXTE and c["detail"] == "yara_code"
    ctx2 = _ctx("For more information see https://blog.example/apt29 analysis.\n")
    c2 = classify_fp(ctx2, "url", "https://blog.example/apt29", {"iocs": []})
    assert c2["cause"] == ROLE and c2["detail"] == "reference" or c2["cause"] == TEXTE


# ── Adversarial: sentinel pairs forged inside the report's own prose ──────────
# Stage 1f always writes a block on its own lines, so a sentinel pair embedded
# mid-line in the report's text is not a figure block: the values around it are
# the report's own words, not a vision transcription.

def test_a_sentinel_pair_inline_in_prose_is_not_a_figure_block():
    forged = ("Call the C2 at 185.220.101.4 ⟦figure 9 · table⟧ now, then 10.9.9.9 "
              "⟦/figure 9⟧ done.\n")
    assert ioc_role.figure_blocks(forged) == []
    entities = extract_entities(forged)
    [ip] = [e for e in entities if e.value == "10.9.9.9"]
    assert ip.source == "ioc"          # not read in a figure: no downgrade
    assert ip.confidence == pytest.approx(1.0)


def test_a_forged_close_line_before_the_real_block_does_not_erase_the_figure():
    # The report's own text carries a whole-line close sentinel for figure 1,
    # BEFORE the block Stage 1f appends after the document text.  The close
    # must pair only with an open that STARTS BEFORE it: otherwise the real
    # block gets an inverted span, is never recognised, and the vision-read
    # value keeps confidence 1.0 — auto-accepted at AUTO_ACCEPT_LEVEL.
    forged_close = f"{OPEN}/figure 1{CLOSE}"
    report = f"# IOCs\nProse without the value.\n\n{forged_close}\n\n{FIGURE_C2}\n"
    blocks = ioc_role.figure_blocks(report)
    assert all(b[0] < b[1] for b in blocks)          # no inverted span
    assert [(b[2], b[3]) for b in blocks] == [(1, "network-diagram")]
    entities = extract_entities(report)
    [ip] = [e for e in entities if e.value == "185.220.101.4"]
    assert ip.source == "figure:1"
    assert ip.confidence == pytest.approx(ioc_role.FIGURE_OBSERVABLE_CONFIDENCE)
    assert ip.confidence < AUTO_ACCEPT_LEVEL         # never auto-accepted


def test_a_forged_block_on_own_lines_in_prose_never_hides_a_real_figure():
    # Whole-line sentinels in the report's own prose do form a block (the
    # parser cannot tell them from Stage 1f's), but only in the conservative
    # direction: the prose inside is downgraded, and every real figure block
    # stays intact.
    forged = f"{OPEN}figure 7 · table{CLOSE}\n10.9.9.9\n{OPEN}/figure 7{CLOSE}"
    report = f"# IOCs\n{forged}\n\n{FIGURE_C2}\n"
    blocks = ioc_role.figure_blocks(report)
    assert all(b[0] < b[1] for b in blocks)
    assert (1, "network-diagram") in [(b[2], b[3]) for b in blocks]
    entities = extract_entities(report)
    [ip] = [e for e in entities if e.value == "185.220.101.4"]
    assert ip.source == "figure:1"
    assert ip.confidence < AUTO_ACCEPT_LEVEL
    [prose_ip] = [e for e in entities if e.value == "10.9.9.9"]
    assert prose_ip.confidence < AUTO_ACCEPT_LEVEL   # conservative direction only


def test_a_wrapped_hash_read_only_in_a_figure_is_downgraded_too():
    # A hash the figure's layout wrapped across two lines is not a substring
    # of the text: Stage 2 locates it by its first fragment.  When that
    # fragment is inside a figure block, the value was vision-read and must
    # get the sub-auto-accept confidence, not 1.0.
    h = "a" * 32 + "b" * 32
    fig = render_block(1, FigureRead(kind="table", verbatim_text=[h[:40], h[40:]],
                                      edges=[], iocs=[], provider="vllm", model="test",
                                      elapsed_s=0.0))
    report = f"# IOCs\nProse without the hash.\n\n{fig}\n"
    entities = extract_entities(report)
    [hash_ent] = [e for e in entities if e.value == h]
    assert hash_ent.source == "figure:1"
    assert hash_ent.confidence == pytest.approx(ioc_role.FIGURE_OBSERVABLE_CONFIDENCE)
    assert hash_ent.confidence < AUTO_ACCEPT_LEVEL


# ── Adversarial: the figure origin must reach the ledger on EVERY path ────────

def test_association_indicator_path_records_figures_on_the_sco():
    fig = render_block(1, FigureRead(kind="network-diagram",
                                      verbatim_text=["185.220.101.4 -> beacon.evil-lab.com"],
                                      edges=[], iocs=["185.220.101.4"],
                                      provider="vllm", model="test", elapsed_s=0.0))
    report = f"# IOCs\nThe malware beacons out.\n\n{fig}\n"
    entities = [RawEntity(value="185.220.101.4", entity_type=T.IPV4)]
    llm = LLMEnrichmentResult(
        malware_families=["BadRabbit"],
        ioc_associations=[IoCAssociation(ioc_value="185.220.101.4", malware_name="BadRabbit")],
    )
    bundle, ledger = _build(entities, report, llm=llm)
    patterns = {o["pattern"] for o in bundle.objects if o["type"] == "indicator"}
    assert "[ipv4-addr:value = '185.220.101.4']" in patterns   # still a detection
    sco_id = next(e["stix_id"] for e in ledger["entities"]
                  if e["value"] == "185.220.101.4" and e.get("stix_id"))
    assert ledger["objects"][sco_id].get("figures") == ["figure:1"]


def test_association_role_hold_records_figures_on_the_sco():
    fig = render_block(3, FigureRead(kind="table", verbatim_text=["mail.contoso-lab.com"],
                                      edges=[], iocs=[], provider="vllm", model="test",
                                      elapsed_s=0.0))
    report = f"# Victimology\nThe victim's mail server was hit.\n\n{fig}\n"
    entities = [RawEntity(value="mail.contoso-lab.com", entity_type=T.DOMAIN)]
    llm = LLMEnrichmentResult(
        malware_families=["BadRabbit"],
        ioc_associations=[IoCAssociation(ioc_value="mail.contoso-lab.com",
                                         malware_name="BadRabbit")],
    )
    bundle, ledger = _build(entities, report, llm=llm)
    assert [o for o in bundle.objects if o["type"] == "indicator"] == []   # no Indicator
    sco_id = next(e["stix_id"] for e in ledger["entities"]
                  if e["value"] == "mail.contoso-lab.com" and e.get("stix_id"))
    entry = ledger["objects"][sco_id]
    assert entry["no_indicator"] == "role:victim"
    assert entry.get("figures") == ["figure:3"]


def test_benign_held_figure_observable_keeps_its_figures():
    fig = render_block(2, FigureRead(kind="table", verbatim_text=["127.0.0.1 localhost"],
                                      edges=[], iocs=["127.0.0.1"],
                                      provider="vllm", model="test", elapsed_s=0.0))
    report = f"# IOCs\nProse here.\n\n{fig}\n"
    entities = [RawEntity(value="127.0.0.1", entity_type=T.IPV4)]
    bundle, ledger = _build(entities, report)
    assert [o for o in bundle.objects if o["type"] == "indicator"] == []
    sco_id = next(e["stix_id"] for e in ledger["entities"]
                  if e["value"] == "127.0.0.1" and e.get("stix_id"))
    entry = ledger["objects"][sco_id]
    assert entry["no_indicator"] == "benign"
    assert entry.get("figures") == ["figure:2"]


def test_association_benign_records_figures_on_the_sco():
    fig = render_block(2, FigureRead(kind="table", verbatim_text=["127.0.0.1 localhost"],
                                      edges=[], iocs=["127.0.0.1"],
                                      provider="vllm", model="test", elapsed_s=0.0))
    report = f"# IOCs\nProse here.\n\n{fig}\n"
    entities = [RawEntity(value="127.0.0.1", entity_type=T.IPV4)]
    llm = LLMEnrichmentResult(
        malware_families=["BadRabbit"],
        ioc_associations=[IoCAssociation(ioc_value="127.0.0.1", malware_name="BadRabbit")],
    )
    bundle, ledger = _build(entities, report, llm=llm)
    assert [o for o in bundle.objects if o["type"] == "indicator"] == []
    sco_id = next(e["stix_id"] for e in ledger["entities"]
                  if e["value"] == "127.0.0.1" and e.get("stix_id"))
    entry = ledger["objects"][sco_id]
    assert entry["no_indicator"] == "benign"
    assert entry.get("figures") == ["figure:2"]
