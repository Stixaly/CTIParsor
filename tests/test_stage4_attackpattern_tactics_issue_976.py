"""Issue #976: an exported attack-pattern carries its ATT&CK tactics
(kill_chain_phases), its x_mitre_* properties, and the report sentence that
justifies it in its description (ADR-0107)."""
import stix2

from models.schemas import EntityType, RawEntity
from pipeline import stix_ids
from pipeline.stage3_llm import LLMEnrichmentResult, TTPExtracted
from pipeline.stage4_stix_mapping import build_stix_bundle


def _aps(bundle) -> list:
    return [o for o in bundle.objects if o.get("type") == "attack-pattern"]


def _one_llm(llm: LLMEnrichmentResult, report_text: str = "", name: str = "r") -> list:
    bundle = build_stix_bundle([], llm, name, report_text=report_text, graph_completion=False)
    return _aps(bundle)


def test_a_technique_carries_every_tactic_of_the_release():
    # T1078 "Valid Accounts" has four tactics in ATT&CK: all of them ship, as the
    # official MITRE bundle lists them (ADR-0107), not only the passage's one.
    [ap] = _one_llm(LLMEnrichmentResult(ttps=[TTPExtracted(technique_name="Valid Accounts",
                                                           mitre_id="T1078")]))
    phases = [(p["kill_chain_name"], p["phase_name"]) for p in ap["kill_chain_phases"]]
    assert all(kc == "mitre-attack" for kc, _ in phases)
    assert len(phases) == 4
    assert ("mitre-attack", "initial-access") in phases
    assert ("mitre-attack", "persistence") in phases
    assert ("mitre-attack", "privilege-escalation") in phases


def test_subtechnique_carries_x_mitre_properties_and_the_opencti_id():
    # ADR-0066: the object id is still pycti's standard id of the ATT&CK id; the
    # x_mitre_id property does not change it, so OpenCTI finds the same object.
    [ap] = _one_llm(LLMEnrichmentResult(ttps=[TTPExtracted(technique_name="PowerShell",
                                                           mitre_id="T1059.001")]))
    assert ap["x_mitre_id"] == "T1059.001"
    assert ap["x_mitre_is_subtechnique"] is True
    assert ap["x_mitre_domains"] == ["enterprise-attack"]
    assert [(p["kill_chain_name"], p["phase_name"]) for p in ap["kill_chain_phases"]] == [
        ("mitre-attack", "execution")]
    assert ap.id == stix_ids.attack_pattern_id("PowerShell", "T1059.001")


def test_an_unknown_id_a_tactic_and_a_capec_id_get_no_mitre_properties():
    aps = _one_llm(LLMEnrichmentResult(ttps=[
        TTPExtracted(technique_name="Mystery", mitre_id="T9999"),
        TTPExtracted(technique_name="TA0002", mitre_id="TA0002"),
        TTPExtracted(technique_name="CAPEC-66", mitre_id="CAPEC-66"),
    ]))
    by_name = {ap["name"]: ap for ap in aps}
    for name in ("Mystery", "TA0002", "CAPEC-66"):
        ap = by_name[name]
        assert "kill_chain_phases" not in ap
        assert not any(k.startswith("x_mitre_") for k in ap)
    # The CAPEC reference still routes to source capec, as the validator requires.
    assert by_name["CAPEC-66"]["external_references"][0]["source_name"] == "capec"


def test_a_raw_entity_technique_carries_its_tactics_too():
    entity = RawEntity(value="T1059.001", entity_type=EntityType.TTP, mitre_id="T1059.001")
    bundle = build_stix_bundle([entity], LLMEnrichmentResult(), "offline", graph_completion=False)
    [ap] = _aps(bundle)
    assert ap.name == "PowerShell"
    assert [(p["kill_chain_name"], p["phase_name"]) for p in ap["kill_chain_phases"]] == [
        ("mitre-attack", "execution")]
    assert ap["x_mitre_id"] == "T1059.001"


def test_the_verified_quote_is_in_the_description_before_the_model_summary():
    evidence = "The operators used PowerShell to run commands on the compromised hosts."
    llm = LLMEnrichmentResult(ttps=[TTPExtracted(
        technique_name="PowerShell", mitre_id="T1059.001",
        description="Commands run through PowerShell.", evidence_text=evidence)])
    [ap] = _one_llm(llm, report_text=evidence + " More text.")
    description = ap["description"]
    assert description.startswith("Mentioned in *r*:")
    assert f"> {evidence}" in description
    assert description.endswith("**Model summary:** Commands run through PowerShell.")
    # The quote comes first, the summary after it.
    assert description.index("> ") < description.index("**Model summary:**")


def test_without_a_verified_quote_the_report_sentences_naming_the_technique_are_quoted():
    text = ("The operators ran T1059.001 on the hosts. "
            "PowerShell was also seen in another campaign. Nothing else.")
    llm = LLMEnrichmentResult(ttps=[TTPExtracted(technique_name="PowerShell", mitre_id="T1059.001",
                                                 description="Summary.")])
    [ap] = _one_llm(llm, report_text=text)
    description = ap["description"]
    # Both the bare ATT&CK id and the technique name match, as whole words.
    assert "> The operators ran T1059.001 on the hosts." in description
    assert "> PowerShell was also seen in another campaign." in description
    assert "**Model summary:** Summary." in description


def test_a_technique_the_report_never_names_keeps_only_its_summary():
    llm = LLMEnrichmentResult(ttps=[TTPExtracted(technique_name="PowerShell", mitre_id="T1059.001",
                                                 description="Summary only.")])
    [ap] = _one_llm(llm, report_text="An unrelated report about routers.")
    assert ap["description"] == "**Model summary:** Summary only."


def test_a_technique_without_quote_or_summary_keeps_an_empty_description():
    [ap] = _one_llm(LLMEnrichmentResult(ttps=[TTPExtracted(technique_name="PowerShell",
                                                          mitre_id="T1059.001")]),
                    report_text="An unrelated report about routers.")
    assert ap["description"] == ""


def test_a_quote_and_the_same_sentence_with_its_period_are_shown_once():
    # The 3f quote ends without the final period the report's sentence has: the
    # dedup key ignores trailing punctuation, so the sentence is not quoted twice.
    text = "The operators used PowerShell to run commands. Nothing else."
    llm = LLMEnrichmentResult(ttps=[TTPExtracted(
        technique_name="PowerShell", mitre_id="T1059.001", description="Summary.",
        evidence_text="The operators used PowerShell to run commands")])
    [ap] = _one_llm(llm, report_text=text)
    assert ap["description"].count("The operators used PowerShell to run commands") == 1
    assert "**Model summary:** Summary." in ap["description"]


def test_a_hostile_model_summary_is_escaped_in_the_bundle_description():
    # Security review of #976: the description is rendered as Markdown by OpenCTI,
    # so raw HTML or a javascript: link the model copied from the report must not
    # survive in it.
    hostile = '<img src=x onerror=alert(1)> [x](javascript:alert(1))'
    llm = LLMEnrichmentResult(ttps=[TTPExtracted(
        technique_name="PowerShell", mitre_id="T1059.001", description=hostile,
        evidence_text="The operators used PowerShell.")])
    [ap] = _one_llm(llm, report_text="The operators used PowerShell.")
    body = ap["description"].split("**Model summary:** ", 1)[1]
    assert body == "\\<img src\\=x onerror\\=alert(1)\\> \\[x\\](javascript:alert(1))"
    # No active HTML tag and no Markdown link survive: the active characters are escaped.
    assert "<img" not in body.replace("\\<", "") and "[x](" not in body.replace("\\[", "")


def test_the_bundle_still_validates_as_stix_21():
    llm = LLMEnrichmentResult(threat_actors=["APT29"], ttps=[TTPExtracted(
        technique_name="PowerShell", mitre_id="T1059.001", description="d",
        evidence_text="The operators used PowerShell.")])
    bundle = build_stix_bundle([], llm, "r", report_text="The operators used PowerShell.",
                               graph_completion=False)
    # stix2 parsed every object with allow_custom: custom properties survived.
    [ap] = _aps(bundle)
    assert isinstance(ap, stix2.AttackPattern)
    assert ap.get("x_mitre_id") == "T1059.001"
