"""Governed STIX object properties with a citation per value (#975 lot 2, ADR-0139).

Every rule of ADR-0139 has one test here: the vocabulary is pinned to the
STIX 2.1 open vocabularies (stix2.v21.vocab) plus the two documented
extensions; the deterministic lexicon reads only the object's mention
sentences; the closed question's answer is enum-constrained, every value must
cite a sentence located in the report, and everything refused is counted, not
dropped; `is_family` defaults True and turns False only on a cited "sample";
`indicator_types` comes from the observable's role with its sentence; Stage 4
writes the properties and `x_ctiparsor_citations` and the ledger covers them;
the invariant test walks a built bundle and asserts no governed value lacks a
located citation; the per-property kill switch disables one property; and the
precision report measures a property against an annotated sample with the
threshold fixed in advance (PRECISION_MIN).
"""
from __future__ import annotations

import json

import pytest

from models.schemas import (
    GOVERNED_PROPERTIES,
    PROPERTIES_BY_STIX_TYPE,
    PROPERTY_VOCAB,
    STIX_OV_EXTENSIONS,
    ObjectPropertiesAnswer,
    ignored_fields,
)
from pipeline import llm_stats
from pipeline.bundle_ledger import MappingLedger
from pipeline.evidence_span import stated_in, words
from pipeline.object_properties import (
    CITATIONS_PROPERTY,
    PRECISION_MIN,
    answer_schema,
    apply_to_object,
    citation_located,
    collect_object_properties,
    parse_property_answer,
    precision_report,
    property_question,
)
from pipeline.stage3_llm import LLMEnrichmentResult
from pipeline.stage4_stix_mapping import build_stix_bundle


@pytest.fixture(autouse=True)
def every_property_on(monkeypatch):
    """These tests are about how a value is written.  Without a published measure it is off by default (#975)."""
    from models.schemas import GOVERNED_PROPERTIES

    for prop in GOVERNED_PROPERTIES:
        monkeypatch.setenv(f"OBJECT_PROPERTY_{prop.upper()}", "true")



# ── helpers ───────────────────────────────────────────────────────────────────

REPORT = (
    "Operation Frost. Frost Spider is a financially motivated group that operates "
    "the Nightbell backdoor.\n"
    "The Nightbell ransomware is written in Rust and persists after system reboot "
    "on 64-bit systems.\n"
    "A precise sample of Nightbell contacts c2-relay.test for command and control "
    "and was used for initial access.\n"
    "185.220.101.45 is the C2 server of Nightbell."
)


RANSOM_SENTENCE = (
    "The Nightbell ransomware is written in Rust and persists after system reboot "
    "on 64-bit systems."
)
SAMPLE_SENTENCE = (
    "A precise sample of Nightbell contacts c2-relay.test for command and control "
    "and was used for initial access."
)
IMPACT_SENTENCE = "The impact sentence of the report says Nightbell encrypts everything."


def _build(text=REPORT, *, actors=("Frost Spider",), malware=("Nightbell",), tools=(),
           infer=None, **kwargs):
    ledger = MappingLedger()
    bundle = build_stix_bundle(
        [], LLMEnrichmentResult(threat_actors=list(actors), malware_families=list(malware),
                                tools=list(tools)),
        "frost", report_text=text, ledger=ledger, graph_completion=False,
        object_property_infer=infer, **kwargs,
    )
    objects = {(o.type, o.get("name")): json.loads(o.serialize()) for o in bundle.objects}
    return bundle, objects, ledger.to_dict()


def _by_type(objects, stix_type):
    return {name: d for (t, name), d in objects.items() if t == stix_type}


def _governed_values(d: dict) -> list[tuple[str, str]]:
    """(property, value) of every governed list property carried by `d`."""
    out: list[tuple[str, str]] = []
    for prop in GOVERNED_PROPERTIES:
        values = d.get(prop)
        if isinstance(values, list):
            if prop == "kill_chain_phases":
                out.extend((prop, f"{p.get('kill_chain_name')}/{p.get('phase_name')}") for p in values)
            else:
                out.extend((prop, v) for v in values if isinstance(v, str))
        elif prop == "is_family" and d.get("is_family") is False:
            out.append((prop, "false"))
    return out


# ── the vocabulary is the STIX 2.1 one, plus exactly the extensions ──────────

def test_vocab_pinned_to_stix2_v21_plus_extensions():
    import stix2.v21 as v21
    from stix2.v21 import vocab as stix_vocab

    pairs = {
        "malware_types": stix_vocab.MALWARE_TYPE,
        "capabilities": stix_vocab.MALWARE_CAPABILITIES,
        "implementation_languages": stix_vocab.IMPLEMENTATION_LANGUAGE,
        "architecture_execution_envs": stix_vocab.PROCESSOR_ARCHITECTURE,
        "threat_actor_types": stix_vocab.THREAT_ACTOR_TYPE,
        "sophistication": stix_vocab.THREAT_ACTOR_SOPHISTICATION,
        "resource_level": stix_vocab.ATTACK_RESOURCE_LEVEL,
        "roles": stix_vocab.THREAT_ACTOR_ROLE,
        "tool_types": stix_vocab.TOOL_TYPE,
        "indicator_types": stix_vocab.INDICATOR_TYPE,
    }
    for prop, stix_values in pairs.items():
        expected = frozenset(stix_values) | STIX_OV_EXTENSIONS.get(prop, frozenset())
        assert PROPERTY_VOCAB[prop] == expected, prop
    # motivation-ov gains exactly the two documented extensions
    assert PROPERTY_VOCAB["primary_motivation"] == frozenset(stix_vocab.ATTACK_MOTIVATION) | {
        "financial-gain", "espionage"}
    # is_family and kill chain phases are not stix2 vocab lists
    assert PROPERTY_VOCAB["is_family"] == frozenset({"true", "false"})
    assert all(v.startswith("mitre-attack/") for v in PROPERTY_VOCAB["kill_chain_phases"])
    # every property of every STIX type has a vocabulary or is free text (goals)
    for stix_type, props in PROPERTIES_BY_STIX_TYPE.items():
        for prop in props:
            assert prop in GOVERNED_PROPERTIES
            if prop != "goals":
                assert prop in PROPERTY_VOCAB, (stix_type, prop)
            # #1255: and it must exist on the target STIX 2.1 type itself
            assert prop in v21.OBJ_MAP[stix_type]._properties, (stix_type, prop)


def test_answer_schema_is_enumerated_per_property():
    schema = answer_schema()
    for prop, field in schema["properties"].items():
        if prop == "goals":
            assert "enum" not in json.dumps(field), prop
            continue
        enum = field["items"]["properties"]["value"].get("enum")
        assert enum == sorted(PROPERTY_VOCAB[prop]), prop


# ── the deterministic lexicon ────────────────────────────────────────────────

def test_lexicon_reads_only_the_object_mention_sentences():
    _, objects, _ = _build()
    malware = _by_type(objects, "malware")["Nightbell"]
    # "ransomware", "backdoor", "Rust", "64-bit", "persists" are all stated in
    # Nightbell's mention sentences.
    assert set(malware["malware_types"]) == {"ransomware", "backdoor"}
    assert malware["implementation_languages"] == ["rust"]
    assert malware["architecture_execution_envs"] == ["x86-64"]
    assert "persists-after-system-reboot" in malware["capabilities"]
    # every value carries the sentence that says it
    cites = malware[CITATIONS_PROPERTY]
    assert cites["malware_types"]["ransomware"].startswith("The Nightbell ransomware")
    assert stated_in(cites["malware_types"]["backdoor"], words(REPORT))
    # the actor's motivation, from its own mention sentence
    actor = _by_type(objects, "threat-actor")["Frost Spider"]
    assert actor["primary_motivation"] == "financial-gain"
    assert stated_in(actor[CITATIONS_PROPERTY]["primary_motivation"]["financial-gain"], words(REPORT))
    # the secondary list does not repeat the primary value
    assert "financial-gain" not in actor.get("secondary_motivations", [])


def test_lexicon_writes_nothing_when_the_report_does_not_say_it():
    text = "Frost Spider operates Nightbell. 185.220.101.45 beacons to it."
    _, objects, _ = _build(text)
    malware = _by_type(objects, "malware")["Nightbell"]
    for prop in PROPERTIES_BY_STIX_TYPE["malware"]:
        if prop == "is_family":
            assert malware["is_family"] is True       # STIX-required default, no citation
            assert prop not in malware.get(CITATIONS_PROPERTY, {})
        else:
            assert prop not in malware, prop
    actor = _by_type(objects, "threat-actor")["Frost Spider"]
    assert "primary_motivation" not in actor


def test_is_family_false_only_on_a_cited_sample_sentence():
    _, objects, _ = _build()
    malware = _by_type(objects, "malware")["Nightbell"]
    # "A precise sample of Nightbell …" is a mention sentence of Nightbell.
    assert malware["is_family"] is False
    assert malware[CITATIONS_PROPERTY]["is_family"]["false"].startswith("A precise sample of Nightbell")


def test_kill_chain_phase_on_the_indicators_mentions():
    from models.schemas import EntityType, RawEntity

    ledger = MappingLedger()
    bundle = build_stix_bundle(
        [RawEntity(value="c2-relay.test", entity_type=EntityType.DOMAIN)],
        LLMEnrichmentResult(malware_families=["Nightbell"]),
        "frost", report_text=REPORT, ledger=ledger, graph_completion=False,
    )
    indicators = [json.loads(o.serialize()) for o in bundle.objects if o.type == "indicator"]
    assert indicators, "the domain should carry an Indicator"
    ind = indicators[0]
    assert ind["indicator_types"] == ["malicious-activity"]
    cites = ind[CITATIONS_PROPERTY]
    assert stated_in(cites["indicator_types"]["malicious-activity"], words(REPORT))
    phases = {(p["kill_chain_name"], p["phase_name"]) for p in ind.get("kill_chain_phases", [])}
    assert ("mitre-attack", "initial-access") in phases
    assert stated_in(cites["kill_chain_phases"]["mitre-attack/initial-access"], words(REPORT))


# ── the closed question (LLM tier) ───────────────────────────────────────────

def test_question_lists_the_allowed_values():
    system, user = property_question("Nightbell", "malware", ["The Nightbell ransomware …"])
    assert "ransomware" in user and "malware_types" in user
    assert "financial-gain" in property_question("Frost Spider", "threat-actor", ["…"])[1]
    assert system  # non-empty system prompt


def test_answer_valid_cited_value_is_kept():
    raw = json.dumps({"malware_types": [
        {"value": "ransomware", "citation": RANSOM_SENTENCE},
    ]})
    props, counts = parse_property_answer(raw, "malware", REPORT)
    assert props == {"malware_types": {"ransomware": RANSOM_SENTENCE}}
    assert counts == {}


def test_answer_out_of_vocab_value_is_dropped_and_counted():
    raw = json.dumps({"malware_types": [
        {"value": "super-malware", "citation": RANSOM_SENTENCE},
    ]})
    props, counts = parse_property_answer(raw, "malware", REPORT)
    assert props == {}
    assert counts == {"value_out_of_vocab": 1}


def test_answer_unlocatable_citation_is_dropped_and_counted():
    raw = json.dumps({"malware_types": [
        {"value": "ransomware", "citation": "Some sentence the report never wrote about nothing at all."},
    ]})
    props, counts = parse_property_answer(raw, "malware", REPORT)
    assert props == {}
    assert counts == {"citation_unlocatable": 1}


def test_answer_short_citation_is_not_a_quote():
    assert citation_located("Ransomware.", REPORT) is False
    assert citation_located("The Nightbell ransomware is written in Rust", REPORT) is True
    assert citation_located("", REPORT) is False


def test_answer_extra_fields_are_counted_not_dropped():
    payload = {
        "malware_types": [{"value": "ransomware",
                           "citation": RANSOM_SENTENCE}],
        "aliases": ["BellRAT"],                 # ADR-0132: never a property source, but counted
        "confidence_opinion": "high",
        "note": {"nested": 1},
    }
    answer = ObjectPropertiesAnswer.model_validate(payload)
    counts = ignored_fields(answer)
    assert counts == {"aliases": 1, "confidence_opinion": 1, "note": 1}
    raw = json.dumps(payload)
    props, counts = parse_property_answer(raw, "malware", REPORT)
    assert props["malware_types"]                      # the valid value still lands
    assert counts["ignored_field.aliases"] == 1        # and the extra fields are counted
    assert counts["ignored_field.confidence_opinion"] == 1
    assert "aliases" not in props                      # aliases are never written from the question


def test_answer_non_precise_writes_nothing():
    props, counts = parse_property_answer("{}", "malware", REPORT)
    assert props == {} and counts == {}
    props, counts = parse_property_answer("not json at all", "malware", REPORT)
    assert props == {} and counts == {"answer_unparseable": 1}


def test_injected_inferer_is_called_and_its_answer_validated():
    seen = {}

    def infer(name, stix_type, passages):
        seen[name] = (stix_type, list(passages))
        return json.dumps({
            "malware_types": [{"value": "ransomware",
                               "citation": RANSOM_SENTENCE}],
            "made_up_field": 42,
        })

    before = llm_stats.snapshot()
    _, objects, _ = _build(infer=infer)
    after = llm_stats.snapshot()
    delta = llm_stats.delta(before, after)
    assert "Nightbell" in seen and seen["Nightbell"][0] == "malware"
    assert any(p for p in seen["Nightbell"][1])              # the mention passages were sent
    # one closed question per named object: the extra field is counted once per answer
    assert delta.get("object_property_ignored_field.made_up_field") == len(seen)
    malware = _by_type(objects, "malware")["Nightbell"]
    assert "ransomware" in malware["malware_types"]         # deterministic + LLM agree


def test_injected_inferer_unlocatable_citation_is_dropped_and_counted():
    def infer(name, stix_type, passages):
        return json.dumps({"malware_types": [{"value": "ransomware",
                                              "citation": "A sentence the report never contained anywhere at all."}]})

    before = llm_stats.snapshot()
    _, objects, _ = _build(infer=infer)
    delta = llm_stats.delta(before, llm_stats.snapshot())
    assert delta.get("object_property_citation_unlocatable") == 1
    malware = _by_type(objects, "malware")["Nightbell"]
    # the LLM value was refused, the deterministic one still ships, cited
    assert malware["malware_types"] == ["ransomware", "backdoor"]
    assert "ransomware" in malware[CITATIONS_PROPERTY]["malware_types"]


# ── Stage 4 integration + the invariant: no value without a located citation ──

def test_stage4_writes_properties_citations_and_ledger_entries():
    _, objects, ledger = _build()
    malware = _by_type(objects, "malware")["Nightbell"]
    assert malware[CITATIONS_PROPERTY]["implementation_languages"]["rust"]
    stix_id = next(k for k, v in ledger["objects"].items()
                   if v.get("properties", {}).get("implementation_languages"))
    assert ledger["objects"][stix_id]["properties"]["malware_types"]["ransomware"]


def test_no_governed_value_without_a_citation_located_in_the_report():
    bundle, objects, _ = _build()
    text_words = words(REPORT)
    checked = 0
    for d in objects.values():
        for prop, value in _governed_values(d):
            cites = d.get(CITATIONS_PROPERTY, {}).get(prop, {})
            assert value in cites, (d.get("name"), prop, value)
            assert stated_in(cites[value], text_words, min_words=3), (prop, value, cites[value])
            checked += 1
    assert checked > 0, "the scenario must exercise governed values"


def test_aliases_still_come_from_attack_only_not_from_the_text():
    # "Nightbell is also known as BellRAT" would be an aka claim of the report:
    # ADR-0132 refuses it (BellRAT is unknown to ATT&CK), so no alias ships.
    _, objects, _ = _build()
    malware = _by_type(objects, "malware")["Nightbell"]
    assert "BellRAT" not in (malware.get("aliases") or [])


# ── #1255: an intrusion-set carries only its own STIX 2.1 properties ─────────

def test_intrusion_set_receives_only_stix21_properties():
    # ADR-0139 point 2 as amended by #1255: threat_actor_types / sophistication /
    # roles belong to threat-actor only.  A "nation-state" mention of an
    # intrusion-set must not write them: strict STIX 2.1 validation then accepts
    # the object with {401} only on the intentional x_ctiparsor_citations.
    import stix2.v21 as v21
    from stix2validator import ValidationOptions, validate_instance

    from models.schemas import EntityType, RawEntity

    text = ("APT99 is an advanced, financially motivated nation-state group "
            "whose director acts as sponsor.")
    ledger = MappingLedger()
    bundle = build_stix_bundle(
        [RawEntity(value="APT99", entity_type=EntityType.INTRUSION_SET)],
        LLMEnrichmentResult(), "apt99", report_text=text, ledger=ledger, graph_completion=False,
    )
    sets = [json.loads(o.serialize()) for o in bundle.objects if o.type == "intrusion-set"]
    assert sets, "the raw intrusion_set entity must become an intrusion-set SDO"
    d = sets[0]
    extra = sorted(set(d) - set(v21.IntrusionSet._properties) - {CITATIONS_PROPERTY})
    assert extra == [], extra
    strict = validate_instance(d, ValidationOptions(version="2.1", strict=True))
    offenders = [str(e) for e in strict.errors
                 if "{401}" in str(e) and CITATIONS_PROPERTY not in str(e)]
    assert offenders == [], offenders
    # its own valid properties still ship, cited
    assert d["primary_motivation"] == "financial-gain"
    assert "financial-gain" in d[CITATIONS_PROPERTY]["primary_motivation"]


# ── kill switches (a property under the precision threshold stays disabled) ───

def test_kill_switch_per_property_and_global(monkeypatch):
    monkeypatch.setenv("OBJECT_PROPERTY_MALWARE_TYPES", "false")
    _, objects, _ = _build()
    malware = _by_type(objects, "malware")["Nightbell"]
    assert "malware_types" not in malware
    assert malware["implementation_languages"] == ["rust"]     # the others still run

    monkeypatch.setenv("OBJECT_PROPERTY_MALWARE_TYPES", "true")
    monkeypatch.setenv("OBJECT_PROPERTIES", "false")
    _, objects, _ = _build()
    malware = _by_type(objects, "malware")["Nightbell"]
    assert not any(p in malware for p in PROPERTIES_BY_STIX_TYPE["malware"] if p != "is_family")


# ── apply_to_object on a raw dict ─────────────────────────────────────────────

def test_apply_to_object_expands_kill_chain_and_boolean():
    d: dict = {"type": "malware", "id": "malware--x", "is_family": True}
    apply_to_object(d, {
        "is_family": {"false": SAMPLE_SENTENCE},
        "kill_chain_phases": {"mitre-attack/impact": IMPACT_SENTENCE},
        "malware_types": {"ransomware": RANSOM_SENTENCE},
    })
    assert d["is_family"] is False
    assert d["kill_chain_phases"] == [{"kill_chain_name": "mitre-attack", "phase_name": "impact"}]
    assert d["malware_types"] == ["ransomware"]
    assert d[CITATIONS_PROPERTY]["is_family"] == {"false": SAMPLE_SENTENCE}


def test_apply_to_object_drops_uncited_indicator_types():
    d: dict = {"type": "indicator", "id": "indicator--x", "indicator_types": ["malicious-activity"]}
    apply_to_object(d, {"indicator_types": {}})
    assert "indicator_types" not in d
    assert CITATIONS_PROPERTY not in d


# ── measurement: precision per property, threshold fixed in advance ───────────

def test_precision_report_and_threshold():
    extracted = {
        "Nightbell": {"malware_types": {"ransomware": "…", "backdoor": "…"},
                      "implementation_languages": {"rust": "…"}},
        "Frost Spider": {"primary_motivation": {"espionage": "…"}},   # false on the gold
    }
    gold = {
        "Nightbell": {"malware_types": {"ransomware": "…"},
                      "implementation_languages": {"rust": "…", "python": "…"}},
        "Frost Spider": {"primary_motivation": {"financial-gain": "…"}},
    }
    report = precision_report(extracted, gold)
    mt = report["malware_types"]
    assert (mt["justes"], mt["fausses"], mt["absentes"]) == (1, 1, 0)
    assert mt["precision"] == 0.5 and mt["enabled"] is False        # < PRECISION_MIN
    il = report["implementation_languages"]
    assert (il["justes"], il["fausses"], il["absentes"]) == (1, 0, 1)
    assert il["precision"] == 1.0 and il["enabled"] is True
    pm = report["primary_motivation"]
    assert (pm["justes"], pm["fausses"], pm["absentes"]) == (0, 1, 1)
    assert pm["precision"] == 0.0 and pm["enabled"] is False
    assert PRECISION_MIN == 0.80


def test_collect_is_empty_without_report_text():
    assert collect_object_properties([], "", None, mention_sentences={}) == {}


def test_lexicon_value_on_an_unverifiable_sentence_is_not_written():
    # "Abc persists." is a two-word mention: too short to be a verifiable
    # quote (evidence_span's min_words=3 — a word or two match almost
    # anywhere), so no governed value may ship with it as citation
    # (ADR-0139 decision 1: the invariant covers the lexicon too).
    text = "Abc persists."
    _, objects, _ = _build(text, malware=("Abc",))
    malware = _by_type(objects, "malware")["Abc"]
    assert "capabilities" not in malware
    assert CITATIONS_PROPERTY not in malware
    assert malware["is_family"] is True       # STIX-required default, no citation
    # and the invariant holds on this bundle: nothing ships uncited
    text_words = words(text)
    for d in objects.values():
        for prop, value in _governed_values(d):
            cites = d.get(CITATIONS_PROPERTY, {}).get(prop, {})
            assert value in cites, (d.get("name"), prop, value)
            assert stated_in(cites[value], text_words, min_words=3), (prop, value)


def test_indicator_keeps_cited_lexicon_types_when_the_role_base_has_no_citation(monkeypatch):
    # IOC_ROLE_FILTER off: the role fallback cites the first mention sentence;
    # "abc seen." is too short to be a quote, so the role's malicious-activity
    # has no citable base here — but the lexicon value cited by the OTHER
    # mention sentence must still ship (ADR-0139 point 5), not be wiped.
    from models.schemas import EntityType, RawEntity

    monkeypatch.setenv("IOC_ROLE_FILTER", "false")
    text = "abc seen. The domain abc is a compromised host used as C2."
    ledger = MappingLedger()
    bundle = build_stix_bundle(
        [RawEntity(value="abc", entity_type=EntityType.DOMAIN)],
        LLMEnrichmentResult(), "frost", report_text=text, ledger=ledger, graph_completion=False,
    )
    indicators = [json.loads(o.serialize()) for o in bundle.objects if o.type == "indicator"]
    assert indicators, "the domain should carry an Indicator"
    ind = indicators[0]
    assert "compromised" in (ind.get("indicator_types") or [])
    cites = ind[CITATIONS_PROPERTY]["indicator_types"]
    assert stated_in(cites["compromised"], words(text), min_words=3)


def test_kill_switch_disables_the_indicator_types_role_base(monkeypatch):
    # OBJECT_PROPERTY_INDICATOR_TYPES=false must disable the property entirely,
    # including the #958 role base — the kill switch of ADR-0139 point 9 covers
    # every governed property, and an Indicator then ships without the property
    # (never with an uncited hardcoded value).
    from models.schemas import EntityType, RawEntity

    monkeypatch.setenv("OBJECT_PROPERTY_INDICATOR_TYPES", "false")
    ledger = MappingLedger()
    bundle = build_stix_bundle(
        [RawEntity(value="c2-relay.test", entity_type=EntityType.DOMAIN)],
        LLMEnrichmentResult(malware_families=["Nightbell"]),
        "frost", report_text=REPORT, ledger=ledger, graph_completion=False,
    )
    indicators = [json.loads(o.serialize()) for o in bundle.objects if o.type == "indicator"]
    assert indicators
    for ind in indicators:
        assert "indicator_types" not in ind
        assert "indicator_types" not in ind.get(CITATIONS_PROPERTY, {})


# ── the vocabulary is enforced at the last write, whatever the source ─────────

def test_lexicon_values_stay_inside_the_property_vocabulary():
    # ADR-0139 point 6: the deterministic lexicon may only write values of the
    # property's vocabulary (stix2.v21.vocab ∪ STIX_OV_EXTENSIONS) — a typo here
    # must fail loudly, not ship an unvalidated value.
    from pipeline.object_properties import _LEXICON
    for prop, rules in _LEXICON.items():
        vocab = PROPERTY_VOCAB[prop]
        for _pattern, value in rules:
            assert value in vocab, (prop, value)


def test_apply_to_object_refuses_out_of_vocab_values():
    # Last line of defense (ADR-0139 point 6): whatever the source, a value
    # outside the property's vocabulary never reaches the STIX object.
    d: dict = {"type": "malware", "id": "malware--x", "is_family": True}
    apply_to_object(d, {
        "malware_types": {"super-malware": RANSOM_SENTENCE, "ransomware": RANSOM_SENTENCE},
        "kill_chain_phases": {"lockheed/weaponized": SAMPLE_SENTENCE},
        "is_family": {"maybe": SAMPLE_SENTENCE},
    })
    assert d["malware_types"] == ["ransomware"]
    assert "kill_chain_phases" not in d
    assert d["is_family"] is True          # "maybe" refused: the default stands
    cites = d[CITATIONS_PROPERTY]
    assert set(cites["malware_types"]) == {"ransomware"}
    assert "kill_chain_phases" not in cites
    assert "is_family" not in cites
