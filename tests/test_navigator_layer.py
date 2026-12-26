"""ATT&CK Navigator layer projection of served STIX data (#703)."""

import json
import re
import uuid
from pathlib import Path
from time import perf_counter

import pytest

from models.schemas import EntityType, RawEntity
from pipeline import mitre_db
from pipeline.navigator_layer import DOMAIN_CHAINS, MAX_COMMENT_CHARS, build_layer
from pipeline.stage3_llm import LLMEnrichmentResult
from pipeline.stage4_stix_mapping import build_stix_bundle


def _stix_id(seed: str) -> str:
    return f"attack-pattern--{uuid.uuid5(uuid.NAMESPACE_URL, seed)}"


def _pattern(technique: str, **fields) -> dict:
    return {
        "type": "attack-pattern",
        "id": _stix_id(technique),
        "external_references": [{"source_name": "mitre-attack", "external_id": technique}],
        **fields,
    }


def _phase(chain: str, tactic: str) -> dict:
    return {"kill_chain_name": chain, "phase_name": tactic}


def _layer(objects, domain="enterprise-attack", release="19.2", name="Report", *, index=None):
    tactics = mitre_db.get_tactics() if index is None else index["tactics"]
    techniques = mitre_db.get_techniques() if index is None else index["techniques"]
    return build_layer(
        {"objects": objects}, domain, release, name=name, job_id="test-job",
        valid_tactics={item["shortname"] for item in tactics if item.get("domain") == domain},
        domain_techniques={item["id"] for item in techniques if item.get("domain") == domain},
    )


_ROOT = Path(__file__).resolve().parents[1]


def _scored_pairs(layer):
    return {(entry["techniqueID"], entry.get("tactic")) for entry in layer["techniques"] if "score" in entry}


@pytest.mark.parametrize("index_path", ["mitre_index.json", "attack/20.0/mitre_index.json"])
def test_real_techniques_keep_index_domain_and_shortnames(index_path):
    index = json.loads((_ROOT / "pipeline/data" / index_path).read_text(encoding="utf-8"))
    technique_ids = {"T1053.005", "T1456", "T0858"}
    techniques = [item for item in index["techniques"] if item["id"] in technique_ids]
    assert {item["id"] for item in techniques} == technique_ids
    tactics = {(item["domain"], item["shortname"]) for item in index["tactics"]}
    patterns = [
        _pattern(item["id"], x_mitre_domains=[item["domain"]],
                 kill_chain_phases=[_phase(DOMAIN_CHAINS[item["domain"]], tactic) for tactic in item["tactics"]])
        for item in techniques
    ]
    for domain, chain in DOMAIN_CHAINS.items():
        domain_items = {item["id"]: item for item in index["techniques"] if item["domain"] == domain}
        matrix_tactics = {tactic for matrix, tactic in tactics if matrix == domain}
        matrix_id = next(technique_id for technique_id in domain_items if technique_id not in technique_ids)
        all_phases = _pattern(matrix_id, kill_chain_phases=[_phase(chain, tactic) for tactic in sorted(matrix_tactics)])
        layer, counts = _layer([*patterns, all_phases], domain, index=index)
        expected = {(item["id"], tactic) for item in techniques if item["domain"] == domain
                    for tactic in item["tactics"]}
        assert expected and all((domain, tactic) in tactics for _, tactic in expected)
        expected.update((matrix_id, tactic) for tactic in matrix_tactics)
        assert _scored_pairs(layer) == expected
        assert counts == {"techniques": len(expected), "skipped": 0, "unknown_tactics": 0}

        child = next((item for item in domain_items.values()
                      if item["parent_id"] in domain_items and item["tactics"]), None)
        if child is not None:
            parent_id = child["parent_id"]
            phases = [_phase(chain, tactic) for tactic in child["tactics"]]
            child_pattern = _pattern(child["id"], kill_chain_phases=phases)
            expanded, _ = _layer([child_pattern], domain, index=index)
            parents = [entry for entry in expanded["techniques"] if entry["techniqueID"] == parent_id]
            assert {entry["tactic"] for entry in parents if entry.get("showSubtechniques")} == set(child["tactics"])
            scored, _ = _layer([child_pattern, _pattern(parent_id, kill_chain_phases=phases)], domain, index=index)
            parents = [entry for entry in scored["techniques"] if entry["techniqueID"] == parent_id]
            assert len(parents) == len(set(child["tactics"]))
            assert all(entry["score"] == 1 for entry in parents)
    enterprise, _ = _layer(patterns, index=index)
    assert {entry["tactic"] for entry in enterprise["techniques"]
            if entry["techniqueID"] == "T1053" and entry["showSubtechniques"]} == {
                "execution", "persistence", "privilege-escalation",
            }


def test_multiple_domains_only_use_the_selected_kill_chain():
    objects = [_pattern(technique, x_mitre_domains=["enterprise-attack", "mobile-attack"],
                        kill_chain_phases=[_phase("mitre-attack", "execution"),
                                           _phase("mitre-mobile-attack", "initial-access")])
               for technique in ("T1059", "T1456")]
    assert _scored_pairs(_layer(objects)[0]) == {("T1059", "execution")}
    assert _scored_pairs(_layer(objects, "mobile-attack")[0]) == {("T1456", "initial-access")}
    assert not _scored_pairs(_layer(objects, "ics-attack")[0])


@pytest.mark.parametrize("fields", [{}, {"x_mitre_domains": []}, {"x_mitre_domains": "enterprise-attack"}])
def test_missing_empty_or_non_list_domains_fall_back_to_kill_chain(fields):
    pattern = _pattern("T1456", kill_chain_phases=[_phase("mitre-mobile-attack", "execution")], **fields)
    assert _scored_pairs(_layer([pattern], "mobile-attack")[0]) == {("T1456", "execution")}


@pytest.mark.parametrize(("technique", "source"), [
    ("T1059.001x", "mitre-attack"), ("t1059", "mitre-attack"), ("T10590", "mitre-attack"),
    ("T1059", "mitre-attack-extra"), ("T1059", "MITRE-ATTACK"),
    ("T1059", "mitre-mobile-attack-extra"), ("T1059", "MITRE-ICS-ATTACK"),
])
def test_identifier_and_source_must_match_the_whole_field(technique, source):
    layer, counts = _layer([_pattern(technique, x_mitre_domains=["enterprise-attack"],
                                    external_references=[{"source_name": source, "external_id": technique}])])
    assert not layer["techniques"]
    assert counts["techniques"] == 0 and counts["skipped"] == 1


@pytest.mark.parametrize(("domain", "technique"), [
    ("mobile-attack", "T1456"), ("ics-attack", "T0858"),
])
def test_domain_specific_mitre_source_name_is_accepted(domain, technique):
    # MITRE's own Mobile/ICS bundles write source_name mitre-mobile-attack /
    # mitre-ics-attack; a baseline ships as received (ADR-0090, #1212).
    pattern = _pattern(technique, x_mitre_domains=[domain],
                       kill_chain_phases=[_phase(DOMAIN_CHAINS[domain], "execution")],
                       external_references=[{"source_name": DOMAIN_CHAINS[domain], "external_id": technique}])
    layer, counts = _layer([pattern], domain)
    assert _scored_pairs(layer) == {(technique, "execution")}
    assert counts == {"techniques": 1, "skipped": 0, "unknown_tactics": 0}


def test_same_id_from_two_recognized_sources_is_not_ambiguous():
    pattern = _pattern("T1059", x_mitre_domains=["enterprise-attack"],
                       kill_chain_phases=[_phase("mitre-attack", "execution")],
                       external_references=[{"source_name": "mitre-attack", "external_id": "T1059"},
                                            {"source_name": "mitre-mobile-attack", "external_id": "T1059"}])
    layer, counts = _layer([pattern])
    assert _scored_pairs(layer) == {("T1059", "execution")}
    assert counts == {"techniques": 1, "skipped": 0, "unknown_tactics": 0}


def test_conflicting_ids_across_domain_sources_are_ambiguous():
    pattern = _pattern("T1059", x_mitre_domains=["enterprise-attack"],
                       external_references=[{"source_name": "mitre-attack", "external_id": "T1059"},
                                            {"source_name": "mitre-ics-attack", "external_id": "T0858"}])
    layer, counts = _layer([pattern])
    assert not layer["techniques"]
    assert counts["skipped"] == 1
    assert "ambiguous ATT&CK ID: 1" in layer["description"]


def test_domain_source_pattern_stays_out_of_the_other_matrices():
    pattern = _pattern("T1456", x_mitre_domains=["mobile-attack"],
                       kill_chain_phases=[_phase("mitre-mobile-attack", "execution")],
                       external_references=[{"source_name": "mitre-mobile-attack", "external_id": "T1456"}])
    layer, counts = _layer([pattern], "enterprise-attack")
    assert not layer["techniques"]
    assert counts == {"techniques": 0, "skipped": 0, "unknown_tactics": 0}


@pytest.mark.parametrize("technique", ["T9999", "T1059.999", "T1456"])
def test_technique_not_in_selected_index_is_skipped(technique):
    pattern = _pattern(technique, kill_chain_phases=[_phase("mitre-attack", "execution")])
    layer, counts = _layer([pattern])
    assert layer["techniques"] == []
    assert counts == {"techniques": 0, "skipped": 1, "unknown_tactics": 0}
    assert "technique not in the ATT&CK index: 1" in layer["description"]


@pytest.mark.parametrize(("fixture", "expected"), [
    ("stage4_reference/expected/offline.json", {
        ("T1053.005", "execution"), ("T1053.005", "persistence"),
        ("T1053.005", "privilege-escalation"), ("T1059.001", "execution"),
    }),
    ("stage4_reference/expected/opencti_enriched.json", {("T1059.001", "execution")}),
    ("baselines/opencti_report.json", {("T1059.001", "execution")}),
    ("baselines/invalid_objects.json", set()),
])
def test_real_bundles(fixture, expected):
    doc = json.loads((_ROOT / "tests/fixtures" / fixture).read_text(encoding="utf-8"))
    layer, counts = _layer(doc["objects"])
    assert _scored_pairs(layer) == expected
    assert counts["techniques"] == len(expected)


@pytest.mark.parametrize("has_valid_phase", [True, False])
def test_unknown_tactic_is_ignored_even_in_the_selected_kill_chain(has_valid_phase):
    phases = [_phase("mitre-attack", "evasion")]
    if has_valid_phase:
        phases.append(_phase("mitre-attack", "execution"))
    layer, counts = _layer([_pattern("T1059", kill_chain_phases=phases)])
    assert _scored_pairs(layer) == ({("T1059", "execution")} if has_valid_phase else set())
    assert "unknown tactic: 1" in layer["description"]
    assert counts["skipped"] == (0 if has_valid_phase else 1)
    assert counts["unknown_tactics"] == 1


def test_duplicate_techniques_merge_using_strongest_review_in_both_orders():
    objects = [
        _pattern("T1059", id=_stix_id(status), description=f"{status} citation",
                 kill_chain_phases=[_phase("mitre-attack", "execution")], x_ctiparsor_review_status=status)
        for status in ("unreviewed", "automatic", "human")
    ]
    for candidates in (objects, objects[1:]):
        strongest = candidates[-1]["x_ctiparsor_review_status"]
        layers = [_layer(order)[0] for order in (candidates, list(reversed(candidates)))]
        for layer in layers:
            [entry] = layer["techniques"]
            assert {"name": "Review status", "value": strongest} in entry["metadata"]
            assert entry["comment"] == f"{strongest} citation"
            assert entry["color"] == layer["legendItems"][0 if strongest == "human" else 1]["color"]
            assert sorted(item["value"] for item in entry["metadata"] if item["name"] == "STIX ID") == sorted(
                pattern["id"] for pattern in candidates
            )
        assert layers[0] == layers[1]


@pytest.mark.parametrize("reverse", [False, True])
def test_ambiguous_attack_ids_skip_the_pattern(reverse):
    ids = ["T1059", "T1053"]
    if reverse:
        ids.reverse()
    pattern = _pattern("T1059", x_mitre_domains=["enterprise-attack"],
                       external_references=[{"source_name": "mitre-attack", "external_id": value} for value in ids])
    layer, counts = _layer([pattern])
    assert not layer["techniques"]
    assert counts["skipped"] == 1
    assert "ambiguous ATT&CK ID: 1" in layer["description"]


def test_repeated_same_attack_id_is_not_ambiguous():
    pattern = _pattern("T1059", kill_chain_phases=[_phase("mitre-attack", "execution")])
    pattern["external_references"] *= 2
    assert _scored_pairs(_layer([pattern])[0]) == {("T1059", "execution")}


def test_subtechnique_does_not_invent_parent_missing_from_domain():
    # Use an index that contains the child but omits its parent.
    index = {
        "tactics": [{"domain": "enterprise-attack", "shortname": "execution"}],
        "techniques": [{"domain": "enterprise-attack", "id": "T1059.001"}],
    }
    child = _pattern("T1059.001", kill_chain_phases=[_phase("mitre-attack", "execution")])
    layer, _ = _layer([child], index=index)
    [entry] = layer["techniques"]
    assert (entry["techniqueID"], entry["tactic"], entry["score"]) == ("T1059.001", "execution", 1)
    assert entry["showSubtechniques"] is True


@pytest.fixture
def domains():
    return [
        _pattern("T1059", x_mitre_domains=["enterprise-attack"],
                 kill_chain_phases=[_phase("mitre-attack", "execution")], x_ctiparsor_review_status="human"),
        _pattern("T1456", kill_chain_phases=[_phase("mitre-mobile-attack", "execution")],
                 x_ctiparsor_review_status="automatic"),
        _pattern("T0858", x_mitre_domains=["ics-attack"], kill_chain_phases=[_phase("mitre-ics-attack", "execution")]),
    ]


@pytest.mark.parametrize(("domain", "expected"), [
    ("enterprise-attack", "T1059"), ("mobile-attack", "T1456"), ("ics-attack", "T0858"),
])
def test_each_domain_has_only_its_techniques(domains, domain, expected):
    layer, counts = _layer(domains, domain)
    assert layer["domain"] == domain
    assert [entry["techniqueID"] for entry in layer["techniques"]] == [expected]
    assert counts == {"techniques": 1, "skipped": 0, "unknown_tactics": 0}


def test_all_tactics_and_missing_parent():
    tactics = ["persistence", "privilege-escalation", "execution"]
    child = _pattern("T1546.001", kill_chain_phases=[_phase("mitre-attack", tactic) for tactic in tactics])
    layer, counts = _layer([child])
    assert {(entry["techniqueID"], entry["tactic"], entry.get("score"), entry.get("showSubtechniques"))
            for entry in layer["techniques"]} == {
        *(("T1546.001", tactic, 1, None) for tactic in tactics),
        *(("T1546", tactic, None, True) for tactic in tactics),
    }
    assert counts == {"techniques": 3, "skipped": 0, "unknown_tactics": 0}

    parent = _pattern("T1546", kill_chain_phases=[_phase("mitre-attack", tactic) for tactic in tactics])
    layer, counts = _layer([child, parent])
    assert all(entry["score"] == 1 for entry in layer["techniques"])
    assert all(entry["showSubtechniques"] for entry in layer["techniques"] if entry["techniqueID"] == "T1546")
    assert counts == {"techniques": 6, "skipped": 0, "unknown_tactics": 0}


def test_stage4_supplies_the_successor_of_a_revoked_id():
    bundle = build_stix_bundle([RawEntity(value="T1562", entity_type=EntityType.TTP, mitre_id="T1562")],
                               LLMEnrichmentResult(), "offline", graph_completion=False)
    layer, _ = _layer(json.loads(bundle.serialize())["objects"])
    assert {entry["techniqueID"] for entry in layer["techniques"] if "score" in entry} == {"T1685"}


def test_parent_without_tactics_is_not_scored_by_its_child():
    parent = _pattern("T1059", x_mitre_domains=["enterprise-attack"])
    child = _pattern("T1059.001", kill_chain_phases=[_phase("mitre-attack", "execution")])
    layer, counts = _layer([child, parent])
    [parent_entry, child_entry] = layer["techniques"]
    assert parent_entry == {"techniqueID": "T1059", "tactic": "execution", "showSubtechniques": True}
    assert child_entry["tactic"] == "execution" and child_entry["score"] == 1
    assert counts == {"techniques": 1, "skipped": 1, "unknown_tactics": 0}


@pytest.mark.parametrize("phases", [[], [("mitre-attack", "unknown")], [("mitre-mobile-attack", "execution")]])
def test_a_technique_without_a_tactic_of_the_matrix_is_counted_not_drawn(phases):
    # An entry without a tactic is applied by Navigator to every tactic (#1613).
    pattern = _pattern("T1059", x_mitre_domains=["enterprise-attack"],
                       kill_chain_phases=[_phase(*phase) for phase in phases])
    layer, counts = _layer([pattern])
    assert layer["techniques"] == []
    assert (counts["techniques"], counts["skipped"]) == (0, 1)
    assert "no valid tactic for this domain: 1" in layer["description"]


def test_malformed_patterns_are_skipped():
    objects = [
        None,
        {"type": "report", "name": "<script>hostile</script>"},
        _pattern("T1086", x_mitre_deprecated=True),
        _pattern("T9998", x_mitre_domains={"enterprise-attack": True}, kill_chain_phases=42),
        _pattern("T1059", x_mitre_domains=["enterprise-attack"], kill_chain_phases=[None, {"phase_name": []}]),
        _pattern("T1053", x_mitre_domains=["enterprise-attack"]),
        _pattern("T9995", x_mitre_domains=["enterprise-attack"], external_references={"external_id": "T9995"}),
        _pattern("T1234.1234", x_mitre_domains=["enterprise-attack"]),
        _pattern("T１２３４", x_mitre_domains=["enterprise-attack"]),
        _pattern("T9994", x_mitre_domains=["mobile-attack"], kill_chain_phases=[_phase("mitre-attack", "execution")]),
    ]
    layer, counts = _layer(objects)
    assert layer["techniques"] == []
    assert counts == {"techniques": 0, "skipped": 7, "unknown_tactics": 0}
    assert "unknown domain: 2" in layer["description"]
    assert "missing or invalid ATT&CK ID: 3" in layer["description"]
    malformed_objects: tuple[object, ...] = (None, {}, "not a list", [{"type": "report"}])
    for data in malformed_objects:
        assert _layer(data)[0]["techniques"] == []


@pytest.mark.parametrize("extra", [0, 1, 100_000])
def test_comment_truncation_and_hostile_text(extra):
    text = '<script>alert("evidence")</script>\n'
    citation = text.ljust(MAX_COMMENT_CHARS + extra, "è")
    attack = _pattern("T1059", kill_chain_phases=[_phase("mitre-attack", "execution")], description=citation)
    layer, _ = _layer([attack], name=text, release=None)
    assert MAX_COMMENT_CHARS == 500
    assert layer["techniques"][0]["comment"] == citation[:500]
    assert layer["name"] == f"{text} — enterprise-attack"
    assert "attack" not in layer["versions"]


def test_layer_fields_follow_mitre_format_v4_5(domains):
    # mitre-attack/attack-navigator: layers/spec/v4.5/layerformat.md
    layer, _ = _layer(domains)
    assert isinstance(layer["name"], str)
    assert isinstance(layer["description"], str)
    assert layer["domain"] in {"enterprise-attack", "mobile-attack", "ics-attack"}
    assert layer["versions"] == {"layer": "4.5", "navigator": "5.3.2", "attack": "19"}
    assert isinstance(layer["hideDisabled"], bool)
    assert layer["sorting"] in (0, 1, 2, 3)
    assert layer["layout"]["layout"] in ("side", "flat", "mini")
    assert isinstance(layer["layout"]["showID"], bool)
    assert isinstance(layer["layout"]["showName"], bool)
    assert isinstance(layer["filters"], dict)
    gradient = layer["gradient"]
    assert isinstance(gradient["minValue"], (int, float))
    assert isinstance(gradient["maxValue"], (int, float))
    assert gradient["minValue"] < gradient["maxValue"]
    assert len(gradient["colors"]) >= 2
    assert all(re.fullmatch(r"#[0-9A-Fa-f]{6}", color) for color in gradient["colors"])
    legend = layer["legendItems"]
    assert len({item["color"] for item in legend}) == 3
    assert all(isinstance(item["label"], str) and re.fullmatch(r"#[0-9A-Fa-f]{6}", item["color"])
               for item in legend)
    for domain, review, legend_item in zip(
        ("enterprise-attack", "mobile-attack", "ics-attack"), ("human", "automatic", "unreviewed"), legend,
        strict=True,
    ):
        layer, _ = _layer(domains, domain)
        [entry] = layer["techniques"]
        assert re.fullmatch(r"T[0-9]{4}(?:\.[0-9]{3})?", entry["techniqueID"])
        assert isinstance(entry["tactic"], str)
        assert isinstance(entry["comment"], str)
        assert type(entry["score"]) is int and entry["score"] == 1
        assert entry["enabled"] is True
        assert entry["color"] == legend_item["color"]
        assert all(isinstance(item["name"], str) and isinstance(item["value"], str) for item in entry["metadata"])
        assert {item["name"]: item["value"] for item in entry["metadata"]} == {
            "Review status": review, "STIX ID": _stix_id(entry["techniqueID"]), "Job ID": "test-job",
        }


@pytest.mark.parametrize("size", [3, 600])
def test_layer_volume(size):
    technique_ids = sorted({item["id"] for item in mitre_db.get_techniques() if item["domain"] == "enterprise-attack"})
    patterns = [_pattern(technique, kill_chain_phases=[_phase("mitre-attack", "execution")])
                for technique in technique_ids[:size]]
    start = perf_counter()
    _, counts = _layer(patterns)
    print(f"Navigator: {size} techniques in {(perf_counter() - start) * 1000:.3f} ms")
    assert counts == {"techniques": size, "skipped": 0, "unknown_tactics": 0}


def test_an_entry_lists_a_bounded_number_of_stix_ids():
    """Hundreds of attack-patterns for one technique list MAX_STIX_IDS ids, then the count
    of the others; ids that are not `attack-pattern--<uuid>` (long hostile ids) are only
    counted, so an entry's size does not depend on the bundle (security review of #703)."""
    from pipeline.navigator_layer import MAX_STIX_IDS

    valid = [f"attack-pattern--{uuid.UUID(int=i)}" for i in range(500)]
    hostile = [f"attack-pattern--{i:05d}-" + "a" * 1000 for i in range(300)]
    patterns = [_pattern("T1059", id=stix_id, kill_chain_phases=[_phase("mitre-attack", "execution")])
                for stix_id in valid + hostile]
    layer, _ = _layer(patterns)
    [entry] = layer["techniques"]
    ids = [m["value"] for m in entry["metadata"] if m["name"] == "STIX ID"]
    assert ids == sorted(valid)[:MAX_STIX_IDS]
    assert {"name": "Other STIX IDs", "value": str(800 - MAX_STIX_IDS)} in entry["metadata"]
    assert len(json.dumps(entry)) < 2000


@pytest.mark.parametrize("count", [9, 10, 11])
def test_stix_id_order_and_form_boundaries_are_stable_across_review_ties(count):
    ids = [f"attack-pattern--{uuid.UUID(int=n)}" for n in range(count)]
    malformed = ["attack-pattern--not-a-uuid", f"indicator--{uuid.UUID(int=99)}",
                 f"attack-pattern--{uuid.UUID(int=98)}x"]
    patterns = [
        _pattern("T1059", id=stix_id, description=f"Comment {i:02}", x_ctiparsor_review_status="human",
                 kill_chain_phases=[_phase("mitre-attack", "execution")])
        for i, stix_id in enumerate(ids + malformed)
    ]
    patterns.append(patterns[0])
    layer, _ = _layer(patterns)
    assert layer == _layer(patterns[::-1])[0]
    [entry] = layer["techniques"]
    assert [item["value"] for item in entry["metadata"] if item["name"] == "STIX ID"] == ids[:10]
    assert [item["value"] for item in entry["metadata"] if item["name"] == "Other STIX IDs"] == [
        str(len(malformed) + max(0, count - 10))
    ]
