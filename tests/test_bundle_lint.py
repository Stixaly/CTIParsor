import json
from pathlib import Path

import pytest
from stix2.v21 import TLP_AMBER, TLP_GREEN, TLP_RED, TLP_WHITE

from pipeline.bundle_lint import _MAX_FINDINGS_PER_RULE, lint_bundle

BASELINE_DIR = Path(__file__).parent / "fixtures/baselines"


def obj(kind, suffix, **fields):
    return {"id": f"{kind}--{suffix}", "type": kind, **fields}


def edge(suffix, source, target, verb="related-to", **fields):
    return obj("relationship", suffix, source_ref=source, target_ref=target, relationship_type=verb, **fields)


def check(rule, *objects, ledger=None):
    return [f for f in lint_bundle({"objects": list(objects)}, ledger)["findings"] if f["rule"] == rule]


@pytest.mark.parametrize("field", [
    "source_ref", "target_ref", "object_refs", "created_by_ref", "object_marking_refs",
    "sighting_of_ref", "where_sighted_refs",
])
def test_l01_known_references_must_resolve(field):
    ref = "identity--a"
    source = obj("report", "r", **{field: [ref] if field.endswith("_refs") else ref})
    finding, = check("L01", source)
    assert finding["severity"] == "warning"
    assert finding["object_ids"] == ["report--r"]
    assert field in finding["message"] and ref in finding["message"]
    assert not check("L01", source, obj("identity", "a"))


def test_l01_exempts_standard_tlp_markings_only():
    ids = [TLP_WHITE.id, TLP_GREEN.id, TLP_AMBER.id, TLP_RED.id, *(
        f"marking-definition--{suffix}" for suffix in (
            "94868c89-83c2-464b-929b-a1a8aa3c8487", "bab4a63c-aed9-4cf5-a766-dfca5abac2bb",
            "55d920b0-5e8b-4f79-9ee9-91f868d9b421", "939a9414-2ddd-4d32-a0cd-375ea402b003",
            "e828b379-4e03-4974-9ac4-e53a884c97c1",
        )
    )]
    assert not check("L01", obj("report", "r", object_marking_refs=ids))
    assert len(check("L01", obj("report", "r", object_marking_refs=[*ids, "marking-definition--other"]))) == 1


def test_l02_compares_the_entire_normalized_name():
    finding, = check("L02", obj("malware", "a", name="Straße\tName"), obj("malware", "b", name=" STRASSE Name "))
    assert finding["severity"] == "warning"
    assert finding["object_ids"] == ["malware--a", "malware--b"]
    assert not check("L02", *(obj("malware", i, name=name) for i, name in enumerate(
        ["APT28", "APT 28", "Emotet", "Emotet Loader"],
    )))


def test_l02_does_not_count_twiceseen_versions_as_two_objects():
    bundle = json.loads((BASELINE_DIR / "invalid_objects.json").read_text(encoding="utf-8"))
    versions = [item for item in bundle["objects"] if item.get("name") == "TwiceSeen"]
    assert len(versions) == 2 and versions[0]["id"] == versions[1]["id"]
    assert versions[0]["modified"] != versions[1]["modified"]
    assert lint_bundle({"objects": versions}, None)["counts"]["L02"] == 0


def test_l02_checks_the_last_version_in_bundle_order():
    first = obj("tool", "a", name="First Tool", modified="2025-01-02T00:00:00Z")
    last = {**first, "name": "Renamed Tool", "modified": "2025-01-01T00:00:00Z"}
    other = obj("tool", "b", name="Renamed Tool")

    finding, = check("L02", first, last, other)
    assert finding["object_ids"] == ["tool--a", "tool--b"]
    assert finding["message"] == "Duplicate 'tool' name 'Renamed Tool'."
    assert not check("L02", last, first, other)


def test_name_excerpt_shortens_only_the_display_at_100_characters():
    prefix = "A" * 100
    short, long = prefix, prefix + "B"
    first_findings = check("L02", obj("tool", "a", name=short), obj("tool", "b", name=short))
    second_findings = check("L02", obj("tool", "a", name=long), obj("tool", "b", name=long))
    assert [f["message"] for f in first_findings] == [f"Duplicate 'tool' name '{prefix}'."]
    assert [f["message"] for f in second_findings] == [f"Duplicate 'tool' name '{prefix}…'."]
    assert not check("L02", obj("tool", "a", name=short), obj("tool", "b", name=long))


@pytest.mark.parametrize(("other_type", "severity"), [("tool", "info"), ("threat-actor", "warning")])
def test_l03_matches_across_types(other_type, severity):
    malware = obj("malware", "a", name="Same Name")
    finding, = check("L03", malware, obj(other_type, "b", name=" SAME   Name "))
    assert finding["severity"] == severity
    assert finding["object_ids"] == ["malware--a", f"{other_type}--b"]
    assert not check("L03", malware, obj(other_type, "b", name="Same Name Extra"))
    assert not check("L03", malware, obj("malware", "b", name="Same Name"))


def test_l04_reads_only_related_to_verb_changes():
    change = {"kind": "verb", "from": "delivers", "to": "related-to", "reason": "not_suggested"}
    relationship = edge("a", "malware--a", "tool--b")

    def ledger(changes):
        return {"version": 1, "objects": {}, "relationships": [{"stix_id": relationship["id"], "changes": changes}]}

    finding, = check("L04", relationship, ledger=ledger([change]))
    assert finding["severity"] == "info"
    assert finding["object_ids"] == ["relationship--a"]
    assert "delivers" in finding["message"] and "not_suggested" in finding["message"]
    assert not check("L04", relationship, ledger=ledger([
        {**change, "to": "uses"}, {**change, "kind": "reroute"},
    ]))


def test_l05_duplicate_and_reverse_edges_have_different_severities():
    first = edge("a", "malware--a", "tool--b")
    duplicate = edge("b", "malware--a", "tool--b")
    reverse = edge("c", "tool--b", "malware--a")
    assert [(f["severity"], f["object_ids"]) for f in check("L05", first, duplicate, reverse)] == [
        ("warning", ["relationship--a", "relationship--b"]),
        ("info", ["relationship--a", "relationship--c"]),
    ]
    assert not check("L05", first, edge("b", "tool--b", "malware--a", "uses"))
    assert not check("L05", edge("s", "tool--b", "tool--b"))


def test_l05_does_not_count_versions_of_one_relationship_as_two_edges():
    first = edge("a", "malware--a", "tool--b", modified="2025-01-01T00:00:00Z")
    second = {**first, "modified": "2025-01-02T00:00:00Z"}
    assert not check("L05", first, second)


def test_l06_checks_sdo_and_sco_connectivity():
    indicator = obj("indicator", "a", pattern_type="stix")
    observable = obj("domain-name", "a")
    malware = obj("malware", "a")
    report = obj("report", "a", object_refs=["malware--a"])
    identity = obj("identity", "a")
    findings = check("L06", indicator, observable, malware, report, identity)
    assert all(f["severity"] == "info" for f in findings)
    assert {f["object_ids"][0] for f in findings} == {"indicator--a", "domain-name--a", "malware--a"}

    based_on = edge("a", "indicator--a", "domain-name--a", "based-on")
    indicates = edge("b", "indicator--a", "malware--a", "indicates")
    assert not check("L06", indicator, observable, malware, report, identity, based_on, indicates)
    assert len(check("L06", indicator, malware, edge("c", "indicator--a", "malware--a", "based-on"))) == 1
    assert not check("L06", observable, obj("network-traffic", "a", src_ref="domain-name--a"), obj(
        "report", "b", object_refs=["network-traffic--a"],
    ))
    assert not check("L06", malware, obj("sighting", "a", sighting_of_ref="malware--a"))
    assert not check("L06", obj("artifact", "a"), obj(
        "email-message", "a", body_multipart=[None, {"body_raw_ref": "artifact--a"}],
    ), obj("report", "c", object_refs=["email-message--a"]))


@pytest.mark.parametrize("pattern_type", ["sigma", "yara", "snort", "suricata", None])
def test_l06_does_not_require_observables_for_non_stix_indicators(pattern_type):
    indicator = obj("indicator", "a", pattern_type=pattern_type)
    malware = obj("malware", "a")
    assert not check("L06", indicator, malware, edge("a", indicator["id"], malware["id"], "indicates"))


@pytest.mark.parametrize(("kind", "start", "end"), [
    ("relationship", "start_time", "stop_time"),
    ("sighting", "first_seen", "last_seen"),
    ("malware", "first_seen", "last_seen"),
    ("indicator", "valid_from", "valid_until"),
])
def test_l07_intervals(kind, start, end):
    before = "2024-01-01T00:00:00Z"
    after = "2024-01-01T00:00:01Z"
    finding, = check("L07", obj(kind, "a", **{start: after, end: before}))
    assert finding["severity"] == "warning"
    assert not check("L07", obj(kind, "a", **{start: before, end: after}))
    assert len(check("L07", obj(kind, "a", **{start: before, end: before}))) == int(kind == "indicator")


def test_l07_preserves_stix_submicrosecond_ordering():
    first = "2024-01-01T00:00:00.0000001Z"
    last = "2024-01-01T00:00:00.00000011Z"
    assert not check("L07", obj("indicator", "a", valid_from=first, valid_until=last))
    assert check("L07", obj("relationship", "a", start_time=last, stop_time=first))


@pytest.mark.parametrize("start", [
    "2025-01-02", "2025-01-02T00:00:00", "2025-01-02 00:00:00Z", "2025-01-02T00:00Z",
    "2025-01-02T24:00:00Z", "2025-01-02T00:60:00Z", "2025-01-02T00:00:61Z",
    "2025-01-02T00:00:00.Z", "2025-01-02T00:00:00,1Z", "2025-01-02T00:00:00Z\n",
])
def test_l07_requires_stix_timestamp_syntax(start):
    indicator = obj("indicator", "a", valid_from=start, valid_until="2025-01-01T00:00:00Z")
    result = lint_bundle({"objects": [indicator]}, None)
    assert (result["unparsable_dates"], result["counts"]["L07"]) == (1, 0)


@pytest.mark.parametrize("offset", ["+00:60", "+00:00:30", "+00:00", "+01:00", "-01:00"])
def test_l07_rejects_numeric_timezone_offsets(offset):
    indicator = obj("indicator", "a", valid_from=f"2026-03-02T08:14:55{offset}",
                    valid_until="2026-03-02T07:00:00Z")
    result = lint_bundle({"objects": [indicator]}, None)
    assert (result["unparsable_dates"], result["counts"]["L07"]) == (1, 0)


@pytest.mark.parametrize(("stop_time", "findings"), [
    ("2016-12-31T23:59:59Z", 1),
    ("2016-12-31T23:59:59.999999999Z", 1),
    ("2016-12-31T23:59:60.000Z", 0),
    ("2017-01-01T00:00:00Z", 0),
])
def test_l07_orders_leap_second_at_the_end_of_its_minute(stop_time, findings):
    relationship = edge("sample", "tool--a", "tool--b",
                        start_time="2016-12-31T23:59:60Z", stop_time=stop_time)
    result = lint_bundle({"objects": [relationship]}, None)
    assert (result["unparsable_dates"], result["counts"]["L07"]) == (0, findings)


@pytest.mark.parametrize(("suffix", "expected"), [("Z", (0, 1)), ("+00:00", (1, 0))])
def test_l07_checks_opencti_interval_with_optional_fraction_and_literal_z(suffix, expected):
    bundle = json.loads((BASELINE_DIR / "opencti_report.json").read_text(encoding="utf-8"))
    indicator = next(obj for obj in bundle["objects"] if obj["type"] == "indicator" and "valid_until" in obj)
    assert indicator["valid_from"].endswith(".213Z")
    indicator["valid_until"] = indicator["valid_from"].split(".")[0] + suffix
    result = lint_bundle({"objects": [indicator]}, None)
    assert (result["unparsable_dates"], result["counts"]["L07"]) == expected


def test_l08_needs_an_evidence_label_or_known_inference_origin():
    relationship = edge("a", "malware--a", "tool--b")

    def ledger(origin):
        return {"version": 1, "objects": {"relationship--a": {"origin": origin}}, "relationships": []}

    finding, = check("L08", relationship, ledger=ledger("extracted"))
    assert finding["severity"] == "info"
    assert check("L08", relationship, ledger=ledger("completion_unrecognized"))
    assert not check("L08", {**relationship, "x_evidence_label": "observed"}, ledger=ledger("extracted"))
    for origin in (
        "completion_reference", "completion_transitive", "completion_long_distance", "policy_pin",
        "ioc_based_on", "ioc_association", "targeted_location", "embedded_rule_title",
    ):
        assert not check("L08", relationship, ledger=ledger(origin))


def test_l08_ignores_relationships_received_in_the_baseline():
    relationship = edge("a", "malware--a", "tool--b")
    ledger = {"version": 1, "objects": {relationship["id"]: {"origin": "baseline"}}, "relationships": []}
    result = lint_bundle({"objects": [relationship]}, ledger)
    assert "L08" not in result["not_evaluated"]
    assert result["counts"]["L08"] == 0


@pytest.mark.parametrize(("bundle", "reason"), [
    ({}, "objects is missing"),
    ({"objects": {}}, "objects is not a list"),
    ({"objects": "text"}, "objects is not a list"),
    (None, "bundle is not an object"),
    ([], "bundle is not an object"),
])
def test_unreadable_bundle_is_distinguishable_from_an_empty_bundle(bundle, reason):
    ledger = {"version": 1, "objects": {}, "relationships": []}
    empty = lint_bundle({"objects": []}, ledger)
    result = lint_bundle(bundle, ledger)
    assert not empty["not_evaluated"]
    assert "bundle_error" not in empty
    assert result["bundle_error"] == reason
    assert result["not_evaluated"] == dict.fromkeys(empty["counts"], reason)
    assert result["counts"] == empty["counts"]
    assert result["findings"] == []
    assert result["skipped_objects"] == 0


def test_malformed_objects_and_fields_are_handled_without_recursion():
    nested: list[object] = []
    for _ in range(1200):
        nested = [nested]
    malformed = [[], {}, {"type": 42, "id": "id"}, {"id": [], "type": "malware"}]
    report = obj("report", "a", name=nested, created_by_ref={}, object_refs=[[], 42, "identity--a"],
                 object_marking_refs={"wrong": "shape"})
    sighting = obj("sighting", "a", first_seen="invalid", last_seen=[], where_sighted_refs=[{}])
    result = lint_bundle({"objects": [*malformed, report, sighting]}, None)
    assert result["skipped_objects"] == len(malformed)
    assert result["unparsable_dates"] == 2
    assert result["counts"]["L01"] == 1
    assert result["counts"]["L07"] == 0


@pytest.mark.parametrize("ledger", [
    None, [], {}, {"version": 1, "objects": [], "relationships": []},
    {"version": 1, "objects": {"relationship--a": []}, "relationships": []},
    {"version": 1, "objects": {}, "relationships": [{"changes": [[1]]}]},
    {"version": 1, "objects": {}, "relationships": [
        {"changes": [{"kind": "verb", "to": "related-to", "from": []}]},
    ]},
    {"version": 2, "objects": {}, "relationships": []},
])
def test_ledger_rules_are_reported_as_not_evaluated(ledger):
    result = lint_bundle({"objects": [edge("a", "malware--missing", "tool--missing")]}, ledger)
    assert set(result["not_evaluated"]) == {"L04", "L08"}
    assert all(result["not_evaluated"].values())
    assert result["counts"]["L01"] == 2
    assert result["counts"]["L04"] == result["counts"]["L08"] == 0


@pytest.mark.parametrize("version_json", ["true", "1.0", '"1"', "null", None])
def test_ledger_version_must_be_an_explicit_supported_integer(version_json):
    ledger = {"objects": {}, "relationships": []}
    if version_json is not None:
        ledger["version"] = json.loads(version_json)
    result = lint_bundle({"objects": []}, ledger)
    assert result["not_evaluated"] == dict.fromkeys(
        ("L04", "L08"), "Mapping ledger is malformed or has an unsupported version.",
    )


def test_truncation_does_not_change_exact_counts():
    groups = _MAX_FINDINGS_PER_RULE + 5
    objects = [obj(f"custom-{i}", i, name="Same Name", created_by_ref="identity--missing") for i in range(groups)]
    result = lint_bundle({"objects": objects}, None)
    assert result["counts"]["L01"] == groups
    assert result["counts"]["L03"] == groups * (groups - 1) // 2
    for rule in ("L01", "L03"):
        assert result["truncated"][rule]
        assert sum(f["rule"] == rule for f in result["findings"]) == _MAX_FINDINGS_PER_RULE
    assert not result["truncated"]["L02"]


REFERENCE_COUNTS = {
    "apt_report": (0, 0, 0, 1, 0, 4, 0, 0, 0),
    "embedded_rules": (0, 0, 0, 0, 0, 0, 0, 0, 0),
    "long_distance": (0, 0, 0, 0, 0, 0, 0, 0, 0),
    "minimal": (0, 0, 0, 0, 0, 0, 0, 0, 0),
    "offline": (0, 0, 0, 0, 0, 4, 0, 0, 2),
    "opencti_enriched": (0, 0, 0, 0, 0, 1, 0, 0, 0),
    "policy_pin": (0, 0, 0, 0, 0, 0, 0, 0, 0),
}
REFERENCE_FILES = sorted((Path(__file__).parent / "fixtures/stage4_reference/expected").glob("*.json"))


@pytest.mark.parametrize("path", REFERENCE_FILES, ids=lambda path: path.stem)
def test_reference_bundle_counts(path):
    fixture = json.loads(path.read_text(encoding="utf-8"))
    result = lint_bundle(fixture, fixture["ledger"])
    assert result["counts"] == dict(zip((f"L{i:02}" for i in range(1, 10)), REFERENCE_COUNTS[path.stem], strict=True))
    assert result["not_evaluated"] == {}
    # The canonical fixtures use "<build-time>" in place of generated timestamps.
    placeholder_dates = {"embedded_rules": 7, "minimal": 2, "opencti_enriched": 1, "policy_pin": 3}
    assert result["unparsable_dates"] == placeholder_dates.get(path.stem, 0)
    assert result["skipped_objects"] == 0


BASELINE_COUNTS = {
    "invalid_objects": (0, 0, 0, 0, 0, 5, 0, 0, 0),
    "misp_indicators_only": (0, 0, 0, 0, 0, 6, 0, 0, 0),
    "opencti_report": (0, 0, 0, 0, 0, 1, 0, 0, 0),
    "refs_outside": (6, 0, 0, 0, 0, 2, 0, 0, 0),
    "report_with_confidence": (0, 0, 0, 0, 0, 1, 0, 0, 0),
    "rules": (0, 0, 0, 0, 0, 4, 0, 0, 0),
    "stix20": (0, 0, 0, 0, 0, 0, 0, 0, 0),
    "two_reports": (0, 0, 0, 0, 0, 3, 0, 0, 0),
}


@pytest.mark.parametrize("path", sorted(BASELINE_DIR.glob("*.json")), ids=lambda path: path.stem)
def test_baseline_bundle_counts(path):
    bundle = json.loads(path.read_text(encoding="utf-8"))
    result = lint_bundle(bundle, None)
    assert "bundle_error" not in result
    rules = (f"L{i:02}" for i in range(1, 10))
    assert result["counts"] == dict(zip(rules, BASELINE_COUNTS[path.stem], strict=True))
    assert set(result["not_evaluated"]) == {"L04", "L08"}
    assert result["skipped_objects"] == result["unparsable_dates"] == 0


def test_a_finding_returns_each_object_id_bounded():
    """A hostile baseline id of 200 000 characters does not travel whole in a finding: the
    response stays bounded by the per-rule cap times the id bound (security review, #963)."""
    from pipeline.bundle_lint import _MAX_ID_CHARS

    long_id = "malware--" + "a" * 200_000
    bundle = {"type": "bundle", "objects": [
        {"type": "malware", "id": long_id, "name": "Same", "is_family": True},
        {"type": "malware", "id": "malware--" + "b" * 200_000, "name": "Same", "is_family": True},
    ]}
    result = lint_bundle(bundle, None)
    ids = [oid for finding in result["findings"] for oid in finding["object_ids"]]
    assert ids and all(len(oid) <= _MAX_ID_CHARS + 40 for oid in ids)
    assert any(oid.startswith(long_id[:_MAX_ID_CHARS]) and "chars cut" in oid for oid in ids)
    short = lint_bundle({"type": "bundle", "objects": [
        {"type": "malware", "id": "malware--1", "name": "X", "is_family": True},
        {"type": "malware", "id": "malware--2", "name": "X", "is_family": True}]}, None)
    assert {oid for f in short["findings"] for oid in f["object_ids"]} >= {"malware--1", "malware--2"}
