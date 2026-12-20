"""Rejecting a baseline observable must not leave a dangling SCO `_ref` (#1258).

`merge_baseline` dropped the rejected object and the `relationship` SROs naming
it, but shipped every other CTIParsor object whole — a `network-traffic` whose
`dst_ref` pointed at the rejected `ipv4-addr` kept the dangling reference, the
bundle still validated (STIX JSON Schema does not resolve `_ref` targets), and
`bundle_lint` reported zero findings because `_L01_REFS` omitted `src_ref` /
`dst_ref`.

So: a non-relationship object that references, through any `_ref`/`_refs`
property at any depth, an id that will not ship (the analyst-rejected ones, and
anything transitively naming them) is dropped and ledgered as
`baseline_rejected`, and L01 now checks the SCO reference fields too.
"""
from __future__ import annotations

import json

import pytest
import stix2

from pipeline import baseline_stix as bs
from pipeline.bundle_lint import lint_bundle
from tests import test_baseline_merge as t

NT_ID = "network-traffic--0b6b0f5e-1111-4222-8333-444444444444"
NT_SRC_ID = "network-traffic--0b6b0f5e-5555-4222-8333-666666666666"


def _build(excluded: frozenset[str] = frozenset()) -> bs.BaselineBuild:
    """The OpenCTI fixture (its IPv4 is t.IPV4), with `excluded` rejected by the analyst."""
    index, _intake, bundle = bs.intake((t.FIX / "opencti_report.json").read_bytes(), validate=False)
    assert index is not None
    return bs.BaselineBuild(index=index, objects={o["id"]: o for o in bundle["objects"]},
                            excluded=excluded)


def _ids(objects: list) -> list[str]:
    return [o.id for o in objects]


def _bundle_dict(objects: list) -> dict:
    return {"type": "bundle", "id": "bundle--00000000-0000-4000-8000-000000001258",
            "objects": [json.loads(o.serialize()) for o in objects]}


def _dangling_refs(bundle: dict) -> list[tuple[str, str, str]]:
    """Every (object id, ref field, target) whose target is not in the bundle."""
    ids = {o["id"] for o in bundle["objects"]}
    out = []
    for o in bundle["objects"]:
        for ref in bs.iter_refs(o):
            if ref not in ids:
                out.append((o["id"], "ref", ref))
    return out


def test_rejected_ip_drops_the_network_traffic_pointing_at_it_issue_1258():
    build = _build(excluded=frozenset({t.IPV4}))
    ip = stix2.IPv4Address(value=t.IP_VALUE)          # deterministic id: the rejected baseline's own
    assert ip.id == t.IPV4
    nt = stix2.NetworkTraffic(id=NT_ID, dst_ref=ip.id, protocols=["tcp"], dst_port=443)
    objects = [ip, nt]

    result = bs.merge_baseline(objects, build)

    assert t.IPV4 not in _ids(objects)                # the rejected observable does not ship
    assert nt.id not in _ids(objects)                # neither does the object referencing it
    assert nt.id in result.rejected                   # ledgered as dropped, not silently gone
    bundle = _bundle_dict(objects)
    assert _dangling_refs(bundle) == []
    assert lint_bundle(bundle, None)["counts"]["L01"] == 0


def test_kept_ip_keeps_its_network_traffic_issue_1258():
    build = _build()                                   # nothing rejected
    ip = stix2.IPv4Address(value=t.IP_VALUE)          # id == t.IPV4, kept by the baseline
    nt = stix2.NetworkTraffic(id=NT_ID, dst_ref=ip.id, protocols=["tcp"], dst_port=443)
    objects = [ip, nt]

    result = bs.merge_baseline(objects, build)

    assert t.IPV4 in result.kept and nt.id in _ids(objects)
    bundle = _bundle_dict(objects)
    ids = {o["id"] for o in bundle["objects"]}
    shipped = next(o for o in bundle["objects"] if o["id"] == nt.id)
    assert shipped["dst_ref"] in ids
    assert _dangling_refs(bundle) == []
    assert lint_bundle(bundle, None)["counts"]["L01"] == 0


def test_src_ref_to_a_rejected_observable_is_dropped_too_issue_1258():
    build = _build(excluded=frozenset({t.IPV4}))
    ip = stix2.IPv4Address(value=t.IP_VALUE)
    nt = stix2.NetworkTraffic(id=NT_SRC_ID, src_ref=ip.id, protocols=["tcp"])
    objects = [ip, nt]

    result = bs.merge_baseline(objects, build)

    assert nt.id not in _ids(objects) and nt.id in result.rejected
    assert _dangling_refs(_bundle_dict(objects)) == []


def test_relationship_naming_the_dropped_object_is_removed_issue_1258():
    """The drop is transitive: an SRO whose end is a dropped object goes with it."""
    build = _build(excluded=frozenset({t.IPV4}))
    ip = stix2.IPv4Address(value=t.IP_VALUE)
    nt = stix2.NetworkTraffic(id=NT_ID, dst_ref=ip.id, protocols=["tcp"], dst_port=443)
    rel = stix2.Relationship(source_ref=nt.id, relationship_type="related-to", target_ref=t.ATTACK)
    objects = [ip, nt, rel]

    result = bs.merge_baseline(objects, build)

    assert nt.id not in _ids(objects) and rel.id not in _ids(objects)
    assert {"id": rel.id, "reason": "baseline_rejected"} in result.removed_relationships
    assert _dangling_refs(_bundle_dict(objects)) == []


def test_network_traffic_to_a_kept_observable_next_to_a_rejected_one_issue_1258():
    """Only the reference to the rejected id drops the object, not the object itself."""
    build = _build(excluded=frozenset({t.IPV4}))
    kept_ip = stix2.IPv4Address(value="198.18.99.1", id="ipv4-addr--00000004-0000-4000-8000-000000000000")
    rejected_ip = stix2.IPv4Address(value=t.IP_VALUE)
    nt = stix2.NetworkTraffic(id=NT_ID, dst_ref=kept_ip.id, protocols=["tcp"], dst_port=443)
    objects = [rejected_ip, kept_ip, nt]

    result = bs.merge_baseline(objects, build)

    assert rejected_ip.id not in _ids(objects) and nt.id in _ids(objects)
    assert result.rejected == frozenset({t.IPV4})    # only the rejected IP is ledgered, not the traffic
    bundle = _bundle_dict(objects)
    assert _dangling_refs(bundle) == []
    assert lint_bundle(bundle, None)["counts"]["L01"] == 0


@pytest.mark.parametrize("field,value", [
    ("src_ref", t.IPV4),
    ("dst_ref", t.IPV4),
    ("src_payload_ref", t.IPV4),
    ("dst_payload_ref", t.IPV4),
    ("opened_connection_refs", [t.IPV4]),
])
def test_l01_flags_a_dangling_sco_ref_issue_1258(field, value):
    nt = {"type": "network-traffic", "id": NT_ID, "protocols": ["tcp"], field: value}
    result = lint_bundle({"objects": [nt]}, None)
    findings = [f for f in result["findings"] if f["rule"] == "L01"]
    assert result["counts"]["L01"] == 1
    assert findings[0]["severity"] == "warning"
    assert findings[0]["object_ids"] == [NT_ID]
    assert field in findings[0]["message"] and t.IPV4 in findings[0]["message"]


def test_l01_flags_a_dangling_resolves_to_ref_issue_1258():
    domain = {"type": "domain-name", "id": "domain-name--0b6b0f5e-1111-4222-8333-444444444444",
              "value": "example.com", "resolves_to_refs": [t.IPV4]}
    result = lint_bundle({"objects": [domain]}, None)
    assert result["counts"]["L01"] == 1
    assert any(t.IPV4 in f["message"] for f in result["findings"] if f["rule"] == "L01")


def test_l01_accepts_a_resolving_sco_ref_issue_1258():
    ip = {"type": "ipv4-addr", "id": t.IPV4, "value": t.IP_VALUE}
    nt = {"type": "network-traffic", "id": NT_ID, "protocols": ["tcp"], "dst_ref": t.IPV4,
          "src_ref": t.IPV4}
    assert lint_bundle({"objects": [ip, nt]}, None)["counts"]["L01"] == 0


def test_end_to_end_rejected_ip_leaves_no_dangling_dst_ref_in_a_validated_bundle_issue_1258():
    """The issue's reproduction: Stage 4 builds tcp/443->IP with a rejected baseline IP,
    Stage 5 validates, and lint must see nothing dangling."""
    from models.schemas import EntityType, RawEntity
    from pipeline.stage3_llm import LLMEnrichmentResult
    from pipeline.stage4_stix_mapping import build_stix_bundle
    from pipeline.stage5_validation import validate_bundle

    b0 = build_stix_bundle([RawEntity(entity_type=EntityType.IPV4, value=t.IP_VALUE)],
                           LLMEnrichmentResult(), "Base", report_text=t.IP_VALUE)
    base_ip = next(o for o in json.loads(b0.serialize())["objects"] if o["type"] == "ipv4-addr")
    assert base_ip["id"] == t.IPV4
    index, _intake, _bundle = bs.intake(json.dumps({
        "type": "bundle", "id": "bundle--00000000-0000-4000-8000-000000000010",
        "objects": [base_ip]}).encode("utf-8"))
    bl_rej = bs.BaselineBuild(index=index, objects={base_ip["id"]: base_ip},
                              excluded=frozenset({base_ip["id"]}))

    b_nt = build_stix_bundle(
        [RawEntity(entity_type=EntityType.IPV4, value=t.IP_VALUE),
         RawEntity(entity_type=EntityType.NETWORK_TRAFFIC, value=f"tcp/443->{t.IP_VALUE}")],
        LLMEnrichmentResult(), "Test", report_text=f"tcp/443->{t.IP_VALUE}", baseline=bl_rej,
    )
    d_nt = json.loads(b_nt.serialize())
    ids = {o["id"] for o in d_nt["objects"]}
    assert t.IPV4 not in ids                              # the rejected observable does not ship
    nts = [o for o in d_nt["objects"] if o.get("type") == "network-traffic"]
    for nt in nts:                                        # none may point at the rejected IP
        assert nt.get("dst_ref") in ids, f"dangling dst_ref {nt.get('dst_ref')}"
    assert _dangling_refs(d_nt) == []
    assert validate_bundle(json.dumps(d_nt), quiet=True).status == "validated"
    assert lint_bundle(d_nt, None)["counts"]["L01"] == 0
