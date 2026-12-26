"""An IPv6 range keeps its prefix from the report to the bundle (#1385).

Before, "2001:db8:42::/48" gave nothing at all, and "2001:db8:42::5/48" gave the
host 2001:db8:42::5, which the report does not name.
"""
from __future__ import annotations

import json

import pytest

from models.schemas import EntityType
from pipeline import stage2_extraction as s2
from pipeline.benign import benign_reason

# A range of the global unicast space: the documentation one is not routable, so
# it never has an Indicator.
_ROUTABLE = "2a0e:b107:42::/48"


def _ips(text: str) -> list[tuple[str, str]]:
    return [(e.entity_type.value, e.value) for e in s2.extract_entities(text)
            if e.entity_type in (EntityType.IPV4, EntityType.IPV6)]


@pytest.mark.parametrize(("text", "expected"), [
    ("Traffic came from 2001:db8:42::/48 in May.", "2001:db8:42::/48"),
    ("The range 2001:db8:42::/48.", "2001:db8:42::/48"),
    ("(2001:db8:42::/48), then", "2001:db8:42::/48"),
    ("| 2001:db8:42::/48 | C2 |", "2001:db8:42::/48"),
    ("ranges: 2001:db8::/32", "2001:db8::/32"),
    ("all of ::/0", "::/0"),
    ("one host, 2001:db8:42::1/128", "2001:db8:42::1/128"),
    ("2001:DB8:42::/48 is written in capitals", "2001:DB8:42::/48"),
    ("2001[:]db8[:]42[:][:]/48 is neutralised", "2001:db8:42::/48"),
    ("2001:db8:42:0:0:0:0:0/48 in full", "2001:db8:42:0:0:0:0:0/48"),
    # Host bits stay as written: the network is not what the report says.
    ("the interface 2001:db8:42::5/48", "2001:db8:42::5/48"),
    ("The range 2001:db8:42::/48: attackers used it", "2001:db8:42::/48"),
    ("the NAT64 prefix 64:ff9b::/96", "64:ff9b::/96"),
    # A label glued to the range, whether or not its letters are hexadecimal.
    ("range:2001:db8:42::/48", "2001:db8:42::/48"),
    ("IPv6:2001:db8:42::/48", "2001:db8:42::/48"),
    ("Bad:2001:db8:42::/48", "2001:db8:42::/48"),
    ("Range :2001:db8:42::/48", "2001:db8:42::/48"),
    ("a unique local one, fdab:2001:db8::/48", "fdab:2001:db8::/48"),
    ("mapped, ::ffff:203.0.113.0/120", "::ffff:203.0.113.0/120"),
])
def test_a_range_is_one_ipv6_value_as_written(text, expected):
    assert _ips(text) == [("ipv6", expected)]


@pytest.mark.parametrize(("text", "expected"), [
    ("the address 2001:db8:42::7 alone", [("ipv6", "2001:db8:42::7")]),
    ("on [2001:db8:42::7]:8080", [("ipv6", "2001:db8:42::7")]),
    ("GET http://[2001:db8:42::7]/48", [("ipv6", "2001:db8:42::7")]),
    ("GET http://[2001:db8:42::7]:8080/24", [("ipv6", "2001:db8:42::7")]),
    ("at 02:46:43/12", []),
    ("the MAC address 00:1a:2b:3c:4d:5e/48", []),
    ("the fingerprint 6C:0C:E2:DD:05:84:C4:7C/12", []),
    ("std::abc::def/12", []),
    ("203.0.113.0/24", [("ipv4", "203.0.113.0/24")]),
    ("https://example.com/2001:db8:42::/48", []),
    ("2001:db8:42::/48/x", []),
    ("x2001:db8:42::/48", []),
    ("at 10:30::/2", []),
    ("a ratio of 3::/2", []),
])
def test_what_is_not_an_ipv6_range_is_read_as_before(text, expected):
    assert _ips(text) == expected


@pytest.mark.parametrize("text", [
    "", "none", "Bad:2001:db8::/32, 2001:db8:1::/48 2001:db8:2::/48 and ::/0.", "IP :2001:db8::/32 203.0.113.0/24"])
def test_blanking_a_range_moves_nothing_else(text):
    ranges, blanked = s2._ipv6_ranges(text)
    assert len(blanked) == len(text)
    assert all(a == b or b == " " for a, b in zip(text, blanked, strict=True))
    assert not any(r in blanked for r in ranges)


def test_a_host_named_elsewhere_is_still_a_host():
    assert _ips("Range 2001:db8:42::/48, host 2001:db8:42::7, and 203.0.113.9.") == [
        ("ipv6", "2001:db8:42::/48"), ("ipv6", "2001:db8:42::7"), ("ipv4", "203.0.113.9")]


def test_a_prefix_over_128_is_refused_and_said():
    assert _ips("the range 2001:db8:42::/129 is a typing error") == []
    assert s2.discarded_iocs()["invalid_prefix_length"] == ["2001:db8:42::/129"]
    for wrong in ("0129", "048", "1000"):
        s2.extract_entities(f"the range 2001:db8:42::/{wrong}")
        assert s2.discarded_iocs()["invalid_prefix_length"] == [f"2001:db8:42::/{wrong}"]
    # The number is not a prefix, so the address before it stands alone, as for IPv4.
    assert _ips("the host 2001:db8:42::7/443") == [("ipv6", "2001:db8:42::7")]


def test_a_range_needs_no_iocextract(monkeypatch):
    monkeypatch.setattr(s2, "_IOCEXTRACT_AVAILABLE", False)
    assert _ips("2001:db8:42::/48 and 2001:db8:42::7") == [("ipv6", "2001:db8:42::/48")]


@pytest.mark.parametrize(("value", "reason"), [
    (_ROUTABLE, None),
    ("2001:db8:42::/48", "non_routable_address"),      # documentation
    ("fd00::/8", "non_routable_address"),
    ("ff02::/16", "non_routable_address"),
    ("::/0", "non_routable_address"),
])
def test_a_reserved_range_is_no_indicator(monkeypatch, value, reason):
    monkeypatch.delenv("BENIGN_IOC_FILTER", raising=False)
    assert benign_reason(EntityType.IPV6, value) == reason


def test_every_mention_of_the_range_is_found_in_the_report():
    from pipeline.object_mentions import entity_mentions
    text = "\u00e9\U0001f600 2001[:]db8[:]42[:][:]/48, then 2001:db8:42::/48."
    found = entity_mentions(text, "2001:db8:42::/48", entity_type="ipv6")
    assert [text[m.start:m.end] for m in found] == ["2001[:]db8[:]42[:][:]/48", "2001:db8:42::/48"]


def _bundle(text: str) -> list[dict]:
    from pipeline.orchestrator import STAGES, Document, RunOptions, run_document
    result = run_document(Document(text=text), RunOptions(disabled=frozenset(STAGES) - {"1", "2", "3r", "4", "5"}))
    return json.loads(result.bundle.serialize())["objects"]


def test_the_bundle_has_the_range_once_with_its_prefix():
    text = ("The attackers used the malicious C2 range 2a0e:b107:42::/48 in May.\n\n"
            "The same C2 range, 2a0e:b107:42::/48, came back in June.\n\n"
            "Lab hosts used the documentation range 2001:db8:42::/48.\n")
    objects = _bundle(text)
    assert sorted(o["value"] for o in objects if o["type"] == "ipv6-addr") == ["2001:db8:42::/48", _ROUTABLE]
    assert [o["pattern"] for o in objects if o["type"] == "indicator"] == [
        f"[ipv6-addr:value ISSUBSET '{_ROUTABLE}']"]


def test_an_ipv4_range_matches_the_addresses_in_it_and_an_address_only_itself():
    objects = _bundle("The malicious C2 range 185.220.101.0/24 and the malicious C2 server 45.77.12.9 were used.")
    assert sorted(o["pattern"] for o in objects if o["type"] == "indicator") == [
        "[ipv4-addr:value = '45.77.12.9']", "[ipv4-addr:value ISSUBSET '185.220.101.0/24']"]


def test_stage_4_refuses_a_range_no_network_has():
    from models.schemas import RawEntity
    from pipeline.stage4_stix_mapping import _entity_to_sco
    assert _entity_to_sco(RawEntity(value="2001:db8::/129", entity_type=EntityType.IPV6)) is None
    assert _entity_to_sco(RawEntity(value=_ROUTABLE, entity_type=EntityType.IPV6)).value == _ROUTABLE
