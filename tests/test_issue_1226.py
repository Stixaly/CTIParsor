"""Issue #1226: IPv4 values with a leading-zero octet ("010.20.30.40") must not
reach the bundle.

The Stage 2 pattern ``[01]?[0-9][0-9]?`` still matches 010 / 001 / 09, but
``ipaddress`` refuses those values (and ``inet_aton`` reads "010" as octal 8), so
the address is non-canonical and ambiguous — and dedup does not merge
"10.20.30.40" with "010.20.30.40" (two observables for one host).  Stage 2 now
rejects them with ``ipaddress.ip_address`` / ``ip_network(strict=False)`` and
records the refusal as ``leading_zero_octet``; Stage 4 keeps the same guard for
the entities that do not come from the regex (LLM, baseline), where ``stix2``
would otherwise build the ipv4-addr without checking the value.
"""
from __future__ import annotations

from models.schemas import EntityType, RawEntity
from pipeline.stage2_extraction import (
    _extract_network_iocs,
    discarded_iocs,
    extract_entities,
)
from pipeline.stage3_llm import LLMEnrichmentResult
from pipeline.stage4_stix_mapping import build_stix_bundle


def _ipv4_values(text: str) -> list[str]:
    return [e.value for e in _extract_network_iocs(text) if e.entity_type == EntityType.IPV4]


def test_leading_zero_first_octet_is_not_extracted():
    assert _ipv4_values("C2 at 010.20.30.40 called back.") == []


def test_leading_zero_in_a_later_octet_is_not_extracted():
    assert _ipv4_values("host 192.168.001.1 is up") == []


def test_leading_zero_cidr_is_not_extracted():
    assert _ipv4_values("range 203.000.113.0/24 was scanned") == []


def test_canonical_ipv4_is_unchanged():
    assert _ipv4_values("C2 at 10.20.30.40 called back.") == ["10.20.30.40"]


def test_canonical_cidr_is_unchanged():
    assert _ipv4_values("range 203.0.113.0/24 was scanned") == ["203.0.113.0/24"]


def test_leading_zero_variant_does_not_split_the_dedup():
    """"010.20.30.40 and 10.20.30.40" is one host: only the canonical value ships."""
    assert _ipv4_values("010.20.30.40 and 10.20.30.40 both seen") == ["10.20.30.40"]


def test_refusal_is_traceable_as_leading_zero_octet():
    extract_entities("C2 at 010.20.30.40 called back.")
    assert "010.20.30.40" in discarded_iocs().get("leading_zero_octet", [])


def test_stage4_non_canonical_ipv4_never_reaches_the_bundle():
    """An IPV4 entity that did not come from the Stage 2 regex (LLM, baseline)
    with a leading-zero octet gets no SCO; the canonical one still does."""
    entities = [
        RawEntity(value="010.20.30.40", entity_type=EntityType.IPV4, source="llm"),
        RawEntity(value="192.168.001.1", entity_type=EntityType.IPV4, source="llm"),
        RawEntity(value="203.000.113.0/24", entity_type=EntityType.IPV4, source="baseline"),
        RawEntity(value="10.20.30.40", entity_type=EntityType.IPV4, source="baseline"),
    ]
    bundle = build_stix_bundle(entities, LLMEnrichmentResult(), "issue_1226")
    ipv4_values = [o.get("value") for o in bundle.objects if o.get("type") == "ipv4-addr"]
    assert ipv4_values == ["10.20.30.40"]
