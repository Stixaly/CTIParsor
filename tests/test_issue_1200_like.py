r"""Issue #1200, point 1 — the LIKE wildcards of a domain+path pattern are escaped.

Stage 4 patterns a scheme-less host+path (#1006) as
`[url:value LIKE '%://host/path%']`.  Before #1200, `_escape_stix_value` escaped
only `'` and `\\`, so a path that writes `_` or `%` kept them as LIKE wildcards:
`gate_v2.php` also matched `gateXv2.php`.  STIX 2.1 patterning escapes them in
the LIKE string value as `\_` / `\%` (§9.6) — i.e. `\\_` / `\\%` in the pattern
text, because a STIX string literal lets only `\\` and `\'` follow a backslash
(checked against stix2patterns: a raw `\_` in the pattern text does not parse).

The leading and trailing `%` are deliberate and stay: the report named a
host+path, not a whole URL, so the pattern is a prefix match on purpose — a
query string (`gate.php?id=2`) or a sub-path of the named resource still
matches.  Only the path's own wildcards are escaped now.  Equality patterns
(`=`) keep using `_escape_stix_value` alone: there `_`/`%` are not wildcards, so
escaping them would search for a literal backslash.
"""
import pytest
from stix2patterns import validator
from stix2patterns.v21.pattern import Pattern

from models.schemas import EntityType, RawEntity
from pipeline.stage2_extraction import extract_entities
from pipeline.stage3_llm import LLMEnrichmentResult
from pipeline.stage4_stix_mapping import (
    _build_stix_pattern,
    _entity_to_sco,
    build_stix_bundle,
)

T = EntityType

BEACON_UNDERSCORE = "The implant beacons to evil-c2[.]com/gate_v2.php every 60 seconds."
BEACON_PERCENT = "The implant posts to evil-c2[.]com/100%_off.php now."


def _like_pattern(value: str) -> str:
    """The Stage 4 pattern of a scheme-less host+path value, as #1006 builds it."""
    sco = _entity_to_sco(RawEntity(value=value.partition("/")[0], entity_type=T.DOMAIN))
    pattern = _build_stix_pattern(value, sco)
    assert pattern is not None
    return pattern


def test_an_underscore_in_the_path_is_escaped():
    pattern = _like_pattern("evil-c2.com/gate_v2.php")
    # pattern text: `\\_` (the LIKE value holds `\_`, a literal underscore, §9.6)
    assert pattern == r"[url:value LIKE '%://evil-c2.com/gate\\_v2.php%']"
    Pattern(pattern)                                   # parses as STIX 2.1
    assert not list(validator.run_validator(pattern))   # no validator warning


def test_a_percent_in_the_path_is_escaped():
    pattern = _like_pattern("evil-c2.com/100%_off.php")
    assert pattern == r"[url:value LIKE '%://evil-c2.com/100\\%\\_off.php%']"
    Pattern(pattern)
    assert not list(validator.run_validator(pattern))


def test_quote_and_backslash_in_the_path_stay_string_escaped():
    pattern = _like_pattern("evil-c2.com/a'b\\c_d.php")
    # LIKE-level escapes first, then the string-literal ones: \\ \' \\% \\_
    assert pattern == r"[url:value LIKE '%://evil-c2.com/a\'b\\\\c\\_d.php%']"
    Pattern(pattern)
    assert not list(validator.run_validator(pattern))


def test_the_leading_and_trailing_percent_stay_a_deliberate_prefix_match():
    # The report named a host+path, not a whole URL: the pattern is a prefix
    # match on purpose (query strings / sub-paths of the named resource match).
    pattern = _like_pattern("evil-c2.com/gate.php")
    assert pattern.startswith("[url:value LIKE '%://")
    assert pattern.endswith("%']")
    assert pattern == r"[url:value LIKE '%://evil-c2.com/gate.php%']"   # no wildcard to escape


def test_equality_patterns_are_not_like_escaped():
    # `=` compares the literal value: `_`/`%` must NOT gain a backslash there.
    sco = _entity_to_sco(RawEntity(value="evil-c2.com", entity_type=T.DOMAIN))
    assert _build_stix_pattern("evil-c2.com", sco) == "[domain-name:value = 'evil-c2.com']"
    mutex = _entity_to_sco(RawEntity(value="a_b%c", entity_type=T.MUTEX)) if hasattr(T, "MUTEX") else None
    if mutex is not None:
        assert _build_stix_pattern("a_b%c", mutex) == "[mutex:name = 'a_b%c']"


def test_stage4_ships_the_escaped_like_indicator_next_to_the_domain_one():
    text = BEACON_UNDERSCORE
    entities = extract_entities(text)
    assert ("url", "evil-c2.com/gate_v2.php") in [(e.entity_type.value, e.value) for e in entities]
    bundle = build_stix_bundle(entities, LLMEnrichmentResult(), "r", report_text=text)
    indicators = [o for o in bundle.objects if o.get("type") == "indicator"]
    patterns = {o["pattern"] for o in indicators}
    assert "[domain-name:value = 'evil-c2.com']" in patterns
    expected = r"[url:value LIKE '%://evil-c2.com/gate\\_v2.php%']"
    assert expected in patterns
    for o in indicators:
        Pattern(o["pattern"])
        assert not list(validator.run_validator(o["pattern"]))
    like = next(o for o in indicators if o["pattern"] == expected)
    # the written form and the citation still ride on the Indicator
    assert like["x_ctiparsor_written"] == "evil-c2[.]com/gate_v2.php"
    assert "beacons to evil-c2[.]com/gate_v2.php" in like["x_evidence_text"]
    # both Indicators are based-on the one domain-name SCO
    scos = [o for o in bundle.objects if o.get("type") == "domain-name"]
    assert [o["value"] for o in scos] == ["evil-c2.com"]
    based_on = [r for r in bundle.objects if r.get("type") == "relationship"
                and r["relationship_type"] == "based-on"]
    assert len(based_on) == 2 and all(r["target_ref"] == scos[0].id for r in based_on)


def test_stage4_like_indicator_with_a_percent_in_the_path():
    text = BEACON_PERCENT
    bundle = build_stix_bundle(extract_entities(text), LLMEnrichmentResult(), "r", report_text=text)
    patterns = {o["pattern"] for o in bundle.objects if o.get("type") == "indicator"}
    expected = r"[url:value LIKE '%://evil-c2.com/100\\%\\_off.php%']"
    assert expected in patterns
    for p in patterns:
        if "LIKE" in p:
            Pattern(p)
            assert not list(validator.run_validator(p))


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-v"]))
