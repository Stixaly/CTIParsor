"""A domain followed by a path, written without a scheme, keeps its path (#1006).

"evil-c2[.]com/gate.php" gave only the domain at Stage 2; the path — often the
most discriminating part of a network indicator — was lost.  Stage 2 now emits
the host+path as a URL-typed entity whose value has no scheme (a url SCO would
need one: STIX 2.1 refuses a value without a scheme), and Stage 4 ships, in
addition to the domain's Indicator, an Indicator whose pattern matches the URL
by its shape — [url:value LIKE '%://evil-c2.com/gate.php%'] — covering http and
https without inventing one.  The written form (x_ctiparsor_written) and the
sentence holding it (x_evidence_text) ride on that Indicator.
"""
import pytest
from stix2patterns.v21.pattern import Pattern

from models.schemas import EntityType, RawEntity
from pipeline.stage2_extraction import extract_entities
from pipeline.stage3_llm import LLMEnrichmentResult
from pipeline.stage4_stix_mapping import (
    _build_stix_pattern,
    _entity_to_sco,
    build_stix_bundle,
    verify_ioc_coverage,
)

T = EntityType

BEACON = "The implant beacons to evil-c2[.]com/gate.php every 60 seconds."
DOWNLOAD = "Download from cdn.example[.]net/files/x.bin"
SCHEMED = "Contact hxxp://evil-c2[.]com/gate.php for updates."
BEACON_PORT = "The implant beacons to evil-c2[.]com:8080/gate.php every 60 seconds."


def _by_type(text, entity_type):
    return [e for e in extract_entities(text) if e.entity_type == entity_type]


@pytest.mark.parametrize("sentence, host, path, written", [
    (BEACON, "evil-c2.com", "/gate.php", "evil-c2[.]com/gate.php"),
    (DOWNLOAD, "cdn.example.net", "/files/x.bin", "cdn.example[.]net/files/x.bin"),
])
def test_the_domain_and_the_path_are_both_extracted(sentence, host, path, written):
    domains = {e.value for e in _by_type(sentence, T.DOMAIN)}
    urls = [e for e in _by_type(sentence, T.URL)]
    assert domains == {host}
    # The scheme-less host+path is a URL-typed entity, in refanged form…
    assert [e.value for e in urls] == [host + path]
    # …with the form the report wrote and the sentence that holds it.
    assert urls[0].written == written
    assert urls[0].evidence_text == sentence
    assert urls[0].evidence_start == 0


def test_a_url_with_a_scheme_is_unchanged():
    entities = extract_entities(SCHEMED)
    urls = [e for e in entities if e.entity_type == T.URL]
    assert [e.value for e in urls] == ["http://evil-c2.com/gate.php"]
    # No domain entity (the URL's host), and no second, scheme-less entity.
    assert not [e for e in entities if e.entity_type == T.DOMAIN]


def test_a_domain_alone_gets_no_path_entity():
    entities = extract_entities("Just the domain evil-c2[.]com alone.")
    assert [(e.entity_type, e.value) for e in entities] == [(T.DOMAIN, "evil-c2.com")]


def test_a_file_path_that_looks_like_a_domain_creates_nothing():
    entities = extract_entities("A file path payload.dat/x should not match.")
    assert not [e for e in entities if e.entity_type in (T.DOMAIN, T.URL)]


def test_a_trailing_slash_is_not_a_path():
    entities = extract_entities("A trailing slash evil-c2[.]com/ is not a path.")
    assert [(e.entity_type, e.value) for e in entities] == [(T.DOMAIN, "evil-c2.com")]


def test_a_port_between_host_and_path_is_kept():
    urls = _by_type(BEACON_PORT, T.URL)
    assert [e.value for e in urls] == ["evil-c2.com:8080/gate.php"]
    assert urls[0].written == "evil-c2[.]com:8080/gate.php"
    assert {e.value for e in _by_type(BEACON_PORT, T.DOMAIN)} == {"evil-c2.com"}


@pytest.mark.parametrize("sentence", [
    "Beacons to evil-c2[.]com:99999/gate.php now.",   # port above 65535
    "Beacons to evil-c2[.]com:abc/gate.php now.",     # not a number
])
def test_an_invalid_port_is_treated_as_before(sentence):
    # No path entity: the domain alone, exactly as before the port was handled.
    assert _by_type(sentence, T.URL) == []
    assert {e.value for e in _by_type(sentence, T.DOMAIN)} == {"evil-c2.com"}


def test_a_schemed_url_of_the_same_host_and_path_dedups_the_schemeless_spelling():
    text = "See hxxp://evil-c2[.]com/gate.php and again evil-c2[.]com/gate.php."
    assert [e.value for e in _by_type(text, T.URL)] == ["http://evil-c2.com/gate.php"]


def test_a_schemed_url_of_a_different_path_does_not_suppress_the_schemeless_one():
    text = "See hxxp://evil-c2[.]com/other.php and evil-c2[.]com/gate.php."
    urls = {e.value for e in _by_type(text, T.URL)}
    assert urls == {"http://evil-c2.com/other.php", "evil-c2.com/gate.php"}
    bundle = build_stix_bundle(extract_entities(text), LLMEnrichmentResult(), "r", report_text=text)
    patterns = {o["pattern"] for o in _indicators(bundle)}
    assert "[url:value = 'http://evil-c2.com/other.php']" in patterns
    assert "[url:value LIKE '%://evil-c2.com/gate.php%']" in patterns


@pytest.mark.parametrize("text", [
    "It drops C:\\Windows\\Temp\\update.com/x on disk.",
    "It drops C:\\tools\\dir.name/file.txt on disk.",
])
def test_a_windows_path_component_is_no_host_path(text):
    # The domain is preceded by a backslash: part of a file path, no LIKE Indicator.
    assert _by_type(text, T.URL) == []


def _indicators(bundle):
    return [o for o in bundle.objects if o.get("type") == "indicator"]


def test_stage4_ships_the_like_indicator_next_to_the_domain_one():
    text = BEACON
    entities = extract_entities(text)
    bundle = build_stix_bundle(entities, LLMEnrichmentResult(), "r", report_text=text)
    patterns = {o["pattern"] for o in _indicators(bundle)}
    assert "[domain-name:value = 'evil-c2.com']" in patterns
    like = "[url:value LIKE '%://evil-c2.com/gate.php%']"
    assert like in patterns
    for o in _indicators(bundle):
        Pattern(o["pattern"])                    # parses as a STIX 2.1 pattern
    like_obj = next(o for o in _indicators(bundle) if o["pattern"] == like)
    # The written form and the sentence are on the Indicator; no scheme invented.
    assert like_obj["x_ctiparsor_written"] == "evil-c2[.]com/gate.php"
    assert "beacons to evil-c2[.]com/gate.php" in like_obj["x_evidence_text"]
    assert "http" not in like
    # Both Indicators are based-on the one domain-name SCO.
    scos = [o for o in bundle.objects if o.get("type") == "domain-name"]
    assert [o["value"] for o in scos] == ["evil-c2.com"]
    based_on = [r for r in bundle.objects if r.get("type") == "relationship"
                and r["relationship_type"] == "based-on"]
    assert len(based_on) == 2 and all(r["target_ref"] == scos[0].id for r in based_on)


def test_stage4_pattern_for_a_schemeless_host_path():
    sco = _entity_to_sco(RawEntity(value="evil-c2.com", entity_type=T.DOMAIN))
    pattern = _build_stix_pattern("evil-c2.com/gate.php", sco)
    assert pattern == "[url:value LIKE '%://evil-c2.com/gate.php%']"
    Pattern(pattern)


def test_stage4_like_pattern_keeps_the_port_and_the_host_sco_drops_it():
    text = BEACON_PORT
    bundle = build_stix_bundle(extract_entities(text), LLMEnrichmentResult(), "r", report_text=text)
    patterns = {o["pattern"] for o in _indicators(bundle)}
    like = "[url:value LIKE '%://evil-c2.com:8080/gate.php%']"
    assert like in patterns
    Pattern(like)
    # The observable is still the host's domain-name SCO, port stripped.
    assert [o["value"] for o in bundle.objects if o.get("type") == "domain-name"] == ["evil-c2.com"]
    assert "[domain-name:value = 'evil-c2.com']" in patterns


def test_a_schemed_url_gets_no_like_indicator():
    text = SCHEMED
    bundle = build_stix_bundle(extract_entities(text), LLMEnrichmentResult(), "r", report_text=text)
    patterns = {o["pattern"] for o in _indicators(bundle)}
    assert patterns == {"[url:value = 'http://evil-c2.com/gate.php']"}


def test_a_domain_alone_gets_only_the_domain_pattern():
    bundle = build_stix_bundle([RawEntity(value="evil-c2.com", entity_type=T.DOMAIN)],
                               LLMEnrichmentResult(), "r")
    patterns = {o["pattern"] for o in _indicators(bundle)}
    assert patterns == {"[domain-name:value = 'evil-c2.com']"}


def test_verify_ioc_coverage_counts_the_path_entity():
    text = BEACON
    entities = extract_entities(text)
    bundle = build_stix_bundle(entities, LLMEnrichmentResult(), "r", report_text=text)
    cov = verify_ioc_coverage(entities, bundle)
    assert cov["ok"]
    assert cov["total_iocs"] == 2 and cov["with_sco"] == 2 and cov["with_indicator"] == 2
    assert cov["skipped"] == [] and cov["missing_sco"] == [] and cov["missing_indicator"] == []


def test_the_written_form_is_rederived_from_the_report_at_finalize():
    # At finalize the DB rows carry no `written`/evidence: Stage 4 re-derives both
    # from the report text (#1006).
    text = BEACON
    entities = [RawEntity(value="evil-c2.com/gate.php", entity_type=T.URL)]
    bundle = build_stix_bundle(entities, LLMEnrichmentResult(), "r", report_text=text)
    like = next(o for o in _indicators(bundle) if "LIKE" in o["pattern"])
    assert like["pattern"] == "[url:value LIKE '%://evil-c2.com/gate.php%']"
    assert like["x_ctiparsor_written"] == "evil-c2[.]com/gate.php"
    assert "beacons to evil-c2[.]com/gate.php" in like["x_evidence_text"]
    # The domain-name SCO of the host is its observable, even without a domain entity.
    assert [o["value"] for o in bundle.objects if o.get("type") == "domain-name"] == ["evil-c2.com"]
