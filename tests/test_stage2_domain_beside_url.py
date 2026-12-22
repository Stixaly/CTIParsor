"""A domain listed on its own is an indicator even when a URL or an e-mail has it as host.

Stage 2 compared VALUES: a domain equal to the host of any URL of the text was
dropped wherever it stood, so a report that wrote `hxxps://evil[.]com/x` in its
prose and `evil[.]com` in its IoC list lost the domain.  Only the occurrence
INSIDE the URL or the e-mail is that host; every other one is kept.
"""
from __future__ import annotations

import json

import pytest

from models.schemas import EntityType
from pipeline.stage2_extraction import extract_entities
from pipeline.stage3_llm import LLMEnrichmentResult
from pipeline.stage4_stix_mapping import build_stix_bundle

URL = "hxxps://cdn-sync-portal[.]com/update/ms.bin"
DOMAIN = "cdn-sync-portal[.]com"


def _found(text: str) -> dict[EntityType, list[str]]:
    out: dict[EntityType, list[str]] = {}
    for e in extract_entities(text):
        out.setdefault(e.entity_type, []).append(e.value)
    return out


def test_a_url_alone_gives_no_domain():
    found = _found(f"WellMess was downloaded from {URL}.")
    assert found[EntityType.URL] == ["https://cdn-sync-portal.com/update/ms.bin"]
    assert EntityType.DOMAIN not in found


def test_a_domain_alone_is_kept():
    assert _found(f"Indicators\n- {DOMAIN}")[EntityType.DOMAIN] == ["cdn-sync-portal.com"]


@pytest.mark.parametrize("text", [
    f"WellMess was downloaded from {URL}.\n\nIndicators\n- {DOMAIN}\n",
    f"Indicators\n- {DOMAIN}\n\nWellMess was downloaded from {URL}.\n",
    f"First {URL} then {DOMAIN} then {URL} again.",
], ids=["url-first", "domain-first", "between-two-urls"])
def test_both_are_kept_wherever_the_domain_stands(text):
    found = _found(text)
    assert found[EntityType.URL] == ["https://cdn-sync-portal.com/update/ms.bin"]
    assert found[EntityType.DOMAIN] == ["cdn-sync-portal.com"]


def test_an_email_alone_gives_no_domain():
    found = _found("Sent from admin@evil-mailer.com to the victim.")
    assert found[EntityType.EMAIL] == ["admin@evil-mailer.com"]
    assert EntityType.DOMAIN not in found


def test_a_domain_beside_an_email_is_kept():
    found = _found("Sent from admin@evil-mailer.com.\n\nIndicators\n- evil-mailer[.]com\n")
    assert found[EntityType.EMAIL] == ["admin@evil-mailer.com"]
    assert found[EntityType.DOMAIN] == ["evil-mailer.com"]


def test_the_host_repeated_in_the_path_of_its_own_url_is_no_domain():
    assert EntityType.DOMAIN not in _found("GET http://evil-host.com/evil-host.com/x")


# #1391 — a domain followed by a path, written without a scheme, keeps its path
# when an e-mail of the SAME domain is in the chunk: only the occurrence inside
# the e-mail is the e-mail's host.

EMAIL = "info@demo.example.com"
GUIDE = "demo.example.com/guide"
GUIDE_URL = "https://demo.example.com/guide"


def _bundle_patterns(text: str) -> tuple[set[str], list[dict]]:
    bundle = build_stix_bundle(extract_entities(text), LLMEnrichmentResult(), "r", report_text=text)
    objects = json.loads(bundle.serialize())["objects"]
    patterns = {o["pattern"] for o in objects if o.get("type") == "indicator"}
    return patterns, objects


@pytest.mark.parametrize("text", [
    f"Contact {EMAIL}\n{GUIDE}\n",
    f"{GUIDE}\nContact {EMAIL}\n",
], ids=["email-first", "path-first"])
def test_a_path_beside_an_email_of_its_domain_is_kept(text):
    found = _found(text)
    assert found[EntityType.EMAIL] == [EMAIL]
    assert found[EntityType.URL] == [GUIDE]
    patterns, objects = _bundle_patterns(text)
    assert "[url:value LIKE '%://demo.example.com/guide%']" in patterns
    assert not [o for o in objects if o.get("type") == "url"]


def test_an_email_alone_gives_no_url():
    found = _found(f"Contact {EMAIL} for the kit.")
    assert found[EntityType.EMAIL] == [EMAIL]
    assert EntityType.URL not in found


def test_a_path_written_after_an_email_is_not_a_path_of_its_host():
    # `info@demo.example.com/guide` is the e-mail, then a slash: no independent path.
    found = _found(f"Contact {EMAIL}/guide for the kit.")
    assert EntityType.URL not in found
    assert EntityType.DOMAIN not in found


def test_a_domain_alone_gives_no_path():
    found = _found("Indicators\n- demo.example.com\n")
    assert found[EntityType.DOMAIN] == ["demo.example.com"]
    assert EntityType.URL not in found


def test_a_path_with_a_port_beside_an_email_is_kept():
    text = f"Contact {EMAIL}\ndemo.example.com:8080/guide\n"
    found = _found(text)
    assert found[EntityType.URL] == ["demo.example.com:8080/guide"]
    patterns, _ = _bundle_patterns(text)
    assert "[url:value LIKE '%://demo.example.com:8080/guide%']" in patterns


def test_a_schemed_url_of_the_same_path_is_not_repeated_beside_an_email():
    text = f"Fetched {GUIDE_URL}\nContact {EMAIL}\n"
    found = _found(text)
    assert found[EntityType.URL] == [GUIDE_URL]
    patterns, _ = _bundle_patterns(text)
    assert not [p for p in patterns if "LIKE" in p]


def test_the_citation_of_the_path_is_its_own_line():
    text = f"Contact {EMAIL}.\nThe kit sits at {GUIDE}.\n"
    url = next(e for e in extract_entities(text) if e.entity_type == EntityType.URL)
    assert url.value == GUIDE
    assert url.evidence_text == "The kit sits at demo.example.com/guide."
    assert text[url.evidence_start:].startswith(url.evidence_text)
