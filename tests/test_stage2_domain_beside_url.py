"""A domain listed on its own is an indicator even when a URL or an e-mail has it as host.

Stage 2 compared VALUES: a domain equal to the host of any URL of the text was
dropped wherever it stood, so a report that wrote `hxxps://evil[.]com/x` in its
prose and `evil[.]com` in its IoC list lost the domain.  Only the occurrence
INSIDE the URL or the e-mail is that host; every other one is kept.
"""
from __future__ import annotations

import pytest

from models.schemas import EntityType
from pipeline.stage2_extraction import extract_entities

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
