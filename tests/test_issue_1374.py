"""#1374 — a dotted name is a domain only when its last label is a top-level domain."""
from __future__ import annotations

import json

import pytest

import pipeline.stage2_extraction as s2
from pipeline.orchestrator import STAGES, Document, RunOptions, run_document


def _values(text: str, kind: str) -> list[str]:
    return sorted(e.value for e in s2.extract_entities(text) if e.entity_type.value == kind)


@pytest.mark.parametrize("text", [
    "The PDB agent.pdb and net.webclient and mem.dmp",
    "System.Net.Dns; response.write(x)",
    "It calls request.headers.get and whitehouse.lookup",
    "The page response.write/x is code",
])
def test_code_and_file_names_are_no_domain(text):
    assert _values(text, "domain") == []
    assert _values(text, "url") == []
    assert s2.discarded_counts()["unknown_tld"] >= 1


@pytest.mark.parametrize("value", [
    "evil.com", "evil.xyz", "evil.co.uk", "test.xn--p1ai", "shop.international",
    "expyuzz4wqqyqhjn.onion", "update.bit", "bestgame.bazar",
])
def test_a_known_suffix_is_kept(value):
    assert _values(f"It contacts {value} daily", "domain") == [value]


@pytest.mark.parametrize("written", ["host[.]corp", "host(.)corp", "host[dot]corp"])
def test_a_defanged_name_is_kept_whatever_its_suffix(written):
    assert _values(f"It contacts {written} daily", "domain") == ["host.corp"]


def test_an_internal_name_written_plainly_is_refused():
    assert _values("It joined dc01.victim.local", "domain") == []
    assert s2.discarded_iocs()["unknown_tld"] == ["dc01.victim.local"]


def test_the_reason_is_not_the_one_of_a_technology_name():
    _values("ASP.NET and agent.pdb", "domain")
    assert s2.discarded_iocs()["technology_name"] == ["ASP.NET"]
    assert s2.discarded_iocs()["unknown_tld"] == ["agent.pdb"]


def test_an_email_of_the_domain_does_not_hide_its_path():
    text = "Mail a@evil.com, then evil[.]com/gate.php"
    assert _values(text, "url") == ["evil.com/gate.php"]


def _run(text: str):
    return run_document(Document(text=text),
                        RunOptions(disabled=frozenset(STAGES) - {"1", "2", "3r", "4"}))


@pytest.mark.parametrize(("text", "found"), [
    ("It sends a beacon to host[.]corp every hour.", ["host.corp"]),
    ("It sends a beacon to host.corp every hour.", []),
    ("It sends a beacon to evil[.]xyz every hour.", ["evil.xyz"]),
])
def test_the_spelling_reaches_stage_2_from_the_ingestion(text, found):
    """Stage 1 refangs the text before it is cut: the spelling must follow (#1392)."""
    result = _run(text)
    assert [o.value for o in result.bundle.objects if o.type == "domain-name"] == found
    refused = result.outcome("2").details.get("discarded_iocs", {})
    assert ("unknown_tld" in refused) is (found == [])


def test_both_spellings_in_one_report():
    result = _run("Code: host.corp is a field.\n\nThe beacon goes to host[.]corp every hour.")
    assert [o.value for o in result.bundle.objects if o.type == "domain-name"] == ["host.corp"]


def test_the_embedded_list_is_whole():
    data = json.loads((s2.Path(s2.__file__).parent / "data" / "iana_tlds.json").read_text(encoding="utf-8"))
    tlds = data["tlds"]
    assert data["version"].isdigit() and len(tlds) > 1400
    assert tlds == sorted(set(tlds)) and all(t == t.lower() and t.isascii() for t in tlds)
    assert {"com", "org", "ru", "xyz", "xn--p1ai"} <= set(tlds)
    # The pattern lists the TLDs over 12 letters: the two lists must say the same.
    assert sorted(t for t in tlds if len(t) > 12 and not t.startswith("xn--")) == sorted(s2._LONG_TLDS)
