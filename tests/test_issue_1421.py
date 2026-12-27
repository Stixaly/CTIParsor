"""#1421 — the evidence of a URL is a sentence about that URL, not about one whose path differs only by case.

Four places looked a value up in the report whatever its case: the role of an observable (ioc_role), the mention
spans and the citing sentences (object_mentions), and Stage 4's own tables.
"""
from __future__ import annotations

import json

import pytest

from models.schemas import EntityType, RawEntity
from pipeline.ioc_role import ReportContext
from pipeline.object_mentions import MentionIndex, find_mentions
from pipeline.orchestrator import STAGES, Document, RunOptions, run_document
from pipeline.stage4_stix_mapping import _citation_in_report
from pipeline.url_case import cased_tail, fold, writes_tail

UPPER, LOWER = "https://evil.example.com/A", "https://evil.example.com/a"


@pytest.fixture(autouse=True)
def every_property_on(monkeypatch):
    """These tests are about how a value is written.  Without a published measure it is off by default (#975)."""
    from models.schemas import GOVERNED_PROPERTIES

    for prop in GOVERNED_PROPERTIES:
        monkeypatch.setenv(f"OBJECT_PROPERTY_{prop.upper()}", "true")


FILLER = "\n\n" + "A filler sentence that names nothing at all. " * 400 + "\n\n"


def _indicators(text: str) -> dict[str, dict]:
    result = run_document(Document(text=text), RunOptions(disabled=frozenset(STAGES) - {"1", "2", "3r", "4"}))
    objects = json.loads(result.bundle.serialize())["objects"]
    return {o["pattern"].split("'")[1]: o for o in objects if o["type"] == "indicator"}


def _defang(url: str) -> str:
    return url.replace("https", "hxxps").replace(".", "[.]")


@pytest.mark.parametrize("gap", ["\n\n", FILLER], ids=["one chunk", "several chunks"])
@pytest.mark.parametrize("form", [str, _defang], ids=["plain", "defanged"])
@pytest.mark.parametrize(("first", "second"), [(UPPER, LOWER), (LOWER, UPPER)], ids=["upper first", "lower first"])
def test_each_indicator_cites_and_locates_its_own_url(first, second, form, gap):
    found = _indicators(f"The loader fetches {form(first)} first.{gap}The stager fetches {form(second)} later.")
    assert set(found) == {first, second}
    for url, word in ((first, "loader"), (second, "stager")):
        citation = found[url]["x_ctiparsor_citations"]["indicator_types"]["malicious-activity"]
        assert word in citation and url in citation
        mentions = found[url]["x_ctiparsor_mentions"]
        assert len(mentions) == 1 and word in mentions[0]["sentence"]


@pytest.mark.parametrize(("bad", "cited"), [(UPPER, LOWER), (LOWER, UPPER)], ids=["upper is bad", "lower is bad"])
def test_the_role_of_one_url_is_not_given_to_the_other(bad, cited):
    """A URL that only the references list is no Indicator, whatever the report says of the other one."""
    found = _indicators(f"The malware downloads its payload from the C2 server {bad} every hour.\n\n"
                        f"## References\n\n- {cited}\n")
    assert set(found) == {bad}


def test_a_query_and_a_fragment_keep_their_case_and_a_host_does_not():
    text = "One https://evil.example.com/go?T=1#X here.\nTwo HTTPS://Evil.Example.COM/go?t=1#x there."
    index = MentionIndex(text)
    assert len(index.spans("https://evil.example.com/go?T=1#X", entity_type="url")) == 1
    span = index.spans("https://evil.example.com/go?t=1#x", entity_type="url")
    assert [text[s:e] for s, e in span] == ["HTTPS://Evil.Example.COM/go?t=1#x"]
    context = ReportContext(text)
    assert context.locate("https://evil.example.com/go?t=1#x") == text.index("HTTPS")


@pytest.mark.parametrize("many", [False, True], ids=["one scan per value", "one pass for all"])
def test_the_index_keeps_the_two_paths_apart_even_past_the_mention_cap(many):
    text = f"See {UPPER} again.\n" * 60 + f"Then {LOWER} once.\n"
    values = [UPPER, LOWER] + ([f"host{i}.example.net" for i in range(40)] if many else [])
    context = ReportContext(text)
    context.index_values(values)
    assert context.mention_positions(LOWER) == [text.index(LOWER)]
    assert len(context.mention_positions(UPPER)) == 50


@pytest.mark.parametrize(("kind", "value", "written"), [
    (EntityType.DOMAIN, "evil.example.com", "EVIL.Example.com"),
    (EntityType.EMAIL, "bob@evil.example.com", "Bob@Evil.example.com"),
    (EntityType.MD5, "d41d8cd98f00b204e9800998ecf8427e", "D41D8CD98F00B204E9800998ECF8427E")])
def test_any_other_value_is_still_found_whatever_its_case(kind, value, written):
    text = f"The report names {written} here."
    assert ReportContext(text).locate(value) == text.index(written)
    assert MentionIndex(text).spans(value, entity_type=kind.value) == [
        (text.index(written), text.index(written) + len(written))]
    assert find_mentions(text, {"x": [value]}) == {"x": [text]}


def test_a_url_the_report_writes_only_with_another_case_has_no_mention():
    text = f"The loader fetches {UPPER} first."
    assert MentionIndex(text).spans(LOWER, entity_type="url") == []
    assert ReportContext(text).mention_positions(LOWER) == []
    assert find_mentions(text, {"x": [LOWER]}) == {}


def test_a_path_without_a_scheme_prefers_the_sentence_with_its_case():
    text = "The loader fetches evil.example.com/A first.\n\nThe stager fetches evil[.]example[.]com/a later."
    assert "stager" in (_citation_in_report(text, "evil.example.com/a") or "")
    assert "loader" in (_citation_in_report(text, "evil.example.com/A") or "")
    assert "loader" in (_citation_in_report("The loader fetches evil.example.com/A.", "evil.example.com/a") or "")


@pytest.mark.parametrize(("value", "tail", "folded"), [
    ("HTTPS://Evil.COM/A?B=c#D", "/A?B=c#D", "https://evil.com/A?B=c#D"),
    ("https://Evil.com", "", "https://evil.com"),
    ("https://http.com/http.com/X", "/http.com/X", "https://http.com/http.com/X"),
    ("Evil.com/A", "", "evil.com/a"), ("http://[bad/A", "", "http://[bad/a"), ("", "", "")])
def test_the_tail_of_a_value(value, tail, folded):
    assert cased_tail(value) == tail and fold(value) == folded


def test_the_tail_is_compared_without_its_defanging_marks():
    assert writes_tail("hxxps://evil[.]com/Get[.]php", "/Get.php")
    assert not writes_tail("hxxps://evil[.]com/get[.]php", "/Get.php")
    assert writes_tail("anything", "")


def test_stage_2_gives_the_second_url_its_own_sentence():
    from pipeline.stage2_extraction import _attach_mention_context

    text = f"The loader fetches {UPPER} first.\n\nThe stager fetches {LOWER} later."
    entities = [RawEntity(value=v, entity_type=EntityType.URL, source="ioc", confidence=1.0) for v in (UPPER, LOWER)]
    _attach_mention_context(text, entities)
    assert "loader" in entities[0].context and "stager" in entities[1].context


def test_the_digits_of_a_percent_encoding_have_no_case():
    text = "The loader fetches https://evil.example.com/Get%2Fb now."
    value = "https://evil.example.com/Get%2fb"
    assert ReportContext(text).locate(value) == text.index("https")
    assert len(MentionIndex(text).spans(value, entity_type="url")) == 1
    assert ReportContext(text).locate("https://evil.example.com/get%2fb") is None


def test_a_longer_path_is_not_the_citation_of_a_shorter_one():
    text = "The loader fetches evil.example.com/ab first.\n\nThe stager fetches evil.example.com/a later."
    assert "stager" in (_citation_in_report(text, "evil.example.com/a") or "")
    assert _citation_in_report("The loader fetches evil.example.com/ab.", "evil.example.com/a") is None
