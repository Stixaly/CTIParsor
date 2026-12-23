"""#1422 — two URLs whose paths differ only by case get two review decisions.

With `https://evil.example.com/A` in the analyst's bundle, a report citing both
`/A` and `/a` had both rows filed under one folded key: `/a` inherited `/A`'s
MATCHED status and was auto-accepted with origin `baseline_stix` — a decision
the analyst never took for it.  A URL now keys as Stage 4 keys its observable
(`_url_key`, #289): the scheme and the host fold, the path, the query and the
fragment are as written (#483).  No LLM, no database: `reconcile()` and
`_stage3r_entity()` on a synthetic bundle, plus one full run (Stages 1-4) for
the bundle that ships.
"""
from __future__ import annotations

import json

import pytest
import stix2

from api import worker
from models.schemas import EntityType, RawEntity
from pipeline import baseline_stix as bs
from pipeline.decisions import BASELINE_STIX
from pipeline.orchestrator import STAGES, Document, RunOptions, run_document
from pipeline.stage3_llm import LLMEnrichmentResult, RelationshipExtracted

URL_A = "https://evil.example.com/A"
URL_a = "https://evil.example.com/a"
URL_A_UPPER = "HTTPS://EVIL.EXAMPLE.COM/A"
URL_A_DEFANGED = "hxxps://evil[.]example[.]com/A"
URL_a_DEFANGED = "hxxps://evil[.]example[.]com/a"
MALWARE = "NightBell"
NOW = "2026-12-22T00:00:00.000Z"
# Long enough to make the document two chunks (3 000 characters a chunk below 30 000).
FILLER = "Routine text. " * 230


def _bundle_index(*objects) -> tuple[bs.BaselineIndex, dict]:
    index, _summary, bundle = bs.intake(
        stix2.Bundle(objects=list(objects)).serialize().encode(), validate=False)
    assert index is not None
    return index, {o["id"]: o for o in bundle["objects"]}


def _url_index() -> bs.BaselineIndex:
    return _bundle_index(stix2.URL(value=URL_A, allow_custom=True))[0]


def _raw(value: str) -> RawEntity:
    return RawEntity(value=value, entity_type=EntityType.URL)


def _row(value: str) -> tuple:
    """The 15-field entities row the worker builds for a Stage 2 URL."""
    return ("row-id", "job-id", value, "url", "", 0.9, None, None, "ioc",
            None, None, None, None, None, None)


@pytest.mark.parametrize("first, second", [(URL_A, URL_a), (URL_a, URL_A)],
                         ids=["upper-first", "lower-first"])
def test_each_path_gets_its_own_status_in_both_orders(first, second):
    index = _url_index()
    entry_id = index.entries[0].entry_id
    rec = bs.reconcile([_raw(first), _raw(second)], LLMEnrichmentResult(), "", index)
    assert rec.entity("url", URL_A) == (bs.MATCHED, entry_id)
    assert rec.entity("url", URL_a) == (bs.NEW, None)
    assert rec.stats["entities_matched"] == 1
    assert rec.stats["entities_new"] == 1


@pytest.mark.parametrize("first, second", [(URL_A, URL_a), (URL_a, URL_A)],
                         ids=["upper-first", "lower-first"])
def test_stage3r_accepts_only_the_path_the_analyst_holds(first, second):
    """`_stage3r_entity` files each row under its own key: `/a` is neither
    auto-accepted nor tied to `/A`'s baseline id."""
    index = _url_index()
    entry_id = index.entries[0].entry_id
    rec = bs.reconcile([_raw(first), _raw(second)], LLMEnrichmentResult(), "", index)
    held = worker._stage3r_entity(_row(URL_A), rec, NOW)
    other = worker._stage3r_entity(_row(URL_a), rec, NOW)
    assert held[7] == 1                                   # accepted
    assert held[15:] == (bs.MATCHED, entry_id, BASELINE_STIX, NOW)
    assert other[7] is None                              # not auto-accepted
    assert other[15:] == (bs.NEW, None, None, None)


def test_the_scheme_and_the_host_still_fold():
    index = _url_index()
    entry_id = index.entries[0].entry_id
    rec = bs.reconcile([_raw(URL_A_UPPER)], LLMEnrichmentResult(), "", index)
    assert rec.entity("url", URL_A_UPPER) == (bs.MATCHED, entry_id)
    assert rec.entity("url", URL_A) == (bs.MATCHED, entry_id)      # one row key


@pytest.mark.parametrize("first, second", [(URL_A_DEFANGED, URL_a_DEFANGED),
                                           (URL_a_DEFANGED, URL_A_DEFANGED)],
                         ids=["upper-first", "lower-first"])
def test_defanged_spellings_stay_apart_too(first, second):
    index = _url_index()
    entry_id = index.entries[0].entry_id
    rec = bs.reconcile([_raw(first), _raw(second)], LLMEnrichmentResult(), "", index)
    assert rec.entity("url", URL_A_DEFANGED) == (bs.MATCHED, entry_id)
    assert rec.entity("url", URL_a_DEFANGED) == (bs.NEW, None)


def test_the_keys_keep_the_path_case():
    assert bs._row_key("url", URL_A) != bs._row_key("url", URL_a)
    assert bs._row_key("url", URL_A) == bs._row_key("url", URL_A_UPPER)
    assert bs._row_key("url", URL_A) == bs._row_key("url", URL_A_DEFANGED)
    assert bs._rel_key(MALWARE, "uses", URL_A) != bs._rel_key(MALWARE, "uses", URL_a)
    # names, domains and hashes still fold
    assert bs._row_key("malware", "NightBell") == bs._row_key("malware", "NIGHTBELL")
    assert bs._row_key("domain", "Evil.Example.com") == bs._row_key("domain", "evil.example.COM")


def test_a_url_of_another_path_case_is_not_in_the_text():
    """The text search keeps a URL's path case (#1422): `/a` in the report does
    not make the baseline's `/A` present, and the counter stays at 0."""
    index = _url_index()
    rec = bs.reconcile([], LLMEnrichmentResult(), f"The loader fetched {URL_a} yesterday.", index)
    [row] = rec.imported_entities
    assert row.status == bs.BASELINE_ONLY
    assert rec.stats["entities_baseline_in_text"] == 0
    assert rec.stats["entities_baseline_only"] == 1


def test_the_url_as_written_is_in_the_text():
    index = _url_index()
    rec = bs.reconcile([], LLMEnrichmentResult(), f"The loader fetched {URL_A} yesterday.", index)
    [row] = rec.imported_entities
    assert row.status == bs.BASELINE_IN_TEXT
    assert row.evidence_text == URL_A
    assert rec.stats["entities_baseline_in_text"] == 1


def test_the_host_case_still_folds_in_the_text_search():
    index = _url_index()
    rec = bs.reconcile([], LLMEnrichmentResult(), f"Fetched {URL_A_UPPER} at dawn.", index)
    [row] = rec.imported_entities
    assert row.status == bs.BASELINE_IN_TEXT
    assert row.evidence_text == URL_A_UPPER


def _rel_index() -> tuple[bs.BaselineIndex, str, str]:
    url = stix2.URL(value=URL_A, allow_custom=True)
    malware = stix2.Malware(name=MALWARE, is_family=True, allow_custom=True)
    rel = stix2.Relationship(source_ref=malware.id, relationship_type="uses",
                            target_ref=url.id, allow_custom=True)
    index, _objects = _bundle_index(url, malware, rel)
    return index, url.id, rel.id


def test_a_relation_end_of_the_same_path_is_matched():
    index, _url_id, rel_id = _rel_index()
    llm = LLMEnrichmentResult(relationships=[
        RelationshipExtracted(source_value=MALWARE, relationship_type="uses", target_value=URL_A)])
    rec = bs.reconcile([], llm, "", index)
    assert rec.relation(MALWARE, "uses", URL_A) == (bs.MATCHED, rel_id)
    assert rec.stats["relations_matched"] == 1


def test_a_relation_end_of_another_path_case_is_new():
    index, _url_id, _rel_id = _rel_index()
    llm = LLMEnrichmentResult(relationships=[
        RelationshipExtracted(source_value=MALWARE, relationship_type="uses", target_value=URL_a)])
    rec = bs.reconcile([], llm, "", index)
    assert rec.relation(MALWARE, "uses", URL_a) == (bs.NEW, None)
    assert rec.stats["relations_matched"] == 0
    assert rec.stats["relations_new"] == 1


def _run(text: str, index, objects):
    opts = RunOptions(disabled=frozenset(STAGES) - {"1", "2", "3r", "4"})
    return run_document(Document(text=text, baseline=index, baseline_objects=objects), opts)


def _assert_both_paths_ship_apart(result, baseline_url_id: str):
    rec = result.reconciliation
    assert rec is not None
    assert rec.entity("url", URL_A)[0] == bs.MATCHED
    assert rec.entity("url", URL_a) == (bs.NEW, None)

    bundle = json.loads(result.bundle.serialize())["objects"]
    urls = {o["value"]: o["id"] for o in bundle if o.get("type") == "url"}
    assert set(urls) == {URL_A, URL_a}
    assert urls[URL_A] == baseline_url_id          # the analyst's own object
    assert urls[URL_a] != baseline_url_id           # not linked to /A's id
    indicators = {o["pattern"]: o["id"] for o in bundle if o.get("type") == "indicator"}
    based_on = {(r["source_ref"], r["target_ref"]) for r in bundle
                if r.get("type") == "relationship" and r["relationship_type"] == "based-on"}
    assert (indicators[f"[url:value = '{URL_A}']"], urls[URL_A]) in based_on
    assert (indicators[f"[url:value = '{URL_a}']"], urls[URL_a]) in based_on


@pytest.mark.parametrize("first, second", [(URL_A, URL_a), (URL_a, URL_A)],
                         ids=["upper-first", "lower-first"])
def test_both_paths_in_one_chunk_ship_apart(first, second):
    url = stix2.URL(value=URL_A, allow_custom=True)
    index, objects = _bundle_index(url)
    result = _run(f"See {first} and {second}.\n", index, objects)
    assert len(result.chunks) == 1
    _assert_both_paths_ship_apart(result, url.id)


@pytest.mark.parametrize("first, second", [(URL_A, URL_a), (URL_a, URL_A)],
                         ids=["upper-first", "lower-first"])
def test_both_paths_in_two_chunks_ship_apart(first, second):
    url = stix2.URL(value=URL_A, allow_custom=True)
    index, objects = _bundle_index(url)
    result = _run(f"{first}\n\n{FILLER}\n\n{second}\n", index, objects)
    assert len(result.chunks) >= 2
    _assert_both_paths_ship_apart(result, url.id)
