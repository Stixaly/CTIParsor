"""#1390 — two URLs whose paths differ only by case both survive Stage 2.

`_deduplicate` keyed a URL on `.lower()` of the whole value, so
`https://demo.example.com/A` and `https://demo.example.com/a` in one chunk left
only the first one, and the Indicator of the second one was never written.  A
URL is now keyed as Stage 4 keys it (`_url_key`, #289): scheme and host
lower-cased, the path, the query and the fragment as written.  Two chunks already
kept both (the merge between chunks has the same key), so the two-chunk case is a
guard against that merge losing the path again.  The tests run the real
`run_document` (Stages 1, 2, 3r and 4; no LLM, no model) from the raw text.
"""
from __future__ import annotations

import json

import pytest
from stix2patterns.v21.pattern import Pattern

from models.schemas import EntityType
from pipeline.orchestrator import STAGES, Document, RunOptions, run_document


@pytest.fixture(autouse=True)
def every_property_on(monkeypatch):
    """These tests are about how a value is written.  Without a published measure it is off by default (#975)."""
    from models.schemas import GOVERNED_PROPERTIES

    for prop in GOVERNED_PROPERTIES:
        monkeypatch.setenv(f"OBJECT_PROPERTY_{prop.upper()}", "true")



T = EntityType

PATH_A = "https://demo.example.com/A"
PATH_LOWER = "https://demo.example.com/a"
# Long enough to make the document two chunks (3 000 characters a chunk below 30 000).
FILLER = "Routine text. " * 230


def _run(text: str):
    opts = RunOptions(disabled=frozenset(STAGES) - {"1", "2", "3r", "4"})
    return run_document(Document(text=text), opts)


def _urls(result) -> list[str]:
    return [e.value for e in result.entities if e.entity_type == T.URL]


def _objects(result) -> list[dict]:
    return json.loads(result.bundle.serialize())["objects"]


def _of_type(objects: list[dict], kind: str) -> list[dict]:
    return [o for o in objects if o.get("type") == kind]


@pytest.mark.parametrize("text", [
    f"{PATH_A}\n{PATH_LOWER}\n",
    f"{PATH_LOWER}\n{PATH_A}\n",
], ids=["upper-first", "lower-first"])
def test_both_paths_survive_in_one_chunk(text):
    result = _run(text)
    assert len(result.chunks) == 1
    assert sorted(_urls(result)) == sorted([PATH_A, PATH_LOWER])

    objects = _objects(result)
    assert sorted(o["value"] for o in _of_type(objects, "url")) == sorted([PATH_A, PATH_LOWER])
    patterns = {o["pattern"] for o in _of_type(objects, "indicator")}
    assert f"[url:value = '{PATH_A}']" in patterns
    assert f"[url:value = '{PATH_LOWER}']" in patterns
    for pattern in patterns:
        Pattern(pattern)                      # parses as a STIX 2.1 pattern

    # Each URL has its own SCO id, its own Indicator, and a based-on from that Indicator.
    url_ids = {o["value"]: o["id"] for o in _of_type(objects, "url")}
    assert len(set(url_ids.values())) == 2
    indicator_ids = {o["pattern"]: o["id"] for o in _of_type(objects, "indicator")}
    assert len(set(indicator_ids.values())) == len(indicator_ids)
    based_on = {(r["source_ref"], r["target_ref"]) for r in _of_type(objects, "relationship")
                if r["relationship_type"] == "based-on"}
    for value in (PATH_A, PATH_LOWER):
        assert (indicator_ids[f"[url:value = '{value}']"], url_ids[value]) in based_on


@pytest.mark.parametrize("first, second", [(PATH_A, PATH_LOWER), (PATH_LOWER, PATH_A)],
                         ids=["upper-first", "lower-first"])
def test_both_paths_survive_in_two_chunks(first, second):
    result = _run(f"{first}\n\n{FILLER}\n\n{second}\n")
    assert len(result.chunks) >= 2
    assert sorted(_urls(result)) == sorted([PATH_A, PATH_LOWER])
    chunk_of = {v: [i for i, c in enumerate(result.chunks) if v in c] for v in (first, second)}
    assert chunk_of[first] != chunk_of[second]
    patterns = {o["pattern"] for o in _of_type(_objects(result), "indicator")}
    assert f"[url:value = '{PATH_A}']" in patterns
    assert f"[url:value = '{PATH_LOWER}']" in patterns


TEXT_CITED = f"The loader fetches {PATH_A} first.\nThe stager fetches {PATH_LOWER} later.\n"


def _citations(result) -> dict[str, str]:
    """The Indicator pattern -> its x_ctiparsor_citations, as JSON text."""
    indicators = _of_type(_objects(result), "indicator")
    return {o["pattern"]: json.dumps(o.get("x_ctiparsor_citations", {})) for o in indicators}


def test_the_citation_of_the_first_path_is_its_own_sentence():
    result = _run(TEXT_CITED)
    assert sorted(_urls(result)) == sorted([PATH_A, PATH_LOWER])
    assert "The loader fetches" in _citations(result)[f"[url:value = '{PATH_A}']"]


def test_the_citation_of_the_second_path_is_its_own_sentence():
    result = _run(TEXT_CITED)
    assert "The stager fetches" in _citations(result)[f"[url:value = '{PATH_LOWER}']"]


@pytest.mark.parametrize("text", [
    f"{PATH_A}\nHTTPS://DEMO.example.com/A\nhttps://Demo.Example.COM/A\n",
    f"{PATH_A}\n{PATH_A}\n",
], ids=["host-and-scheme-case", "exact-repeat"])
def test_host_scheme_case_and_exact_repeats_still_merge(text):
    result = _run(text)
    assert _urls(result) == [PATH_A]
    assert [o["value"] for o in _of_type(_objects(result), "url")] == [PATH_A]


def test_the_case_of_the_query_is_kept_apart():
    upper = "https://demo.example.com/go?Token=1"
    lower = "https://demo.example.com/go?token=1"
    result = _run(f"{upper}\n{lower}\n")
    assert sorted(_urls(result)) == sorted([upper, lower])


@pytest.mark.parametrize("text, kind", [
    ("Seen on Evil-C2.example.com and evil-c2.example.com.\n", T.DOMAIN),
    ("Dropped as Admin@Evil.example.com, then admin@evil.example.com.\n", T.EMAIL),
    ("Hash 5D41402ABC4B2A76B9719D911017C592 and 5d41402abc4b2a76b9719d911017c592.\n", T.MD5),
])
def test_domains_emails_and_hashes_still_merge_without_regard_to_case(text, kind):
    result = _run(text)
    values = [e.value for e in result.entities if e.entity_type == kind]
    assert len(values) == 1
    assert values[0] == values[0].lower()


def test_paths_without_a_scheme_keep_their_case_in_one_chunk_as_in_two():
    """The merge between chunks already kept both; one chunk now gives the same Indicators."""
    first, second = "Host evil-c2.example.com/Gate.php here.", "Host evil-c2.example.com/gate.php here."
    one, two = _run(f"{first}\n{second}\n"), _run(f"{first}\n\n{FILLER}\n\n{second}\n")
    assert len(one.chunks) == 1 and len(two.chunks) >= 2
    patterns = [{o["pattern"] for o in _of_type(_objects(r), "indicator")} for r in (one, two)]
    assert patterns[0] == patterns[1]
    assert {f"[url:value LIKE '%://evil-c2.example.com/{p}%']" for p in ("Gate.php", "gate.php")} <= patterns[0]
