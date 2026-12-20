"""#1237 — _merge_results must not drop entity_quotes (#966).

The merged LLMEnrichmentResult was built without entity_quotes, so the merged
result always carried an empty list and Stage 4 localized an LLM-only entity
by its name alone: a name that is not literally in the report got no
x_ctiparsor_mentions, citation or not.  The merge now reunites the quotes of
every chunk, deduplicated by name.lower(), keeping the better-evidenced copy
(the same _prefer rule as for TTPs, #773), and passes them to the constructor.
"""
from __future__ import annotations

from pipeline.stage3_llm import (
    LLMEnrichmentResult,
    NamedEntityQuote,
    _merge_results,
)
from pipeline.stage4_stix_mapping import build_stix_bundle

# The report never says "Sandworm" or "WiperGen": the LLM's names are
# paraphrases of what the report writes, so only the verbatim citations can
# localize them (#966).
REPORT = (
    "The Russian-speaking intrusion set compromised the industrial grid "
    "operator in 2024. It then deployed a custom loader against energy "
    "companies in Poland."
)
SANDWORM_QUOTE = (
    "The Russian-speaking intrusion set compromised the industrial grid "
    "operator in 2024."
)
WIPERGEN_QUOTE = (
    "It then deployed a custom loader against energy companies in Poland."
)


def _chunk_a() -> LLMEnrichmentResult:
    """Chunk 1: an actor only the LLM names, with its verbatim citation."""
    return LLMEnrichmentResult(
        threat_actors=["Sandworm"],
        entity_quotes=[NamedEntityQuote(name="Sandworm", evidence_text=SANDWORM_QUOTE)],
    )


def _chunk_b() -> LLMEnrichmentResult:
    """Chunk 2: a different entity, with its own citation."""
    return LLMEnrichmentResult(
        malware_families=["WiperGen"],
        entity_quotes=[NamedEntityQuote(name="WiperGen", evidence_text=WIPERGEN_QUOTE)],
    )


class TestMergeKeepsEntityQuotes:
    def test_quotes_of_every_chunk_survive_the_merge(self):
        """Two chunks with different entity_quotes → the merged result carries both."""
        merged = _merge_results([_chunk_a(), _chunk_b()])
        by_name = {q.name.lower(): q for q in merged.entity_quotes}
        assert set(by_name) == {"sandworm", "wipergen"}
        assert by_name["sandworm"].evidence_text == SANDWORM_QUOTE
        assert by_name["wipergen"].evidence_text == WIPERGEN_QUOTE

    def test_quotes_dedup_by_lower_name_keep_the_best_evidenced(self):
        """Same name in two chunks (different case): one entry, and the longest
        quote wins — the same _prefer rule as for TTPs (#773), whatever the
        chunk order."""
        short = LLMEnrichmentResult(entity_quotes=[
            NamedEntityQuote(name="Sandworm", evidence_text="the intrusion set")])
        long = LLMEnrichmentResult(entity_quotes=[
            NamedEntityQuote(name="SANDWORM", evidence_text=SANDWORM_QUOTE)])
        for merged in (_merge_results([short, long]), _merge_results([long, short])):
            assert len(merged.entity_quotes) == 1
            assert merged.entity_quotes[0].evidence_text == SANDWORM_QUOTE

    def test_a_later_unquoted_duplicate_does_not_erase_the_quote(self):
        """The measured #773 case, for entity_quotes this time: a chunk that
        restates the entity without a citation must not drop the citation an
        earlier chunk carried."""
        quoted = LLMEnrichmentResult(entity_quotes=[
            NamedEntityQuote(name="Sandworm", evidence_text=SANDWORM_QUOTE)])
        bare = LLMEnrichmentResult(entity_quotes=[
            NamedEntityQuote(name="Sandworm", evidence_text=None)])
        for merged in (_merge_results([quoted, bare]), _merge_results([bare, quoted])):
            assert len(merged.entity_quotes) == 1
            assert merged.entity_quotes[0].evidence_text == SANDWORM_QUOTE

    def test_quotes_without_a_name_are_skipped(self):
        merged = _merge_results([LLMEnrichmentResult(entity_quotes=[
            NamedEntityQuote(name="", evidence_text="orphan")])])
        assert merged.entity_quotes == []


class TestStage4LocalizesThroughTheMergedQuote:
    def test_llm_entity_whose_name_is_not_in_the_text_is_anchored_on_its_citation(self):
        """A+B end to end: merge two chunks, then Stage 4.  The entity's name
        is nowhere in the report but its citation is, so the SDO's
        x_ctiparsor_mentions is non-empty and spans the citation."""
        merged = _merge_results([_chunk_a(), _chunk_b()])
        bundle = build_stix_bundle([], merged, "report", report_text=REPORT)
        actors = [o for o in bundle.objects
                  if o.get("type") == "threat-actor" and o.get("name") == "Sandworm"]
        assert len(actors) == 1
        mentions = actors[0].get("x_ctiparsor_mentions") or []
        assert mentions, "no mention: the merged entity_quotes were lost (#1237)"
        m = mentions[0]
        assert m["start"] is not None and m["end"] is not None
        span = REPORT[m["start"]:m["end"]]
        # the mention is anchored on the verbatim citation, not invented
        assert "intrusion set" in span
        assert "compromised the industrial grid" in span

    def test_stage4_without_a_quote_keeps_the_no_proof_state(self):
        """Unchanged behavior: a name absent from the text with no citation
        still gets no mention (never an invented position)."""
        llm = LLMEnrichmentResult(threat_actors=["Sandworm"])  # no entity_quotes at all
        bundle = build_stix_bundle([], llm, "report", report_text=REPORT)
        actor = next(o for o in bundle.objects
                     if o.get("type") == "threat-actor" and o.get("name") == "Sandworm")
        assert not (actor.get("x_ctiparsor_mentions") or [])
