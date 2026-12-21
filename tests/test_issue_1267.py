"""Issue #1267 — two-pass candidate pairs on multi-chunk reports.

The orchestrator attaches DOCUMENT-level mention offsets to every RawEntity
(`locate_mentions(text, entities)` on the full report, orchestrator.py:1194)
and then passes those same objects to `enrich_chunk(chunk, ents, ...)` for each
chunk (orchestrator.py:1590-1604).  `candidate_relationship_pairs(text=chunk,
ents)` read `e.mentions` verbatim against the chunk-local text, so:

* a mention past `len(chunk)` was silently dropped — the pair was lost on
  every multi-chunk report (entities living in chunk 1+ with document offsets
  greater than the chunk length never became pair candidates);
* a document offset that happened to fall inside a later chunk pointed at
  unrelated text — a spurious "co-presence" could create a false pair.

The fix validates each mention against the chunk (`text[start:end]` must be the
entity as written — value / written / defanged spelling, or the #966 cited
quote) and falls back to a chunk-local `MentionIndex.spans(value)` scan when no
mention validates.
"""
from __future__ import annotations

import json
import re
from unittest.mock import patch

from models.schemas import EntityType, Mention, RawEntity
from pipeline import llm_stats
from pipeline.object_mentions import entity_mentions, locate_mentions
from pipeline.stage3_llm import (
    PAIR_NONE,
    LLMEnrichmentResult,
    candidate_relationship_pairs,
    enrich_chunk,
)

# A two-chunk report: chunk 0 is a long executive summary, chunk 1 carries the
# action.  Both entities live ONLY in chunk 1, so their document-level offsets
# (from locate_mentions on the full report) are greater than len(chunk 1).
_CHUNK0 = ("Executive summary. " * 20).strip()
_CHUNK1 = "APT29 deployed Nightbell in the attack on the energy sector."
_REPORT = _CHUNK0 + "\n\n" + _CHUNK1


def _doc_ents() -> list[RawEntity]:
    """Entities as the orchestrator hands them to enrich_chunk: located once at
    document level (orchestrator.py:1194), then reused per chunk."""
    ents = [
        RawEntity(entity_type=EntityType.THREAT_ACTOR, value="APT29", context=_CHUNK1),
        RawEntity(entity_type=EntityType.MALWARE, value="Nightbell", context=_CHUNK1),
    ]
    locate_mentions(_REPORT, ents)
    for e in ents:  # sanity: the offsets really are document-level, past the chunk
        assert all(m.start >= len(_CHUNK1) for m in e.mentions if m.start is not None)
    return ents


def _pair_names(pairs) -> set[tuple[str, str]]:
    return {(p.source_value, p.target_value) for p in pairs}


# ── step B, candidate_relationship_pairs — document-level mentions ────────────

class TestCandidatePairsDocumentOffsets:
    def test_doc_offsets_past_chunk_still_yield_the_pair(self):
        """The acceptance case: entity only in chunk 1, offsets document-level
        and > len(chunk) — the pair must still be produced (red on e487f02d)."""
        pairs = candidate_relationship_pairs(_CHUNK1, _doc_ents())
        assert ("APT29", "Nightbell") in _pair_names(pairs)
        pm = next(p for p in pairs if {p.source_value, p.target_value} == {"APT29", "Nightbell"})
        assert pm.proximity == "sentence"
        assert "uses" in pm.verbs  # threat-actor --uses--> malware

    def test_control_without_preattached_mentions_is_unchanged(self):
        ents = [
            RawEntity(entity_type=EntityType.THREAT_ACTOR, value="APT29", context=_CHUNK1),
            RawEntity(entity_type=EntityType.MALWARE, value="Nightbell", context=_CHUNK1),
        ]
        pairs = candidate_relationship_pairs(_CHUNK1, ents)
        assert ("APT29", "Nightbell") in _pair_names(pairs)

    def test_in_chunk_offset_collision_creates_no_false_pair(self):
        """Document offsets of chunk-0 entities can land inside chunk 1 at
        unrelated text; that must NOT count as co-presence (red on base,
        which produced a false pair here)."""
        chunk = "x" * 10 + "ZZZZZ" + "y" * 4 + "WWWWWWWWW" + "z" * 30
        assert chunk[10:15] == "ZZZZZ" and chunk[20:29] != "Nightbell"
        ents = [
            RawEntity(entity_type=EntityType.THREAT_ACTOR, value="APT29",
                      mentions=[Mention(start=10, end=15, mapped=True)]),
            RawEntity(entity_type=EntityType.MALWARE, value="Nightbell",
                      mentions=[Mention(start=20, end=29, mapped=True)]),
        ]
        assert candidate_relationship_pairs(chunk, ents) == []

    def test_valid_chunk_local_mentions_are_used_verbatim(self):
        """Chunk 0's own offsets are already chunk-local: they must keep
        working exactly as before (regression guard)."""
        chunk = "APT29 deployed Nightbell in the attack."
        ents = [
            RawEntity(entity_type=EntityType.THREAT_ACTOR, value="APT29",
                      mentions=[Mention(start=0, end=5, mapped=True)]),
            RawEntity(entity_type=EntityType.MALWARE, value="Nightbell",
                      mentions=[Mention(start=16, end=25, mapped=True)]),
        ]
        pairs = candidate_relationship_pairs(chunk, ents)
        assert ("APT29", "Nightbell") in _pair_names(pairs)
        pm = next(p for p in pairs if {p.source_value, p.target_value} == {"APT29", "Nightbell"})
        assert pm.position == 0  # the earlier mention is the source

    def test_partially_valid_mentions_keep_the_valid_one(self):
        """One document-level mention (out of the chunk) + one genuine in-chunk
        mention: the valid span survives, the out-of-chunk one is dropped."""
        chunk = "APT29 deployed Nightbell in the attack."
        ents = [
            RawEntity(entity_type=EntityType.THREAT_ACTOR, value="APT29",
                      mentions=[Mention(start=382, end=387, mapped=True),   # document-level
                                Mention(start=0, end=5, mapped=True)]),     # chunk-local
            RawEntity(entity_type=EntityType.MALWARE, value="Nightbell",
                      mentions=[Mention(start=397, end=406, mapped=True),
                                Mention(start=16, end=25, mapped=True)]),
        ]
        pairs = candidate_relationship_pairs(chunk, ents)
        assert ("APT29", "Nightbell") in _pair_names(pairs)
        pm = next(p for p in pairs if {p.source_value, p.target_value} == {"APT29", "Nightbell"})
        assert pm.position == 0  # from the valid in-chunk span, not 382

    def test_unmapped_mentions_are_ignored_and_fallback_scans_the_chunk(self):
        ents = [
            RawEntity(entity_type=EntityType.THREAT_ACTOR, value="APT29",
                      mentions=[Mention(start=None, end=None, mapped=False)]),
            RawEntity(entity_type=EntityType.MALWARE, value="Nightbell"),
        ]
        pairs = candidate_relationship_pairs(_CHUNK1, ents)
        assert ("APT29", "Nightbell") in _pair_names(pairs)

    def test_defanged_value_is_relocated_in_the_chunk(self):
        """Fallback must find the defanged spelling: value evil-c2.com, chunk
        carries evil-c2[.]com, mention offsets are document-level."""
        chunk = "Traffic went to evil-c2[.]com and 185.220.101.45 for C2."
        report = _CHUNK0 + "\n\n" + chunk
        ents = [
            RawEntity(entity_type=EntityType.DOMAIN, value="evil-c2.com"),
            RawEntity(entity_type=EntityType.IPV4, value="185.220.101.45"),
        ]
        locate_mentions(report, ents)
        assert all(m.start >= len(chunk) for e in ents for m in e.mentions)
        pairs = candidate_relationship_pairs(chunk, ents)
        assert ("evil-c2.com", "185.220.101.45") in _pair_names(pairs)

    def test_in_chunk_defanged_mention_validates(self):
        """An in-chunk mention whose slice is the DEFANGED spelling is a valid
        position in this chunk — kept, not dropped."""
        chunk = "Traffic went to evil-c2[.]com and 185.220.101.45 for C2."
        d0, d1 = chunk.index("evil-c2[.]com"), chunk.index("evil-c2[.]com") + len("evil-c2[.]com")
        i0, i1 = chunk.index("185.220.101.45"), chunk.index("185.220.101.45") + len("185.220.101.45")
        ents = [
            RawEntity(entity_type=EntityType.DOMAIN, value="evil-c2.com",
                      mentions=[Mention(start=d0, end=d1, mapped=True)]),
            RawEntity(entity_type=EntityType.IPV4, value="185.220.101.45",
                      mentions=[Mention(start=i0, end=i1, mapped=True)]),
        ]
        assert chunk[d0:d1] == "evil-c2[.]com"
        pairs = candidate_relationship_pairs(chunk, ents)
        assert ("evil-c2.com", "185.220.101.45") in _pair_names(pairs)

    def test_quote_located_mention_is_kept(self):
        """#966: a novel name absent from the chunk but locatable through its
        cited quote keeps its quote span — the content check must accept the
        evidence quote, not only the value."""
        chunk = "Analysts say the mysterious group used Nightbell against energy firms this quarter."
        quote = "the mysterious group used Nightbell against energy firms"
        nighthawk = RawEntity(entity_type=EntityType.THREAT_ACTOR, value="Nighthawk",
                              source="llm", evidence_text=quote)
        nighthawk.mentions = entity_mentions(chunk, "Nighthawk",
                                            entity_type="threat_actor", quote=quote)
        # the name is NOT in the chunk: the mention is the located quote span
        assert nighthawk.mentions and "Nighthawk" not in chunk
        nightbell = RawEntity(entity_type=EntityType.MALWARE, value="Nightbell")
        pairs = candidate_relationship_pairs(chunk, [nighthawk, nightbell])
        assert ("Nighthawk", "Nightbell") in _pair_names(pairs)


# ── end to end: enrich_chunk(rel_mode="two_pass") on the second chunk ─────────

_EXTRACTION_ANSWER = {
    "threat_actors": [], "malware_families": [], "tools": [], "entity_quotes": [],
    "ttps": [], "ioc_associations": [], "targeted_sectors": [], "targeted_countries": [],
    "campaign_name": None, "course_of_action": [],
}


def _fake_llm(calls: list):
    def fake(system, user, **kwargs):
        calls.append((system, user))
        if "NUMBERED PAIRS" in system:
            answers = []
            for m in re.finditer(r'^(\d+)\. "([^"]+)" \[([^\]]+)\] / "([^"]+)"', user, re.M):
                n, stype, tgt = int(m.group(1)), m.group(3), m.group(4)
                verb = "uses" if stype == "threat_actor" and tgt == "Nightbell" else PAIR_NONE
                answers.append({"n": n, "verb": verb, "direction": "forward", "quote": None})
            return json.dumps(answers)
        return json.dumps(_EXTRACTION_ANSWER)
    return fake


class TestEnrichChunkTwoPassMultiChunk:
    def test_two_pass_on_chunk_1_with_document_level_mentions(self):
        """Full path: orchestrator-style document-level mentions + enrich_chunk
        on the last chunk, rel_mode='two_pass' — the APT29→Nightbell pair must
        survive and come back as a verified-shape relationship (red on
        e487f02d: the pair was lost, no pair call was even made)."""
        ents = _doc_ents()
        calls: list = []
        before = llm_stats.snapshot()
        with patch("pipeline.stage3_llm._call_llm", side_effect=_fake_llm(calls)):
            result = enrich_chunk(_CHUNK1, ents, rel_mode="two_pass",
                                  verify_rels=False, verify_ttps_on=False)
        assert isinstance(result, LLMEnrichmentResult)
        triples = {(r.source_value, r.relationship_type, r.target_value)
                   for r in result.relationships}
        assert ("APT29", "uses", "Nightbell") in triples
        # step B actually ran on this chunk (a pair call was made)
        d = llm_stats.delta(before, llm_stats.snapshot())
        assert d.get("pair_calls", 0) >= 1
        assert any("NUMBERED PAIRS" in s for s, _ in calls)

    def test_two_pass_on_chunk_1_without_false_pairs_from_chunk_0(self):
        """Chunk 0's entities carry small document offsets that land inside
        chunk 1 at unrelated text: they must not fabricate pairs here."""
        chunk0_ents = [
            RawEntity(entity_type=EntityType.THREAT_ACTOR, value="APT41",
                      mentions=[Mention(start=10, end=15, mapped=True)]),
            RawEntity(entity_type=EntityType.MALWARE, value="Pterodo",
                      mentions=[Mention(start=20, end=27, mapped=True)]),
        ]
        assert _CHUNK1[10:15] != "APT41" and _CHUNK1[20:27] != "Pterodo"
        calls: list = []
        with patch("pipeline.stage3_llm._call_llm", side_effect=_fake_llm(calls)):
            result = enrich_chunk(_CHUNK1, chunk0_ents, rel_mode="two_pass",
                                  verify_rels=False, verify_ttps_on=False)
        triples = {(r.source_value, r.relationship_type, r.target_value)
                   for r in result.relationships}
        assert not any("APT41" in t or "Pterodo" in t for t in triples)
