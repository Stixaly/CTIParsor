"""Tests for issue #951 — document-level coreference resolution ("the group",
"it") before Stage 3 extracts and verifies relationships.

All LLM calls are mocked; the coref LLM pass gets a fake llm_fn.  The setting
under test is COREF_RESOLUTION (off by default).
"""
from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from models.schemas import EntityType, RawEntity
from pipeline import coref
from pipeline.coref import CorefNote, resolve, resolve_llm, resolve_local
from pipeline.stage3_llm import (
    LLMEnrichmentResult,
    RelationshipExtracted,
    _merge_results,
    doc_relations_response_schema,
    enrich_chunk,
    enrich_document_relations,
    extraction_response_schema,
)


def _ents(*pairs: tuple[str, EntityType]) -> list[RawEntity]:
    return [RawEntity(value=v, entity_type=t, source="gazetteer") for v, t in pairs]


TEXT = ("APT29 deployed SUNBURST against SolarWinds. The group used spearphishing. "
        "It dropped a loader.\n\nIn 2024 the actor hit energy.")


# ── Setting ──────────────────────────────────────────────────────────────────


class TestSetting:
    def test_default_is_off(self, monkeypatch):
        monkeypatch.delenv("COREF_RESOLUTION", raising=False)
        assert coref.coref_setting() == "off"
        assert not coref.coref_enabled()

    def test_engines_are_read(self, monkeypatch):
        monkeypatch.setenv("COREF_RESOLUTION", "local")
        assert coref.coref_setting() == "local" and coref.coref_enabled()
        monkeypatch.setenv("COREF_RESOLUTION", "llm")
        assert coref.coref_setting() == "llm"

    def test_unknown_value_is_off(self, monkeypatch):
        monkeypatch.setenv("COREF_RESOLUTION", "maybe")
        assert coref.coref_setting() == "off"

    def test_dispatcher_off_resolves_nothing(self):
        res = resolve(TEXT, _ents(("APT29", EntityType.THREAT_ACTOR)), engine="off")
        assert res.notes == [] and res.ambiguous == []

    def test_chunk_notes_switch(self, monkeypatch):
        monkeypatch.delenv("COREF_CHUNK_NOTES", raising=False)
        assert coref.chunk_notes_enabled()
        monkeypatch.setenv("COREF_CHUNK_NOTES", "0")
        assert not coref.chunk_notes_enabled()
        # an invalid value never guesses the switch on
        monkeypatch.setenv("COREF_CHUNK_NOTES", "maybe")
        assert not coref.chunk_notes_enabled()


# ── Local engine ─────────────────────────────────────────────────────────────


class TestLocalEngine:
    def test_typed_anaphor_resolves_to_the_unique_same_type_entity(self):
        res = resolve_local(TEXT, _ents(("APT29", EntityType.THREAT_ACTOR),
                                        ("SUNBURST", EntityType.MALWARE)))
        group = [n for n in res.notes if n.surface.lower() == "the group"]
        assert len(group) == 1
        assert group[0].resolves_to == "APT29"
        assert group[0].entity_type == "threat_actor"
        assert group[0].via == "local"
        # the recorded span really reads as the surface in the text
        assert TEXT[group[0].start:group[0].end] == "The group"

    def test_pronoun_attaches_to_the_nearest_preceding_mention(self):
        res = resolve_local(TEXT, _ents(("APT29", EntityType.THREAT_ACTOR),
                                        ("SUNBURST", EntityType.MALWARE)))
        it = [n for n in res.notes if n.surface.lower() == "it"]
        assert len(it) == 1
        # "It dropped a loader" follows "The group used spearphishing" -> APT29
        assert it[0].resolves_to == "APT29"

    def test_two_same_type_antecedents_are_ambiguous_never_resolved(self):
        text = "APT29 and Lazarus Group both used SUNBURST. The group kept access."
        res = resolve_local(text, _ents(("APT29", EntityType.THREAT_ACTOR),
                                        ("Lazarus Group", EntityType.THREAT_ACTOR),
                                        ("SUNBURST", EntityType.MALWARE)))
        amb = [n for n in res.ambiguous if n.surface.lower() == "the group"]
        assert len(amb) == 1
        assert amb[0].resolves_to == ""
        assert amb[0].via == "ambiguous"
        assert set(amb[0].candidates) == {"APT29", "Lazarus Group"}
        assert not [n for n in res.notes if n.surface.lower() == "the group"]

    def test_malware_typed_anaphor_takes_the_malware(self):
        text = "APT29 deployed SUNBURST. The malware called home."
        res = resolve_local(text, _ents(("APT29", EntityType.THREAT_ACTOR),
                                        ("SUNBURST", EntityType.MALWARE)))
        mal = [n for n in res.notes if n.surface.lower() == "the malware"]
        assert len(mal) == 1 and mal[0].resolves_to == "SUNBURST"

    def test_no_antecedent_in_paragraph_and_several_in_doc_stays_unresolved(self):
        text = "APT29 hit A.\n\nSUNBURST hit B.\n\nIt was noisy."
        res = resolve_local(text, _ents(("APT29", EntityType.THREAT_ACTOR),
                                        ("SUNBURST", EntityType.MALWARE)))
        assert not [n for n in res.notes if n.surface.lower() == "it"]
        assert not [n for n in res.ambiguous if n.surface.lower() == "it"]

    def test_single_document_entity_anchors_a_later_pronoun(self):
        text = "APT29 hit A.\n\nLater, it moved on."
        res = resolve_local(text, _ents(("APT29", EntityType.THREAT_ACTOR)))
        it = [n for n in res.notes if n.surface.lower() == "it"]
        assert len(it) == 1 and it[0].resolves_to == "APT29"

    def test_attach_finds_notes_in_an_evidence_quote(self):
        res = resolve_local(TEXT, _ents(("APT29", EntityType.THREAT_ACTOR),
                                        ("SUNBURST", EntityType.MALWARE)))
        notes = res.attach("The group used spearphishing against them.")
        assert any(n.surface.lower() == "the group" for n in notes)
        assert res.attach("") == []


# ── LLM engine (positions verified by the code) ─────────────────────────────


def _llm_answer(chains: list[dict]) -> str:
    return json.dumps({"chains": chains})


class TestLlmEngine:
    def test_verified_positions_are_kept(self):
        surface = "The group"
        start = TEXT.index(surface)
        raw = _llm_answer([{"entity": "APT29",
                           "mentions": [{"surface": surface, "start": start,
                                         "end": start + len(surface)}]}])
        res = resolve_llm(TEXT, _ents(("APT29", EntityType.THREAT_ACTOR)), lambda s, u: raw)
        assert len(res.notes) == 1
        assert res.notes[0].via == "llm"
        assert res.notes[0].resolves_to == "APT29"
        assert res.notes[0].start == start and res.notes[0].end == start + len(surface)
        assert res.dropped == 0

    def test_wrong_position_is_dropped_not_trusted(self):
        raw = _llm_answer([{"entity": "APT29",
                           "mentions": [{"surface": "The group", "start": 0, "end": 9}]}])
        res = resolve_llm(TEXT, _ents(("APT29", EntityType.THREAT_ACTOR)), lambda s, u: raw)
        assert res.notes == []
        assert res.dropped == 1

    def test_case_mismatch_at_the_span_is_corrected(self):
        surface = "the group"          # the text writes "The group"
        start = TEXT.index("The group")
        raw = _llm_answer([{"entity": "APT29",
                           "mentions": [{"surface": surface, "start": start,
                                         "end": start + len("The group")}]}])
        res = resolve_llm(TEXT, _ents(("APT29", EntityType.THREAT_ACTOR)), lambda s, u: raw)
        assert len(res.notes) == 1
        assert res.notes[0].surface == "The group"

    def test_same_span_claimed_by_two_entities_is_ambiguous(self):
        surface = "The group"
        start = TEXT.index(surface)
        mention = {"surface": surface, "start": start, "end": start + len(surface)}
        raw = _llm_answer([{"entity": "APT29", "mentions": [mention]},
                           {"entity": "Lazarus Group", "mentions": [mention]}])
        res = resolve_llm(TEXT, _ents(("APT29", EntityType.THREAT_ACTOR),
                                       ("Lazarus Group", EntityType.THREAT_ACTOR)),
                          lambda s, u: raw)
        assert res.notes == []
        assert len(res.ambiguous) == 1
        assert set(res.ambiguous[0].candidates) == {"APT29", "Lazarus Group"}

    def test_a_name_is_not_an_anaphor(self):
        start = TEXT.index("APT29")
        raw = _llm_answer([{"entity": "APT29",
                           "mentions": [{"surface": "APT29", "start": start, "end": start + 5}]}])
        res = resolve_llm(TEXT, _ents(("APT29", EntityType.THREAT_ACTOR)), lambda s, u: raw)
        assert res.notes == [] and res.dropped == 1

    def test_empty_answer_resolves_nothing(self):
        res = resolve_llm(TEXT, _ents(("APT29", EntityType.THREAT_ACTOR)), lambda s, u: "")
        assert res.notes == [] and res.ambiguous == []


# ── Wire schema: the model never emits the chain ─────────────────────────────


class TestWireSchema:
    def test_extraction_schema_has_no_coref_chain(self):
        props = extraction_response_schema()["properties"]["relationships"]["items"]["properties"]
        assert "coref_chain" not in props

    def test_doc_relations_schema_has_no_coref_chain(self):
        props = doc_relations_response_schema()["properties"]["relationships"]["items"]["properties"]
        assert "coref_chain" not in props

    def test_model_still_carries_the_field(self):
        rel = RelationshipExtracted(source_value="A", relationship_type="uses",
                                    target_value="B",
                                    coref_chain=[CorefNote(surface="the group", start=1, end=10,
                                                           resolves_to="A")])
        assert rel.coref_chain[0].resolves_to == "A"


# ── Stage 3 integration ──────────────────────────────────────────────────────


def _extraction_answer() -> str:
    return json.dumps({
        "threat_actors": [], "malware_families": [], "tools": [], "entity_quotes": [],
        "ttps": [],
        "relationships": [{
            "source_value": "APT29", "relationship_type": "uses", "target_value": "SUNBURST",
            "confidence": 0.9, "evidence_text": "The group deployed SUNBURST.",
            "evidence_label": "reported",
        }],
        "ioc_associations": [], "targeted_sectors": [], "targeted_countries": [],
        "campaign_name": None, "course_of_action": [],
    })


class TestEnrichChunkCoref:
    def test_off_by_default_no_notes_no_chain(self, monkeypatch):
        monkeypatch.delenv("COREF_RESOLUTION", raising=False)
        ents = _ents(("APT29", EntityType.THREAT_ACTOR), ("SUNBURST", EntityType.MALWARE))
        with patch("pipeline.stage3_llm._call_llm", return_value=_extraction_answer()) as mock:
            result = enrich_chunk(TEXT, ents, verify_rels=False)
        prompt = mock.call_args[0][1]
        assert "Coreference notes" in prompt
        assert result.relationships[0].coref_chain == []

    def test_local_engine_notes_in_prompt_and_chain_attached(self, monkeypatch):
        monkeypatch.setenv("COREF_RESOLUTION", "local")
        ents = _ents(("APT29", EntityType.THREAT_ACTOR), ("SUNBURST", EntityType.MALWARE))
        with patch("pipeline.stage3_llm._call_llm", return_value=_extraction_answer()) as mock:
            result = enrich_chunk(TEXT, ents, verify_rels=False)
        prompt = mock.call_args[0][1]
        assert "the group" in prompt and "APT29" in prompt   # the resolved chain is in the prompt
        rel = result.relationships[0]
        assert rel.coref_chain, "the quote says 'The group' — the chain must be kept in the proof"
        assert any(n.resolves_to == "APT29" and n.surface.lower() == "the group"
                   for n in rel.coref_chain)

    def test_chunk_notes_can_be_disabled_for_the_doc_only_ablation(self, monkeypatch):
        monkeypatch.setenv("COREF_RESOLUTION", "local")
        monkeypatch.setenv("COREF_CHUNK_NOTES", "0")
        ents = _ents(("APT29", EntityType.THREAT_ACTOR), ("SUNBURST", EntityType.MALWARE))
        with patch("pipeline.stage3_llm._call_llm", return_value=_extraction_answer()) as mock:
            result = enrich_chunk(TEXT, ents, verify_rels=False)
        prompt = mock.call_args[0][1]
        assert "None." in prompt          # no chain in the chunk prompt
        assert result.relationships[0].coref_chain == []


class TestEnrichDocumentRelationsCoref:
    def test_llm_engine_one_call_positions_verified_prompt_and_chain(self, monkeypatch):
        monkeypatch.setenv("COREF_RESOLUTION", "llm")
        ents = _ents(("APT29", EntityType.THREAT_ACTOR), ("SUNBURST", EntityType.MALWARE))
        surface = "The group"
        start = TEXT.index(surface)
        coref_raw = json.dumps({"chains": [{"entity": "APT29",
                                            "mentions": [{"surface": surface, "start": start,
                                                          "end": start + len(surface)}]}]})
        rel_answer = json.dumps({"relationships": [{
            "source_value": "APT29", "relationship_type": "uses", "target_value": "SUNBURST",
            "confidence": 0.9, "evidence_text": "The group deployed SUNBURST.",
            "evidence_label": "reported"}]})

        calls = []

        def fake_call(system, user, **kw):
            calls.append((system, user))
            return coref_raw if "coreference" in system.lower() else rel_answer

        with patch("pipeline.stage3_llm._call_llm", side_effect=fake_call):
            result = enrich_document_relations(TEXT, ents, verify_rels=False)
        # exactly one coref call + one extraction call
        assert len(calls) == 2
        assert "coreference" in calls[0][0].lower()
        # the extraction prompt carries the resolved chain
        assert "the group" in calls[1][1] and "APT29" in calls[1][1]
        rel = result.relationships[0]
        assert any(n.resolves_to == "APT29" and n.via == "llm" for n in rel.coref_chain)

    def test_local_engine_no_extra_call(self, monkeypatch):
        monkeypatch.setenv("COREF_RESOLUTION", "local")
        ents = _ents(("APT29", EntityType.THREAT_ACTOR), ("SUNBURST", EntityType.MALWARE))
        rel_answer = json.dumps({"relationships": [{
            "source_value": "APT29", "relationship_type": "uses", "target_value": "SUNBURST",
            "confidence": 0.9, "evidence_text": "The group deployed SUNBURST.",
            "evidence_label": "reported"}]})
        with patch("pipeline.stage3_llm._call_llm", return_value=rel_answer) as mock:
            result = enrich_document_relations(TEXT, ents, verify_rels=False)
        assert mock.call_count == 1          # no coref LLM call in local mode
        assert any(n.resolves_to == "APT29" for n in result.relationships[0].coref_chain)


class TestMergeKeepsChain:
    def test_duplicate_carrying_the_chain_wins_it(self):
        a = RelationshipExtracted(source_value="APT29", relationship_type="uses",
                                  target_value="SUNBURST", evidence_text="x")
        b = RelationshipExtracted(source_value="APT29", relationship_type="uses",
                                  target_value="SUNBURST", evidence_text="a longer quote here",
                                  coref_chain=[CorefNote(surface="the group", start=3, end=12,
                                                         resolves_to="APT29")])
        merged = _merge_results([LLMEnrichmentResult(relationships=[a]),
                                 LLMEnrichmentResult(relationships=[b])])
        assert len(merged.relationships) == 1
        assert merged.relationships[0].coref_chain


# ── Proof rendering (edge_justification) ─────────────────────────────────────


class TestEdgeJustification:
    def _sro(self, chain):
        return {"id": "relationship--1", "type": "relationship", "relationship_type": "uses",
                "source_ref": "malware--1", "target_ref": "attack-pattern--1",
                "x_evidence_text": "The group deployed SUNBURST.", "x_coref_chain": chain}

    def test_resolved_chain_is_rendered(self):
        from pipeline.edge_justification import justify
        sro = self._sro([{"surface": "The group", "start": 0, "end": 9,
                          "resolves_to": "APT29", "via": "llm", "entity_type": "threat_actor"}])
        text = justify(sro, {"origin": "extracted"}, {"malware--1": "APT29",
                                                        "attack-pattern--1": "SUNBURST"})
        assert "Coreference (#951)" in text
        assert "APT29" in text and "The group" in text

    def test_ambiguous_chain_is_shown_unresolved(self):
        from pipeline.edge_justification import justify
        sro = self._sro([{"surface": "the group", "start": 0, "end": 9, "resolves_to": "",
                          "via": "ambiguous", "candidates": ["APT29", "Lazarus Group"]}])
        text = justify(sro, {"origin": "extracted"}, {})
        assert "ambiguous" in text and "APT29" in text and "Lazarus Group" in text

    def test_no_chain_no_block(self):
        from pipeline.edge_justification import justify
        sro = self._sro(None)
        sro.pop("x_coref_chain")
        text = justify(sro, {"origin": "extracted"}, {})
        assert "Coreference" not in text


# ── Measurement harness helpers ──────────────────────────────────────────────


class TestHarnessHelpers:
    def test_is_anaphoric_and_typed(self):
        from evaluation.coref_951 import _forms_map, endpoint_type, is_anaphoric, is_typed_anaphoric, quote_has_anaphor
        gold = {"entities": [{"type": "threat_actor", "value": "GREYVIBE", "aliases": []},
                             {"type": "malware", "value": "FallSpy", "aliases": []}]}
        forms = _forms_map(gold)
        rel = {"source": "GREYVIBE", "type": "uses", "target": "FallSpy",
               "quote": "LOOKVALPS is a custom obfuscator used by the group to obfuscate payloads."}
        assert quote_has_anaphor(rel["quote"]) == "the group"
        assert is_anaphoric(rel, forms)
        assert is_typed_anaphoric(rel, forms, gold)   # "the group" ~ threat_actor, source unnamed
        named = {"source": "GREYVIBE", "type": "uses", "target": "FallSpy",
                 "quote": "GREYVIBE used FallSpy."}
        assert not is_anaphoric(named, forms)
        assert endpoint_type(gold, "FallSpy") == "malware"


# ── Adversarial review: positions, ambiguity, fingerprints, safety ───────────


class TestLlmEngineWholeWordVerification:
    def test_mid_word_span_is_dropped_not_resolved(self):
        # the slice reads "it" but is glued inside "with": not an anaphor
        text = "APT29 used the loader with care. It ran."
        wi = text.index("with")
        mention: dict = {"surface": "it", "start": wi + 1, "end": wi + 3}
        assert text[mention["start"]:mention["end"]] == "it"
        raw = _llm_answer([{"entity": "APT29", "mentions": [mention]}])
        res = resolve_llm(text, _ents(("APT29", EntityType.THREAT_ACTOR)), lambda s, u: raw)
        assert res.notes == [] and res.dropped == 1

    def test_window_correction_does_not_snap_into_a_larger_word(self):
        # "the group" inside "the grouping" is not the anaphor
        text = "APT29 wrote the grouping doc. The group left."
        gi = text.index("the grouping")
        mention: dict = {"surface": "the group", "start": gi, "end": gi + 9}
        assert text[mention["start"]:mention["end"]] == "the group"
        raw = _llm_answer([{"entity": "APT29", "mentions": [mention]}])
        res = resolve_llm(text, _ents(("APT29", EntityType.THREAT_ACTOR)), lambda s, u: raw)
        assert res.notes == [] and res.dropped == 1

    def test_nearby_whole_word_anaphor_is_still_corrected_and_kept(self):
        surface = "The group"
        start = TEXT.index(surface)
        raw = _llm_answer([{"entity": "APT29",
                           "mentions": [{"surface": surface, "start": start + 3,
                                         "end": start + 12}]}])
        res = resolve_llm(TEXT, _ents(("APT29", EntityType.THREAT_ACTOR)), lambda s, u: raw)
        assert len(res.notes) == 1
        assert res.notes[0].start == start and res.notes[0].end == start + len(surface)
        assert TEXT[res.notes[0].start:res.notes[0].end] == surface


class TestLocalEngineNoPronounInsideTypedAnaphor:
    def test_determiner_of_a_typed_phrase_is_not_a_separate_pronoun(self):
        text = "SUNBURST is a loader. APT29 dropped this loader."
        res = resolve_local(text, _ents(("SUNBURST", EntityType.MALWARE),
                                        ("APT29", EntityType.THREAT_ACTOR)))
        spans = [(n.start, n.end) for n in res.notes]
        for i, (a, a2) in enumerate(spans):
            for b, b2 in spans[i + 1:]:
                assert a2 <= b or b2 <= a, f"overlapping notes {spans}: contradictory chain"
        assert not [n for n in res.notes if n.surface.lower() == "this"]
        loader = [n for n in res.notes if n.surface.lower() == "this loader"]
        assert len(loader) == 1 and loader[0].resolves_to == "SUNBURST"


class TestFingerprintAndSettings:
    def test_all_prompts_fingerprint_covers_the_coref_llm_prompt(self, monkeypatch):
        from pipeline.stage3_llm import all_prompts_fingerprint
        before = all_prompts_fingerprint()
        monkeypatch.setattr(coref, "_COREF_SYSTEM", before + " reworded")
        assert all_prompts_fingerprint() != before
        monkeypatch.setattr(coref, "_COREF_USER_TEMPLATE", "reworded {text}\n{entity_list}")
        assert all_prompts_fingerprint() != before

    def test_stage3_settings_record_the_coref_switches(self, monkeypatch):
        from pipeline.stage3_llm import stage3_settings
        monkeypatch.setenv("COREF_RESOLUTION", "off")
        monkeypatch.delenv("COREF_CHUNK_NOTES", raising=False)
        s_off = stage3_settings(consensus=False, verify_rels=False, verify_ttps=False)
        monkeypatch.setenv("COREF_RESOLUTION", "llm")
        s_llm = stage3_settings(consensus=False, verify_rels=False, verify_ttps=False)
        assert s_off != s_llm, "a Stage 3 checkpoint must not resume across a coref toggle"
        monkeypatch.setenv("COREF_CHUNK_NOTES", "0")
        assert stage3_settings(consensus=False, verify_rels=False, verify_ttps=False) != s_llm


class TestWireSchemaReviewItems:
    def test_review_fields_are_not_on_the_wire_schema(self):
        # #1274: internal *_review fields are stripped from the LLM wire schema.
        props = extraction_response_schema()["properties"]
        for field in ("ttp_review", "rel_review", "entity_review"):
            assert field not in props


class TestAttachAndMergeReviewChains:
    def test_held_relations_keep_the_chain(self):
        from pipeline.stage3_llm import RelationshipReview, _attach_coref
        res_coref = resolve(TEXT, _ents(("APT29", EntityType.THREAT_ACTOR),
                                        ("SUNBURST", EntityType.MALWARE)), engine="local")
        held = RelationshipReview(source_value="APT29", relationship_type="uses",
                                  target_value="SUNBURST",
                                  evidence_text="The group deployed SUNBURST.", reason="low confidence")
        out = _attach_coref(LLMEnrichmentResult(rel_review=[held]), res_coref)
        assert any(n.resolves_to == "APT29" for n in out.rel_review[0].coref_chain)

    def test_merge_keeps_a_review_chain(self):
        from pipeline.stage3_llm import RelationshipReview
        a = RelationshipReview(source_value="APT29", relationship_type="uses",
                               target_value="SUNBURST", evidence_text="x", reason="r")
        b = RelationshipReview(source_value="APT29", relationship_type="uses",
                               target_value="SUNBURST", evidence_text="y", reason="r",
                               coref_chain=[CorefNote(surface="the group", start=1, end=10,
                                                      resolves_to="APT29")])
        merged = _merge_results([LLMEnrichmentResult(rel_review=[a]),
                                 LLMEnrichmentResult(rel_review=[b])])
        assert len(merged.rel_review) == 1
        assert merged.rel_review[0].coref_chain


class TestEdgeJustificationInjection:
    def test_hostile_chain_cannot_inject_markdown(self):
        from pipeline.edge_justification import justify
        sro = {"id": "relationship--1", "type": "relationship", "relationship_type": "uses",
               "source_ref": "a--1", "target_ref": "b--1", "x_evidence_text": "q",
               "x_coref_chain": [{
                   "surface": "the group\n# H\n- item **b** [l](http://evil.example)",
                   "start": 0, "end": 9,
                   "resolves_to": "APT29`x`",
                   "via": "\n- injected via\n# via",
                   "candidates": ["A\n- c"]}]}
        text = justify(sro, {"origin": "extracted"}, {"a--1": "A", "b--1": "B"})
        assert not any(line.startswith(("- injected", "- item", "# via", "# H"))
                       for line in text.splitlines())
        # emphasis and link syntax escaped, URL defanged (inert), no raw markup
        assert "**b**" not in text and "](http://" not in text
        assert "hxxp://evil.example" in text and "\\[l\\]" in text


class TestHarnessSafety:
    def _fake_doc(self, doc_id="leak1"):
        from evaluation.inhouse import InhouseDoc
        return InhouseDoc(doc_id=doc_id,
                          source=Path(f"/mnt/c/Users/parra/machine/{doc_id}/source.pdf"),
                          gold={"format": 2, "status": "gold", "layers": ["relations"],
                                "entities": [], "relations": []},
                          layers=frozenset({"relations"}))

    def test_error_record_never_leaks_a_machine_path(self, tmp_path, monkeypatch):
        from evaluation import coref_951, inhouse

        def boom(path, disabled, output_path=None):
            raise FileNotFoundError(2, "No such file or directory", str(path))

        args = SimpleNamespace(out=str(tmp_path / "run"), coref="off", only="", seed=None)
        with patch.object(inhouse, "load", lambda *a, **k: [self._fake_doc()]), \
                patch("evaluation.__main__._run_file", side_effect=boom):
            coref_951.cmd_run(args)
        blob = (tmp_path / "run" / "docs" / "leak1.json").read_text(encoding="utf-8")
        assert "error" in json.loads(blob)
        assert "/mnt/c" not in blob and "machine" not in blob and "C:\\" not in blob

    def test_run_meta_records_no_env_value(self, tmp_path, monkeypatch):
        from evaluation import coref_951, inhouse
        monkeypatch.setenv("LLM_PROVIDER", "vllm")
        monkeypatch.setenv("VLLM_BASE_URL", "http://192.168.0.29:8000")
        monkeypatch.setenv("VLLM_MODEL", "some-model")
        args = SimpleNamespace(out=str(tmp_path / "run"), coref="off", only="", seed=None)
        with patch.object(inhouse, "load", lambda *a, **k: []):
            coref_951.cmd_run(args)
        blob = (tmp_path / "run" / "run.json").read_text(encoding="utf-8")
        assert "192.168.0.29" not in blob and "http://" not in blob

    def test_classify_refuses_an_oversized_run_record(self, tmp_path, monkeypatch):
        from evaluation import coref_951, inhouse
        run = tmp_path / "run"
        (run / "docs").mkdir(parents=True)
        (run / "docs" / "big1.json").write_text(
            json.dumps({"doc_id": "big1", "predictions": {"relations": []}, "pad": "y" * 4096}),
            encoding="utf-8")
        monkeypatch.setattr(coref_951, "MAX_RUN_BYTES", 1024)
        with patch.object(inhouse, "load", lambda *a, **k: [self._fake_doc("big1")]):
            rep = coref_951.classify_run(run)
        entry = [d for d in rep["per_doc"] if d["doc_id"] == "big1"][0]
        assert "error" in entry and "too large" in entry["error"]

    def test_read_capped_bounds_the_read(self, tmp_path):
        from evaluation.coref_951 import _read_capped
        p = tmp_path / "f.json"
        p.write_text("x" * 5000, encoding="utf-8")
        with pytest.raises(ValueError, match="too large"):
            _read_capped(p, 100)
        assert _read_capped(p, 5000) == "x" * 5000
