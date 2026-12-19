"""Issue #964 — relationship extraction in two passes.

Red-first tests for the variant evaluated in ADR-0140:

* step A is unchanged: the chunk call still extracts entities / TTPs /
  campaign / IoCs — in `rel_mode="two_pass"` it no longer extracts
  relationships (a separate pass decides them);
* step B builds the candidate pairs: entities co-present in the same sentence
  or paragraph, filtered by what STIX 2.1 permits between their types
  (`pipeline/stix_rel_spec.py`), capped per chunk (the call cost);
* step C asks one closed question per pair (or small group): which verb among
  the ones allowed for THAT pair — an enumeration per pair of types, schema
  constrained (#955) — or "aucun", with a verbatim citation;
* output compatibility: the pairs come back as ordinary
  `RelationshipExtracted` in the same `LLMEnrichmentResult`, and Stage 3d
  verifies them afterwards exactly like the free-form ones.  The
  document-level pass (3doc) is untouched and stays for long-distance relations.
"""
from __future__ import annotations

import json
import os
import re
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from models.schemas import EntityType, RawEntity
from pipeline import llm_stats, stage3_llm
from pipeline.stage3_llm import (
    PAIR_NONE,
    LLMEnrichmentResult,
    RelationshipExtracted,
    candidate_relationship_pairs,
    classify_relationship_pairs,
    enrich_chunk,
    extraction_response_schema,
    extraction_response_schema_no_rels,
    pair_verdict_response_schema,
    stage3_settings,
    two_pass_relations_enabled,
)
from pipeline.stix_rel_spec import (
    allowed_verbs_between,
    specific_verbs_between,
    stix_type_for_entity_type,
)

# ── stix_rel_spec — the pair filter ──────────────────────────────────────────

class TestStixPairFilter:
    def test_entity_type_maps_to_stix_type(self):
        assert stix_type_for_entity_type("threat_actor") == "threat-actor"
        assert stix_type_for_entity_type("malware") == "malware"
        assert stix_type_for_entity_type("ipv4") == "ipv4-addr"
        assert stix_type_for_entity_type("domain") == "domain-name"
        assert stix_type_for_entity_type("sha256") == "file"
        assert stix_type_for_entity_type("cve") == "vulnerability"
        assert stix_type_for_entity_type("ttp") == "attack-pattern"
        assert stix_type_for_entity_type("campaign") == "campaign"
        assert stix_type_for_entity_type("not-a-type") is None
        assert stix_type_for_entity_type("") is None

    def test_allowed_verbs_include_specific_and_universal(self):
        verbs = allowed_verbs_between("threat-actor", "tool")
        assert "uses" in verbs                      # spec table
        assert "related-to" in verbs                # §3.7 common, any pair
        assert "targets" not in verbs               # threat-actor targets identity/location/vulnerability only

    def test_allowed_verbs_same_type_add_universal_same_type(self):
        verbs = allowed_verbs_between("malware", "malware")
        assert "variant-of" in verbs
        assert "duplicate-of" in verbs               # §3.7, same type only
        assert "derived-from" in verbs
        assert "duplicate-of" not in allowed_verbs_between("malware", "tool")

    def test_specific_verbs_empty_when_stix_allows_nothing_specific(self):
        # url and file: no per-object table entry either way — only related-to.
        assert specific_verbs_between("url", "file") == frozenset()
        assert specific_verbs_between("malware", "ipv4-addr") >= frozenset({"communicates-with"})
        assert "uses" in specific_verbs_between("threat-actor", "tool")
        # direction matters: tool has no verb toward threat-actor
        assert specific_verbs_between("tool", "threat-actor") == frozenset()
        # unknown types get no benefit of the doubt in the CANDIDATE filter
        # (opposite of rel_is_suggested, which downgrades only provable cases)
        assert specific_verbs_between("url", "nope") == frozenset()


# ── step B — candidate pairs ──────────────────────────────────────────────────

def _ents(*specs: tuple[str, EntityType]) -> list[RawEntity]:
    return [RawEntity(value=v, entity_type=t) for v, t in specs]


_TEXT = (
    "APT29 used Mimikatz to dump credentials on the victim host.\n"
    "SUNBURST communicated with 185.220.101.45 for command and control.\n"
    "\n"
    "In a separate paragraph, analysts noted the tool again.\n"
)


class TestCandidatePairs:
    def test_same_sentence_pair_is_a_candidate(self):
        ents = _ents(("APT29", EntityType.THREAT_ACTOR), ("Mimikatz", EntityType.TOOL))
        pairs = candidate_relationship_pairs(_TEXT, ents)
        pm = next((p for p in pairs
                   if {p.source_value, p.target_value} == {"APT29", "Mimikatz"}), None)
        assert pm is not None
        assert pm.proximity == "sentence"
        assert "uses" in pm.verbs            # threat-actor --uses--> tool, either direction
        assert pm.context and "Mimikatz" in pm.context

    def test_same_paragraph_pair_is_a_candidate_with_paragraph_proximity(self):
        ents = _ents(("APT29", EntityType.THREAT_ACTOR), ("SUNBURST", EntityType.MALWARE))
        pairs = candidate_relationship_pairs(_TEXT, ents)
        pm = next((p for p in pairs
                   if {p.source_value, p.target_value} == {"APT29", "SUNBURST"}), None)
        assert pm is not None
        # both sentences are in the first paragraph, none in the second
        assert pm.proximity == "paragraph"

    def test_distant_entities_are_not_candidates(self):
        text = "APT29 was active in 2021.\n\n\nMimikatz is a tool.\n"
        ents = _ents(("APT29", EntityType.THREAT_ACTOR), ("Mimikatz", EntityType.TOOL))
        assert candidate_relationship_pairs(text, ents) == []

    def test_stix_impossible_pairs_are_filtered(self):
        # url and file share a sentence but STIX lists no specific verb between them
        text = "The report links https://evil.example/gate.php to file drop.exe."
        ents = _ents(("https://evil.example/gate.php", EntityType.URL),
                     ("drop.exe", EntityType.FILE))
        assert candidate_relationship_pairs(text, ents) == []

    def test_malware_ioc_pair_kept_with_its_verbs(self):
        text = "SUNBURST communicated with 185.220.101.45 for C2."
        ents = _ents(("SUNBURST", EntityType.MALWARE), ("185.220.101.45", EntityType.IPV4))
        pairs = candidate_relationship_pairs(text, ents)
        assert len(pairs) == 1
        assert "communicates-with" in pairs[0].verbs

    def test_cap_bounds_the_number_of_pairs(self):
        names = [f"Actor{i}" for i in range(8)]
        text = " ".join(f"{n} used Tool{i} against Sector{i}." for i, n in enumerate(names))
        ents = _ents(*[(n, EntityType.THREAT_ACTOR) for n in names]
                    + [(f"Tool{i}", EntityType.TOOL) for i in range(8)]
                    + [(f"Sector{i}", EntityType.IDENTITY) for i in range(8)])
        pairs = candidate_relationship_pairs(text, ents, cap=5)
        assert len(pairs) == 5
        # sentence pairs come before paragraph pairs
        assert all(p.proximity == "sentence" for p in pairs)

    def test_uses_mentions_when_present(self):
        from models.schemas import Mention
        text = "Alpha struck. Beta slept. Alpha hit Beta again."
        a_hit = text.index("Alpha hit")
        b_again = text.index("Beta again")
        alpha = RawEntity(value="Alpha", entity_type=EntityType.THREAT_ACTOR,
                          mentions=[Mention(start=0, end=5, mapped=True),
                                    Mention(start=a_hit, end=a_hit + 5, mapped=True)])
        beta = RawEntity(value="Beta", entity_type=EntityType.TOOL,
                         mentions=[Mention(start=b_again, end=b_again + 4, mapped=True)])
        pairs = candidate_relationship_pairs(text, [alpha, beta])
        # Alpha and Beta share only the third sentence
        assert len(pairs) == 1
        assert pairs[0].proximity == "sentence"
        assert "hit Beta" in pairs[0].context


# ── step C — the closed question's schema (#955 enumeration per pair) ───────

class TestPairVerdictSchema:
    def _pair(self, src="APT29", stype="threat_actor", tgt="Mimikatz", ttype="tool"):
        pairs = candidate_relationship_pairs(
            f"{src} used {tgt} in the wild.", _ents((src, EntityType(stype)), (tgt, EntityType(ttype))))
        assert len(pairs) == 1
        return pairs[0]

    def test_schema_has_one_branch_per_direction_with_the_pair_enum(self):
        pair = self._pair()
        schema = pair_verdict_response_schema([pair])
        assert schema["type"] == "array"
        branches = schema["items"]["anyOf"]
        assert len(branches) == 2                      # forward + backward
        by_dir = {b["properties"]["direction"]["const"]: b for b in branches}
        fwd = by_dir["forward"]["properties"]["verb"]["enum"]
        bwd = by_dir["backward"]["properties"]["verb"]["enum"]
        assert "uses" in fwd and PAIR_NONE in fwd      # threat-actor uses tool
        assert PAIR_NONE in bwd
        assert "uses" not in bwd                        # tool has no verb toward threat-actor
        for b in branches:
            assert b["properties"]["n"]["const"] == 1
            assert b.get("additionalProperties") is False

    def test_extraction_schema_no_rels_drops_relationships(self):
        schema = extraction_response_schema_no_rels()
        assert "relationships" not in schema["properties"]
        assert "rel_review" not in schema["properties"]
        assert "relationships" not in schema.get("required", [])
        # the default schema keeps them (step A's free-form mode unchanged)
        assert "relationships" in extraction_response_schema()["properties"]


# ── step C — classification call ────────────────────────────────────────────────

_PAIR_TEXT = "APT29 used Mimikatz to dump credentials. SUNBURST talked to 185.220.101.45."


def _pairs():
    ents = _ents(("APT29", EntityType.THREAT_ACTOR), ("Mimikatz", EntityType.TOOL),
                 ("SUNBURST", EntityType.MALWARE), ("185.220.101.45", EntityType.IPV4))
    return candidate_relationship_pairs(_PAIR_TEXT, ents)


class TestClassifyPairs:
    def test_verdicts_become_relationships_with_citation(self):
        pairs = _pairs()
        apt_mimi = next(p for p in pairs if {p.source_value, p.target_value} == {"APT29", "Mimikatz"})
        n_apt = pairs.index(apt_mimi) + 1
        answers = [{"n": n_apt, "verb": "uses", "direction": "forward",
                    "quote": "APT29 used Mimikatz to dump credentials.", "evidence_label": "reported"}]
        for i, _p in enumerate(pairs, 1):
            if i != n_apt:
                answers.append({"n": i, "verb": PAIR_NONE, "direction": "forward", "quote": None})

        def llm_fn(system, user):
            return json.dumps(answers)

        rels = classify_relationship_pairs(_PAIR_TEXT, pairs, llm_fn)
        assert len(rels) == 1
        rel = rels[0]
        assert isinstance(rel, RelationshipExtracted)
        assert (rel.source_value, rel.relationship_type, rel.target_value) == ("APT29", "uses", "Mimikatz")
        assert rel.evidence_text == "APT29 used Mimikatz to dump credentials."

    def test_backward_direction_swaps_the_endpoints(self):
        # text order is (Mimikatz, APT29); only threat-actor --uses--> tool exists
        text = "Mimikatz was the tool APT29 relied on."
        ents = _ents(("Mimikatz", EntityType.TOOL), ("APT29", EntityType.THREAT_ACTOR))
        pairs = candidate_relationship_pairs(text, ents)
        assert len(pairs) == 1 and pairs[0].source_value == "Mimikatz"

        def llm_fn(system, user):
            return json.dumps([{"n": 1, "verb": "uses", "direction": "backward",
                                 "quote": "the tool APT29 relied on", "evidence_label": "reported"}])

        rels = classify_relationship_pairs(text, pairs, llm_fn)
        assert len(rels) == 1
        assert (rels[0].source_value, rels[0].relationship_type, rels[0].target_value) == \
            ("APT29", "uses", "Mimikatz")

    def test_verb_not_allowed_in_the_chosen_direction_is_dropped(self):
        pairs = _pairs()
        apt_mimi = next(p for p in pairs if {p.source_value, p.target_value} == {"APT29", "Mimikatz"})
        n_apt = pairs.index(apt_mimi) + 1

        def llm_fn(system, user):
            # "uses" forward is fine, but claim it backward for every pair: for the
            # (APT29, Mimikatz) pair the backward direction allows no "uses"
            return json.dumps([{"n": n_apt, "verb": "uses", "direction": "backward",
                                 "quote": "x"}])

        before = llm_stats.snapshot()
        rels = classify_relationship_pairs(_PAIR_TEXT, pairs, llm_fn)
        assert rels == []
        after = llm_stats.snapshot()
        assert after.get("pair_verdict_not_allowed", 0) - before.get("pair_verdict_not_allowed", 0) >= 1

    def test_unparseable_answer_costs_a_call_and_yields_nothing(self):
        pairs = _pairs()
        before = llm_stats.snapshot()

        def llm_fn(system, user):
            return "not json at all"

        rels = classify_relationship_pairs(_PAIR_TEXT, pairs, llm_fn)
        assert rels == []
        d = llm_stats.delta(before, llm_stats.snapshot())
        assert d.get("pair_calls", 0) >= 1
        assert d.get("pair_call_unparsed", 0) >= 1

    def test_pairs_are_asked_in_groups(self):
        pairs = _pairs()
        seen_prompts: list[str] = []

        def llm_fn(system, user):
            seen_prompts.append(user)
            return json.dumps([{"n": i, "verb": PAIR_NONE, "direction": "forward", "quote": None}
                               for i in range(1, 9)])

        classify_relationship_pairs(_PAIR_TEXT, pairs, llm_fn, group_size=2)
        # one call per group of 2 pairs, numbers restart at 1 in each group
        assert len(seen_prompts) == (len(pairs) + 1) // 2
        for prompt in seen_prompts:
            assert "1." in prompt and "2." in prompt


# ── switches, fingerprint, settings ─────────────────────────────────────────────

class TestSwitches:
    def test_two_pass_off_by_default_and_env_switchable(self, monkeypatch):
        monkeypatch.delenv("TWO_PASS_RELATIONS", raising=False)
        assert two_pass_relations_enabled() is False
        monkeypatch.setenv("TWO_PASS_RELATIONS", "true")
        assert two_pass_relations_enabled() is True

    def test_rel_mode_in_stage3_settings(self, monkeypatch):
        monkeypatch.delenv("TWO_PASS_RELATIONS", raising=False)
        s = stage3_settings(consensus=False, verify_rels=False, verify_ttps=False)
        assert s["rel_mode"] == "free"
        s2 = stage3_settings(consensus=False, verify_rels=False, verify_ttps=False,
                             rel_mode="two_pass")
        assert s2["rel_mode"] == "two_pass"
        assert "pair_cap" in s2["two_pass"]

    def test_pair_prompts_are_in_the_fingerprint(self, monkeypatch):
        before = stage3_llm.all_prompts_fingerprint()
        monkeypatch.setattr(stage3_llm, "_PAIR_SYSTEM", "CHANGED")
        assert stage3_llm.all_prompts_fingerprint() != before
        monkeypatch.setattr(stage3_llm, "_PAIR_SYSTEM", before)  # restore attempt; value differs, fine
        monkeypatch.undo()
        monkeypatch.setattr(stage3_llm, "_PAIR_USER_TEMPLATE", "CHANGED")
        assert stage3_llm.all_prompts_fingerprint() != before


# ── enrich_chunk in two-pass mode ─────────────────────────────────────────────

_EXTRACTION_ANSWER = {
    "threat_actors": [], "malware_families": [], "tools": [], "entity_quotes": [],
    "ttps": [], "ioc_associations": [], "targeted_sectors": [], "targeted_countries": [],
    "campaign_name": None, "course_of_action": [],
}


class TestEnrichChunkTwoPass:
    def _fake_llm(self, calls: list):
        def fake(system, user, **kwargs):
            calls.append((system, user))
            if "NUMBERED PAIRS" in system:
                # answer from the pair lines of the user prompt
                answers = []
                for m in re.finditer(r'^(\d+)\. "([^"]+)" \[([^\]]+)\] / "([^"]+)"', user, re.M):
                    n, stype, tgt = int(m.group(1)), m.group(3), m.group(4)
                    verb, direction = PAIR_NONE, "forward"
                    if stype == "threat_actor" and tgt == "Mimikatz":
                        verb = "uses"
                    elif stype == "malware" and "185.220.101.45" in tgt:
                        verb = "communicates-with"
                    answers.append({"n": n, "verb": verb, "direction": direction, "quote": None})
                return json.dumps(answers)
            return json.dumps(_EXTRACTION_ANSWER)
        return fake

    def test_two_pass_fills_relationships_from_pairs(self):
        text = ("APT29 used Mimikatz to dump credentials. "
                "SUNBURST communicated with 185.220.101.45 for C2.")
        ents = _ents(("APT29", EntityType.THREAT_ACTOR), ("Mimikatz", EntityType.TOOL),
                     ("SUNBURST", EntityType.MALWARE), ("185.220.101.45", EntityType.IPV4))
        calls: list = []
        before = llm_stats.snapshot()
        with patch("pipeline.stage3_llm._call_llm", side_effect=self._fake_llm(calls)):
            result = enrich_chunk(text, ents, rel_mode="two_pass",
                                  verify_rels=False, verify_ttps_on=False)
        assert isinstance(result, LLMEnrichmentResult)
        triples = {(r.source_value, r.relationship_type, r.target_value) for r in result.relationships}
        assert ("APT29", "uses", "Mimikatz") in triples
        assert ("SUNBURST", "communicates-with", "185.220.101.45") in triples
        # the extraction call ran the two-pass variant: no relationships asked
        extraction_calls = [c for c in calls if "NUMBERED PAIRS" not in c[0]]
        assert extraction_calls and "separate pass" in extraction_calls[0][0]
        # pair calls happened and were counted
        d = llm_stats.delta(before, llm_stats.snapshot())
        assert d.get("pair_calls", 0) >= 1
        assert d.get("pair_relations", 0) >= 2

    def test_two_pass_relationships_go_through_3d_afterwards(self):
        text = "APT29 used Mimikatz to dump credentials."
        ents = _ents(("APT29", EntityType.THREAT_ACTOR), ("Mimikatz", EntityType.TOOL))
        calls: list = []
        seen_by_3d: list = []

        from pipeline import stage3d_verify
        real_verify = stage3d_verify.verify_relationships

        def spy_verify(text_arg, result, llm_fn, **kwargs):
            seen_by_3d.extend(result.relationships)
            return real_verify(text_arg, result, llm_fn, **kwargs)

        with patch("pipeline.stage3_llm._call_llm", side_effect=self._fake_llm(calls)), \
             patch("pipeline.stage3d_verify.verify_relationships", spy_verify), \
             patch("pipeline.stage3d_verify._VERIFY_MIN_RELS", 1):
            result = enrich_chunk(text, ents, rel_mode="two_pass",
                                  verify_rels=True, verify_ttps_on=False)
        # 3d ran and saw the pair-produced relationship
        assert any((r.source_value, r.relationship_type, r.target_value) == ("APT29", "uses", "Mimikatz")
                   for r in seen_by_3d)
        assert isinstance(result, LLMEnrichmentResult)

    def test_free_mode_unchanged(self):
        # default rel_mode: the extraction schema still carries relationships and
        # no pair call is made
        text = "APT29 used Mimikatz to dump credentials."
        ents = _ents(("APT29", EntityType.THREAT_ACTOR), ("Mimikatz", EntityType.TOOL))
        calls: list = []
        before = llm_stats.snapshot()

        def fake(system, user, **kwargs):
            calls.append((system, user))
            answer = dict(_EXTRACTION_ANSWER)
            answer["relationships"] = [{"source_value": "APT29", "relationship_type": "uses",
                                        "target_value": "Mimikatz",
                                        "evidence_text": "APT29 used Mimikatz to dump credentials."}]
            return json.dumps(answer)

        with patch("pipeline.stage3_llm._call_llm", side_effect=fake):
            result = enrich_chunk(text, ents, verify_rels=False, verify_ttps_on=False)
        triples = {(r.source_value, r.relationship_type, r.target_value) for r in result.relationships}
        assert ("APT29", "uses", "Mimikatz") in triples
        d = llm_stats.delta(before, llm_stats.snapshot())
        assert d.get("pair_calls", 0) == 0
        assert all("NUMBERED PAIRS" not in c[0] for c in calls)


# ── Bug-hunt (vague 5a) — verdict strictness, cap fail-closed, harness safety ──

class TestVerdictStrictness:
    """A verdict outside the schema enumeration, or with a citation the text
    does not contain, must produce nothing — never a repaired relation."""

    def _one_pair_answer(self, **over):
        pairs = _pairs()
        apt_mimi = next(p for p in pairs if {p.source_value, p.target_value} == {"APT29", "Mimikatz"})
        n_apt = pairs.index(apt_mimi) + 1
        item = {"n": n_apt, "verb": "uses", "direction": "forward",
                "quote": "APT29 used Mimikatz to dump credentials.",
                "evidence_label": "reported"}
        item.update(over)
        return pairs, json.dumps([item])

    def test_unlocalized_quote_produces_nothing(self):
        pairs, raw = self._one_pair_answer(
            quote="A sentence that appears nowhere in the excerpt at all.")
        before = llm_stats.snapshot()

        def llm_fn(system, user):
            return raw

        rels = classify_relationship_pairs(_PAIR_TEXT, pairs, llm_fn)
        assert rels == []
        d = llm_stats.delta(before, llm_stats.snapshot())
        assert d.get("pair_verdict_quote_not_in_text", 0) >= 1

    def test_direction_outside_the_enum_produces_nothing(self):
        pairs, raw = self._one_pair_answer(direction="sideways")
        before = llm_stats.snapshot()

        def llm_fn(system, user):
            return raw

        rels = classify_relationship_pairs(_PAIR_TEXT, pairs, llm_fn)
        assert rels == []
        d = llm_stats.delta(before, llm_stats.snapshot())
        assert d.get("pair_verdict_not_allowed", 0) >= 1

    def test_label_outside_the_enum_produces_nothing(self):
        pairs, raw = self._one_pair_answer(evidence_label="super-certain")

        def llm_fn(system, user):
            return raw

        rels = classify_relationship_pairs(_PAIR_TEXT, pairs, llm_fn)
        assert rels == []

    def test_localized_quote_still_produces(self):
        # guard against over-dropping: a verbatim quote in the text is kept
        pairs, raw = self._one_pair_answer()

        def llm_fn(system, user):
            return raw

        rels = classify_relationship_pairs(_PAIR_TEXT, pairs, llm_fn)
        assert len(rels) == 1
        assert rels[0].evidence_text == "APT29 used Mimikatz to dump credentials."


class TestPairCapFailClosed:
    def _crowded(self):
        text = " ".join(f"Actor{i} used Tool{i} to dump credentials." for i in range(10))
        ents = _ents(*[(f"Actor{i}", EntityType.THREAT_ACTOR) for i in range(10)]
                    + [(f"Tool{i}", EntityType.TOOL) for i in range(10)])
        return text, ents

    def test_negative_explicit_cap_yields_no_pairs(self):
        text, ents = self._crowded()
        assert len(candidate_relationship_pairs(text, ents, cap=100)) > 0
        assert candidate_relationship_pairs(text, ents, cap=-3) == []

    def test_negative_env_cap_yields_no_pairs(self, monkeypatch):
        text, ents = self._crowded()
        monkeypatch.setenv("TWO_PASS_PAIR_CAP", "-7")
        assert candidate_relationship_pairs(text, ents) == []

    def test_non_integer_cap_falls_back_to_default(self, monkeypatch):
        monkeypatch.setenv("TWO_PASS_PAIR_CAP", "lots")
        assert stage3_llm._pair_cap() == 24

    def test_invalid_flag_value_falls_back_to_off(self, monkeypatch):
        monkeypatch.setenv("TWO_PASS_RELATIONS", "maybe")
        assert two_pass_relations_enabled() is False

    def test_invalid_rel_mode_is_refused(self):
        with pytest.raises(ValueError):
            enrich_chunk("APT29 used Mimikatz.", _ents(("APT29", EntityType.THREAT_ACTOR)),
                         rel_mode="bogus", verify_rels=False, verify_ttps_on=False)

    def test_all_four_new_prompt_blocks_are_in_the_fingerprint(self, monkeypatch):
        base = stage3_llm.all_prompts_fingerprint()
        for name in ("_SYSTEM_PROMPT_TWO_PASS", "_USER_PROMPT_NO_RELS_TEMPLATE",
                     "_PAIR_SYSTEM", "_PAIR_USER_TEMPLATE"):
            with monkeypatch.context() as m:
                m.setattr(stage3_llm, name, "CHANGED")
                assert stage3_llm.all_prompts_fingerprint() != base

    def test_stage3_settings_change_across_the_switch(self):
        s_free = stage3_settings(consensus=False, verify_rels=False, verify_ttps=False)
        s_two = stage3_settings(consensus=False, verify_rels=False, verify_ttps=False,
                                rel_mode="two_pass")
        assert s_free["rel_mode"] == "free" and s_two["rel_mode"] == "two_pass"
        assert "pair_verdict" in s_two["json_schema"]["calls"]
        assert "pair_verdict" not in s_free["json_schema"]["calls"]
        assert "extraction_no_rels" in s_two["json_schema"]["calls"]
        assert s_free != s_two


class TestEvalHarnessSafety:
    """evaluation/two_pass_964.py: run/split/doc names must not escape the
    output dir, recorded runs must be read bounded, and the published reports
    must not carry machine paths."""

    def _harness(self, tmp_path, monkeypatch):
        import evaluation.two_pass_964 as h
        out = tmp_path / "out"
        monkeypatch.setattr(h, "OUT", out)
        fake_res = SimpleNamespace(chunks=["c"], entities_per_chunk=[[]], gazetteer=[],
                                   cyner=[], semantic_ttps=[], text="t",
                                   llm_result=None, stage_report=lambda: [])
        monkeypatch.setattr("pipeline.orchestrator.run_document", lambda *a, **k: fake_res)
        return h, out, SimpleNamespace

    def test_split_name_cannot_escape_out(self, tmp_path, monkeypatch):
        h, out, _ = self._harness(tmp_path, monkeypatch)
        doc = SimpleNamespace(doc_id="d1", layers=["cyber"], text="hello")
        monkeypatch.setattr(h.annoctr, "load", lambda splits=None: [doc])
        args = SimpleNamespace(inhouse=False, split="../../escape", limit=0)
        with pytest.raises(SystemExit):
            h.cmd_cost(args)
        assert not (tmp_path / "escape").exists()

    def test_doc_id_cannot_escape_out(self, tmp_path, monkeypatch):
        h, out, _ = self._harness(tmp_path, monkeypatch)
        src = tmp_path / "doc.md"
        src.write_text("x", encoding="utf-8")
        monkeypatch.setattr(h.inhouse, "load",
                            lambda: [SimpleNamespace(doc_id="../../../evil", source=str(src))])
        args = SimpleNamespace(mode="free", docs="", force=True)
        with pytest.raises(SystemExit):
            h.cmd_run(args)
        assert not (tmp_path / "evil.json").exists()

    def test_load_run_refuses_oversized_files(self, tmp_path, monkeypatch):
        h, out, _ = self._harness(tmp_path, monkeypatch)
        monkeypatch.setattr(h, "MAX_RUN_BYTES", 16, raising=False)
        docs = out / "free" / "docs"
        docs.mkdir(parents=True)
        (docs / "d1.json").write_text("[" + "x" * 100 + "]", encoding="utf-8")
        with pytest.raises(SystemExit):
            h._load_run("free")

    def test_cost_report_carries_no_absolute_paths(self, tmp_path, monkeypatch):
        h, out, _ = self._harness(tmp_path, monkeypatch)
        src = tmp_path / "reports" / "doc1.md"
        src.parent.mkdir(parents=True)
        src.write_text("hello", encoding="utf-8")
        monkeypatch.setattr(h.inhouse, "load",
                            lambda: [SimpleNamespace(doc_id="doc1", source=str(src))])
        args = SimpleNamespace(inhouse=True, split="", limit=0)
        h.cmd_cost(args)
        written = (out / "cost-inhouse.json").read_text(encoding="utf-8")
        assert str(tmp_path) not in written
        assert str(src) not in written

    def test_run_artifact_drops_the_egress_host(self, tmp_path, monkeypatch):
        # The stage report's egress record names the provider host: a measurement
        # artifact must not carry the machine's address (the DB record keeps it).
        h, out, _ = self._harness(tmp_path, monkeypatch)
        stage3 = {"stage": "3", "status": "ran", "egress": {
            "tlp": "AMBER", "provider": "vllm", "host": "192.168.0.29",
            "local": True, "allowed": True}, "two_pass": {"rel_mode": "two_pass"}}
        fake_res = SimpleNamespace(
            chunks=["c"], entities_per_chunk=[[]], gazetteer=[], cyner=[],
            semantic_ttps=[], text="t",
            llm_result=SimpleNamespace(relationships=[], rel_review=[]),
            stage_report=lambda: [stage3, {"stage": "3doc", "status": "skipped"}])
        monkeypatch.setattr("pipeline.orchestrator.run_document", lambda *a, **k: fake_res)
        src = tmp_path / "doc.md"
        src.write_text("x", encoding="utf-8")
        monkeypatch.setattr(h.inhouse, "load",
                            lambda: [SimpleNamespace(doc_id="doc1", source=str(src))])
        args = SimpleNamespace(mode="two_pass", docs="", force=True)
        h.cmd_run(args)
        written = (out / "two_pass" / "docs" / "doc1.json").read_text(encoding="utf-8")
        assert "192.168.0.29" not in written
        assert '"host"' not in written
        assert '"allowed": true' in written          # the decision itself is kept

    @pytest.mark.parametrize("mode, two_pass", [("two_pass", True), ("free", False)])
    def test_a_run_passes_its_mode_and_leaves_the_environment_alone(
            self, tmp_path, monkeypatch, mode, two_pass):
        # The mode once went through os.environ and stayed there: every later
        # extraction of the process ran in two passes.
        h, out, _ = self._harness(tmp_path, monkeypatch)
        # The opposite of what is asked: the option must win over the environment.
        ambient = "false" if two_pass else "true"
        monkeypatch.setenv("TWO_PASS_RELATIONS", ambient)
        seen = []
        fake_res = SimpleNamespace(llm_result=None, stage_report=lambda: [])

        def fake_run(document, options):
            seen.append(options.two_pass_relations)
            return fake_res

        monkeypatch.setattr("pipeline.orchestrator.run_document", fake_run)
        monkeypatch.setattr(h.inhouse, "load",
                            lambda: [SimpleNamespace(doc_id="doc1", source="doc.md")])
        h.cmd_run(SimpleNamespace(mode=mode, docs="", force=True))
        assert seen == [two_pass]
        assert os.environ["TWO_PASS_RELATIONS"] == ambient
        recorded = json.loads((out / mode / "run.json").read_text(encoding="utf-8"))
        assert recorded["two_pass_relations"] == ("true" if two_pass else "false")

    def test_published_files_have_no_private_ips_or_machine_paths(self):
        root = Path(stage3_llm.__file__).resolve().parents[1]
        targets = [root / "evaluation" / "two_pass_964.py",
                   root / "docs" / "adr" / "0140-two-pass-relations.md"]
        for t in targets:
            text = t.read_text(encoding="utf-8")
            assert not re.search(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", text), f"IP in {t}"
            assert "/mnt/" not in text and r"C:\Users" not in text, t
            assert "/home/" not in text, t
