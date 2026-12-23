"""Issue #1149 / ADR-0144 — a `confidence` on every exported SDO.

OpenCTI applies an import's change to a stored object only when the applied
confidence — min(the import's confidence, the importing user's maximum) — is at
least the stored object's confidence (ADR-0090 §6). Measured live on OpenCTI
7.261215.0 (ADR-0144 §Measurement): an SDO imported **without** `confidence` by an
admin (max 100) renames, re-describes and re-aliases an object curated at 90;
the same import with `confidence: 10` changes nothing. So the export stamps a
confidence of its own on every SDO it builds from a review row
(`pipeline/bundle_export.py`), computed from the row: review decision, source,
mentions — a bounded policy value, never a measured probability (#934).

These tests pin the calculation, the stamping (SDOs only, baseline objects
untouched — ADR-0090 I2 in enrich mode), and the protection: a less sure bundle
cannot rewrite a better curated object.
"""

from __future__ import annotations

import json

import pytest

from models.schemas import EntityType, Mention, RawEntity
from pipeline import bundle_export as be
from pipeline.bundle_ledger import MappingLedger
from pipeline.object_mentions import mentions_to_json
from pipeline.stage3_llm import LLMEnrichmentResult
from pipeline.stage4_stix_mapping import build_stix_bundle


def _row(value: str, entity_type: str, *, source: str = "llm", conf: float = 0.9,
         accepted: int | None = None, held_reason: str | None = None,
         decision_origin: str | None = None, mentions: int = 0) -> dict:
    """An `entities` row as the finalize reads it (`SELECT *`), mentions as JSON."""
    return {
        "value": value,
        "entity_type": entity_type,
        "confidence": conf,
        "source": source,
        "accepted": accepted,
        "held_reason": held_reason,
        "decision_origin": decision_origin,
        "mentions_json": (mentions_to_json([Mention(start=0, end=1, sentence="s")] * mentions)
                          if mentions else None),
    }


# ── The calculation (ADR-0144 decision 1-4) ────────────────────────────────

def test_a_human_acceptance_ships_at_95():
    assert be.sdo_confidence(_row("APT29", "threat_actor", source="llm", accepted=1,
                                  decision_origin="human")) == 95
    assert be.sdo_confidence(_row("APT29", "threat_actor", source="gazetteer", accepted=1,
                                  decision_origin="human_bulk")) == 95


def test_a_rejected_row_would_ship_at_10():
    assert be.sdo_confidence(_row("APT29", "threat_actor", accepted=0,
                                  decision_origin="human")) == 10


@pytest.mark.parametrize("source, mentions, expected", [
    ("gazetteer", 0, 80), ("gazetteer", 1, 85), ("gazetteer", 2, 89),   # cap 89
    ("cyner", 5, 89),                                                   # cap 89
    ("llm", 0, 30),                                                     # uncited: "no proof" (#966)
    ("llm", 1, 55), ("llm", 3, 65), ("llm", 4, 69),                     # cap 69
    ("spacy", 0, 40), ("spacy", 1, 45), ("gliner", 10, 59),              # cap 59
    ("figure:3", 2, 50), ("", 0, 40), ("unknown-source", 1, 45),         # fails closed at 40
])
def test_confidence_by_source_and_mentions(source, mentions, expected):
    row = _row("X", "threat_actor", source=source, mentions=mentions)
    assert be.sdo_confidence(row) == expected
    assert 0 <= be.sdo_confidence(row) <= 100


def test_no_non_human_source_reaches_the_auto_accept_tier():
    # ADR-0134's policy, applied to SDOs: below AUTO_ACCEPT_LEVEL (0.90).
    for source in ("gazetteer", "cyner", "llm", "spacy", "semantic", "ioc", "alias_list", "figure:9", ""):
        for mentions in (0, 1, 5, 50):
            row = _row("X", "threat_actor", source=source, mentions=mentions)
            assert be.sdo_confidence(row) < 90, (source, mentions)


def test_a_row_without_the_new_columns_still_scores():
    # A row stored before mentions_json/decision_origin existed (old builds).
    assert be.sdo_confidence({"value": "X", "entity_type": "tool", "source": "gazetteer",
                             "accepted": None}) == 80


# ── The ledger matching ──────────────────────────────────────────────────────

def _ledger_with(entries: list[dict]) -> dict:
    return {"objects": {}, "entities": entries, "relationships": [], "removed": []}


def test_confidence_map_matches_ledger_entries_to_rows():
    ledger = _ledger_with([
        {"value": "APT29", "entity_type": "threat_actor", "outcome": "emitted",
         "stix_id": "threat-actor--aaaa"},
        {"value": "WellMess", "entity_type": "malware", "outcome": "merged",
         "stix_id": "malware--bbbb"},
        {"value": "Ghost", "entity_type": "malware", "outcome": "dropped",   # dropped: no object
         "reason": "not_in_llm_lists"},
    ])
    rows = [_row("APT29", "threat_actor", source="gazetteer", mentions=1),
            _row("WellMess", "malware", source="llm", mentions=0)]
    assert be.sdo_confidence_map(ledger, rows) == {
        "threat-actor--aaaa": 85,   # gazetteer 80 + 5
        "malware--bbbb": 30,       # llm, no mention
    }


def test_an_alias_merge_keeps_the_highest_confidence():
    ledger = _ledger_with([
        {"value": "apt29", "entity_type": "threat_actor", "outcome": "merged",
         "stix_id": "intrusion-set--cccc"},
        {"value": "APT29", "entity_type": "threat_actor", "outcome": "emitted",
         "stix_id": "intrusion-set--cccc"},
    ])
    rows = [_row("apt29", "threat_actor", source="llm", mentions=0),
            _row("APT29", "threat_actor", source="gazetteer", mentions=2)]
    assert be.sdo_confidence_map(ledger, rows) == {"intrusion-set--cccc": 89}


def test_status_map_from_ledger_attaches_sdo_confidence_to_the_entries():
    ledger = _ledger_with([
        {"value": "APT29", "entity_type": "threat_actor", "outcome": "emitted",
         "stix_id": "intrusion-set--dddd"},
    ])
    rows = [_row("APT29", "threat_actor", source="gazetteer", mentions=1,
                 accepted=1, decision_origin="human")]
    status = be.status_map_from_ledger(ledger, rows, [])
    assert status == {"intrusion-set--dddd": "human"}
    assert ledger["entities"][0]["sdo_confidence"] == 95


# ── The stamping ──────────────────────────────────────────────────────────────

def _doc() -> dict:
    return {"type": "bundle", "id": "bundle--eeee", "objects": [
        {"type": "threat-actor", "id": "threat-actor--1111", "name": "ZzActor",
         "created": "2026-01-01T00:00:00.000Z", "modified": "2026-01-01T00:00:00.000Z"},
        {"type": "ipv4-addr", "id": "ipv4-addr--2222", "value": "203.0.113.7"},
        {"type": "relationship", "id": "relationship--3333", "relationship_type": "uses",
         "source_ref": "threat-actor--1111", "target_ref": "ipv4-addr--2222", "confidence": 80},
        {"type": "report", "id": "report--4444", "name": "r",
         "published": "2026-01-01T00:00:00.000Z", "object_refs": ["threat-actor--1111"]},
    ]}


def _ledger() -> dict:
    return {"objects": {}, "relationships": [], "removed": [], "entities": [
        {"value": "ZzActor", "entity_type": "threat_actor", "outcome": "emitted",
         "stix_id": "threat-actor--1111", "sdo_confidence": 55},
    ]}


def test_stamp_sets_confidence_on_sdos_only():
    doc = _doc()
    out = be.stamp_export_props(doc, mode="all", ledger=_ledger())
    actor, sco, rel, report = out["objects"]
    assert actor["confidence"] == 55                 # SDO from a row: stamped
    assert "confidence" not in sco                  # SCO: never
    assert rel["confidence"] == 80                    # SRO: Stage 4's own score, untouched
    assert "confidence" not in report                # Report: no row, no stamp
    assert report["x_ctiparsor_export_mode"] == "all"


def test_stamp_never_touches_a_baseline_object_confidence():
    # Enrich mode (ADR-0090 I2): the object kept from the analyst's baseline ships
    # as received — its confidence 85 is not overwritten even though the ledger
    # ties a row to it.
    doc = _doc()
    doc["objects"][0]["confidence"] = 85              # as received from the baseline
    ledger = _ledger()
    ledger["objects"] = {"threat-actor--1111": {"origin": "baseline", "status": "kept"}}
    out = be.stamp_export_props(doc, mode="all", ledger=ledger)
    assert out["objects"][0]["confidence"] == 85
    assert "x_ctiparsor_review_status" not in out["objects"][0]


def test_a_ctiparsor_object_next_to_a_baseline_one_is_stamped():
    doc = _doc()
    doc["objects"].append({"type": "malware", "id": "malware--5555", "name": "ZzMal",
                           "created": "2026-01-01T00:00:00.000Z",
                           "modified": "2026-01-01T00:00:00.000Z"})
    doc["objects"][0]["confidence"] = 85
    ledger = _ledger()
    ledger["objects"] = {"threat-actor--1111": {"origin": "baseline"}}
    ledger["entities"].append({"value": "ZzMal", "entity_type": "malware",
                                "outcome": "emitted", "stix_id": "malware--5555",
                                "sdo_confidence": 30})
    out = be.stamp_export_props(doc, mode="all", ledger=ledger)
    assert out["objects"][0]["confidence"] == 85     # baseline: as received
    assert out["objects"][4]["confidence"] == 30      # CTIParsor's own: stamped


# ── End to end: Stage 4 → ledger → rows → stamp (what finalize does) ─────

def _finalize_style(entities: list[RawEntity], llm: LLMEnrichmentResult,
                    rows: list[dict], mode: str = "all") -> dict:
    ledger = MappingLedger()
    bundle = build_stix_bundle(entities, llm, "report-1149", report_text="ZzActor1149 runs WellMess",
                               ledger=ledger)
    doc = json.loads(bundle.serialize())
    ledger_dict = ledger.to_dict()
    status_map = be.status_map_from_ledger(ledger_dict, rows, [])
    be.stamp_export_props(doc, mode=mode, status_map=status_map, ledger=ledger_dict)
    return doc


def _sdo(doc: dict, stix_type: str, name: str) -> dict:
    hits = [o for o in doc["objects"]
            if o.get("type") == stix_type and o.get("name") == name]
    assert len(hits) == 1, f"expected one {stix_type} named {name!r}"
    return hits[0]


def test_an_llm_actor_ships_with_its_row_confidence():
    llm = LLMEnrichmentResult(threat_actors=["ZzActor1149"], malware_families=["WellMess"])
    rows = [_row("ZzActor1149", "threat_actor", source="llm", mentions=1),
            _row("WellMess", "malware", source="llm", mentions=0)]
    doc = _finalize_style([], llm, rows)
    assert _sdo(doc, "threat-actor", "ZzActor1149")["confidence"] == 55   # llm 50 + 5
    assert _sdo(doc, "malware", "WellMess")["confidence"] == 30         # llm, uncited


def test_a_gazetteer_actor_ships_below_the_auto_accept_tier():
    llm = LLMEnrichmentResult(threat_actors=["ZzActor1149"])
    rows = [_row("ZzActor1149", "threat_actor", source="gazetteer", mentions=10)]
    doc = _finalize_style([], llm, rows)
    assert _sdo(doc, "threat-actor", "ZzActor1149")["confidence"] == 89  # capped below 90


def test_a_human_accepted_row_ships_at_95():
    llm = LLMEnrichmentResult(threat_actors=["ZzActor1149"])
    rows = [_row("ZzActor1149", "threat_actor", source="llm", mentions=1,
                 accepted=1, decision_origin="human")]
    doc = _finalize_style([], llm, rows)
    actor = _sdo(doc, "threat-actor", "ZzActor1149")
    assert actor["confidence"] == 95
    assert actor["x_ctiparsor_review_status"] == "human"


def test_a_raw_entity_sdo_ships_with_its_row_confidence():
    ents = [RawEntity(value="FrostSet", entity_type=EntityType.INTRUSION_SET,
                      source="gazetteer", confidence=1.0,
                      mentions=[Mention(start=0, end=8, sentence="s")])]
    rows = [_row("FrostSet", "intrusion_set", source="gazetteer", mentions=1)]
    doc = _finalize_style(ents, LLMEnrichmentResult(), rows)
    assert _sdo(doc, "intrusion-set", "FrostSet")["confidence"] == 85


# ── The protection, as OpenCTI applies it (the import test) ───────────────────

def _opencti_rewrites(import_conf: int | None, user_max: int, stored_conf: int) -> bool:
    """OpenCTI's upsert rule (ADR-0090 §6, `controlUpsertInputWithUserConfidence`):
    the applied confidence is the import's confidence capped by the importing
    user's maximum — with no confidence on the import, the user's maximum
    applies — and the change is made when it is at least the stored confidence.
    Measured live on 7.261215.0, ADR-0144 §Measurement steps 2, 3, 5, 6."""
    applied = user_max if import_conf is None else min(import_conf, user_max)
    return applied >= stored_conf


def test_a_less_sure_bundle_no_longer_rewrites_a_curated_object():
    llm = LLMEnrichmentResult(threat_actors=["ZzActor1149"])
    rows = [_row("ZzActor1149", "threat_actor", source="llm", mentions=1)]
    doc = _finalize_style([], llm, rows)
    actor = _sdo(doc, "threat-actor", "ZzActor1149")

    stored_conf, admin_max = 90, 100          # the analyst's curated object; an admin imports
    # before #1149 the SDO carried no confidence: the admin's maximum applied, and
    # the curated object was renamed/re-described (measured, step 2):
    assert _opencti_rewrites(None, admin_max, stored_conf)
    # with the ADR-0144 stamp the same import applies 55 < 90: nothing changes
    # (the measured step 3):
    assert not _opencti_rewrites(actor["confidence"], admin_max, stored_conf)
    assert actor["confidence"] == 55


def test_a_max50_user_could_not_rewrite_either_way():
    llm = LLMEnrichmentResult(threat_actors=["ZzActor1149"])
    rows = [_row("ZzActor1149", "threat_actor", source="llm", mentions=1)]
    doc = _finalize_style([], llm, rows)
    actor = _sdo(doc, "threat-actor", "ZzActor1149")
    assert not _opencti_rewrites(None, 50, 90)           # measured step 5
    assert not _opencti_rewrites(actor["confidence"], 50, 90)
    assert _opencti_rewrites(95, 100, 90)                # measured step 6: a higher explicit
    assert actor["confidence"] < 90                      # confidence still would


def test_relations_keep_stage4s_score_and_scos_get_none():
    ents = [RawEntity(value="203.0.113.7", entity_type=EntityType.IPV4, source="ioc",
                      confidence=1.0)]
    llm = LLMEnrichmentResult(threat_actors=["ZzActor1149"],
                             relationships=[])  # no row-backed edges here
    rows = [_row("ZzActor1149", "threat_actor", source="llm", mentions=1),
            _row("203.0.113.7", "ipv4", source="ioc", mentions=1)]
    doc = _finalize_style(ents, llm, rows)
    for obj in doc["objects"]:
        if obj["type"] == "ipv4-addr":
            assert "confidence" not in obj
        if obj["type"] == "relationship":
            assert isinstance(obj.get("confidence"), int)   # Stage 4's own, untouched
