"""Issue #1407 — polarity-aware negative relation scoring (`v2-polarity-1407`).

100% offline: hand-crafted STIX bundles, gold fixtures, and synthetic archives.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

import pytest

from evaluation import __main__ as cli
from evaluation import bundle, inhouse
from models.schemas import AssertionStatus
from pipeline.stage3_llm import LLMEnrichmentResult, RelationshipExtracted
from pipeline.stage4_stix_mapping import build_stix_bundle
from pipeline.temporal import TemporalAssertion

U = "00000000-0000-4000-8000-0000000000{:02d}"


def _id(kind: str, n: int) -> str:
    return f"{kind}--{U.format(n)}"


def _actor(n: int, name: str, aliases: list[str] | None = None) -> dict:
    obj: dict = {"type": "threat-actor", "id": _id("threat-actor", n), "name": name}
    if aliases:
        obj["aliases"] = aliases
    return obj


def _malware(n: int, name: str) -> dict:
    return {"type": "malware", "id": _id("malware", n), "name": name}


def _rel(n: int, src: str, rtype: str, tgt: str, **extra) -> dict:
    return {
        "type": "relationship",
        "id": _id("relationship", n),
        "relationship_type": rtype,
        "source_ref": src,
        "target_ref": tgt,
        **extra,
    }


def _doc(gold: dict, layers: tuple[str, ...] = ("relations",)) -> inhouse.InhouseDoc:
    return inhouse.InhouseDoc(gold.get("doc_id", "d1"), Path("source.txt"), gold, frozenset(layers))


def _write_archive_pair(
    bundle_dir: Path,
    gold_dir: Path,
    doc_id: str,
    bundle_obj: dict,
    gold_obj: dict,
    *,
    flat_gold: bool = False,
) -> None:
    bundle_dir.mkdir(parents=True, exist_ok=True)
    (bundle_dir / f"{doc_id}.json").write_text(json.dumps(bundle_obj), encoding="utf-8")
    if flat_gold:
        gold_dir.mkdir(parents=True, exist_ok=True)
        (gold_dir / f"{doc_id}.json").write_text(json.dumps(gold_obj), encoding="utf-8")
    else:
        folder = gold_dir / doc_id
        folder.mkdir(parents=True, exist_ok=True)
        (folder / "gold.json").write_text(json.dumps(gold_obj), encoding="utf-8")


# ── bundle.project propagation & backward compatibility ──────────────────────


def test_project_propagates_assertion_metadata_in_parallel_key() -> None:
    a = _actor(1, "APT29", ["Cozy Bear"])
    m = _malware(2, "WellMess")
    b = {
        "type": "bundle",
        "id": _id("bundle", 9),
        "objects": [
            a,
            m,
            _rel(
                3,
                a["id"],
                "uses",
                m["id"],
                x_assertion_polarity="  DeNiEd ",
                x_assertion_modality="  Certain ",
                x_assertion_epoch="past",
                x_assertion_source="named_third_party",
                start_time="2020-01-01T00:00:00Z",
                stop_time="2020-12-31T00:00:00Z",
            ),
            _rel(4, a["id"], "targets", m["id"], x_assertion_polarity="weird"),
            _rel(5, a["id"], "drops", m["id"]),
        ],
    }

    proj = bundle.project(b)

    # Legacy `relations` entries keep their exact 3-key shape.
    assert proj["relations"] == [
        {"source": ["APT29", "Cozy Bear"], "type": "uses", "target": ["WellMess"]},
        {"source": ["APT29", "Cozy Bear"], "type": "targets", "target": ["WellMess"]},
        {"source": ["APT29", "Cozy Bear"], "type": "drops", "target": ["WellMess"]},
    ]
    assert len(proj["relation_assertions"]) == 3
    first, second, third = proj["relation_assertions"]
    assert first == {
        "source": ["APT29", "Cozy Bear"],
        "type": "uses",
        "target": ["WellMess"],
        "polarity": "denied",
        "raw_polarity": "denied",
        "modality": "certain",
        "epoch": "past",
        "assertion_source": "named_third_party",
        "start_time": "2020-01-01T00:00:00Z",
        "stop_time": "2020-12-31T00:00:00Z",
    }
    assert second["polarity"] is None
    assert second["raw_polarity"] == "weird"
    assert third["polarity"] is None
    assert third["raw_polarity"] is None
    assert third["modality"] is None
    assert third["epoch"] is None
    assert third["assertion_source"] is None
    assert third["start_time"] is None
    assert third["stop_time"] is None


# ── Single-triple polarity outcomes ──────────────────────────────────────────


def test_negative_relation_outcomes_for_all_single_polarities() -> None:
    a = _actor(1, "APT29")
    m = _malware(2, "WellMess")
    gold = {
        "doc_id": "d1",
        "status": "gold",
        "layers": ["relations"],
        "entities": [{"type": "threat_actor", "value": "APT29"}, {"type": "malware", "value": "WellMess"}],
        "relations": [],
        "negatives": [
            {"kind": "relation", "triple": ["APT29", "uses", "WellMess"], "denial": True},
        ],
    }
    doc = _doc(gold)

    cases = [
        ("affirmed", {"x_assertion_polarity": "affirmed"}, "affirmed_violation", 1, 0, 0, 0, 0, 0),
        ("denied", {"x_assertion_polarity": "denied"}, "properly_denied", 0, 1, 0, 0, 0, 0),
        ("absent", None, "absent", 0, 0, 1, 0, 0, 0),
        ("missing", {}, "unknown_status", 0, 0, 0, 1, 0, 0),
        ("weird", {"x_assertion_polarity": "weird"}, "unknown_status", 0, 0, 0, 1, 0, 0),
        ("hypothetical", {"x_assertion_polarity": "hypothetical"}, "unknown_status", 0, 0, 0, 1, 0, 0),
        ("uncertain", {"x_assertion_polarity": "uncertain"}, "unknown_status", 0, 0, 0, 1, 0, 0),
    ]

    for label, rel_kw, exp_outcome, exp_viol, exp_den, exp_abs, exp_unk, exp_con, exp_split in cases:
        objs = [a, m]
        if rel_kw is not None:
            objs.append(_rel(3, a["id"], "uses", m["id"], **rel_kw))
        proj = bundle.project({"objects": objs})
        scored = inhouse.score_bundle(doc, proj, lambda t: t)
        v2 = scored["negatives_v2"]
        assert v2["version"] == inhouse.NEGATIVE_SCORING_VERSION, label
        assert v2["cases"] == 1, label
        assert v2["violated"] == exp_viol, label
        assert v2["properly_denied"] == exp_den, label
        assert v2["absent"] == exp_abs, label
        assert v2["unknown_status"] == exp_unk, label
        assert v2["contradictory"] == exp_con, label
        assert v2["temporal_split"] == exp_split, label
        detail = v2["details"][0]
        assert detail["outcome"] == exp_outcome, label
        assert detail["case_kind"] == "explicit_denial", label
        if label == "weird":
            assert detail["raw_statuses"] == ["weird"]
        if label == "hypothetical":
            assert detail["raw_statuses"] == ["hypothetical"]
        # Legacy v1 keeps counting any present triple as violated.
        assert scored["negatives"]["violated"] == (0 if rel_kw is None else 1), label


# ── Alias merging & multi-assertion preservation ─────────────────────────────


def test_alias_merging_preserves_contradictory_assertions_without_overwriting() -> None:
    a1 = _actor(1, "APT29")
    a2 = _actor(2, "Cozy Bear")
    m = _malware(3, "WellMess")
    b = {
        "objects": [
            a1,
            a2,
            m,
            _rel(4, a1["id"], "uses", m["id"], x_assertion_polarity="affirmed"),
            _rel(5, a2["id"], "uses", m["id"], x_assertion_polarity="denied"),
        ]
    }
    gold = {
        "doc_id": "d-alias",
        "status": "gold",
        "layers": ["entities", "relations"],
        "entities": [
            {"type": "threat_actor", "value": "APT29", "aliases": ["Cozy Bear"]},
            {"type": "malware", "value": "WellMess"},
        ],
        "relations": [],
        "negatives": [
            {"kind": "relation", "triple": ["APT29", "uses", "WellMess"], "polarity": "denied"},
        ],
    }
    scored = inhouse.score_bundle(_doc(gold, ("entities", "relations")), bundle.project(b), lambda t: t)
    v2 = scored["negatives_v2"]
    assert v2["contradictory"] == 1
    assert v2["violated"] == 1
    assert v2["temporal_split"] == 0
    assert v2["details"][0]["outcome"] == "contradictory_same_period"
    assert sorted(v2["details"][0]["polarities"]) == ["affirmed", "denied"]


# ── Temporal split vs contradictory same/empty period ────────────────────────


def test_temporal_split_vs_same_or_unseparated_period() -> None:
    a = _actor(1, "APT29")
    m = _malware(2, "WellMess")
    gold = {
        "doc_id": "d-time",
        "status": "gold",
        "layers": ["relations"],
        "entities": [{"type": "threat_actor", "value": "APT29"}, {"type": "malware", "value": "WellMess"}],
        "relations": [],
        "negatives": [{"kind": "relation", "triple": ["APT29", "uses", "WellMess"]}],
    }
    doc = _doc(gold)

    # Disjoint non-empty periods -> temporal_split (NOT a violation)
    split_bundle = {
        "objects": [
            a,
            m,
            _rel(
                3, a["id"], "uses", m["id"],
                x_assertion_polarity="affirmed",
                start_time="2020-01-01",
                stop_time="2020-12-31",
            ),
            _rel(
                4, a["id"], "uses", m["id"],
                x_assertion_polarity="denied",
                start_time="2022-01-01",
                stop_time="2022-12-31",
            ),
        ]
    }
    s_split = inhouse.score_bundle(doc, bundle.project(split_bundle), lambda t: t)["negatives_v2"]
    assert s_split["temporal_split"] == 1
    assert s_split["contradictory"] == 0
    assert s_split["violated"] == 0
    assert s_split["details"][0]["outcome"] == "temporal_split"

    # Same period -> contradictory_same_period (violation)
    same_bundle = {
        "objects": [
            a,
            m,
            _rel(
                3, a["id"], "uses", m["id"],
                x_assertion_polarity="affirmed",
                start_time="2020-01-01",
                stop_time="2020-12-31",
            ),
            _rel(
                4, a["id"], "uses", m["id"],
                x_assertion_polarity="denied",
                start_time="2020-01-01",
                stop_time="2020-12-31",
            ),
        ]
    }
    s_same = inhouse.score_bundle(doc, bundle.project(same_bundle), lambda t: t)["negatives_v2"]
    assert s_same["contradictory"] == 1
    assert s_same["violated"] == 1
    assert s_same["details"][0]["outcome"] == "contradictory_same_period"

    # One side missing a period -> unseparated -> contradictory_same_period (violation)
    unsep_bundle = {
        "objects": [
            a,
            m,
            _rel(3, a["id"], "uses", m["id"], x_assertion_polarity="affirmed"),
            _rel(
                4, a["id"], "uses", m["id"],
                x_assertion_polarity="denied",
                start_time="2022-01-01",
                stop_time="2022-12-31",
            ),
        ]
    }
    s_unsep = inhouse.score_bundle(doc, bundle.project(unsep_bundle), lambda t: t)["negatives_v2"]
    assert s_unsep["contradictory"] == 1
    assert s_unsep["violated"] == 1
    assert s_unsep["details"][0]["outcome"] == "contradictory_same_period"


# ── Case taxonomy (`explicit_denial` vs `absent_or_ungrounded`) ──────────────


def test_negative_case_taxonomy_explicit_denial_vs_absent_or_ungrounded() -> None:
    gold = {
        "doc_id": "d-tax",
        "status": "gold",
        "layers": [],
        "negatives": [
            {"kind": "relation", "triple": ["A", "uses", "1"], "denial": True},
            {"kind": "relation", "triple": ["A", "uses", "2"], "polarity": "DENIED"},
            {"kind": "relation", "triple": ["A", "uses", "3"], "kind_detail": "explicit_denial"},
            {"kind": "relation", "triple": ["A", "uses", "4"], "reason": "Explicit denial in section 2"},
            {"kind": "relation", "triple": ["A", "uses", "5"], "why": "generic"},
            {"kind": "relation", "triple": ["A", "uses", "6"]},
            {"kind": "relation", "triple": ["A", "uses", "7"], "kind_detail": "inconclusive",
             "reason": "neither stated nor denied"},
        ],
    }
    s = inhouse.score(_doc(gold, ()), {"entities": [], "ttp_ids": [], "relations": []}, lambda t: t)
    kinds = [d["case_kind"] for d in s["negatives_v2"]["details"]]
    assert kinds == [
        "explicit_denial",
        "explicit_denial",
        "explicit_denial",
        "explicit_denial",
        "absent_or_ungrounded",
        "absent_or_ungrounded",
        "inconclusive",
    ]


# ── Positive relation scoring effect (`relations_polarity`) ─────────────────


def test_positive_relations_exclude_denied_and_report_exact_deltas() -> None:
    a = _actor(1, "APT29")
    m1 = _malware(2, "WellMess")
    m2 = _malware(3, "FalseMal")
    m3 = _malware(4, "MixedMal")
    m4 = _malware(5, "EnrichMal")

    b = {
        "objects": [
            a,
            m1,
            m2,
            m3,
            m4,
            # Stated TP, denied in prediction -> excluded in relations_polarity (tp -1, fn +1)
            _rel(6, a["id"], "uses", m1["id"], x_assertion_polarity="denied"),
            # Extra FP, denied in prediction -> excluded in relations_polarity (fp -1)
            _rel(7, a["id"], "uses", m2["id"], x_assertion_polarity="denied"),
            # Mixed affirmed + denied -> stays in relations_polarity
            _rel(8, a["id"], "uses", m3["id"], x_assertion_polarity="affirmed"),
            _rel(9, a["id"], "uses", m3["id"], x_assertion_polarity="denied"),
            # Enrichment edge, affirmed -> stays
            _rel(10, a["id"], "uses", m4["id"], x_assertion_polarity="affirmed"),
        ]
    }
    gold = {
        "doc_id": "d-pos",
        "status": "gold",
        "format": 2,
        "layers": ["relations"],
        "entities": [
            {"type": "threat_actor", "value": "APT29"},
            {"type": "malware", "value": "WellMess"},
            {"type": "malware", "value": "MixedMal"},
            {"type": "malware", "value": "EnrichMal"},
        ],
        "relations": [
            {"source": "APT29", "type": "uses", "target": "WellMess", "assertion": "stated", "quote": "q"},
            {"source": "APT29", "type": "uses", "target": "MixedMal", "assertion": "stated", "quote": "q2"},
            {
                "source": "APT29",
                "type": "uses",
                "target": "EnrichMal",
                "assertion": "enrichment",
                "provenance": {"source": "mitre-attack", "version": "19.2"},
            },
        ],
        "negatives": [],
    }
    scored = inhouse.score_bundle(_doc(gold), bundle.project(b), lambda t: t)

    # Legacy `relations` unchanged (includes denied predictions).
    legacy_st = scored["relations"]["stated"]["strict"]
    assert (legacy_st.tp, legacy_st.fp, legacy_st.fn) == (2, 2, 0)
    legacy_we = scored["relations"]["with_enrichment"]["strict"]
    assert (legacy_we.tp, legacy_we.fp, legacy_we.fn) == (3, 1, 0)

    rp = scored["relations_polarity"]
    assert rp["excluded_denied"] == 2
    pol_st = rp["stated"]["strict"]
    assert (pol_st.tp, pol_st.fp, pol_st.fn) == (1, 1, 1)
    assert rp["delta_vs_legacy"]["stated"] == {"tp": -1, "fp": -1, "fn": 1}

    pol_we = rp["with_enrichment"]["strict"]
    assert (pol_we.tp, pol_we.fp, pol_we.fn) == (2, 0, 1)
    assert rp["delta_vs_legacy"]["with_enrichment"] == {"tp": -1, "fp": -1, "fn": 1}


# ── score() mirrors score_bundle() ───────────────────────────────────────────


def test_score_path_mirrors_score_bundle_for_v2_and_relations_polarity() -> None:
    gold = {
        "doc_id": "d-mirror",
        "status": "gold",
        "format": 2,
        "layers": ["relations"],
        "relations": [
            {"source": "APT29", "type": "uses", "target": "GoodMal", "assertion": "stated", "quote": "q"},
        ],
        "negatives": [
            {"kind": "technique", "id": "T1547"},
            {"kind": "relation", "triple": ["APT29", "uses", "DeniedMal"], "denial": True},
            {"kind": "relation", "triple": ["APT29", "uses", "SplitMal"]},
        ],
    }
    pred = {
        "entities": [],
        "ttp_ids": ["T1547.001"],
        "relations": [
            {"source": "APT29", "type": "uses", "target": "GoodMal", "polarity": "affirmed"},
            {"source": "APT29", "type": "uses", "target": "DeniedMal", "polarity": "denied"},
            {
                "source": "APT29",
                "type": "uses",
                "target": "SplitMal",
                "polarity": "affirmed",
                "start_time": "2021-01-01",
                "stop_time": "2021-06-01",
            },
            {
                "source": "APT29",
                "type": "uses",
                "target": "SplitMal",
                "polarity": "denied",
                "start_time": "2023-01-01",
                "stop_time": "2023-06-01",
            },
        ],
    }
    a = _actor(1, "APT29")
    m_good = _malware(2, "GoodMal")
    m_den = _malware(3, "DeniedMal")
    m_split = _malware(4, "SplitMal")
    t_pers = {
        "type": "attack-pattern",
        "id": _id("attack-pattern", 9),
        "name": "Boot or Logon Autostart Execution",
        "external_references": [{"source_name": "mitre-attack", "external_id": "T1547.001"}],
    }
    b = {
        "objects": [
            a,
            m_good,
            m_den,
            m_split,
            t_pers,
            _rel(5, a["id"], "uses", m_good["id"], x_assertion_polarity="affirmed"),
            _rel(6, a["id"], "uses", m_den["id"], x_assertion_polarity="denied"),
            _rel(
                7, a["id"], "uses", m_split["id"],
                x_assertion_polarity="affirmed",
                start_time="2021-01-01",
                stop_time="2021-06-01",
            ),
            _rel(
                8, a["id"], "uses", m_split["id"],
                x_assertion_polarity="denied",
                start_time="2023-01-01",
                stop_time="2023-06-01",
            ),
        ]
    }
    doc = _doc(gold)
    s_run = inhouse.score(doc, pred, lambda t: t)
    s_bun = inhouse.score_bundle(doc, bundle.project(b), lambda t: t)

    assert s_run["negatives_v2"] == s_bun["negatives_v2"]
    assert s_run["negatives_v2"]["violated"] == 1  # only T1547 technique violation
    assert s_run["negatives_v2"]["properly_denied"] == 1
    assert s_run["negatives_v2"]["temporal_split"] == 1
    assert s_run["relations_polarity"]["excluded_denied"] == s_bun["relations_polarity"]["excluded_denied"] == 1
    assert s_run["relations_polarity"]["delta_vs_legacy"] == s_bun["relations_polarity"]["delta_vs_legacy"]
    assert s_run["relations_polarity"]["stated"]["strict"] == s_bun["relations_polarity"]["stated"]["strict"]


# ── Offline archived bundle replay ───────────────────────────────────────────


def test_compare_archived_bundles_v1_v2_changed_and_zero_diff(tmp_path: Path) -> None:
    a = _actor(1, "APT29")
    m = _malware(2, "WellMess")

    # 1. Changed case (denied negative relation violated in v1, properly_denied in v2)
    b1 = tmp_path / "b_changed"
    g1 = tmp_path / "g_changed"
    _write_archive_pair(
        b1,
        g1,
        "doc1",
        {"objects": [a, m, _rel(3, a["id"], "uses", m["id"], x_assertion_polarity="denied")]},
        {
            "doc_id": "doc1",
            "status": "gold",
            "format": 2,
            "layers": ["relations"],
            "entities": [{"type": "threat_actor", "value": "APT29"}, {"type": "malware", "value": "WellMess"}],
            "relations": [],
            "negatives": [{"kind": "relation", "triple": ["APT29", "uses", "WellMess"], "denial": True}],
        },
    )
    rep_changed = inhouse.compare_archived_bundles_v1_v2(b1, g1, lambda t: t)
    assert rep_changed["version"] == inhouse.NEGATIVE_SCORING_VERSION
    assert rep_changed["documents"] == 1
    assert rep_changed["summary"]["v1"]["violated"] == 1
    assert rep_changed["summary"]["v2"]["violated"] == 0
    assert rep_changed["summary"]["v2"]["properly_denied"] == 1
    assert rep_changed["summary"]["v2"]["excluded_denied"] == 1
    assert rep_changed["summary"]["delta"]["violated"] == -1
    assert rep_changed["summary"]["delta"]["relations_stated"] == {"tp": 0, "fp": -1, "fn": 0}
    assert rep_changed["summary"]["changed_case_count"] == 1
    assert rep_changed["summary"]["no_diff"] is False
    assert rep_changed["changed_cases"][0]["v2_outcome"] == "properly_denied"

    # 2. Zero-diff case (flat gold layout, only affirmed violation)
    b2 = tmp_path / "b_zero"
    g2 = tmp_path / "g_zero"
    _write_archive_pair(
        b2,
        g2,
        "doc2",
        {"objects": [a, m, _rel(3, a["id"], "uses", m["id"], x_assertion_polarity="affirmed")]},
        {
            "doc_id": "doc2",
            "status": "gold",
            "format": 2,
            "layers": ["relations"],
            "entities": [{"type": "threat_actor", "value": "APT29"}, {"type": "malware", "value": "WellMess"}],
            "relations": [],
            "negatives": [{"kind": "relation", "triple": ["APT29", "uses", "WellMess"]}],
        },
        flat_gold=True,
    )
    rep_zero = inhouse.compare_archived_bundles_v1_v2(b2, g2, lambda t: t)
    assert rep_zero["documents"] == 1
    assert rep_zero["summary"]["v1"]["violated"] == 1
    assert rep_zero["summary"]["v2"]["violated"] == 1
    assert rep_zero["summary"]["delta"]["violated"] == 0
    assert rep_zero["summary"]["changed_case_count"] == 0
    assert rep_zero["summary"]["no_diff"] is True
    assert rep_zero["changed_cases"] == []
    assert rep_zero["per_case"][0]["v2_outcome"] == "affirmed_violation"
    assert rep_zero["unmatched_bundles"] == []


# ── A bundle the pipeline wrote ──────────────────────────────────────────────

GOLD_NIGHTBELL = {
    "doc_id": "d1", "annotator": "x", "annotated_at": "2026-12-26", "guide_version": "2", "status": "gold",
    "format": inhouse.GOLD_FORMAT, "layers": ["relations"], "iocs": [], "techniques": [], "relations": [],
    "entities": [{"type": "threat_actor", "value": "APT29"}, {"type": "malware", "value": "Nightbell"}],
    "negatives": [{"kind": "relation", "triple": ["APT29", "uses", "Nightbell"], "why": "negated"}],
}


def _claim(actor: str = "APT29", years: tuple[str, str] | None = None, **assertion) -> RelationshipExtracted:
    # an exact instant: the only date that Stage 4 writes in start_time by default (ADR-0063)
    times = [TemporalAssertion(role=role, time_text=year, value=f"{year}-01-01T00:00:00+00:00", precision="instant",
                               status="verified")
             for role, year in zip(("start", "end"), years or (), strict=False)]
    return RelationshipExtracted(source_value=actor, relationship_type="uses", target_value="Nightbell", times=times,
                                 assertion=AssertionStatus(**assertion))


def _mapped(*claims: RelationshipExtracted) -> dict:
    llm = LLMEnrichmentResult(threat_actors=sorted({c.source_value for c in claims}), malware_families=["Nightbell"],
                              relationships=list(claims))
    return json.loads(build_stix_bundle([], llm, "issue-1407").serialize())


def _pipeline_bundle(**assertion) -> dict:
    return _mapped(_claim(**assertion))


def _outcome(written: dict, gold: dict | None = None) -> dict:
    return inhouse.score_bundle(_doc(gold or GOLD_NIGHTBELL), bundle.project(written), lambda t: t)


def test_every_status_stage_4_writes_is_read_back() -> None:
    written = _pipeline_bundle(polarity="denied", modality="probable", epoch="past", source="named_third_party",
                               source_name="Vendor Z")
    [sro] = [o for o in written["objects"] if o["type"] == "relationship"]
    names = {"x_assertion_polarity": "polarity", "x_assertion_modality": "modality", "x_assertion_epoch": "epoch",
             "x_assertion_source": "assertion_source"}
    assert {k for k in sro if k.startswith("x_assertion_")} == set(names)       # a new one must be read too
    [read] = bundle.project(written)["relation_assertions"]
    assert {k: read[v] for k, v in names.items()} == {k: sro[k] for k in names}

    scored = inhouse.score_bundle(_doc(GOLD_NIGHTBELL), bundle.project(written), lambda t: t)
    [detail] = scored["negatives_v2"]["details"]
    assert detail["outcome"] == "properly_denied"
    assert detail["unscored"] == [{"modality": "probable", "epoch": "past", "assertion_source": "named_third_party"}]


def test_only_the_polarity_moves_a_verdict() -> None:
    for extra in ({}, {"modality": "hypothetical", "modality_word": "may"}, {"epoch": "past"},
                  {"source": "named_third_party", "source_name": "Vendor Z"}):
        scored = inhouse.score_bundle(_doc(GOLD_NIGHTBELL), bundle.project(_pipeline_bundle(**extra)), lambda t: t)
        assert scored["negatives_v2"]["details"][0]["outcome"] == "affirmed_violation", extra


def test_a_statement_and_a_denial_through_stage_4_are_scored_as_the_statement() -> None:
    """Stage 4 ships one relationship for the two (ADR-0156): the score sees no contradiction."""
    stated, denied = _claim(years=("2022", "2023")), _claim("Cozy Bear", years=("2025", "2026"), polarity="denied")
    for claims in ((stated, denied), (denied, stated)):
        written = _mapped(*claims)
        assert len([o for o in written["objects"] if o["type"] == "relationship"]) == 1
        [detail] = _outcome(written)["negatives_v2"]["details"]
        assert (detail["outcome"], detail["polarities"]) == ("affirmed_violation", ["affirmed"])


@pytest.mark.parametrize(("denied_years", "outcome"), [(("2025", "2026"), "temporal_split"),
                                                       (("2022", "2023"), "contradictory_same_period"),
                                                       (None, "contradictory_same_period")])
def test_the_periods_stage_4_writes_are_those_the_score_compares(denied_years, outcome) -> None:
    """An analyst or a supplied bundle can hold both relationships: each one is as Stage 4 writes it."""
    written = _mapped(_claim(years=("2022", "2023")))
    other = _mapped(_claim(years=denied_years, polarity="denied"))
    [stated] = [o for o in written["objects"] if o["type"] == "relationship"]
    [denial] = [o for o in other["objects"] if o["type"] == "relationship"]
    assert stated["start_time"].startswith("2022") and ("start_time" in denial) == (denied_years is not None)
    written["objects"].append({**denial, "id": _id("relationship", 99), "source_ref": stated["source_ref"],
                               "target_ref": stated["target_ref"]})
    [detail] = _outcome(written)["negatives_v2"]["details"]
    assert detail["outcome"] == outcome


def test_a_denial_from_stage_4_is_no_true_positive() -> None:
    gold = {**GOLD_NIGHTBELL, "negatives": [], "relations": [
        {"source": "APT29", "type": "uses", "target": "Nightbell", "quote": "q"}]}
    for polarity, legacy, current in (("affirmed", 1, 1), ("denied", 1, 0)):
        scored = _outcome(_pipeline_bundle(polarity=polarity), gold)
        assert scored["relations"]["stated"]["strict"].tp == legacy
        assert scored["relations_polarity"]["stated"]["strict"].tp == current, polarity


def test_a_doubtful_denial_is_still_a_denial() -> None:
    written = _pipeline_bundle(polarity="denied", modality="hypothetical", modality_word="may")
    scored = inhouse.score_bundle(_doc(GOLD_NIGHTBELL), bundle.project(written), lambda t: t)
    assert scored["negatives_v2"]["details"][0]["outcome"] == "properly_denied"


@pytest.mark.parametrize(("name", "message"), [("..", "invalid run name"), ("a/b", "invalid run name"),
                                              ("empty", "no bundle of empty has a gold file")])
def test_the_replay_command_refuses_a_run_it_cannot_replay(tmp_path, monkeypatch, name, message) -> None:
    (tmp_path / "inhouse-runs" / "empty").mkdir(parents=True)
    (tmp_path / "inhouse-runs" / "empty" / "run.json").write_text("{}", encoding="utf-8")
    monkeypatch.setattr(cli, "OUT", tmp_path)
    monkeypatch.setattr(cli, "_canonical_fn", lambda _release: (lambda t: t, None))
    with pytest.raises(SystemExit, match=message):
        cli.cmd_inhouse_negatives(argparse.Namespace(name=name))


def test_the_replay_command_names_no_report(tmp_path, monkeypatch, capsys) -> None:
    run = tmp_path / "inhouse-runs" / "r1"
    _write_archive_pair(run / "bundles", tmp_path / "inhouse", "secret-report", _pipeline_bundle(polarity="denied"),
                        {**GOLD_NIGHTBELL, "doc_id": "secret-report"})
    (run / "run.json").write_text("{}", encoding="utf-8")
    monkeypatch.setattr(cli, "OUT", tmp_path)
    monkeypatch.setattr(inhouse, "ROOT", tmp_path / "inhouse")
    monkeypatch.setattr(cli, "_canonical_fn", lambda _release: (lambda t: t, None))
    cli.cmd_inhouse_negatives(argparse.Namespace(name="r1"))
    out = capsys.readouterr().out
    assert "| 1.1 | relation | violated | ok | properly_denied |" in out
    assert "secret-report" not in out and "Nightbell" not in out
