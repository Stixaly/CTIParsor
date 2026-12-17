"""Issue #934 — reliability curve of the confidence, tranche 90-100 of relations.

Red-first tests for the feature branch:

- `evaluation/calibration.py` — the pure measurement: confidence tranches,
  the per-layer / per-production-source table with denominators, the ECE, the
  auto-accept count at 0.90, and the before/after of a correction applied to
  recorded scores (`python -m evaluation calibration`, new module only plus the
  subparser in `evaluation/__main__.py`);
- `pipeline/calibration.py` — the score policy added on top of ADR-0051: the
  confidence cap by production mode (`cap_confidence`) and the isotonic score
  table (`apply_score_table`), both pure;
- the wiring: `python -m evaluation calibration` is a registered subcommand, and
  Stage 4b's inferred edges carry a capped confidence.
"""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from evaluation import calibration as calib
from pipeline.calibration import (
    MODE_CONFIDENCE_CAP,
    apply_score_table,
    cap_confidence,
    isotonic_blocks,
)
from pipeline.decisions import AUTO_ACCEPT_LEVEL
from pipeline.stage4b_graph_completion import _make_inferred_rel

ROOT = Path(__file__).resolve().parent.parent


# ── tranches ─────────────────────────────────────────────────────────────────

def test_bucket_label_labels_tranches_on_the_0_100_scale():
    assert calib.bucket_label(None) == "none"
    assert calib.bucket_label(0.0) == "0-9"
    assert calib.bucket_label(1.0) == "0-9"              # 1% stays 1%, never rescaled
    assert calib.bucket_label(89.9) == "80-89"
    assert calib.bucket_label(90) == "90-100"            # the auto-accept tier
    assert calib.bucket_label(95) == "90-100"
    assert calib.bucket_label(80) == "80-89"
    assert calib.bucket_label(7) == "0-9"
    assert calib.bucket_label(100) == "90-100"


def test_normalize_confidence_accepts_both_scales():
    assert calib.normalize_confidence(0.9) == pytest.approx(90.0)
    assert calib.normalize_confidence(90) == pytest.approx(90.0)
    assert calib.normalize_confidence(None) is None
    assert calib.normalize_confidence(1) == pytest.approx(100.0)


def test_bundle_confidence_keeps_the_stix_0_100_scale_verbatim():
    # a bundle relationship carries 0-100: a recorded 1 is 1%, never 100%
    assert calib.bundle_confidence(1) == pytest.approx(1.0)
    assert calib.bucket_label(calib.bundle_confidence(1)) == "0-9"
    assert calib.bundle_confidence(90) == pytest.approx(90.0)
    assert calib.bundle_confidence(None) is None
    assert calib.bundle_confidence(float("nan")) is None
    assert calib.bundle_confidence(250) == pytest.approx(100.0)   # clamped, not rescaled
    items = [_item("relations", "transitive", calib.bundle_confidence(1), False, "low")]
    assert calib.auto_accept(items, level=AUTO_ACCEPT_LEVEL * 100)["n"] == 0


# ── the table, with denominators ─────────────────────────────────────────────

def _item(layer, source, conf, correct, key="k", doc="d"):
    return calib.Item(layer=layer, source=source, confidence=conf,
                      correct=correct, doc_id=doc, key=key)


def test_table_groups_by_layer_source_tranche_with_denominators():
    items = [
        _item("relations", "stated", 95, True, "a"),
        _item("relations", "stated", 92, False, "b"),
        _item("relations", "attack-reference", 90, False, "c"),
        _item("relations", "attack-reference", None, False, "d"),
        _item("malware", "cyner", 97, True, "e"),          # 0-100 scale
    ]
    rows = calib.table(items)
    by = {(r["layer"], r["source"], r["bucket"]): r for r in rows}
    r = by[("relations", "stated", "90-100")]
    assert (r["n"], r["correct"]) == (2, 1)
    assert r["precision"] == pytest.approx(0.5)
    assert r["mean_confidence"] == pytest.approx(93.5)
    assert by[("relations", "attack-reference", "90-100")]["n"] == 1
    assert by[("relations", "attack-reference", "none")]["n"] == 1
    assert by[("malware", "cyner", "90-100")]["n"] == 1
    # every row carries its denominator
    assert all(r["n"] >= 1 and 0.0 <= r["precision"] <= 1.0 for r in rows)


def test_ece_is_the_confidence_weighted_gap():
    # two tranches: 90-100 with precision 0.5 (mean conf 95), 0-9 with precision 1.0
    items = ([_item("relations", "stated", 95, i < 1, f"hi{i}") for i in range(2)]
             + [_item("relations", "stated", 5, True, f"lo{i}") for i in range(2)])
    layer = calib.layer_summary(items, "relations")
    assert layer["n"] == 4
    # ECE = 2/4*|0.5-0.95| + 2/4*|1.0-0.05| = 0.225 + 0.475 = 0.70
    assert layer["ece"] == pytest.approx(0.70, abs=1e-9)


def test_layer_summary_reports_none_tranche_separately():
    items = [_item("relations", "co_mention", None, False, "a"),
             _item("relations", "co_mention", 85, True, "b")]
    layer = calib.layer_summary(items, "relations")
    assert layer["n"] == 2
    rows = [r for r in calib.table(items) if r["layer"] == "relations"]
    assert {r["bucket"] for r in rows} == {"none", "80-89"}


# ── auto-accept at 0.90 ──────────────────────────────────────────────────────

def test_auto_accept_counts_and_precision_at_the_level():
    items = [
        _item("relations", "stated", 95, True, "a"),
        _item("relations", "stated", 90, False, "b"),
        _item("relations", "attack-reference", 90, False, "c"),
        _item("iocs", "ioc", 100, True, "d"),
        _item("relations", "co_mention", None, False, "e"),   # no score: not counted
        _item("malware", "cyner", 85, True, "f"),               # below the tier
    ]
    aa = calib.auto_accept(items, level=AUTO_ACCEPT_LEVEL * 100)
    assert aa["n"] == 4            # 95, 90, 90 and 100 are at or above the tier
    assert aa["correct"] == 2
    assert aa["precision"] == pytest.approx(0.5)
    assert aa["by_layer"]["relations"]["n"] == 3
    assert aa["by_layer"]["iocs"]["n"] == 1
    assert "none" not in aa["by_bucket"] or aa["by_bucket"]["none"]["n"] == 0


# ── the score policy: cap by production mode ────────────────────────────────

def test_cap_confidence_leaves_stated_modes_and_low_scores_alone():
    assert cap_confidence(0.95, "stated") == pytest.approx(0.95)
    assert cap_confidence(0.95, "based-on") == pytest.approx(0.95)
    assert cap_confidence(0.80, "attack-reference") == pytest.approx(0.80)


def test_cap_confidence_caps_inferred_modes_below_the_auto_accept_tier():
    for mode in MODE_CONFIDENCE_CAP:
        capped = cap_confidence(1.0, mode)
        assert capped < AUTO_ACCEPT_LEVEL, mode
        assert capped == pytest.approx(MODE_CONFIDENCE_CAP[mode])
    assert cap_confidence(0.9, "transitive") < AUTO_ACCEPT_LEVEL
    assert cap_confidence(0.9, "attack-reference") < AUTO_ACCEPT_LEVEL


def test_apply_score_table_maps_through_the_isotonic_fit():
    # scores 0.5 (0/2 correct) and 0.9 (2/2 correct): the fit is a step at 0.9
    blocks = isotonic_blocks([(0.5, False), (0.5, False), (0.9, True), (0.9, True)])
    assert apply_score_table(blocks, 0.5) == pytest.approx(0.0)
    assert apply_score_table(blocks, 0.9) == pytest.approx(1.0)
    assert apply_score_table([], 0.7) == pytest.approx(0.7)   # no fit: identity


def test_before_after_applies_caps_and_tables_to_recorded_scores():
    items = [
        _item("relations", "stated", 95, True, "a"),
        _item("relations", "transitive", 90, False, "b"),
        _item("relations", "attack-reference", None, False, "c"),
    ]
    after = calib.apply_correction(items, mode_caps=MODE_CONFIDENCE_CAP)
    by_key = {i.key: i for i in after}
    assert by_key["a"].confidence == pytest.approx(95.0)          # stated: untouched
    b_conf = by_key["b"].confidence
    assert b_conf is not None
    assert b_conf == pytest.approx(MODE_CONFIDENCE_CAP["transitive"] * 100)
    assert b_conf < AUTO_ACCEPT_LEVEL * 100
    assert by_key["c"].confidence is None                          # no score stays no score
    # the 90-100 tranche after correction holds the stated row only
    aa = calib.auto_accept(after, level=AUTO_ACCEPT_LEVEL * 100)
    assert aa["n"] == 1 and aa["correct"] == 1


# ── production mode of a bundle relationship ────────────────────────────────

def test_relation_mode_reads_the_provenance_properties():
    assert calib.relation_mode({"x_inference_rule": "attack-reference:G0016>S0002"}) == "attack-reference"
    assert calib.relation_mode({"x_inference_rule": "transitive:uses+indicates"}) == "transitive"
    assert calib.relation_mode({"x_policy_rule": "actor_target"}) == "policy_pin"
    assert calib.relation_mode({"x_evidence_text": "APT44 used SOURGRAPES."}) == "stated"
    desc = ("**Why:** The report names **APT44** as a threat actor and **Ukraine** as a target. "
            "It is the only threat actor the report names, so CTIParsor links it to "
            "every target the report names; the report may not say so in one sentence.")
    assert calib.relation_mode({"description": desc}) == "co_mention_targets"
    desc2 = "**Why:** The report associates the indicator value **x.exe** with **APT44**."
    assert calib.relation_mode({"description": desc2}) == "indicator_association"
    assert calib.relation_mode({"description": "**Why:** something else"}) == "other"


# ── stage 4b ships capped inferred edges ─────────────────────────────────────

def test_make_inferred_rel_caps_the_confidence_of_inferred_edges():
    a = {"id": "malware--d6e98ef9-f6e4-5e50-83ff-f2fbb3463a86", "type": "malware"}
    b = {"id": "tool--dda5c4d7-20c9-532e-8982-4ae395e4b2ae", "type": "tool"}
    rel = _make_inferred_rel(a, "uses", b, 0.99, "attack-reference:G0016>S0002", ["p1"])
    assert rel["confidence"] < AUTO_ACCEPT_LEVEL * 100
    assert rel["confidence"] == round(MODE_CONFIDENCE_CAP["attack-reference"] * 100)
    rel2 = _make_inferred_rel(a, "uses", b, 0.99, "transitive:uses+indicates", ["p1"])
    assert rel2["confidence"] < AUTO_ACCEPT_LEVEL * 100
    rel3 = _make_inferred_rel(a, "uses", b, 0.5, "transitive:uses+indicates", ["p1"])
    assert rel3["confidence"] == 50          # below the cap: unchanged


# ── the command is registered ────────────────────────────────────────────────

def test_python_m_evaluation_calibration_is_a_subcommand():
    proc = subprocess.run(
        [sys.executable, "-m", "evaluation", "calibration", "--help"],
        cwd=ROOT, capture_output=True, text=True, timeout=120,
        env={"PATH": "/usr/bin:/bin", "SKIP_HEAVY_MODELS": "1"},
    )
    assert proc.returncode == 0, proc.stderr
    assert "--inhouse" in proc.stdout and "--name" in proc.stdout


def test_cmd_calibration_refuses_a_run_without_readable_docs(tmp_path, capsys):
    run_dir = tmp_path / "runs" / "empty"
    (run_dir / "docs").mkdir(parents=True)
    (run_dir / "run.json").write_text(json.dumps({"name": "empty", "split": "dev"}), encoding="utf-8")
    with pytest.raises(SystemExit) as exc:
        calib.cmd_calibration_for_paths(run_dir, set_name="empty", inhouse=False,
                                        json_path=None, markdown_path=None)
    assert "no document" in str(exc.value)


# ── security: the cap fails closed on an unknown production mode ─────────────

def test_cap_confidence_fails_closed_on_an_unknown_mode():
    # a rule label added without a cap entry must not ship 0.90+ (secrev-934)
    assert cap_confidence(1.0, "brand-new-inference-rule") < AUTO_ACCEPT_LEVEL
    assert cap_confidence(0.95, None) < AUTO_ACCEPT_LEVEL
    # the documented uncapped modes stay uncapped
    assert cap_confidence(0.95, "stated") == pytest.approx(0.95)
    assert cap_confidence(0.95, "based-on") == pytest.approx(0.95)


# ── security: a run record cannot read outside the run folder (secrev-934) ────

def _fake_doc():
    from types import SimpleNamespace
    return SimpleNamespace(gold={"entities": [], "iocs": [], "relations": []})


def test_relation_items_refuses_a_bundle_file_outside_the_run_folder(tmp_path):
    run_dir = tmp_path / "runs" / "victim"
    (run_dir / "docs").mkdir(parents=True)
    outside = tmp_path / "secret.json"
    outside.write_text("this is not JSON", encoding="utf-8")   # a read would raise here
    for bf in (str(outside), "../../secret.json", "bundles/../../../secret.json"):
        items, problem = calib._relation_items(run_dir, {"bundle_file": bf}, _fake_doc(), "d1")
        assert items == [], bf
        assert problem and "outside" in problem.lower(), (bf, problem)


def test_relation_items_refuses_a_bundle_that_changed_since_the_run(tmp_path):
    import hashlib
    run_dir = tmp_path / "runs" / "victim2"
    bundles = run_dir / "bundles"
    bundles.mkdir(parents=True)
    b = bundles / "d1.json"
    b.write_text(json.dumps({"objects": []}), encoding="utf-8")
    pred = {"bundle_file": "bundles/d1.json",
            "bundle_sha256": hashlib.sha256(b"tampered").hexdigest()}
    items, problem = calib._relation_items(run_dir, pred, _fake_doc(), "d1")
    assert items == [] and problem and "sha256" in problem.lower()
    # with the hash the run recorded, the bundle is read
    pred["bundle_sha256"] = hashlib.sha256(b.read_bytes()).hexdigest()
    items, problem = calib._relation_items(run_dir, pred, _fake_doc(), "d1")
    assert problem is None and items == []


def test_relation_items_refuses_a_bundle_that_is_not_json(tmp_path):
    run_dir = tmp_path / "runs" / "victim3"
    bundles = run_dir / "bundles"
    bundles.mkdir(parents=True)
    (bundles / "d1.json").write_text("not json", encoding="utf-8")
    items, problem = calib._relation_items(run_dir, {"bundle_file": "bundles/d1.json"},
                                           _fake_doc(), "d1")
    assert items == [] and problem and "json" in problem.lower()


def test_an_uncited_edge_is_capped_below_auto_accept_but_a_cited_one_is_not():
    """ADR-0134: the stage 4 write site caps an LLM edge without evidence_text
    (mode None fails closed), while a cited edge (mode stated) keeps its score."""
    from pipeline.calibration import cap_confidence
    from pipeline.decisions import AUTO_ACCEPT_LEVEL

    assert cap_confidence(0.97, None) < AUTO_ACCEPT_LEVEL
    assert cap_confidence(0.97, "stated") == 0.97
