"""scripts/relation_fp_taxonomy.py on synthetic run folders and on the real in-house runs.

The synthetic run has one document whose bundle carries one true positive and
sixteen false positives, each built to exercise one class of the taxonomy (the
auto rules) or the annotation path (`gold_gap` is only ever human): reversed
pair, same pair under another type, ATT&CK reference, transitive composition,
actor-x-target co-mention, generic related-to, negation, speculation, temporal,
attribution, rel_review-held row, quote naming neither endpoint (anaphora),
mistyped endpoint, unresolved endpoint, and two plain fallbacks.  The failure
cases are covered too: unclassified without justification, FP without any
classification (with the guard neutralized on a copy, to prove the guard is what
fails them), unknown annotation class, annotation naming no FP, 0-relation run
("0 résultat", not a failure), unreadable run, file beyond the bounded readers,
JSON too deep to parse.  The real runs under data/eval/inhouse-runs/ are read
only, and the gold tree is hashed before and after to prove nothing was written.
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import sys
from pathlib import Path

import pytest

from scripts import relation_fp_breakdown as rfp
from scripts import relation_fp_taxonomy as rft

DOC = "doc1"
_ROOT = Path(__file__).resolve().parent.parent
GOLD_ROOT = _ROOT / "data" / "eval" / "inhouse"
REAL_RUNS = [
    _ROOT / "data" / "eval" / "inhouse-runs" / "inhouse-bundle-0.6.0",
    _ROOT / "data" / "eval" / "inhouse-runs" / "qualified-vllm-inhouse-1",
    _ROOT / "data" / "eval" / "inhouse-runs" / "qualified-vllm-inhouse-2",
]

# fp_id -> class the deterministic rules must assign on the synthetic run.
EXPECTED_CLASSES = {
    "doc1|mala|uses|apt-test": "wrong_direction",          # reversed pair in gold
    "doc1|apt-test|related-to|mala": "wrong_predicate",    # same pair, other type
    "doc1|mala|uses|t1105": "external_enrichment",         # attack-reference rule
    "doc1|malb|variant-of|mala": "unsupported_inference",  # transitive rule
    "doc1|apt-test|targets|health sector": "co_mention",   # actor x target cartesian
    "doc1|mala|related-to|cert polska": "co_mention",      # generic related-to
    "doc1|apt-test|uses|malb": "negation_error",           # "does not say"
    "doc1|apt-test|uses|malc": "speculation_error",        # "may have used"
    "doc1|apt-test|uses|mald": "temporal_error",           # "Before 2024"
    "doc1|apt-test|uses|male": "attribution_error",        # "According to ..."
    "doc1|apt-test|targets|newtarget": "context_confusion",  # held back in rel_review
    "doc1|apt-test|uses|malf": "coreference_error",        # quote names neither endpoint
    "doc1|apt-test|uses|wrongtype": "entity_typing_error",  # gold tool exported as malware
    "doc1|apt-test|uses|ghosttool": "entity_resolution_error",  # endpoint not a gold name
    "doc1|mala|drops|cert polska": "unclassified",         # no rule fires
    "doc1|mala|communicates-with|health sector": "unclassified",
}

STATED_WHY = "**Why:** The report states this link in the sentence quoted above.\n"
ACTOR_X_TARGET_WHY = (
    "**Why:** The report names **APT-Test** as a threat actor and **Health Sector** as a target. "
    "CTIParsor links every threat actor of the report to every target it names, so the report may not say so.\n"
)
MITRE_WHY = "**Why:** MITRE ATT&CK records this link (S0001 → T1105); the report does not state it.\n"


def _write_json(path: Path, data: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data), encoding="utf-8")


def _object(oid: str, otype: str, name: str, **extra: object) -> dict:
    obj = {"type": otype, "id": f"{otype}--{oid}", "name": name}
    obj.update(extra)
    return obj


def _relationship(rid: str, rtype: str, src: str, tgt: str, **extra: object) -> dict:
    obj = {"type": "relationship", "id": f"relationship--{rid}", "relationship_type": rtype,
           "source_ref": src, "target_ref": tgt, "x_evidence_label": "reported"}
    obj.update(extra)
    return obj


def _gold() -> dict:
    return {
        "doc_id": DOC, "status": "gold", "layers": ["relations"],
        "entities": [
            {"type": "threat_actor", "value": "APT-Test", "aliases": ["Alias-T"]},
            {"type": "threat_actor", "value": "GRU", "aliases": []},
            {"type": "malware", "value": "MalA", "aliases": []},
            {"type": "identity", "value": "Victim Co", "aliases": []},
            {"type": "identity", "value": "Health Sector", "aliases": []},
            {"type": "identity", "value": "CERT Polska", "aliases": []},
            {"type": "tool", "value": "WrongType", "aliases": []},
        ],
        "relations": [
            {"source": "APT-Test", "type": "uses", "target": "MalA", "quote": "APT-Test uses MalA."},
            {"source": "APT-Test", "type": "targets", "target": "Victim Co", "quote": "APT-Test hit Victim Co."},
            {"source": "MalA", "type": "drops", "target": "Victim Co", "quote": "MalA dropped on Victim Co."},
            {"source": "APT-Test", "type": "attributed-to", "target": "GRU", "quote": "APT-Test is GRU."},
        ],
    }


def _bundle_objects() -> list[dict]:
    return [
        _object("1", "threat-actor", "APT-Test", aliases=["Alias-T"]),
        _object("2", "threat-actor", "GRU"),
        _object("1", "malware", "MalA"),
        _object("2", "malware", "MalB"),
        _object("3", "malware", "MalC"),
        _object("4", "malware", "MalD"),
        _object("5", "malware", "MalE"),
        _object("6", "malware", "MalF"),
        _object("7", "malware", "WrongType"),   # gold types it as a tool
        _object("1", "tool", "GhostTool"),        # not a gold name
        _object("1", "identity", "Victim Co"),
        _object("2", "identity", "Health Sector"),
        _object("3", "identity", "CERT Polska"),
        _object("4", "identity", "NewTarget"),
        _object("1", "attack-pattern", "T1105",
                external_references=[{"source_name": "mitre-attack", "external_id": "T1105"}]),
    ]


def _relationships() -> list[dict]:
    ta, mal, ap = "threat-actor--1", "malware--1", "attack-pattern--1"
    return [
        _relationship("r1", "uses", ta, mal, x_evidence_text="APT-Test uses MalA.", confidence=90,
                      description=STATED_WHY),                                   # true positive
        _relationship("fp-direction", "uses", mal, ta, x_evidence_text="MalA is used by APT-Test."),
        _relationship("fp-predicate", "related-to", ta, mal, x_evidence_text="APT-Test and MalA appear together."),
        _relationship("fp-external", "uses", mal, ap, x_inference_rule="attack-reference:S0001>T1105",
                      x_evidence_label="external-reference", description=MITRE_WHY),
        _relationship("fp-transitive", "variant-of", "malware--2", mal,
                      x_inference_rule="transitive:uses+uses", x_evidence_label="inferred"),
        _relationship("fp-comention", "targets", ta, "identity--2", description=ACTOR_X_TARGET_WHY),
        _relationship("fp-related", "related-to", mal, "identity--3",
                      x_evidence_text="MalA and CERT Polska are mentioned in the same report."),
        _relationship("fp-negation", "uses", ta, "malware--2",
                      x_evidence_text="The report does not say APT-Test used MalB."),
        _relationship("fp-speculation", "uses", ta, "malware--3", x_evidence_text="APT-Test may have used MalC."),
        _relationship("fp-temporal", "uses", ta, "malware--4", x_evidence_text="Before 2024 APT-Test used MalD."),
        _relationship("fp-attribution", "uses", ta, "malware--5",
                      x_evidence_text="According to CERT Polska, APT-Test used MalE."),
        _relationship("fp-context", "targets", ta, "identity--4", x_evidence_text="APT-Test targets NewTarget."),
        _relationship("fp-coref", "uses", ta, "malware--6", x_evidence_text="The group deployed a loader."),
        _relationship("fp-typing", "uses", ta, "malware--7", x_evidence_text="APT-Test uses WrongType."),
        _relationship("fp-resolution", "uses", ta, "tool--1", x_evidence_text="APT-Test uses GhostTool."),
        _relationship("fp-unclassified", "drops", mal, "identity--3",
                      x_evidence_text="MalA drops on CERT Polska.", description=STATED_WHY),
        _relationship("fp-unclassified2", "communicates-with", mal, "identity--2",
                      x_evidence_text="MalA communicates with Health Sector."),
    ]


def _make_run(tmp_path: Path, *, empty: bool = False, extra_doc_file: Path | None = None,
              score: dict | None = None, based_on: bool = False,
              br_new_style: bool = False) -> tuple[Path, Path]:
    """One synthetic run folder plus its gold dir.  `empty` builds a run that
    predicted 0 relations; `extra_doc_file` is copied into docs/ as doc2.json;
    `based_on` adds a `based-on` relationship to the bundle; `br_new_style` lists
    in bundle_relations only the projected (non-based-on) relationships, the way
    newer runs do (older runs list every relationship, based-on included)."""
    gold_dir = tmp_path / "inhouse"
    _write_json(gold_dir / DOC / "gold.json", _gold())
    (gold_dir / DOC / "source.txt").write_text("text", encoding="utf-8")

    run_dir = tmp_path / "run"
    rels = [] if empty else _relationships()
    if based_on:
        rels = [*rels, _relationship("r-bas", "based-on", "threat-actor--1", "malware--1")]
    objects = _bundle_objects() + rels
    bundle_bytes = json.dumps({"type": "bundle", "id": "bundle--1", "objects": objects}).encode("utf-8")
    (run_dir / "bundles").mkdir(parents=True)
    (run_dir / "bundles" / f"{DOC}.json").write_bytes(bundle_bytes)

    names = {o["id"]: o.get("name", "") for o in _bundle_objects()}
    listed = rels if not br_new_style else [r for r in rels if r["relationship_type"] != "based-on"]
    bundle_relations = [{"source": names.get(r["source_ref"], ""), "type": r["relationship_type"],
                         "target": names.get(r["target_ref"], ""),
                         "evidence_label": r["x_evidence_label"], "policy_rule": None} for r in listed]
    rel_review = [{"source": "APT-Test", "type": "targets", "target": "NewTarget",
                   "evidence_text": "APT-Test targets NewTarget.", "evidence_label": "reported"}] if not empty else []
    _write_json(run_dir / "docs" / f"{DOC}.json", {
        "doc_id": DOC, "validation": "validated", "bundle_file": f"bundles/{DOC}.json",
        "bundle_sha256": hashlib.sha256(bundle_bytes).hexdigest(),
        "relations": [], "rel_review": rel_review, "bundle_relations": bundle_relations,
    })
    if extra_doc_file is not None:
        (run_dir / "docs").mkdir(exist_ok=True)
        (run_dir / "docs" / "doc2.json").write_text(extra_doc_file.read_text(encoding="utf-8"),
                                                       encoding="utf-8")
    _write_json(run_dir / "run.json", {"name": "test-run", "format": 2, "manifest": {}})
    counts = score or ({"tp": 0, "fp": 0, "fn": 4} if empty else {"tp": 1, "fp": 16, "fn": 3})
    _write_json(run_dir / "score-bundle.json", {
        "format": "inhouse-score/2", "documents_unscored": {},
        "per_document": {DOC: {"relations": counts}},
        "micro": {"relations": counts},
    })
    return run_dir, gold_dir


def _tree_hash(root: Path) -> str:
    h = hashlib.sha256()
    for p in sorted(root.rglob("*")):
        if p.is_file():
            h.update(str(p.relative_to(root)).encode())
            h.update(p.read_bytes())
    return h.hexdigest()


def _annotations_file(tmp_path: Path, annotations: list[dict]) -> Path:
    path = tmp_path / "annotations.json"
    _write_json(path, {"annotations": annotations})
    return path


# ── synthetic run: the classification itself ────────────────────────────────

def test_synthetic_run_classifies_every_fp_as_expected(tmp_path: Path) -> None:
    run_dir, gold_dir = _make_run(tmp_path)
    result = rft.analyse_run(run_dir, gold_dir)
    summary = result["summary"]
    assert summary["scorer_check"]["ok"], summary["scorer_check"]["problems"]
    assert summary["fp_total"] == 16
    assert summary["fn_total"] == 3
    assert summary["zero_result"] is False

    entries = {e["fp_id"]: e for e in result["fp_taxonomy"]["fp_taxonomy"]}
    assert set(entries) == set(EXPECTED_CLASSES)
    for fp_id, cls in EXPECTED_CLASSES.items():
        assert entries[fp_id]["primary_class"] == cls, (fp_id, entries[fp_id]["rule"])
        assert entries[fp_id]["classification_kind"] in ("auto", "hypothesis")
        assert entries[fp_id]["justification"].strip()
        assert len(entries[fp_id]["triple"]) == 3 and entries[fp_id]["doc_id"] == DOC
        assert entries[fp_id]["attributes"]["relationship_type"]
    # the fallback entries are hypotheses with an automatic non-empty justification
    for fp_id in ("doc1|mala|drops|cert polska", "doc1|mala|communicates-with|health sector"):
        assert entries[fp_id]["classification_kind"] == "hypothesis"
        assert entries[fp_id]["primary_class"] == "unclassified"
        assert "no auto rule fired" in entries[fp_id]["justification"]
    # every one of the 15 classes has at least one case here except gold_gap (below)
    assert set(summary["by_class"]) == set(rft.CLASSES)
    assert len(rft.CLASSES) == 15
    covered = {c for c, n in summary["by_class"].items() if n}
    assert covered == set(rft.CLASSES) - {"gold_gap"}
    # the FN analysis carries the gold attributes
    fn = result["fn_analysis"]["fn_analysis"]
    assert {tuple(x.lower() for x in r["triple"]) for r in fn} == {
        ("apt-test", "targets", "victim co"),
        ("mala", "drops", "victim co"),
        ("apt-test", "attributed-to", "gru"),
    }
    for row in fn:
        assert row["gold_relations"] and row["gold_relations"][0]["quote"]
        assert row["endpoint_gold_types"]["source"] in ("threat_actor", "malware")


def test_main_writes_the_three_artifacts_and_exits_zero(tmp_path: Path) -> None:
    run_dir, gold_dir = _make_run(tmp_path)
    out = tmp_path / "out"
    code = rft.main(["--run-dir", str(run_dir), "--gold-dir", str(gold_dir), "--out-dir", str(out)])
    assert code == 0
    summary = json.loads((out / "summary.json").read_text(encoding="utf-8"))
    tax = json.loads((out / "fp-taxonomy.json").read_text(encoding="utf-8"))
    fn = json.loads((out / "fn-analysis.json").read_text(encoding="utf-8"))
    assert summary["fp_total"] == len(tax["fp_taxonomy"]) == 16
    assert summary["fn_total"] == len(fn["fn_analysis"]) == 3
    assert sum(summary["by_class"].values()) == 16
    assert tax["gold_gap_candidates"] == []          # gold_gap is never assigned automatically
    assert "gold_gap_procedure" in tax
    assert [r["name"] for r in tax["auto_rules"]] == [name for name, _, _, _ in rft.AUTO_RULES]


def test_annotations_reclassify_and_gold_gap_never_touches_the_gold(tmp_path: Path) -> None:
    run_dir, gold_dir = _make_run(tmp_path)
    before = _tree_hash(gold_dir)
    anns = _annotations_file(tmp_path, [
        {"fp_id": "doc1|mala|drops|cert polska", "class": "gold_gap",
         "justification": "the report states it; the gold missed it — for the arbitrator"},
        {"document": DOC, "triple": ["APT-Test", "related-to", "MalA"], "class": "coreference_error",
         "justification": "human read: an anaphor, not a predicate error", "classification_kind": "human_validated",
         "secondary_causes": ["wrong_predicate"]},
    ])
    out = tmp_path / "out"
    code = rft.main(["--run-dir", str(run_dir), "--gold-dir", str(gold_dir),
                     "--annotations", str(anns), "--out-dir", str(out)])
    assert code == 0
    tax = json.loads((out / "fp-taxonomy.json").read_text(encoding="utf-8"))
    summary = json.loads((out / "summary.json").read_text(encoding="utf-8"))
    entries = {e["fp_id"]: e for e in tax["fp_taxonomy"]}
    gap = entries["doc1|mala|drops|cert polska"]
    assert gap["primary_class"] == "gold_gap" and gap["classification_kind"] == "human_validated"
    assert [e["fp_id"] for e in tax["gold_gap_candidates"]] == ["doc1|mala|drops|cert polska"]
    assert summary["by_class"]["gold_gap"] == 1 and summary["gold_gap_candidates"] == 1
    assert summary["by_class"]["unclassified"] == 1   # the other fallback stays unclassified
    over = entries["doc1|apt-test|related-to|mala"]
    assert over["primary_class"] == "coreference_error" and over["classification_kind"] == "human_validated"
    assert over["secondary_causes"] == ["wrong_predicate"]
    # the gold is byte-identical and no changelog entry was created
    assert _tree_hash(gold_dir) == before
    assert not (gold_dir / "GOLDCHANGELOG.jsonl").exists()


# ── failure modes ────────────────────────────────────────────────────────────

def test_unclassified_without_justification_fails_and_the_guard_is_what_fails(tmp_path: Path,
                                                                              monkeypatch) -> None:
    run_dir, gold_dir = _make_run(tmp_path)
    anns = {"doc1|mala|drops|cert polska": {"class": "unclassified", "classification_kind": "human_validated",
                                            "justification": "", "secondary_causes": []}}
    with pytest.raises(SystemExit, match="unclassified without a justification"):
        rft.analyse_run(run_dir, gold_dir, anns)
    # neutralized guard on a copy: the same scenario no longer fails
    monkeypatch.setattr(rft, "_require_classified", lambda entry: None)
    result = rft.analyse_run(run_dir, gold_dir, anns)
    entry = next(e for e in result["fp_taxonomy"]["fp_taxonomy"] if e["fp_id"] == "doc1|mala|drops|cert polska")
    assert entry["primary_class"] == "unclassified" and not entry["justification"].strip()


def test_fp_without_classification_fails_and_the_guard_is_what_fails(tmp_path: Path, monkeypatch) -> None:
    run_dir, gold_dir = _make_run(tmp_path)
    anns = {"doc1|mala|drops|cert polska": {"class": None, "classification_kind": "human_validated",
                                            "justification": None, "secondary_causes": []}}
    with pytest.raises(SystemExit, match="has no classification"):
        rft.analyse_run(run_dir, gold_dir, anns)
    monkeypatch.setattr(rft, "_require_classified", lambda entry: None)
    result = rft.analyse_run(run_dir, gold_dir, anns)
    entry = next(e for e in result["fp_taxonomy"]["fp_taxonomy"] if e["fp_id"] == "doc1|mala|drops|cert polska")
    assert entry["primary_class"] is None


def test_annotation_with_unknown_class_fails(tmp_path: Path, capsys) -> None:
    run_dir, gold_dir = _make_run(tmp_path)
    anns = _annotations_file(tmp_path, [{"fp_id": "doc1|mala|drops|cert polska", "class": "magic"}])
    code = rft.main(["--run-dir", str(run_dir), "--gold-dir", str(gold_dir), "--annotations", str(anns)])
    assert code == 1
    assert "no valid class" in capsys.readouterr().err


def test_annotation_unclassified_without_justification_fails_at_load(tmp_path: Path, capsys) -> None:
    run_dir, gold_dir = _make_run(tmp_path)
    anns = _annotations_file(tmp_path, [{"fp_id": "doc1|mala|drops|cert polska", "class": "unclassified"}])
    code = rft.main(["--run-dir", str(run_dir), "--gold-dir", str(gold_dir), "--annotations", str(anns)])
    assert code == 1
    assert "unclassified without a justification" in capsys.readouterr().err


def test_annotation_targeting_no_fp_fails(tmp_path: Path, capsys) -> None:
    run_dir, gold_dir = _make_run(tmp_path)
    anns = _annotations_file(tmp_path, [{"fp_id": "doc1|nobody|uses|nothing", "class": "co_mention"}])
    code = rft.main(["--run-dir", str(run_dir), "--gold-dir", str(gold_dir), "--annotations", str(anns)])
    assert code == 1
    assert "target no false positive" in capsys.readouterr().err


def test_zero_relations_is_0_result_not_a_failure(tmp_path: Path, capsys) -> None:
    run_dir, gold_dir = _make_run(tmp_path, empty=True)
    out = tmp_path / "out"
    code = rft.main(["--run-dir", str(run_dir), "--gold-dir", str(gold_dir), "--out-dir", str(out)])
    assert code == 0
    err = capsys.readouterr().err
    assert "0 résultat" in err and "failed" not in err
    summary = json.loads((out / "summary.json").read_text(encoding="utf-8"))
    assert summary["zero_result"] is True
    assert summary["fp_total"] == 0 and summary["fn_total"] == 4
    assert json.loads((out / "fp-taxonomy.json").read_text(encoding="utf-8"))["fp_taxonomy"] == []


def test_missing_run_json_or_docs_dir_fails_named(tmp_path: Path, capsys) -> None:
    run_dir, gold_dir = _make_run(tmp_path)
    (run_dir / "run.json").unlink()
    assert rft.main(["--run-dir", str(run_dir), "--gold-dir", str(gold_dir)]) == 1
    assert "unreadable or incomplete" in capsys.readouterr().err

    run_dir, gold_dir = _make_run(tmp_path / "second")
    for p in (run_dir / "docs").iterdir():
        p.unlink()
    (run_dir / "docs").rmdir()
    assert rft.main(["--run-dir", str(run_dir), "--gold-dir", str(gold_dir)]) == 1
    assert "no docs/ directory" in capsys.readouterr().err


def test_file_beyond_the_bounded_reader_is_refused_named(tmp_path: Path, capsys, monkeypatch) -> None:
    run_dir, gold_dir = _make_run(tmp_path)
    monkeypatch.setattr(rfp, "MAX_SCORE_BYTES", 200)   # docs/doc1.json is far beyond 200 bytes
    code = rft.main(["--run-dir", str(run_dir), "--gold-dir", str(gold_dir)])
    assert code == 1
    assert "too large" in capsys.readouterr().err


def test_json_too_deep_to_parse_is_refused_named(tmp_path: Path, capsys) -> None:
    deep = tmp_path / "deep.json"
    deep.write_text("[" * 200_000 + "]" * 200_000, encoding="utf-8")   # 400 KB, under the byte cap
    run_dir, gold_dir = _make_run(tmp_path / "run-case", extra_doc_file=deep)
    code = rft.main(["--run-dir", str(run_dir), "--gold-dir", str(gold_dir)])
    assert code == 1
    err = capsys.readouterr().err
    assert "not readable" in err and "RecursionError" in err


def test_score_file_mismatch_still_fails(tmp_path: Path, capsys) -> None:
    run_dir, gold_dir = _make_run(tmp_path, score={"tp": 1, "fp": 15, "fn": 3})
    code = rft.main(["--run-dir", str(run_dir), "--gold-dir", str(gold_dir)])
    assert code == 1
    assert "MISMATCH with score-bundle.json" in capsys.readouterr().err


# ── the real runs, read only ─────────────────────────────────────────────────

@pytest.mark.parametrize("run_dir", REAL_RUNS, ids=lambda p: p.name)
def test_real_run_read_only(run_dir: Path, tmp_path: Path) -> None:
    # data/ is git-ignored: the real runs and the gold exist only on a measuring machine.
    if not run_dir.is_dir() or not GOLD_ROOT.is_dir():
        pytest.skip(f"{run_dir.relative_to(_ROOT)} or data/eval/inhouse is not in this checkout")
    before = _tree_hash(GOLD_ROOT)
    out = tmp_path / "out"
    code = rft.main(["--run-dir", str(run_dir), "--gold-dir", str(GOLD_ROOT), "--out-dir", str(out)])
    assert code == 0

    summary = json.loads((out / "summary.json").read_text(encoding="utf-8"))
    score = json.loads((run_dir / "score-bundle.json").read_text(encoding="utf-8"))
    micro = score["micro"].get("relations.stated", score["micro"].get("relations"))
    strict = micro["strict"] if isinstance(micro, dict) and "strict" in micro else micro
    assert summary["scorer_check"]["ok"], summary["scorer_check"]["problems"]
    assert summary["fp_total"] == strict["fp"]
    assert summary["fn_total"] == strict["fn"]
    assert summary["zero_result"] is False
    assert sum(summary["by_class"].values()) == summary["fp_total"]
    # real examples for the classes the deterministic rules catch on these runs
    for cls in ("co_mention", "wrong_predicate", "wrong_direction", "external_enrichment",
                "unsupported_inference", "entity_resolution_error"):
        assert summary["by_class"][cls] >= 1, cls
    assert summary["by_class"]["gold_gap"] == 0            # never auto
    assert summary["gold_gap_candidates"] == 0

    tax = json.loads((out / "fp-taxonomy.json").read_text(encoding="utf-8"))
    kinds = set()
    for e in tax["fp_taxonomy"]:
        assert e["primary_class"] in rft.CLASSES
        assert e["classification_kind"] in rft.CLASSIFICATION_KINDS
        assert e["justification"].strip()
        assert len(e["triple"]) == 3 and e["doc_id"]
        assert "inference_rule" in e["attributes"] and "gold_link" in e["attributes"]
        kinds.add(e["classification_kind"])
    assert "auto" in kinds

    fn = json.loads((out / "fn-analysis.json").read_text(encoding="utf-8"))
    assert fn["fn_total"] == strict["fn"] == len(fn["fn_analysis"])
    for row in fn["fn_analysis"]:
        assert row["gold_relations"], row["triple"]
    assert any(r["gold_relations"][0].get("quote") for r in fn["fn_analysis"])

    assert _tree_hash(GOLD_ROOT) == before                 # the gold was not touched


# ── bundle_relations alignment with based-on rows ────────────────────────────
# Newer runs (e.g. inhouse-ref-20261213-qwen4: 196 relationship objects, 160 projected,
# 36 based-on) list in bundle_relations only the projected relationships; older runs
# list every relationship.  The cross-check must accept the projected count, never the
# raw one.

def test_new_style_run_based_on_excluded_from_bundle_relations_passes(tmp_path: Path) -> None:
    run_dir, gold_dir = _make_run(tmp_path, based_on=True, br_new_style=True)
    result = rft.analyse_run(run_dir, gold_dir)
    assert result["summary"]["scorer_check"]["ok"], result["summary"]["scorer_check"]["problems"]
    assert result["summary"]["totals"]["found"] == 17         # 1 TP + 16 FP; based-on is not a relation
    assert result["summary"]["fp_total"] == 16
    breakdown = rfp.analyse(run_dir, gold_dir)
    assert breakdown["raw_relationships"] == 17               # only the non-based-on SROs are counted
    assert breakdown["scorer_check"]["ok"]
    assert rft.main(["--run-dir", str(run_dir), "--gold-dir", str(gold_dir)]) == 0


def test_old_style_run_based_on_rows_in_bundle_relations_still_passes(tmp_path: Path) -> None:
    """Backward compatibility: older runs list the based-on rows too (len == all_rel)."""
    run_dir, gold_dir = _make_run(tmp_path, based_on=True, br_new_style=False)
    result = rft.analyse_run(run_dir, gold_dir)
    assert result["summary"]["scorer_check"]["ok"], result["summary"]["scorer_check"]["problems"]
    assert result["summary"]["totals"]["found"] == 17
    assert rfp.analyse(run_dir, gold_dir)["raw_relationships"] == 17


def test_cross_check_against_the_raw_count_fails_on_a_neutralized_copy(tmp_path: Path) -> None:
    """Neutralization proof: a copy of relation_fp_breakdown whose check compares
    bundle_relations to the RAW relationship count (the old bug) fails on the
    new-style run with exactly the reported message, while the fixed module passes."""
    run_dir, gold_dir = _make_run(tmp_path, based_on=True, br_new_style=True)
    rft.analyse_run(run_dir, gold_dir)                        # fixed module: passes

    src = Path(rfp.__file__).read_text(encoding="utf-8")
    start = "        # `bundle_relations` is position-aligned with the bundle's relationships"
    end = "        position = {id(o): i for i, o in enumerate(aligned)}"
    i, j = src.index(start), src.index(end) + len(end)
    raw_check = "\n".join([
        "        br = _rows(rec, 'bundle_relations')",
        "        if len(br) != len(all_rel):",
        "            raise SystemExit(doc + ': bundle_relations has ' + str(len(br))",
        "                             + ' rows for ' + str(len(all_rel)) + ' relationships')",
        "        for o, row in zip(all_rel, br, strict=True):",
        "            if (row.get('type') != o.get('relationship_type')",
        "                or row.get('evidence_label') != o.get('x_evidence_label')):",
        "                raise SystemExit(doc + ': bundle_relations row mismatch ' + str(o.get('id')))",
        "        position = {id(o): i for i, o in enumerate(all_rel)}",
    ])
    variant_src = src[:i] + raw_check + src[j:]
    root_lit = repr(str(Path(rfp.__file__).resolve().parent.parent))
    variant_src = variant_src.replace("_ROOT = Path(__file__).resolve().parent.parent",
                                      f"_ROOT = Path({root_lit})", 1)
    variant_path = tmp_path / "rfp_raw_check.py"
    variant_path.write_text(variant_src, encoding="utf-8")
    spec = importlib.util.spec_from_file_location("rfp_raw_check", variant_path)
    variant = importlib.util.module_from_spec(spec)
    sys.modules["rfp_raw_check"] = variant
    spec.loader.exec_module(variant)
    with pytest.raises(SystemExit, match="bundle_relations has 17 rows for 18 relationships"):
        variant.analyse(run_dir, gold_dir)
