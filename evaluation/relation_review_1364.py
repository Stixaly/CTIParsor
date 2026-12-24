#!/usr/bin/env python3
"""What a stricter review rule for relationships would save, lose and cost (#1364, ADR-0154).

    python -m evaluation.relation_review_1364 --run-dir <run> [--text-dir <dir>] [--gold-dir <gold>] [--json <file>]

Reads recorded results only: the bundles, the mapping ledger and the gold of an in-house run.  Nothing is extracted
again, and nothing is written unless `--json` is given.

A *step* is a rule the pipeline already has, replayed on the bundles of a run made before it: `1153` (a generic
`related-to` the model wrote waits for review, ADR-0146) and `1144` (an indicator the report links to nothing waits
for review, ADR-0151; needs `--text-dir`, the Stage 1 texts that `evaluation.ioc_layout_1144 --ingest` writes).  On a
run made with them, a step finds nothing left to hold.

A *rule* is a candidate, applied alone after both steps.  The list is fixed here, before any result is read: round
score levels, the quoted sentence, the production mode.  None is tuned on this set (ADR-0060), which measures only.

A relationship a policy rule pinned is the operator's decision: no step and no rule holds it."""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from evaluation import inhouse, metrics
from evaluation.__main__ import _bundle_projection
from evaluation.calibration import BUCKET_ORDER, bucket_label, bundle_confidence, relation_mode
from evaluation.relation_origin_1153 import GENERIC, MODEL_ORIGINS, origin_of
from scripts import relation_fp_breakdown as rfp

PINNED = "policy_pin"


@dataclass(frozen=True)
class Relation:
    """One relationship of a bundle, with what a review rule may read of it."""
    document: str
    triple: tuple
    verb: str
    ends: str                    # "<source type> → <target type>"
    mode: str                    # evaluation.calibration.relation_mode
    confidence: float | None     # 0-100, None: the relationship carries no score
    evidence: bool               # the report's sentence is quoted on it
    right: bool
    held_by: frozenset[str]      # the steps that would hold it


#: The candidate rules: does the relationship wait for review?
RULES: dict[str, Callable[[Relation], bool]] = {
    "score below 50": lambda r: r.confidence is not None and r.confidence < 50,
    "score below 70": lambda r: r.confidence is not None and r.confidence < 70,
    "score below 90": lambda r: r.confidence is not None and r.confidence < 90,
    "no score": lambda r: r.confidence is None,
    "no quoted sentence": lambda r: not r.evidence,
    "not stated by the report": lambda r: r.mode != "stated",
    "co-mention of a target": lambda r: r.mode == "co_mention_targets",
    "indicator association": lambda r: r.mode == "indicator_association",
    "every relationship": lambda r: True,
}


def score(shipped: set[tuple], wanted: set[tuple]) -> dict[str, Any]:
    """Counts, precision, recall and F1 of a set of (document, triple)."""
    tp, fp, fn = len(shipped & wanted), len(shipped - wanted), len(wanted - shipped)
    p, r = tp / (tp + fp) if shipped else 0.0, tp / (tp + fn) if wanted else 0.0
    return {"tp": tp, "fp": fp, "fn": fn, "precision": round(p, 4), "recall": round(r, 4),
            "f1": round(2 * p * r / (p + r), 4) if p + r else 0.0}


def keys(relations: list[Relation]) -> set[tuple]:
    """The distinct (document, triple) of `relations`: a triple counts once, as the scorers count it."""
    return {(r.document, r.triple) for r in relations}


def compare(relations: list[Relation], wanted: set[tuple], holds: Callable[[Relation], bool],
            documents: list[str]) -> dict[str, Any]:
    """`relations` with and without the ones `holds` sends to review: the false ones avoided, the right ones lost
    until somebody accepts them, and the relationships to read, in all and per report.  A triple is still shipped
    when one relationship that says it is."""
    held = [r for r in relations if r.mode != PINNED and holds(r)]
    dropped = set(map(id, held))
    kept = keys([r for r in relations if id(r) not in dropped])
    gone = keys(relations) - kept
    per_report = Counter(r.document for r in held)
    counts = sorted(per_report.get(d, 0) for d in documents)
    return {"false_avoided": len(gone - wanted), "right_lost": len(gone & wanted), "to_review": len(held),
            "to_review_per_report": {"mean": round(len(held) / len(documents), 1) if documents else 0.0,
                                     "min": counts[0] if counts else 0, "max": counts[-1] if counts else 0},
            "after": score(kept, wanted)}


def breakdown(relations: list[Relation], attribute: Callable[[Relation], str]) -> list[dict[str, Any]]:
    """Counts and precision by `attribute`, a triple counted once per value of it, the largest group first."""
    groups: dict[str, dict[tuple, bool]] = {}
    for r in relations:
        groups.setdefault(attribute(r), {})[(r.document, r.triple)] = r.right
    rows = [{"value": value, "n": len(found), "right": sum(found.values()),
             "precision": round(sum(found.values()) / len(found), 4)} for value, found in groups.items()]
    return sorted(rows, key=lambda row: (-row["n"], row["value"]))


def _unsupported(rec: dict[str, Any], bundle: dict[str, Any], text: str) -> set[tuple[str, str]]:
    """The (value, threat) associations of the model that no row, title or sentence of the report links (#1144)."""
    from evaluation.ioc_layout_1144 import _threats
    from pipeline.ioc_layout import IocLayout

    shipped = {o["id"] for o in bundle["objects"]}
    rows = [i for sid, i in rec["ledger"]["objects"].items() if sid in shipped and i.get("ioc_value")]
    associations = {(r["ioc_value"], r["malware_name"]) for r in rows if r.get("origin") == "ioc_association"}
    named: dict[str, list[str]] = {threat: [] for _, threat in associations}
    layout = IocLayout(text, sorted({r["ioc_value"] for r in rows}), named | _threats(rec, bundle))
    return {(value, threat) for value, threat in associations if not layout.support(value, threat)}


def read(run_dir: Path, gold_dir: Path, text_dir: Path | None) -> tuple[list[Relation], set[tuple], list[str]]:
    """(relationships, gold triples, documents) of a run."""
    golds = {d.doc_id: d for d in inhouse.load(gold_dir)}
    run_format = int(json.loads((run_dir / "run.json").read_text(encoding="utf-8")).get("format", 1))
    relations: list[Relation] = []
    wanted: set[tuple] = set()
    documents: list[str] = []
    for path in sorted((run_dir / "docs").glob("*.json")):
        doc = golds.get(path.stem)
        if doc is None:
            continue
        rec = json.loads(path.read_text(encoding="utf-8"))
        if not rec.get("ledger"):
            raise SystemExit(f"{path.stem}: this run recorded no mapping ledger, the origins cannot be read")
        projection, reason = _bundle_projection(run_dir, rec, run_format)
        if projection is None:
            raise SystemExit(f"{path.stem}: {reason}")
        documents.append(path.stem)
        bundle = json.loads((run_dir / rec["bundle_file"]).read_text(encoding="utf-8"))
        types = {o["id"]: o["type"] for o in bundle["objects"]}
        rows: dict[str, list[dict]] = {}
        for row in rec["ledger"].get("relationships", []):
            if row.get("stix_id"):
                rows.setdefault(row["stix_id"], []).append(row)
        names = rfp.gold_names(doc.gold)

        def triple(source: str, verb: str, target: str, end: Callable, names: Any = names) -> tuple:
            return metrics.norm_triple((end(names, source), verb, end(names, target)))

        gold = {triple(r["source"], r["type"], r["target"], rfp.gold_end) for r in inhouse.stated_relations(doc.gold)}
        wanted |= {(path.stem, t) for t in gold}
        unlinked: set[tuple] = set()
        if text_dir is not None:
            text = (text_dir / f"{path.stem}.txt").read_text(encoding="utf-8")
            unlinked = {triple(value, "indicates", threat, rfp.gold_end)
                        for value, threat in _unsupported(rec, bundle, text)}
        sros = [o for o in bundle["objects"] if o["type"] == "relationship" and o["relationship_type"] != "based-on"]
        for sro, rel in zip(sros, projection["relations"], strict=True):
            key = triple(rel["source"], rel["type"], rel["target"], rfp._end)
            steps = set()
            if rel["type"] == GENERIC and origin_of(sro, rows) in MODEL_ORIGINS:
                steps.add("1153")
            if key in unlinked:
                steps.add("1144")
            relations.append(Relation(
                document=path.stem, triple=key, verb=rel["type"],
                ends=f"{types.get(sro['source_ref'], '?')} → {types.get(sro['target_ref'], '?')}",
                mode=relation_mode(sro), confidence=bundle_confidence(sro.get("confidence")),
                evidence=bool(str(sro.get("x_evidence_text") or "").strip()), right=key in gold,
                held_by=frozenset(steps)))
    return relations, wanted, documents


def analyse(relations: list[Relation], wanted: set[tuple], documents: list[str]) -> dict[str, Any]:
    """The steps, then each candidate rule on what they leave, and the breakdowns before and after the steps."""
    left = [r for r in relations if r.mode == PINNED or not r.held_by]

    def tables(some: list[Relation]) -> dict[str, Any]:
        order = {bucket: i for i, bucket in enumerate(BUCKET_ORDER)}
        return {"score": score(keys(some), wanted),
                "by_mode": breakdown(some, lambda r: r.mode), "by_verb": breakdown(some, lambda r: r.verb),
                "by_confidence": sorted(breakdown(some, lambda r: bucket_label(r.confidence)),
                                        key=lambda row: -order[row["value"]]),
                "by_evidence": breakdown(some, lambda r: "quoted sentence" if r.evidence else "none"),
                "by_mode_and_confidence": breakdown(some, lambda r: f"{r.mode} / {bucket_label(r.confidence)}")}

    return {"documents": len(documents), "bundle": tables(relations),
            "steps": {"1153": compare(relations, wanted, lambda r: "1153" in r.held_by, documents),
                      "1144": compare(relations, wanted, lambda r: "1144" in r.held_by, documents),
                      "both": compare(relations, wanted, lambda r: bool(r.held_by), documents)},
            "after_steps": tables(left),
            "rules": {name: compare(left, wanted, rule, documents) for name, rule in RULES.items()}}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    ap.add_argument("--run-dir", required=True, type=Path)
    ap.add_argument("--text-dir", type=Path, help="the Stage 1 texts; without it the step 1144 holds nothing")
    ap.add_argument("--gold-dir", type=Path, default=inhouse.ROOT)
    ap.add_argument("--json", type=Path, help="write the result there instead of the standard output")
    args = ap.parse_args(argv)
    result = {"run": args.run_dir.name, "step_1144_read": args.text_dir is not None,
              **analyse(*read(args.run_dir, args.gold_dir, args.text_dir))}
    text = json.dumps(result, indent=2, ensure_ascii=False) + "\n"
    if args.json:
        args.json.write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
