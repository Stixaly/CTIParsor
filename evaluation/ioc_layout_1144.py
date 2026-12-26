#!/usr/bin/env python3
"""What the rows and the titles of a report say about its `indicates` relationships (#1144).

    python -m evaluation.ioc_layout_1144 --run-dir <run> --text-dir <dir> [--gold-dir <gold>] [--json <file>]

Reads recorded results only: the bundles, the entities and the mapping ledger of an in-house
run, the gold, and the text of each report (`<text-dir>/<doc_id>.txt`, as Stage 1 returns it;
`--ingest` writes the missing ones from the source files first).  No model is called.

Each rule is scored alone, value by value: an observable that has an Indicator in the bundle,
and the threat it is linked to, against the gold's `indicates`."""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path
from typing import Any

from evaluation import inhouse, metrics
from evaluation.__main__ import _bundle_json
from models.schemas import EntityType, RawEntity
from pipeline.ioc_attribution import attribute
from pipeline.ioc_layout import ROW, TITLE, IocLayout, Support
from pipeline.stage3_llm import IoCAssociation, LLMEnrichmentResult
from scripts import relation_fp_breakdown as rfp

_TYPES = frozenset(t.value for t in EntityType)
THREAT_TYPES = frozenset({"malware", "threat_actor", "campaign"})


def _prf(found: set, wanted: set) -> dict[str, Any]:
    tp, fp, fn = len(found & wanted), len(found - wanted), len(wanted - found)
    p, r = tp / (tp + fp) if found else 0.0, tp / (tp + fn) if wanted else 0.0
    return {"tp": tp, "fp": fp, "fn": fn, "precision": round(p, 4), "recall": round(r, 4),
            "f1": round(2 * p * r / (p + r), 4) if p + r else 0.0}


def _threats(rec: dict[str, Any], bundle: dict[str, Any]) -> dict[str, list[str]]:
    """The threats the run extracted, each with the aliases its object carries in the bundle."""
    aliases: dict[str, set[str]] = {}
    for obj in bundle["objects"]:
        if obj["type"] in ("malware", "threat-actor", "intrusion-set", "tool", "campaign"):
            spellings = {obj["name"], *obj.get("aliases", [])}
            for name in spellings:
                aliases.setdefault(name.casefold(), set()).update(spellings)
    out: dict[str, list[str]] = {}
    known: dict[str, str] = {}
    for entity in rec["entities"]:
        if entity["type"] not in THREAT_TYPES:
            continue
        spellings = aliases.get(entity["value"].casefold(), {entity["value"]})
        name = next((known[s.casefold()] for s in sorted(spellings) if s.casefold() in known), entity["value"])
        for spelling in {*spellings, entity["value"]}:
            known.setdefault(spelling.casefold(), name)
        out.setdefault(name, []).extend(sorted({*spellings, entity["value"]} - {name}))
    return out


def analyse(run_dir: Path, gold_dir: Path, text_dir: Path) -> dict[str, Any]:
    golds = {d.doc_id: d for d in inhouse.load(gold_dir)}
    sets: dict[str, set] = {k: set() for k in ("gold", "llm", "llm_supported", ROW, TITLE, "layout", "proposed")}
    basis: Counter[str] = Counter()
    reasons: Counter[str] = Counter()
    per_doc: dict[str, dict[str, int]] = {}
    lost: list[dict[str, str]] = []
    added: list[dict[str, Any]] = []
    not_analysed: list[dict[str, str]] = []
    for path in sorted((run_dir / "docs").glob("*.json")):
        doc = golds.get(path.stem)
        if doc is None:
            continue
        rec = json.loads(path.read_text(encoding="utf-8"))
        # a record the run could not finish, or without its ledger, has nothing to analyse: named, not a crash (#1603)
        if "error" in rec or "ledger" not in rec:
            not_analysed.append({"document": path.stem, "reason": "processing error" if "error" in rec
                                 else "no ledger recorded"})
            continue
        bundle, why = _bundle_json(run_dir, rec)
        if bundle is None:
            not_analysed.append({"document": path.stem, "reason": why or "bundle is not a JSON object"})
            continue
        text = (text_dir / f"{path.stem}.txt").read_text(encoding="utf-8")
        names = rfp.gold_names(doc.gold)

        def key(value: str, threat: str, names=names, stem=path.stem) -> tuple:
            return (stem, *metrics.norm_triple((rfp.gold_end(names, value), "indicates", rfp.gold_end(names, threat))))

        wanted = {key(r["source"], r["target"]) for r in inhouse.stated_relations(doc.gold) if r["type"] == "indicates"}
        shipped = {o["id"] for o in bundle["objects"]}
        ledger = rec["ledger"]["objects"]
        rows = [info for sid, info in ledger.items() if sid in shipped and info.get("ioc_value")]
        indicated = sorted({r["ioc_value"] for r in rows})
        associations = sorted({(r["ioc_value"], r["malware_name"]) for r in rows
                               if r.get("origin") == "ioc_association"})
        threats = _threats(rec, bundle)
        layout = IocLayout(text, indicated, threats)
        # The model may link an observable to a tool: its own names are searched too, for `support` only.
        named_by_model: dict[str, list[str]] = {m: [] for _, m in associations}
        cited = IocLayout(text, indicated, named_by_model | threats)
        counts: Counter[str] = Counter()
        here: dict[str, set] = {k: set() for k in sets}
        here["gold"] = wanted
        for value, threat in associations:
            triple = key(value, threat)
            here["llm"].add(triple)
            found = cited.support(value, threat)
            verdict = "right" if triple in wanted else "wrong"
            basis[f"{found.basis if found else 'nothing'}:{verdict}"] += 1
            if found:
                here["llm_supported"].add(triple)
            else:
                counts["held"] += 1
                if verdict == "right":
                    lost.append({"document": path.stem, "value": value, "threat": threat})
        for value in indicated:
            answer = layout.deduce(value)
            if not isinstance(answer, Support):
                reasons[answer.reason] += 1
                continue
            triple = key(value, answer.threat)
            here[answer.basis].add(triple)
            here["layout"].add(triple)
            if triple not in here["llm"]:
                added.append({"document": path.stem, "value": value, "threat": answer.threat, "basis": answer.basis,
                              "text": answer.text[:200], "right": triple in wanted})
        # What Stage 3i itself makes of these rows, through the function a run calls.
        rows_in = [RawEntity(value=e["value"], entity_type=EntityType(e["type"]), source="recorded")
                   for e in rec["entities"] if e["type"] in _TYPES]
        stage = attribute(text, rows_in, LLMEnrichmentResult(ioc_associations=[
            IoCAssociation(ioc_value=v, malware_name=m) for v, m in associations]))
        here["proposed"] = {key(a.ioc_value, a.malware_name) for a in stage.associations if a.malware_name}
        for name, found_here in here.items():
            sets[name] |= found_here
        per_doc[path.stem] = {"indicated": len(indicated), "associations": len(associations), "held": counts["held"],
                              "layout": len(here["layout"]), "gold": len(wanted)}
    return {"run": run_dir.name, "scores": {k: _prf(v, sets["gold"]) for k, v in sets.items() if k != "gold"},
            "association_basis": dict(sorted(basis.items())), "abstentions": dict(sorted(reasons.items())),
            "per_document": per_doc, "right_ones_held": lost, "added": added, "not_analysed": not_analysed}


def ingest_missing(gold_dir: Path, text_dir: Path) -> None:
    """Write the Stage 1 text of each gold report `text_dir` does not hold yet."""
    from pipeline.stage1_ingestion import ingest

    text_dir.mkdir(parents=True, exist_ok=True)
    for doc in inhouse.load(gold_dir):
        target = text_dir / f"{doc.doc_id}.txt"
        if not target.exists():
            target.write_text(ingest(str(gold_dir / doc.doc_id / doc.gold["source_file"])), encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    ap.add_argument("--run-dir", required=True, type=Path)
    ap.add_argument("--text-dir", required=True, type=Path)
    ap.add_argument("--gold-dir", type=Path, default=inhouse.ROOT)
    ap.add_argument("--ingest", action="store_true", help="write the texts --text-dir does not hold yet")
    ap.add_argument("--json", type=Path, help="write the result there instead of the standard output")
    args = ap.parse_args(argv)
    if args.ingest:
        ingest_missing(args.gold_dir, args.text_dir)
    text = json.dumps(analyse(args.run_dir, args.gold_dir, args.text_dir), indent=2, ensure_ascii=False) + "\n"
    if args.json:
        args.json.write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
