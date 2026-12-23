#!/usr/bin/env python3
"""Where the generic `related-to` relationships of an in-house run come from (#1153).

    python -m evaluation.relation_origin_1153 --run-dir <run> [--gold-dir <gold>] [--json <file>]

Reads recorded results only: the bundles, the mapping ledger of each document and the
gold.  Nothing is extracted again and nothing is written unless `--json` is given.

Each `related-to` of a bundle gets one origin:

    asked          the model answered `related-to`
    unknown_verb   the model answered a verb STIX does not have
    not_suggested  the model's verb is not one STIX lists for these two types
    policy_pin     a relationship rule asks for `related-to`
    other:<rule>   no relationship row holds it: another step of Stage 4 wrote it

`withheld` below is the score of the same bundles without the first three."""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path
from typing import Any

from evaluation import inhouse, metrics
from evaluation.__main__ import _bundle_projection
from scripts import relation_fp_breakdown as rfp

GENERIC = "related-to"
MODEL_ORIGINS = ("asked", "unknown_verb", "not_suggested")


def origin_of(sro: dict, rows: dict[str, list[dict]]) -> str:
    """The origin of one bundle relationship, read in the ledger `rows` that name it."""
    found = rows.get(sro["id"])
    if not found:
        return f"other:{str(sro.get('x_inference_rule') or 'none').split(':', 1)[0]}"
    # Two rows on one relationship: it is generic because the first emitted row made it so.
    row = next((r for r in found if r.get("outcome") == "emitted"), found[0])
    reasons = [c.get("reason") for c in row.get("changes") or [] if c.get("kind") == "verb" and c.get("to") == GENERIC]
    return str(reasons[-1]) if reasons else "asked"


def _prf(tp: int, fp: int, fn: int) -> dict[str, Any]:
    p = tp / (tp + fp) if tp + fp else 0.0
    r = tp / (tp + fn) if tp + fn else 0.0
    return {"tp": tp, "fp": fp, "fn": fn, "precision": round(p, 4), "recall": round(r, 4),
            "f1": round(2 * p * r / (p + r), 4) if p + r else 0.0}


def analyse(run_dir: Path, gold_dir: Path) -> dict[str, Any]:
    golds = {d.doc_id: d for d in inhouse.load(gold_dir)}
    run_format = int(json.loads((run_dir / "run.json").read_text(encoding="utf-8")).get("format", 1))
    origins: dict[str, Counter[str]] = {}
    pairs: Counter[tuple[str, str, str, str]] = Counter()
    per_doc: dict[str, dict[str, Any]] = {}
    lost: list[dict[str, Any]] = []
    before, after = Counter[str](), Counter[str]()

    for path in sorted((run_dir / "docs").glob("*.json")):
        rec = json.loads(path.read_text(encoding="utf-8"))
        doc = golds.get(path.stem)
        if doc is None:
            continue
        if not rec.get("ledger"):
            raise SystemExit(f"{path.stem}: this run recorded no mapping ledger, the origins cannot be read")
        projection, reason = _bundle_projection(run_dir, rec, run_format)
        if projection is None:
            raise SystemExit(f"{path.stem}: {reason}")
        bundle = json.loads((run_dir / rec["bundle_file"]).read_text(encoding="utf-8"))
        types = {o["id"]: o["type"] for o in bundle["objects"]}
        sros = [o for o in bundle["objects"] if o["type"] == "relationship" and o["relationship_type"] != "based-on"]
        rows: dict[str, list[dict]] = {}
        for row in rec["ledger"].get("relationships", []):
            if row.get("stix_id"):
                rows.setdefault(row["stix_id"], []).append(row)

        names = rfp.gold_names(doc.gold)
        wanted = {metrics.norm_triple((rfp.gold_end(names, r["source"]), r["type"], rfp.gold_end(names, r["target"])))
                  for r in inhouse.stated_relations(doc.gold)}
        shipped: set[tuple] = set()
        kept: set[tuple] = set()
        generic: dict[tuple, tuple[str, dict]] = {}
        for sro, rel in zip(sros, projection["relations"], strict=True):
            key = metrics.norm_triple((rfp._end(names, rel["source"]), rel["type"], rfp._end(names, rel["target"])))
            shipped.add(key)
            origin = origin_of(sro, rows) if rel["type"] == GENERIC else ""
            if origin not in MODEL_ORIGINS:
                kept.add(key)
            if rel["type"] == GENERIC and key not in generic:
                generic[key] = (origin, sro)
        for key, (origin, sro) in generic.items():
            verdict = "right" if key in wanted else "wrong"
            origins.setdefault(origin, Counter())[verdict] += 1
            asked = next((r["relationship_type"] for r in rows.get(sro["id"], [])), GENERIC)
            pairs[(origin, types.get(sro["source_ref"], "?"), asked, types.get(sro["target_ref"], "?"))] += 1
            if verdict == "right" and key not in kept:
                lost.append({"document": path.stem, "triple": list(key), "origin": origin,
                             "asked": asked, "evidence": str(sro.get("x_evidence_text") or "")[:300]})
        for total, triples in ((before, shipped), (after, kept)):
            total.update(tp=len(triples & wanted), fp=len(triples - wanted), fn=len(wanted - triples))
        per_doc[path.stem] = {"relations": len(shipped), "withheld": len(shipped - kept)}

    return {"run": run_dir.name, "documents": len(per_doc),
            "origins": {o: {"right": c["right"], "wrong": c["wrong"]} for o, c in sorted(origins.items())},
            "shipped": _prf(before["tp"], before["fp"], before["fn"]),
            "withheld": _prf(after["tp"], after["fp"], after["fn"]),
            "per_document": per_doc, "right_ones_lost": lost,
            "asked_verbs": [{"origin": o, "source": s, "verb": v, "target": t, "count": n}
                            for (o, s, v, t), n in pairs.most_common()]}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    ap.add_argument("--run-dir", required=True, type=Path)
    ap.add_argument("--gold-dir", type=Path, default=inhouse.ROOT)
    ap.add_argument("--json", type=Path, help="write the result there instead of the standard output")
    args = ap.parse_args(argv)
    text = json.dumps(analyse(args.run_dir, args.gold_dir), indent=2, ensure_ascii=False) + "\n"
    if args.json:
        args.json.write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
