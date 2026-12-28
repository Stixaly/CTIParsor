#!/usr/bin/env python3
"""The checks of a relationship, alone and together, on the same candidates (#960).

    python -m evaluation.verifier_arms_960 run --out <report.md> [--gold DIR] [--readings FILE] [--llm auto]
    python -m evaluation.verifier_arms_960 table <report.json> [--json FILE]

`run` is the bench of `python -m evaluation verifier-bench` with a gold folder of one's choice, and without its table of
the last run.  With `--readings` the candidates are
the relationships of a run that readers judged (`evaluation/relation_readings_1022.py`), instead of the made-up ones:
their share of wrong ones is a real one.  `table` compares, from the JSON of a run, no check, each check alone, and the
checks one after the other.  A candidate that one check could not judge (no answer, or an unreadable one) leaves every
arm, so all the arms are read on the same candidates.  So does a relationship that names an end by its STIX identifier:
Stage 4 links a detection rule that way, after these checks, and no text holds an identifier.
The intervals draw the events again, not the relationships: two reports of one event are drawn together.

A relationship that 3d keeps but marks denied or hypothetical is `marked`: the check saw that the text does not affirm
it, so it is not kept here.

3e is a second extraction by the same model, which does not see the relationships; the product asks another provider
(CONSENSUS_PROVIDER).  It counts here as a refusal when it does not find the relationship.  The product only lowers its
confidence: `3b+3d+3e` is what a strict use of the three would keep, not what ships."""
from __future__ import annotations

import argparse
import json
import random
import re
import sys
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

from evaluation import verifier_bench as vb
from evaluation.relation_readings_1022 import family_of

KEPT, MARKED, REVIEW, REFUSED, ERROR = "kept", "marked", "review", "refused", "error"
_READ = {vb.RETENU: KEPT, vb.CORROBORE: KEPT, vb.MARQUE: MARKED, vb.INDETERMINE: REVIEW, vb.REJETE: REFUSED,
         vb.NON_CORROBORE: REFUSED, vb.ERREUR: ERROR}
ARMS: dict[str, tuple[str, ...]] = {"none": (), "3b": ("3b",), "3d": ("3d",), "3e": ("3e",),
                                    "3b+3d": ("3b", "3d"), "3b+3d+3e": ("3b", "3d", "3e")}
#: The arm the others are compared with: 3b costs no call.
REFERENCE = "3b"
RESAMPLES = 2000
SEED = 960
Row = dict[str, Any]
_STIX_ID = re.compile(r"[a-z][a-z0-9-]*--[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}", re.I)


def decision(verdicts: dict[str, str], checks: Sequence[str]) -> str:
    """What the checks decide one after the other: one refusal refuses, then an error, then a
    review, then a mark."""
    seen = {_READ[verdicts[c]] for c in checks}
    return next((d for d in (REFUSED, ERROR, REVIEW, MARKED) if d in seen), KEPT)


def scores(rows: Sequence[Row], arm: str) -> dict[str, float | None]:
    """Precision, recall and F1 of what the arm keeps; None when nothing is kept or nothing is right."""
    kept = [r for r in rows if r["arms"][arm] == KEPT]
    right, good = sum(r["vrai"] for r in rows), sum(r["vrai"] for r in kept)
    return {"precision": good / len(kept) if kept else None, "recall": good / right if right else None,
            "f1": 2 * good / (len(kept) + right) if kept or right else None}


def interval(rows: Sequence[Row], statistic: Callable[[list[Row]], float | None]) -> list[float] | None:
    """The 95 % percentile interval over the events drawn again; None with fewer than two events."""
    events: dict[str, list[Row]] = {}
    for r in rows:
        events.setdefault(family_of(r["doc_id"]), []).append(r)
    names = sorted(events)
    if len(names) < 2:
        return None
    rng = random.Random(SEED)  # noqa: S311 - a reproducible resample, not a secret
    samples = (rng.choices(names, k=len(names)) for _ in range(RESAMPLES))
    drawn = (statistic([r for name in sample for r in events[name]]) for sample in samples)
    values = sorted(v for v in drawn if v is not None)
    if not values:
        return None
    return [round(values[int(0.025 * len(values))], 4), round(values[max(0, int(0.975 * len(values)) - 1)], 4)]


def _share(rows: Sequence[Row], arm: str) -> float | None:
    return sum(r["arms"][arm] == KEPT for r in rows) / len(rows) if rows else None


def _round(value: float | None) -> float | None:
    return None if value is None else round(value, 4)


def _difference(arm: str, metric: str) -> Callable[[list[Row]], float | None]:
    def value(rows: list[Row]) -> float | None:
        a, b = scores(rows, REFERENCE)[metric], scores(rows, arm)[metric]
        return None if a is None or b is None else b - a
    return value


def compare(report: dict[str, Any]) -> dict[str, Any]:
    """Every arm on the candidates that all its checks could judge."""
    if report.get("format") != vb.FORMAT:
        raise SystemExit(f"this report is in the format {report.get('format')!r}, not {vb.FORMAT!r}")
    measured = [b for b in vb.BARRIERES if report["barrieres"][b]["state"] == vb.MESUREE]
    arms = {name: checks for name, checks in ARMS.items() if set(checks) <= set(measured)}
    named = [i for i in report["items"] if not any(_STIX_ID.fullmatch(i[end]) for end in ("source", "target"))]
    judged = [{**i, "arms": {a: decision(i["verdicts"], c) for a, c in arms.items()}}
              for i in named if all(i["verdicts"][b] != vb.ERREUR for b in measured)]
    if not judged:
        raise SystemExit("no candidate was judged by every check")
    out: dict[str, Any] = {
        "run": report["run"], "candidates": len(report["items"]), "in_error": len(named) - len(judged),
        "by_identifier": len(report["items"]) - len(named),
        "judged": len(judged), "right": sum(r["vrai"] for r in judged),
        "events": len({family_of(r["doc_id"]) for r in judged}), "reference": REFERENCE,
        "cost": {b: {k: report["barrieres"][b][k] for k in ("appels", "secondes", "erreurs")} for b in measured},
        "arms": {}}
    for arm in arms:
        categories = {}
        for category in report["par_categorie"]:
            rows = [r for r in judged if r["categorie"] == category]
            if rows:
                categories[category] = {
                    "right": rows[0]["vrai"], "candidates": len(rows),
                    **{d: sum(r["arms"][arm] == d for r in rows) for d in (KEPT, MARKED, REVIEW, REFUSED)},
                    "kept_share": _round(_share(rows, arm)),
                    "ci95": interval(rows, lambda sample, a=arm: _share(sample, a))}   # type: ignore[misc]
        out["arms"][arm] = {
            **{k: _round(v) for k, v in scores(judged, arm).items()},
            "review_share": round(sum(r["arms"][arm] == REVIEW for r in judged) / len(judged), 4),
            "marked_share": round(sum(r["arms"][arm] == MARKED for r in judged) / len(judged), 4),
            "difference": None if arm == REFERENCE else {
                m: {"observed": _round(_difference(arm, m)(judged)), "ci95": interval(judged, _difference(arm, m))}
                for m in ("precision", "recall", "f1")},
            "categories": categories}
    return out


def _show(value: float | None, ci: list[float] | None = None) -> str:
    if value is None:
        return "–"
    return f"{value:.3f}" + (f" [{ci[0]:.3f}; {ci[1]:.3f}]" if ci else "")


def markdown(result: dict[str, Any]) -> str:
    """The two tables: the arms, then the share kept by kind of candidate."""
    lines = [f"{result['judged']} candidates judged by every check, {result['right']} of them right, "
             f"{result['events']} events. {result['in_error']} left out: a check gave no readable answer. "
             f"{result['by_identifier']} left out: an end is a STIX identifier.", "",
             f"| Checks | Precision | Recall | F1 | To review | Marked | Precision against {REFERENCE} "
             f"| Recall against {REFERENCE} | F1 against {REFERENCE} |", "|---|--:|--:|--:|--:|--:|---|---|---|"]
    for arm, a in result["arms"].items():
        d = a["difference"]
        against = " | ".join(_show(d[m]["observed"], d[m]["ci95"]) if d else "reference"
                             for m in ("precision", "recall", "f1"))
        lines.append(f"| {arm} | {_show(a['precision'])} | {_show(a['recall'])} | {_show(a['f1'])} "
                     f"| {a['review_share']:.3f} | {a['marked_share']:.3f} | {against} |")
    names = [a for a in result["arms"] if a != "none"]
    kinds = result["arms"]["none"]["categories"]
    lines += ["", "Share kept, by kind of candidate:", "", "| Kind | Number | " + " | ".join(names) + " |",
              "|---|--:|" + "---|" * len(names)]
    for kind, k in kinds.items():
        cells = (result["arms"][a]["categories"][kind] for a in names)
        lines.append(f"| {kind} | {k['candidates']} | "
                     + " | ".join(_show(c["kept_share"], c["ci95"]) for c in cells) + " |")
    lines += ["", "| Check | Calls | Seconds | Candidates in error |", "|---|--:|--:|--:|"]
    lines += [f"| {b} | {c['appels']} | {c['secondes']:.0f} | {c['erreurs']} |" for b, c in result["cost"].items()]
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("run")
    p.add_argument("--out", required=True)
    p.add_argument("--gold", type=Path)
    p.add_argument("--readings", type=Path)
    p.add_argument("--llm", choices=("off", "auto"), default="off")
    p.add_argument("--limit", type=int)
    p = sub.add_parser("table")
    p.add_argument("report", type=Path)
    p.add_argument("--json", type=Path)
    args = parser.parse_args(argv)
    if args.command == "table":
        result = compare(json.loads(args.report.read_text(encoding="utf-8")))
        if args.json:
            args.json.write_text(json.dumps(result, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
        print(markdown(result))
        return 0
    llm_fn = vb.modele_document() if args.llm == "auto" else None
    lectures = json.loads(args.readings.read_text(encoding="utf-8")) if args.readings else None
    try:
        report = vb.run_bench(gold_root=args.gold, llm_mode=args.llm, limit=args.limit, out_path=args.out,
                              llm_fn=llm_fn, lectures=lectures)
    except vb.BenchError as exc:
        print(exc, file=sys.stderr)
        return 2
    print(markdown(compare(report)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
