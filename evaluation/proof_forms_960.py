#!/usr/bin/env python3
"""What the sentence that proves a relationship holds, and what the checks do with it (#960).

    python -m evaluation.proof_forms_960 [--gold DIR] [--report <report.json>]

Each relationship of the annotation has a quote.  It is sorted by the names it holds, aliases of the annotation
included: both in one sentence, both in several sentences, the target alone, the source alone, or none.  With the JSON
of `python -m evaluation.verifier_arms_960 run`, the share of these right relationships that each check keeps is given
for each form.  The intervals draw the events again.  Only counts come out: no name and no sentence."""
from __future__ import annotations

import argparse
import json
import re
from pathlib import Path
from typing import Any

from evaluation import inhouse
from evaluation import verifier_arms_960 as arms
from evaluation import verifier_bench as vb

FORMS = ("both names, one sentence", "both names, several sentences", "target only", "source only", "neither name")


def form_of(quote: str, source: list[str], target: list[str]) -> str:
    """The form of a quote, given the names of each end."""
    from pipeline.evidence_span import QUOTE_JOIN

    def holds(names: list[str], text: str) -> bool:
        return any(vb.nom_dans_texte(n, text) for n in names)

    sentences = re.split(r"(?<=[.!?])\s+|\n+", quote.replace(QUOTE_JOIN, "\n"))
    if any(holds(source, s) and holds(target, s) for s in sentences):
        return FORMS[0]
    left, right = holds(source, quote), holds(target, quote)
    return FORMS[1] if left and right else FORMS[2] if right else FORMS[3] if left else FORMS[4]


def forms(docs: list[inhouse.InhouseDoc]) -> dict[tuple[str, str, str, str], str]:
    """(report, source, type, target) -> form, for the stated relationships that have a quote."""
    out = {}
    for d in docs:
        names = {}
        for e in d.gold.get("entities", []):
            every = [e["value"], *e.get("aliases", [])]
            names.update({n.lower(): every for n in every})
        for r in d.gold.get("relations", []):
            if r.get("quote"):
                ends = [names.get(r[k].lower(), [r[k]]) for k in ("source", "target")]
                out[d.doc_id, r["source"], r["type"], r["target"]] = form_of(r["quote"], *ends)
    return out


def table(found: dict[tuple[str, str, str, str], str], report: dict[str, Any] | None = None) -> str:
    """The number of each form and, with a report, the share of them that each check keeps."""
    rows = [i for i in (report or {}).get("items", []) if i["categorie"] == vb.CATEGORIE_VRAIE]
    if report and not rows:
        raise SystemExit("this report has no relationship of the annotation: make it without --readings")
    checks = [b for b in vb.BARRIERES if rows and report and report["barrieres"][b]["state"] == vb.MESUREE]
    judged = [(found.get((i["doc_id"], i["source"], i["type"], i["target"])), i) for i in rows]
    lines = ["| The quote holds | Relationships |" + "".join(f" Kept by {c} |" for c in checks),
             "|---|--:|" + "---|" * len(checks)]
    for form in FORMS:
        cells = [form, str(sum(f == form for f in found.values()))]
        for c in checks:
            mine = [{"doc_id": i["doc_id"], "arms": {c: arms.decision(i["verdicts"], (c,))}}
                    for f, i in judged if f == form and i["verdicts"][c] != vb.ERREUR]
            cells.append(arms._show(arms._share(mine, c), arms.interval(mine, lambda s, c=c: arms._share(s, c)))   # type: ignore[misc]
                         if mine else "–")
        lines.append("| " + " | ".join(cells) + " |")
    missing = sum(f is None for f, _ in judged)
    return "\n".join(lines) + f"\n\n{len(found)} quotes. {missing} relationships of the report are not among them.\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--gold", type=Path)
    parser.add_argument("--report", type=Path)
    args = parser.parse_args(argv)
    report = json.loads(args.report.read_text(encoding="utf-8")) if args.report else None
    print(table(forms(inhouse.load(args.gold or inhouse.ROOT)), report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
