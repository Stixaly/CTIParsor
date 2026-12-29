#!/usr/bin/env python3
"""What the sentence that proves a relationship holds, and what the checks do with it (#960).

    python -m evaluation.proof_forms_960 [--gold DIR] [--report <report.json>]
    python -m evaluation.proof_forms_960 [--gold DIR] --distance

Each relationship of the annotation has a quote.  It is sorted by the names it holds, aliases of the annotation
included: both in one sentence, both in several sentences, the target alone, the source alone, or none.  With the JSON
of `python -m evaluation.verifier_arms_960 run`, the share of these right relationships that each check keeps is given
for each form.  The intervals draw the events again.

With `--distance`, the sources are read: for a quote that lacks a name, how many sentences before it was the name
written last?  A name is looked for as the annotation writes it, aliases included.

Only counts come out: no name and no sentence."""
from __future__ import annotations

import argparse
import json
import re
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from evaluation import inhouse
from evaluation import verifier_arms_960 as arms
from evaluation import verifier_bench as vb

DISTANCES = ("in the sentence of the quote", "1 sentence before", "2 or 3 sentences before", "4 to 10 sentences before",
             "11 to 50 sentences before", "more than 50 sentences before", "only after the quote",
             "not written so in the text", "quote not found")
_LIMITS = (0, 1, 3, 10, 50)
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


def distance_of(quote: str, source: list[str], target: list[str], text: str) -> str:
    """How far before the quote every name that it lacks is written, in sentences."""
    from pipeline.evidence_span import locate, sentence_bounds

    span = locate(quote, text)
    # `locate` refuses a quote of one or two words: such a quote is looked for as it is
    exact = None if span else re.search(r"\s+".join(map(re.escape, quote.split())), text)
    if span is None and exact is None:
        return DISTANCES[-1]
    start, end = (span.start, span.end) if span else exact.span() if exact else (0, 0)
    left = [names for names in (source, target) if not any(vb.nom_dans_texte(n, quote) for n in names)]
    bounds = [(a, b) for a, b in sentence_bounds(text) if text[a:b].strip()]
    around = [(a, b) for a, b in bounds if a < end and b > start]
    first, last = min([start, *(a for a, _ in around)]), max([end, *(b for _, b in around)])
    windows = [(first, last)]
    following = last
    for a, b in reversed([(a, b) for a, b in bounds if b <= first]):
        windows.append((a, following))              # with the next sentence: a name can be cut between the two
        following = b
    for back, (a, b) in enumerate(windows):
        left = [names for names in left if not any(vb.nom_dans_texte(n, text[a:b]) for n in names)]
        if not left:
            return DISTANCES[next((i for i, limit in enumerate(_LIMITS) if back <= limit), len(_LIMITS))]
    return DISTANCES[-3 if all(any(vb.nom_dans_texte(n, text[last:]) for n in names) for names in left) else -2]


def distances(docs: list[inhouse.InhouseDoc]) -> dict[str, dict[str, int]]:
    """Distance -> {"all", "anaphora"}: the relationships whose quote lacks a name, and those among them whose sentence
    says "the group" or "it" for the annotator (optional field of #933)."""
    out = {d: {"all": 0, "anaphora": 0} for d in DISTANCES}
    for d in docs:
        text = None
        for r, ends in _quoted(d):
            if form_of(r["quote"], *ends) in FORMS[:2]:
                continue
            text = vb._texte_doc(d) if text is None else text
            row = out[distance_of(r["quote"], *ends, text)]
            row["all"] += 1
            row["anaphora"] += bool(r.get("anaphora"))
    return out


def distance_table(found: dict[str, dict[str, int]]) -> str:
    lines = ["| The missing name was last written | Relationships | With \"the group\", \"it\"... |", "|---|--:|--:|"]
    lines += [f"| {d} | {row['all']} | {row['anaphora']} |" for d, row in found.items()]
    return "\n".join(lines) + f"\n\n{sum(r['all'] for r in found.values())} relationships.\n"


def _quoted(doc: inhouse.InhouseDoc) -> Iterator[tuple[dict[str, Any], tuple[list[str], list[str]]]]:
    """Each stated relationship that has a quote, with the names of its two ends."""
    names: dict[str, list[str]] = {}
    for e in doc.gold.get("entities", []):
        every = [e["value"], *e.get("aliases", [])]
        names.update({n.lower(): every for n in every})
    for r in doc.gold.get("relations", []):
        if r.get("quote"):
            yield r, (names.get(r["source"].lower(), [r["source"]]), names.get(r["target"].lower(), [r["target"]]))


def forms(docs: list[inhouse.InhouseDoc]) -> dict[tuple[str, str, str, str], str]:
    """(report, source, type, target) -> form, for the stated relationships that have a quote."""
    return {(d.doc_id, r["source"], r["type"], r["target"]): form_of(r["quote"], *ends)
            for d in docs for r, ends in _quoted(d)}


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
    what = parser.add_mutually_exclusive_group()
    what.add_argument("--report", type=Path)
    what.add_argument("--distance", action="store_true", help="read the sources and place the names a quote lacks")
    args = parser.parse_args(argv)
    docs = inhouse.load(args.gold or inhouse.ROOT)
    if args.distance:
        # a scan repeats its PDF
        print(distance_table(distances([d for d in docs if not d.doc_id.endswith("-scan")])))
        return 0
    report = json.loads(args.report.read_text(encoding="utf-8")) if args.report else None
    print(table(forms(docs), report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
