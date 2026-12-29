"""The status of the relationships of a bundle against the annotated one (#954).

    python -m evaluation.assertion_accuracy RUN [RUN ...] --gold DIR [--json]

Reads the exported bundles of a run (`data/eval/inhouse-runs/RUN/bundles/`) and `DIR/<doc>/gold.json`, whose relations
carry `status` (docs/eval/annotation-guide.md, section 8).  No model is called.  A relationship is compared only when
the bundle holds the annotated triple: one that is wrong or missing says nothing of the status.  The output gives each
dimension apart, next to what the default alone (affirmed, certain, current, report) would get.  For the claims shipped
as past, it also says how many quote a sentence with a year or a word such as "previously", and how many are right.
"""
from __future__ import annotations

import argparse
import json
import re
from collections import Counter
from pathlib import Path

from evaluation import bundle as bundle_eval
from evaluation import metrics

RUNS = Path(__file__).resolve().parent.parent / "data" / "eval" / "inhouse-runs"
#: Dimension -> (its field in a projection, the value a claim has when nothing qualifies it).
DIMENSIONS = {"polarity": ("polarity", "affirmed"), "modality": ("modality", "certain"),
              "epoch": ("epoch", "current"), "source": ("assertion_source", "report")}

#: What places a claim in time, in English: a tense alone does not ("the malware was used to").
TIME_CUE = re.compile(r"\b(?:(?<!CVE-)(?:19|20)\d\d|previously|formerly|historically|in the past|no longer"
                      r"|used to be|until|earlier|former|years ago|once used)\b", re.IGNORECASE)

Pairs = dict[str, Counter]


def _form(name: str) -> str:
    return next(iter(metrics.norm_forms([name])), name)


def claims(bundle: dict) -> list[dict]:
    """The relationships of the bundle as the score reads them, each with the sentence it quotes and its dates."""
    objects = bundle.get("objects", [])
    ids = {o.get("id") for o in objects}
    edges = [o for o in objects if o.get("type") == "relationship" and o.get("relationship_type") != "based-on"
             and {o.get("source_ref"), o.get("target_ref")} <= ids]
    rows = bundle_eval.project(bundle)["relation_assertions"]
    return [{**row, "quote": str(edge.get("x_evidence_text") or ""),
             "times": edge.get("x_temporal_assertions") or []} for row, edge in zip(rows, edges, strict=True)]


def matched(gold: dict, edges: list[dict]) -> list[tuple[dict, list[dict]]]:
    """Each relation annotated with a status or dates, and the edges of the bundle that hold its triple, by any name
    of its ends."""
    label: dict[str, str] = {}
    for entity in gold.get("entities", []):
        for form in metrics.norm_forms([entity["value"], *entity.get("aliases", [])]):
            label.setdefault(form, entity["value"])
    for ioc in gold.get("iocs", []):
        label.setdefault(_form(ioc["value"]), ioc["value"])

    def end(forms: list[str]) -> str:
        return next((label[f] for f in map(_form, forms) if f in label), forms[0])

    shipped: dict[tuple, list[dict]] = {}
    for r in edges:
        shipped.setdefault(metrics.norm_triple((end(r["source"]), r["type"], end(r["target"]))), []).append(r)
    return [(r, shipped.get(metrics.norm_triple((end([r["source"]]), r["type"], end([r["target"]]))), []))
            for r in gold.get("relations", []) if "status" in r or "dates" in r]


def compare(gold: dict, edges: list[dict]) -> tuple[Pairs, Counter]:
    """(dimension -> Counter of (annotated, shipped); the relations matched, and those shipped as past)."""
    pairs: Pairs = {d: Counter() for d in DIMENSIONS}
    seen: Counter = Counter(annotated=0, matched=0, without_status=0, past_with_cue=0, past_with_cue_right=0,
                            past_without_cue=0, past_without_cue_right=0)
    for r, found in matched(gold, edges):
        if "status" not in r:
            continue
        seen["annotated"] += 1
        if not found:
            continue
        stated = [f for f in found if f["polarity"]]
        if not stated:                       # an inferred edge, or a run older than the statuses
            seen["without_status"] += 1
            continue
        seen["matched"] += 1
        for name, (field, _) in DIMENSIONS.items():
            values = {f[field] for f in stated}
            want = r["status"][name]
            # Two edges of one triple may differ, each from its sentence: right as soon as one gives the annotated one.
            pairs[name][want, want if want in values else sorted(map(str, values))[0]] += 1
        past = [f for f in stated if f["epoch"] == "past"]
        if len(past) == len(stated):
            key = "past_with_cue" if any(TIME_CUE.search(f["quote"]) for f in past) else "past_without_cue"
            seen[key] += 1
            seen[key + "_right"] += r["status"]["epoch"] == "past"
    return pairs, seen


def summary(pairs: Counter, default: str) -> dict[str, int]:
    """`marked`: shipped with another value than the default, which is what the reader sees as a warning."""
    return {
        "compared": sum(pairs.values()),
        "right": sum(n for (want, got), n in pairs.items() if want == got),
        "default_alone": sum(n for (want, _), n in pairs.items() if want == default),
        "marked": sum(n for (_, got), n in pairs.items() if got != default),
        "marked_right": sum(n for (want, got), n in pairs.items() if got != default and want == got),
        "to_mark": sum(n for (want, _), n in pairs.items() if want != default),
    }


def measure(run_dir: Path, gold_dir: Path) -> dict:
    bundles = sorted((run_dir / "bundles").glob("*.json"))
    if not bundles:
        raise SystemExit(f"{run_dir}: no exported bundle")
    total: Pairs = {d: Counter() for d in DIMENSIONS}
    seen: Counter = Counter()
    docs = 0
    for path in bundles:
        gold = gold_dir / path.stem / "gold.json"
        if not gold.exists():
            continue
        docs += 1
        pairs, found = compare(json.loads(gold.read_text(encoding="utf-8")),
                               claims(json.loads(path.read_text(encoding="utf-8"))))
        seen.update(found)
        for name, counts in pairs.items():
            total[name].update(counts)
    if not seen["annotated"]:
        raise SystemExit(f"{gold_dir}: no annotated relation with a status for the reports of {run_dir.name}")
    return {"run": run_dir.name, "reports": docs, "relations": dict(seen),
            "dimensions": {d: {**summary(total[d], DIMENSIONS[d][1]),
                               "pairs": [[w, g, n] for (w, g), n in sorted(total[d].items())]} for d in DIMENSIONS}}


def render(rep: dict) -> str:
    rel = rep["relations"]
    out = [f"{rep['run']}: {rep['reports']} reports, {rel.get('matched', 0)} of {rel.get('annotated', 0)} annotated "
           f"relations in the bundle with a status, {rel.get('without_status', 0)} without"]
    for name, d in rep["dimensions"].items():
        out.append(f"  {name}: right {d['right']}/{d['compared']}, default alone {d['default_alone']}/{d['compared']}; "
                   f"marked {d['marked']}, right {d['marked_right']}, to mark {d['to_mark']}")
    out.append(f"  past with a time cue: right {rel.get('past_with_cue_right', 0)}/{rel.get('past_with_cue', 0)}; "
               f"without: {rel.get('past_without_cue_right', 0)}/{rel.get('past_without_cue', 0)}")
    return "\n".join(out)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    ap.add_argument("runs", nargs="+")
    ap.add_argument("--gold", type=Path, required=True, help="a directory with <doc>/gold.json")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)
    reports = [measure(RUNS / run, args.gold) for run in args.runs]
    print(json.dumps(reports, indent=1) if args.json else "\n".join(map(render, reports)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
