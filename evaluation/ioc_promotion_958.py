"""From the observable to the Indicator, on archived runs (#958).

    python -m evaluation.ioc_promotion_958 RUN [RUN ...] [--json]

Reads the exported bundle and the ledger of each report of a run, and the in-house gold.  No model is
called and no rule is replayed: the figures are those of the version that made the run.  Every line gives its
numerator and its denominator:

- expected IoCs: with an Indicator, in the bundle without one, or missing.  Those without one are counted by
  the reason the ledger gives; a CVE has none because it leaves as a Vulnerability, which no Indicator covers;
- benign observables of the gold (`observables`): in the bundle, and with an Indicator;
- links between an expected IoC and an object that the gold names, in the relations the report states: right
  among the proposed ones, and expected IoCs left without any.

The gold has no role per occurrence, so the exactness of a role is not measured (#933).
"""
from __future__ import annotations

import argparse
import json
from collections import Counter
from pathlib import Path

from evaluation import bundle as bundle_eval
from evaluation import inhouse, metrics

_ROOT = Path(__file__).resolve().parent.parent
RUNS = _ROOT / "data" / "eval" / "inhouse-runs"
INHOUSE = _ROOT / "data" / "eval" / "inhouse"

#: The counters of a report, in the order of the table.
KEYS = ("expected", "with_indicator", "without_indicator", "missing",
        "benign", "benign_in_bundle", "benign_promoted",
        "links_proposed", "links_right", "linkable", "orphans")


def _norm(name: str) -> str:
    return next(iter(metrics.norm_forms([name])), name)


def measure(gold: dict, projection: dict, ledger: dict | None) -> tuple[Counter, Counter]:
    """(the counters of KEYS, the reasons of the expected IoCs without an Indicator) of one report."""
    gold_i = {inhouse._ioc_norm(i["type"], i["value"]) for i in gold.get("iocs", [])}
    shipped = {inhouse._ioc_norm(i["type"], i["value"]) for i in projection["iocs"]}
    indicated = {inhouse._ioc_norm(i["type"], i["value"]) for i in projection["indicated"]}
    held = (gold_i & shipped) - indicated
    objects, why = (ledger or {}).get("objects", {}), {}
    for e in (ledger or {}).get("entities", []):
        if reason := objects.get(e.get("stix_id"), {}).get("no_indicator"):
            why[inhouse._ioc_norm(str(e.get("entity_type", "")), str(e.get("value", "")))] = str(reason)
    unknown = "no ledger" if ledger is None else "no reason in the ledger"
    reasons = Counter("vulnerability" if t == "cve" else why.get((t, v), unknown) for t, v in held)

    benign = {inhouse._obs_key(o["type"], o["value"]) for o in gold.get("observables", [])}
    seen = {inhouse._obs_key(i["type"], i["value"]) for i in projection["iocs"]}
    promoted = {inhouse._obs_key(i["type"], i["value"]) for i in projection["indicated"]}

    # The ends of a link meet on the gold's name of an object, whatever the alias.
    label: dict[str, str] = {}
    for e in gold.get("entities", []):
        for form in metrics.norm_forms([e["value"], *e.get("aliases", [])]):
            label.setdefault(form, _norm(e["value"]))
    values = {_norm(v) for _, v in gold_i}

    def pairs(relations: list[dict], ends) -> set[tuple[str, str]]:
        """The (expected IoC, named object) pairs, whatever the verb and the direction."""
        out = set()
        for r in relations:
            a, b = ({_norm(f) for f in ends(r[k])} for k in ("source", "target"))
            for ioc, other in ((a, b), (b, a)):
                named = {label[f] for f in other if f in label}
                out |= {(i, n) for i in ioc & values for n in named if label.get(i) != n}
        return out

    want = pairs(inhouse.stated_relations(gold), lambda v: [v])
    got = pairs(projection["relations"], lambda v: v)
    linkable = {i for i, _ in want}
    return Counter({
        "expected": len(gold_i), "with_indicator": len(gold_i & indicated), "without_indicator": len(held),
        "missing": len(gold_i - shipped - indicated),
        "benign": len(benign), "benign_in_bundle": len(benign & (seen | promoted)),
        "benign_promoted": len(benign & promoted),
        "links_proposed": len(got), "links_right": len(got & want),
        "linkable": len(linkable), "orphans": len(linkable - {i for i, _ in got}),
    }), reasons


def measure_run(run: str) -> dict:
    """The totals of a run, its reports, and the reports it has no bundle for."""
    totals: Counter = Counter({k: 0 for k in KEYS})
    reasons: Counter = Counter()
    docs: list[str] = []
    without: list[str] = []
    for entry in inhouse.load(INHOUSE):
        gold, doc = entry.gold, entry.doc_id
        if "iocs" not in entry.layers:
            continue
        bundle, record = (RUNS / run / d / f"{doc}.json" for d in ("bundles", "docs"))
        if not bundle.exists():
            without.append(doc)
            continue
        ledger = json.loads(record.read_text(encoding="utf-8")).get("ledger") if record.exists() else None
        projection = bundle_eval.project(json.loads(bundle.read_text(encoding="utf-8")))
        if projection["problems"]:      # an unreadable bundle would count as one that lost every IoC
            raise SystemExit(f"{run}/{doc}: {'; '.join(projection['problems'][:3])}")
        counts, why = measure(gold, projection, ledger)
        totals.update(counts)
        reasons.update(why)
        docs.append(doc)
    if not docs:
        raise SystemExit(f"{run}: no archived bundle in {RUNS / run} for a report of the gold in {INHOUSE}")
    return {"run": run, "reports": docs, "without_bundle": without, "counts": {k: totals[k] for k in KEYS},
            "reasons": dict(reasons.most_common())}


_ROWS = (("Expected IoCs with an Indicator", "with_indicator", "expected"),
         ("Expected IoCs in the bundle without an Indicator", "without_indicator", "expected"),
         ("Expected IoCs missing from the bundle", "missing", "expected"),
         ("Benign observables in the bundle", "benign_in_bundle", "benign"),
         ("Benign observables with an Indicator", "benign_promoted", "benign"),
         ("Right links among those proposed for an expected IoC", "links_right", "links_proposed"),
         ("IoCs with an expected link, left without any link to an object of the gold", "orphans", "linkable"))


def render(results: list[dict]) -> str:
    """One column per run; every cell is "numerator / denominator"."""
    lines = ["| Measure | " + " | ".join(f"`{r['run']}`" for r in results) + " |",
             "|---|" + "---:|" * len(results),
             "| Reports | " + " | ".join(str(len(r["reports"])) for r in results) + " |"]
    for title, top, bottom in _ROWS:
        lines.append(f"| {title} | " + " | ".join(
            f"{r['counts'][top]} / {r['counts'][bottom]}" for r in results) + " |")
    lines.append("")
    for r in results:
        why = ", ".join(f"{k} {n}" for k, n in r["reasons"].items()) or "none"
        lines.append(f"- `{r['run']}`: reasons of the expected IoCs without an Indicator: {why}.")
        if r["without_bundle"]:
            lines.append(f"  No bundle for {len(r['without_bundle'])} report(s): they are in no count.")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    """Print the table of the runs, or their figures with --json."""
    ap = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    ap.add_argument("runs", nargs="+", metavar="RUN")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)
    results = [measure_run(run) for run in args.runs]
    print(json.dumps(results, indent=2) if args.json else render(results))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
