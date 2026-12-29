#!/usr/bin/env python3
"""What two readings of the reports say of every relationship of a run, in the gold or not (#1022).

    python -m evaluation.relation_readings_1022 <readings.json> [--json <file>]
    python -m evaluation.relation_readings_1022 <readings.json> --run <in-house run> [--gold-dir <gold>]

The file holds the readings and nothing of the reports: `{"run", "relations": [{"id", "document", "triple", "in_gold",
"automatic", "kind", "readers": [{"verdict", "cause"}, ...], "arbitration"}]}`.  Every relationship of the run is in it,
those the gold holds too: the readers do not know which is which, nor the automatic class.  `arbitration` is required
where the two verdicts differ or where one of them is `undecidable`.

With `--run`, the verdicts are applied to every relationship of a run: they hold for the same triple of the same report,
with the same STIX types at both ends (`ends` of the entry), because a wrong type makes a relationship wrong.  One that
nobody read is counted, and leaves the figures.  It gives the precision a reader sees, then each cause of error: how
many, from which producer, in how many events, and the precision if that cause alone were gone at no cost, which is a
ceiling and not a forecast.  `by_producer` also gives what dropping a producer would gain in precision.  A triple that
two producers made counts once, as the scorer counts it, and under `stated` when a sentence states it; it would still
ship without one of them.

The gold and the published scores do not change: this says how far they are from what a reader says."""
from __future__ import annotations

import argparse
import json
import random
import sys
from collections import Counter
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

#: Reports of the same event, by a prefix of their name.  Any other report is a family of its own.
FAMILIES = {"greyvibe-": "greyvibe", "certfr-2026-cti-009": "france-october-2026",
            "danfoss-": "france-october-2026",
            "cert-ua": "ukraine-april-2022", "industroyer2-": "ukraine-april-2022"}
VERDICTS = ("right", "wrong", "undecidable")
RESAMPLES = 2000
SEED = 13


def family_of(document: str) -> str:
    """The event a report is about."""
    return next((family for prefix, family in FAMILIES.items() if document.startswith(prefix)), document)


def final(relation: dict[str, Any]) -> dict[str, Any]:
    """The verdict that counts: the one both readers give, else the arbitration."""
    a, b = relation["readers"]
    if a["verdict"] == b["verdict"] != "undecidable":
        return dict(a) if a["cause"] == b["cause"] else {"verdict": a["verdict"], "cause": "readers differ"}
    if not relation.get("arbitration"):
        raise SystemExit(f"{relation['id']}: the readers differ and nobody arbitrated")
    return dict(relation["arbitration"])


def check(data: dict[str, Any]) -> None:
    """Refuse a file with an unknown verdict or a repeated relationship."""
    seen = set()
    for r in data["relations"]:
        for reading in [*r["readers"], *([r["arbitration"]] if r.get("arbitration") else [])]:
            if reading["verdict"] not in VERDICTS:
                raise SystemExit(f"{r['id']}: unknown verdict {reading['verdict']!r}")
        key = (r["document"], tuple(r["triple"]), r.get("ends"))
        if len(r["readers"]) != 2 or key in seen:
            raise SystemExit(f"{r['id']}: two readers and one entry per relationship are needed")
        seen.add(key)


def verdicts(data: dict[str, Any]) -> Callable[[Any], dict[str, Any] | None]:
    """What the readers say of a shipped relationship: its triple, with its types when the entry gives them."""
    check(data)
    known = {(r["document"], tuple(r["triple"]), r.get("ends")): final(r) for r in data["relations"]}
    return lambda r: known.get((r.document, r.triple, r.ends)) or known.get((r.document, r.triple, None))


def agreement(pairs: Sequence[tuple[Any, Any]]) -> dict[str, Any]:
    """Raw agreement and Cohen's kappa; the kappa is None when chance alone would agree every time."""
    n = len(pairs)
    if not n:
        return {"n": 0, "raw": None, "kappa": None}
    raw = sum(a == b for a, b in pairs) / n
    first, second = Counter(a for a, _ in pairs), Counter(b for _, b in pairs)
    chance = sum(first[k] * second[k] for k in first) / n ** 2
    return {"n": n, "raw": round(raw, 4), "kappa": round((raw - chance) / (1 - chance), 4) if chance < 1 else None}


def precision(relations: Sequence[dict[str, Any]]) -> float:
    """The share that a reader finds right."""
    return sum(final(r)["verdict"] == "right" for r in relations) / len(relations) if relations else 0.0


def interval(relations: Sequence[dict[str, Any]], statistic: Callable[[list[dict[str, Any]]], float]) -> list[float]:
    """The 95 % percentile interval when the events (`family_of`) are drawn again with replacement."""
    by_family: dict[str, list[dict[str, Any]]] = {}
    for r in relations:
        by_family.setdefault(family_of(r["document"]), []).append(r)
    names = sorted(by_family)
    rng = random.Random(SEED)  # noqa: S311 - a reproducible resample, not a secret
    values = sorted(statistic([r for _ in names for r in by_family[rng.choice(names)]]) for _ in range(RESAMPLES))
    return [round(values[int(0.025 * RESAMPLES)], 4), round(values[int(0.975 * RESAMPLES) - 1], 4)]


def _table(relations: Sequence[dict[str, Any]], key: str) -> dict[str, dict[str, int]]:
    counts: dict[str, Counter[str]] = {}
    for r in relations:
        counts.setdefault(str(r[key]), Counter())[final(r)["verdict"]] += 1
    return {name: {"read": sum(c.values()), **{v: c[v] for v in VERDICTS}}
            for name, c in sorted(counts.items(), key=lambda kv: (-sum(kv[1].values()), kv[0]))}


def analyse(data: dict[str, Any]) -> dict[str, Any]:
    """Agreement, verdicts by automatic class and by kind, the confusion matrix, and what each filter would remove."""
    check(data)
    relations = data["relations"]
    lacking = [r for r in relations if not r["in_gold"]]
    held = [r for r in relations if r["in_gold"]]
    both_wrong = [r for r in relations if all(x["verdict"] == "wrong" for x in r["readers"])]
    wrong = [r for r in lacking if final(r)["verdict"] == "wrong"]
    confusion = Counter((str(r["automatic"]), str(final(r)["cause"])) for r in wrong)
    named = [r for r in wrong if final(r)["cause"] != "readers differ"]
    return {
        "run": data["run"], "read": len(relations), "arbitrated": sum(bool(r.get("arbitration")) for r in relations),
        "verdict_agreement": agreement([(r["readers"][0]["verdict"], r["readers"][1]["verdict"]) for r in relations]),
        "cause_agreement": agreement([(r["readers"][0]["cause"], r["readers"][1]["cause"]) for r in both_wrong]),
        "not_in_gold": dict(Counter(final(r)["verdict"] for r in lacking)),
        "in_gold": dict(Counter(final(r)["verdict"] for r in held)),
        "in_gold_causes": dict(Counter(str(final(r)["cause"]) for r in held if final(r)["verdict"] == "wrong")),
        "wrong_causes": dict(Counter(str(final(r)["cause"]) for r in wrong)),
        "precision_read": round(precision(relations), 4), "precision_read_ci95": interval(relations, precision),
        "right_not_in_gold_ci95": interval(lacking, precision),
        "by_kind": _table(lacking, "kind"), "by_class": _table(lacking, "automatic"),
        "by_document": _table(lacking, "document"),
        "confusion": [{"automatic": a, "read": c, "n": n} for (a, c), n in confusion.most_common()],
        "class_confirmed": {"n": len(named), "same": sum(r["automatic"] == final(r)["cause"] for r in named)},
        "filters": {name: {"removed": row["read"], "wrong_avoided": row["wrong"], "right_lost": row["right"]}
                    for name, row in _table(lacking, "automatic").items()},
    }


def _rate(relations: Sequence[dict[str, Any]]) -> dict[str, int]:
    return {"read": len(relations), "right": sum(r["verdict"] == "right" for r in relations)}


def causes(rows: Sequence[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """The causes of the wrong relationships among `rows`, the most frequent first."""
    right, wrong = sum(r["verdict"] == "right" for r in rows), [r for r in rows if r["verdict"] == "wrong"]
    out = {}
    for name, n in Counter(str(r["cause"]) for r in wrong).most_common():
        mine = [r for r in wrong if str(r["cause"]) == name]

        def share(drawn: list[dict[str, Any]], name: str = name) -> float:
            bad = [r for r in drawn if r["verdict"] == "wrong"]
            return sum(str(r["cause"]) == name for r in bad) / len(bad) if bad else 0.0
        out[name] = {"n": n, "share": round(n / len(wrong), 4), "share_ci95": interval(rows, share),
                     "events": len({family_of(r["document"]) for r in mine}),
                     "producers": dict(Counter(r["producer"] for r in mine).most_common()),
                     "precision_without_it": round(right / (len(rows) - n), 4) if len(rows) > n else None}
    return out


def by_producer(rows: Sequence[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """For each producer, its relationships, and the precision gained without those that it alone made."""
    def seen(drawn: Sequence[dict[str, Any]]) -> float:
        return sum(r["verdict"] == "right" for r in drawn) / len(drawn) if drawn else 0.0
    out = {}
    for name, _ in Counter(r["producer"] for r in rows).most_common():
        def gain(drawn: Sequence[dict[str, Any]], name: str = name) -> float:
            return seen([r for r in drawn if r["made_by"] != {name}]) - seen(drawn)
        out[name] = {**_rate([r for r in rows if r["producer"] == name]), "gain_without_it": round(gain(rows), 4),
                     "gain_ci95": interval(rows, gain)}
    return out


def apply_to(relations: Sequence[Any], data: dict[str, Any]) -> dict[str, Any]:
    """The readings applied to the relationships of a run, as `evaluation.relation_review_1364.read` gives them."""
    if not relations:
        raise SystemExit("no relationship to read: does --gold-dir hold the reports of this run?")
    verdict = verdicts(data)
    distinct: dict[tuple, Any] = {}
    made_by: dict[tuple, set[str]] = {}
    for r in sorted(relations, key=lambda r: r.mode != "stated"):
        distinct.setdefault((r.document, r.triple), r)           # as the scorer: a repeated triple counts once
        made_by.setdefault((r.document, r.triple), set()).add(r.mode)
    found = [{"document": r.document, "producer": r.mode, "made_by": made_by[key], "in_gold": r.right,
              "score": r.confidence, **said} for key, r in distinct.items() if (said := verdict(r))]
    rows = [r for r in found if r["verdict"] != "undecidable"]

    def seen(drawn: list[dict[str, Any]]) -> float:
        return sum(r["verdict"] == "right" for r in drawn) / len(drawn) if drawn else 0.0
    bands = {"below 80": (0, 80), "80-89": (80, 90), "90-100": (90, 101)}
    return {"relationships": len(distinct), "not_read": len(distinct) - len(found),
            "undecidable": len(found) - len(rows),
            "precision_gold": round(sum(r.right for r in distinct.values()) / len(distinct), 4),
            "precision_read": round(seen(rows), 4) if rows else None,
            "precision_read_ci95": interval(rows, seen) if rows else None,
            "in_gold": _rate([r for r in rows if r["in_gold"]]),
            "not_in_gold": _rate([r for r in rows if not r["in_gold"]]),
            "by_producer": by_producer(rows),
            "by_score": {name: _rate([r for r in rows if r["score"] is not None and low <= r["score"] < high])
                         for name, (low, high) in bands.items()},
            "causes": causes(rows)}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    ap.add_argument("readings", type=Path)
    ap.add_argument("--json", type=Path, help="write the result there instead of the standard output")
    ap.add_argument("--run", type=Path, action="append", help="apply the verdicts to this run, repeatable")
    ap.add_argument("--gold-dir", type=Path, help="the annotation, with --run (default: the in-house set)")
    args = ap.parse_args(argv)
    data = json.loads(args.readings.read_text(encoding="utf-8"))
    if args.run:
        from evaluation import inhouse
        from evaluation import relation_review_1364 as review
        result = {run.name: apply_to(review.read(run, args.gold_dir or inhouse.ROOT, None)[0], data)
                  for run in args.run}
    else:
        result = analyse(data)
    text = json.dumps(result, indent=2, ensure_ascii=False) + "\n"
    if args.json:
        args.json.write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
