#!/usr/bin/env python3
"""Would an estimator other than the producer's score export more relationships at the same risk? (#934)

    python -m evaluation.selective_export_934 --run <in-house run> [--run <another>] [--gold-dir <gold>] [--json <file>]

Reads recorded bundles only: nothing is extracted, no bundle changes, and nothing is written unless `--json` is given.

**Target**, fixed before any fit: a distinct (report, triple) of the bundle is right when it is a stated triple of the
gold, as `evaluation.inhouse.score_bundle` counts it.  The counts are checked against that scorer, and a difference
stops the program.  A relationship without a score is left out of the fits and counted apart.

The annotation does not cover every kind of relationship, so a relationship it lacks may still be right (#1022).
`--readings` gives a second target, for the run it names: the verdict of the readers on every relationship, in the
file of `evaluation.relation_readings_1022`.  An undecidable one leaves the measure and is counted, and a relationship
nobody read stops the program.  The recall is not published on that target: nobody read the reports for what the run
missed.

**Families.**  Two reports of the same event are one family.  Every probability published here comes from a fit that
never saw the family it is applied to; the thresholds are chosen on the other families too, with the same rule one
level down.  With several `--run`, the estimators fitted on one run are applied to the held-out family of the other:
that is the drift from one model or version to the next.  `concordance` compares the relationships that two runs both
found with those of a single one.

The settings (features, penalty, bins, targets) are constants below, chosen before the first result and never tuned."""
from __future__ import annotations

import argparse
import itertools
import json
import math
import random
import sys
from collections import Counter
from collections.abc import Callable, Sequence
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

import numpy as np

from evaluation import inhouse
from evaluation import relation_review_1364 as rr
from evaluation.relation_readings_1022 import family_of, verdicts
from pipeline.calibration import calibrated_rate, isotonic_blocks

BINS = 10                     # equal-width bins of the ECE and of the reliability diagram
RIDGE = 1.0                   # the penalty of every logistic fit
CLIP = 0.01                   # the log-loss reads a probability of 0 or 1 as 0.01 or 0.99
TARGETS = (0.90, 0.95, 0.98, 0.99)
EXPLORATORY = (0.40, 0.50, 0.60, 0.75)
COVERAGES = (0.10, 0.25, 0.50, 0.75, 1.0)
REJECT_LOSS = 0.05            # a reject threshold may lose at most this share of the right ones, on the other families
RESAMPLES = 2000
SEED = 13


@dataclass(frozen=True)
class Candidate:
    """A distinct relationship of a report, with what an estimator may read."""
    document: str
    family: str
    triple: tuple
    verb: str
    ends: str
    mode: str
    label: str
    evidence: bool
    score: float | None       # 0-1
    right: bool


# ── reading ──────────────────────────────────────────────────────────────────

def read(run_dir: Path, gold_dir: Path) -> tuple[list[Candidate], int, list[str]]:
    """(candidates, gold triples, documents) of a run, checked against the official scorer."""
    relations, wanted, documents = rr.read(run_dir, gold_dir, None)
    labels: list[str] = []
    counts = [0, 0, 0]
    golds = {d.doc_id: d for d in inhouse.load(gold_dir)}
    run_format = int(json.loads((run_dir / "run.json").read_text(encoding="utf-8")).get("format", 1))
    for document in documents:
        record = json.loads((run_dir / "docs" / f"{document}.json").read_text(encoding="utf-8"))
        bundle = json.loads((run_dir / record["bundle_file"]).read_text(encoding="utf-8"))
        labels += [str(o.get("x_evidence_label") or "none") for o in bundle["objects"]
                   if o["type"] == "relationship" and o["relationship_type"] != "based-on"]
        projection, reason = rr._bundle_projection(run_dir, record, run_format)
        if projection is None:
            raise SystemExit(f"{run_dir.name}: {document} cannot be scored: {reason}")
        official = official_counts(projection, golds[document])
        counts = [a + b for a, b in zip(counts, official, strict=True)]
    first: dict[tuple, Candidate] = {}       # of a repeated triple, the first relationship gives the score
    for r, label in zip(relations, labels, strict=True):
        first.setdefault((r.document, r.triple), Candidate(
            document=r.document, family=family_of(r.document), triple=r.triple, verb=r.verb, ends=r.ends, mode=r.mode,
            label=label, evidence=r.evidence, score=None if r.confidence is None else r.confidence / 100,
            right=r.right))
    found = list(first.values())
    right = sum(c.right for c in found)
    mine = [right, len(found) - right, len(wanted) - right]
    if mine != counts:
        raise SystemExit(f"{run_dir.name}: tp/fp/fn {mine} differ from the official scorer's {counts}")
    return found, len(wanted), documents


def apply_readings(found: list[Candidate], data: dict[str, Any]) -> tuple[list[Candidate], int]:
    """(the candidates with the readers' verdict in place of the gold's, how many are undecidable)."""
    verdict = verdicts(data)
    out = []
    for c in found:
        said = verdict(c)
        if said is None:
            raise SystemExit(f"{c.document}: no reading of {c.triple}")
        if said["verdict"] != "undecidable":
            out.append(replace(c, right=said["verdict"] == "right"))
    return out, len(found) - len(out)


def official_counts(projection: dict[str, Any], doc: Any) -> tuple[int, int, int]:
    """tp, fp, fn of the stated relations, as `evaluation.inhouse` publishes them."""
    strict = inhouse.score_bundle(doc, projection, lambda technique: technique)["relations"]["stated"]["strict"]
    return strict.tp, strict.fp, strict.fn


# ── estimators ───────────────────────────────────────────────────────────────

Predictor = Callable[[Candidate], float]


def _logit(p: float) -> float:
    p = min(1 - CLIP, max(CLIP, p))
    return math.log(p / (1 - p))


def logistic(features: Callable[[Candidate], dict[str, float]]) -> Callable[[Sequence[Candidate]], Predictor]:
    """A ridge logistic regression on `features`; a feature the training never saw weighs nothing."""
    def fit(train: Sequence[Candidate]) -> Predictor:
        rows = [features(c) for c in train]
        names = sorted({n for row in rows for n in row})
        x = np.array([[1.0, *(row.get(n, 0.0) for n in names)] for row in rows])
        y = np.array([float(c.right) for c in train])
        penalty = RIDGE * np.eye(x.shape[1])
        penalty[0, 0] = 1e-6                                  # the intercept is free
        w = np.zeros(x.shape[1])
        for _ in range(100):
            p = 1 / (1 + np.exp(-np.clip(x @ w, -30, 30)))
            step = np.linalg.solve((x * (p * (1 - p))[:, None]).T @ x + penalty, x.T @ (y - p) - penalty @ w)
            w += step
            if float(np.abs(step).max()) < 1e-8:
                break

        def predict(c: Candidate) -> float:
            row = features(c)
            z = float(w[0]) + sum(float(v) * row.get(n, 0.0) for n, v in zip(names, w[1:], strict=True))
            return 1 / (1 + math.exp(-max(-30.0, min(30.0, z))))
        return predict
    return fit


def _isotonic(train: Sequence[Candidate]) -> Predictor:
    blocks = isotonic_blocks([(c.score or 0.0, c.right) for c in train])
    return lambda c: calibrated_rate(blocks, c.score or 0.0) or 0.0


def _constant(train: Sequence[Candidate]) -> Predictor:
    rate = sum(c.right for c in train) / len(train)
    return lambda c: rate


def _score(c: Candidate) -> dict[str, float]:
    return {"score": _logit(c.score or 0.0)}


def _producer(c: Candidate) -> dict[str, float]:
    return {f"mode={c.mode}": 1.0}


def _evidence(c: Candidate) -> dict[str, float]:
    return {f"label={c.label}": 1.0, "quoted": float(c.evidence)}


def _kind(c: Candidate) -> dict[str, float]:
    return {f"verb={c.verb}": 1.0, f"ends={c.ends}": 1.0}


ESTIMATORS: dict[str, Callable[[Sequence[Candidate]], Predictor]] = {
    "constant": _constant,
    "raw score": lambda train: lambda c: c.score or 0.0,
    "Platt": logistic(_score),
    "isotonic": _isotonic,
    "score + producer": logistic(lambda c: _score(c) | _producer(c)),
    "score + evidence": logistic(lambda c: _score(c) | _evidence(c)),
    "score + verb and ends": logistic(lambda c: _score(c) | _kind(c)),
    "all": logistic(lambda c: _score(c) | _producer(c) | _evidence(c) | _kind(c)),
}


def out_of_family(fit: Callable[[Sequence[Candidate]], Predictor], train: Sequence[Candidate],
                  test: Sequence[Candidate]) -> list[float | None]:
    """The probability of each `test` candidate, fitted on the families of `train` other than its own.  None when no
    other family is left to fit on."""
    predictors: dict[str, Predictor | None] = {}
    for family in {c.family for c in test}:
        others = [c for c in train if c.family != family]
        predictors[family] = fit(others) if others else None
    return [p(c) if (p := predictors[c.family]) else None for c in test]


# ── measures ─────────────────────────────────────────────────────────────────

def quality(found: Sequence[Candidate], probabilities: Sequence[float]) -> dict[str, Any]:
    """ECE, Brier score, log-loss, and the reliability diagram: one row per non-empty bin."""
    n = len(found)
    bins: dict[int, list[tuple[float, bool]]] = {}
    for c, p in zip(found, probabilities, strict=True):
        bins.setdefault(min(BINS - 1, int(p * BINS)), []).append((p, c.right))
    diagram = [{"from": b / BINS, "n": len(v), "right": sum(r for _, r in v),
                "mean": round(sum(p for p, _ in v) / len(v), 4), "precision": round(sum(r for _, r in v) / len(v), 4)}
               for b, v in sorted(bins.items())]
    brier = sum((p - c.right) ** 2 for c, p in zip(found, probabilities, strict=True)) / n
    loss = -sum(math.log(q if c.right else 1 - q) for c, p in zip(found, probabilities, strict=True)
                for q in [min(1 - CLIP, max(CLIP, p))]) / n
    return {"n": n, "ece": round(sum(d["n"] * abs(d["precision"] - d["mean"]) for d in diagram) / n, 4),
            "brier": round(brier, 4), "log_loss": round(loss, 4), "diagram": diagram}


def _ranked(found: Sequence[Candidate], probabilities: Sequence[float]) -> list[tuple[int, int]]:
    """(count, right) of each group of equal probability, the most probable first: ties are exported together."""
    groups: dict[float, list[int]] = {}
    for c, p in zip(found, probabilities, strict=True):
        g = groups.setdefault(p, [0, 0])
        g[0] += 1
        g[1] += c.right
    return [(n, right) for _, (n, right) in sorted(groups.items(), reverse=True)]


def precision_at(found: Sequence[Candidate], probabilities: Sequence[float], coverage: float) -> float:
    """The precision of the `coverage` most probable share; a group of ties counts at its own mean."""
    left = wanted = coverage * len(found)
    right = 0.0
    for n, r in _ranked(found, probabilities):
        take = min(n, left)
        right += r * take / n
        left -= take
        if left <= 0:
            break
    return right / wanted if wanted else 0.0


def curve_area(found: Sequence[Candidate], probabilities: Sequence[float]) -> float:
    """The mean risk over every coverage (AURC): lower is better.  An order that says nothing gives
    the share of wrong ones."""
    if not found:
        return 0.0
    ends, rights = [0.0], [0.0]
    for n, r in _ranked(found, probabilities):
        ends.append(ends[-1] + n)
        rights.append(rights[-1] + r)
    at = np.arange(1, 101) / 100 * len(found)
    return float(np.mean(1 - np.interp(at, ends, rights) / at))


def area_within(found: Sequence[Candidate], probabilities: Sequence[float]) -> float:
    """`curve_area` of each family apart, averaged by size.  Over all the families together, a fit that never saw a
    family gives it a higher rate precisely when it is a worse one, which spoils the order.  Not within a family."""
    by_family: dict[str, list[int]] = {}
    for i, c in enumerate(found):
        by_family.setdefault(c.family, []).append(i)
    return sum(len(ids) * curve_area([found[i] for i in ids], [probabilities[i] for i in ids])
               for ids in by_family.values()) / len(found)


def interval(found: Sequence[Candidate], statistic: Callable[[list[int]], float]) -> list[float]:
    """The 95 % percentile interval of `statistic` when the families are drawn again with replacement.  The fits are
    not repeated, so it is a little too narrow."""
    by_family: dict[str, list[int]] = {}
    for i, c in enumerate(found):
        by_family.setdefault(c.family, []).append(i)
    names = sorted(by_family)
    rng = random.Random(SEED)  # noqa: S311 - a reproducible resample, not a secret
    values = sorted(statistic([i for _ in names for i in by_family[rng.choice(names)]]) for _ in range(RESAMPLES))
    return [round(values[int(0.025 * RESAMPLES)], 4), round(values[int(0.975 * RESAMPLES) - 1], 4)]


# ── the simulated decision ───────────────────────────────────────────────────

def export_threshold(found: Sequence[Candidate], probabilities: Sequence[float], target: float) -> float | None:
    """The lowest probability from which what is exported is right at least `target` of the time; None if none is."""
    best, n, right = None, 0, 0
    pairs = sorted(zip(probabilities, (c.right for c in found), strict=True), key=lambda x: -x[0])
    for i, (p, ok) in enumerate(pairs):
        n, right = n + 1, right + ok
        if (i + 1 == len(pairs) or pairs[i + 1][0] != p) and right / n >= target:
            best = p
    return best


def reject_threshold(found: Sequence[Candidate], probabilities: Sequence[float]) -> float:
    """The highest probability below which at most `REJECT_LOSS` of the right ones are lost; 0 rejects nothing."""
    total = sum(c.right for c in found)
    best = 0.0
    for p in sorted(set(probabilities)):
        if sum(c.right for c, q in zip(found, probabilities, strict=True) if q < p) > REJECT_LOSS * total:
            break
        best = p
    return best


def route(found: Sequence[Candidate], fit: Callable[[Sequence[Candidate]], Predictor], target: float,
          gold: int, documents: int) -> dict[str, Any]:
    """Export, review or reject each candidate, with thresholds frozen on the other families."""
    routes: Counter[tuple[str, bool]] = Counter()
    silent = 0
    for family in sorted({c.family for c in found}):
        others = [c for c in found if c.family != family]
        held_out = [c for c in found if c.family == family]
        inner = out_of_family(fit, others, others)
        known = [(c, p) for c, p in zip(others, inner, strict=True) if p is not None]
        if not known:
            raise SystemExit("three families are needed: one held out, one to choose the thresholds, one to fit")
        cs, ps = [c for c, _ in known], [p for _, p in known]
        high, low = export_threshold(cs, ps, target), reject_threshold(cs, ps)
        silent += high is None
        predict = fit(others)
        for c in held_out:
            p = predict(c)
            routes["export" if high is not None and p >= high else "reject" if p < low else "review", c.right] += 1
    exported, right = routes["export", True] + routes["export", False], routes["export", True]
    return {"target": target, "families_without_threshold": silent, "exported": exported, "right": right,
            "coverage": round(exported / len(found), 4), "precision": round(right / exported, 4) if exported else None,
            "recall": round(right / gold, 4) if gold else None,
            "review": routes["review", True] + routes["review", False],
            "review_per_report": round((routes["review", True] + routes["review", False]) / documents, 1),
            "rejected": routes["reject", True] + routes["reject", False], "right_rejected": routes["reject", True]}


# ── sample sizes ─────────────────────────────────────────────────────────────

def intra_family_correlation(found: Sequence[Candidate]) -> float:
    """The one-way ANOVA estimate of how alike the relationships of a family are, 0 when it comes out negative."""
    groups: dict[str, list[bool]] = {}
    for c in found:
        groups.setdefault(c.family, []).append(c.right)
    n, k = len(found), len(groups)
    if k < 2 or n <= k:
        return 0.0
    mean = sum(c.right for c in found) / n
    between = sum(len(g) * (sum(g) / len(g) - mean) ** 2 for g in groups.values()) / (k - 1)
    within = sum((x - sum(g) / len(g)) ** 2 for g in groups.values() for x in g) / (n - k)
    size = (n - sum(len(g) ** 2 for g in groups.values()) / n) / (k - 1)
    bottom = between + (size - 1) * within
    return max(0.0, (between - within) / bottom) if bottom else 0.0


def sample_sizes(correlation: float, per_report: float) -> list[dict[str, Any]]:
    """What it takes to claim each target with 95 % confidence when no exported relationship is wrong: independent
    ones, then in clusters of `per_report`, for one threshold and for the four claimed together (Bonferroni)."""
    effect = 1 + max(0.0, per_report - 1) * correlation
    rows = []
    for target in TARGETS:
        one = math.ceil(math.log(0.05) / math.log(target))
        four = math.ceil(math.log(0.05 / len(TARGETS)) / math.log(target))
        rows.append({"target": target, "independent": one, "independent_four_targets": four,
                     "clustered": math.ceil(one * effect), "reports": math.ceil(one * effect / per_report),
                     "reports_four_targets": math.ceil(four * effect / per_report)})
    return rows


# ── the report ───────────────────────────────────────────────────────────────

def analyse(found: list[Candidate], gold: int, documents: int) -> dict[str, Any]:
    """Every measure on one run.  Without at least three families there is nothing to fit, choose and hold out."""
    scored = [c for c in found if c.score is not None]
    if len({c.family for c in scored}) < 3:
        raise SystemExit("three families are needed: one held out, one to choose the thresholds, one to fit")
    raw = [c.score or 0.0 for c in scored]
    estimators = {}
    for name, fit in ESTIMATORS.items():
        ps = [p if p is not None else 0.0 for p in out_of_family(fit, scored, scored)]

        def gain(sample: list[int], ps: list[float] = ps) -> float:
            some = [scored[i] for i in sample]
            return area_within(some, [ps[i] for i in sample]) - area_within(some, [raw[i] for i in sample])

        estimators[name] = {
            **quality(scored, ps), "risk_area": round(curve_area(scored, ps), 4),
            "risk_area_within": round(area_within(scored, ps), 4),
            "within_minus_raw": round(gain(list(range(len(scored)))), 4),
            "within_minus_raw_ci95": [0.0, 0.0] if name == "raw score" else interval(scored, gain),
            "precision_at_coverage": {str(c): round(precision_at(scored, ps, c), 4) for c in COVERAGES},
            "routes": [route(scored, fit, t, gold, documents) for t in (*EXPLORATORY, *TARGETS)]}
    correlation = intra_family_correlation(scored)
    per_report = len(scored) / documents
    return {"found": len(found), "without_score": len(found) - len(scored), "right": sum(c.right for c in found),
            "gold": gold, "documents": documents, "families": len({c.family for c in scored}),
            "by_family": groups(scored, lambda c: c.family), "by_verb": groups(scored, lambda c: c.verb),
            "by_mode": groups(scored, lambda c: c.mode), "by_label": groups(scored, lambda c: c.label),
            "estimators": estimators, "intra_family_correlation": round(correlation, 4),
            "sample_sizes": sample_sizes(correlation, per_report)}


def groups(found: Sequence[Candidate], attribute: Callable[[Candidate], str]) -> dict[str, dict[str, Any]]:
    """Count, right ones and mean score by `attribute`, the largest first."""
    some: dict[str, list[Candidate]] = {}
    for c in found:
        some.setdefault(attribute(c), []).append(c)
    return {name: {"n": len(v), "right": sum(c.right for c in v),
                   "precision": round(sum(c.right for c in v) / len(v), 4),
                   "mean_score": round(sum(c.score or 0.0 for c in v) / len(v), 4)}
            for name, v in sorted(some.items(), key=lambda kv: (-len(kv[1]), kv[0]))}


def drift(fitted_on: list[Candidate], applied_to: list[Candidate]) -> dict[str, Any]:
    """Each estimator fitted on one run and applied to the held-out family of another."""
    train, test = ([c for c in some if c.score is not None] for some in (fitted_on, applied_to))
    out = {}
    for name, fit in ESTIMATORS.items():
        ps = [p if p is not None else 0.0 for p in out_of_family(fit, train, test)]
        measured = quality(test, ps)
        out[name] = {k: measured[k] for k in ("n", "ece", "brier", "log_loss")} | {
            "risk_area": round(curve_area(test, ps), 4), "risk_area_within": round(area_within(test, ps), 4)}
    return out


def concordance(first: list[Candidate], second: list[Candidate], data: dict[str, Any] | None = None) -> dict[str, Any]:
    """Is a relationship that two runs both found right more often than one that a single run found?

    Two runs of one model are not two sources: this measures how stable an answer is, as a sign that it is right.
    With the readings `data`, the readers say what is right; what they did not read or decide leaves both sides."""
    verdict = verdicts(data) if data else None
    a, b = ({(c.document, c.triple): c for c in some} for some in (first, second))
    out = {}
    for scope in ("all", "stated"):
        union = [c for c in (b | a).values() if scope == "all" or c.mode == scope]
        if verdict:
            said = [(c, verdict(c)) for c in union]
            union = [replace(c, right=v["verdict"] == "right") for c, v in said if v and v["verdict"] != "undecidable"]
        twice = [(c.document, c.triple) in a and (c.document, c.triple) in b for c in union]

        def gain(ids: Sequence[int], union: list[Candidate] = union, twice: list[bool] = twice) -> float:
            """The share of right ones among those found twice, less that of the others; 0 when a side is empty."""
            sides = [[union[i].right for i in ids if twice[i] is side] for side in (True, False)]
            return sum(sides[0]) / len(sides[0]) - sum(sides[1]) / len(sides[1]) if all(sides) else 0.0
        both = [c for c, t in zip(union, twice, strict=True) if t]
        one = [c for c, t in zip(union, twice, strict=True) if not t]
        out[scope] = {"both": {"n": len(both), "right": sum(c.right for c in both)},
                      "one": {"n": len(one), "right": sum(c.right for c in one)},
                      "by_family": {f: {name: [sum(c.family == f for c in side),
                                               sum(c.right for c in side if c.family == f)]
                                        for name, side in (("both", both), ("one", one))}
                                    for f in sorted({c.family for c in union})},
                      "difference": round(gain(range(len(union))), 4), "difference_ci95": interval(union, gain)}
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    ap.add_argument("--run", required=True, type=Path, action="append", help="an in-house run folder, repeatable")
    ap.add_argument("--gold-dir", type=Path, default=inhouse.ROOT)
    ap.add_argument("--readings", type=Path, help="the readers' verdicts, a second target for the run it names")
    ap.add_argument("--concordance-readings", type=Path, help="verdicts on every --run, to judge what two runs share")
    ap.add_argument("--json", type=Path, help="write the result there instead of the standard output")
    args = ap.parse_args(argv)
    runs = {path.name: read(path, args.gold_dir) for path in args.run}
    result = {"runs": {name: analyse(found, gold, len(documents)) for name, (found, gold, documents) in runs.items()},
              "drift": {f"{a} -> {b}": drift(runs[a][0], runs[b][0]) for a in runs for b in runs if a != b},
              "concordance": {f"{a} + {b}": concordance(runs[a][0], runs[b][0])
                              for a, b in itertools.combinations(runs, 2)}}
    if args.concordance_readings:
        every = json.loads(args.concordance_readings.read_text(encoding="utf-8"))
        result["concordance_read"] = {f"{a} + {b}": concordance(runs[a][0], runs[b][0], every)
                                      for a, b in itertools.combinations(runs, 2)}
    if args.readings:
        data = json.loads(args.readings.read_text(encoding="utf-8"))
        if data["run"] not in runs:
            raise SystemExit(f"--readings is about {data['run']}, which is not one of the --run folders")
        found, _, documents = runs[data["run"]]
        read_by, undecidable = apply_readings(found, data)
        result["read"] = {data["run"]: {"undecidable": undecidable, **analyse(read_by, 0, len(documents))}}
    text = json.dumps(result, indent=2, ensure_ascii=False) + "\n"
    if args.json:
        args.json.write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
