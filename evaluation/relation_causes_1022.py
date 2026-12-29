#!/usr/bin/env python3
"""One wrong relationship and its right neighbour for ten causes of error of #1022, before each check.

    python -m evaluation.relation_causes_1022 --out <folder> [--llm auto]

The passages of `relation_causes_1022.json` are invented and were written before any model read them.  Each holds a
right relationship and a wrong one with the same words around them.  A check that drops the wrong one and the right one
does not see the cause: it refuses everything.  The bench of #960 judges them, with nothing changed.  The two are not
always given in the same order, so that an answer cut after its first line does not look like a check that works.

Two causes of the taxonomy have no passage, `temporal_error` and `attribution_error`: there the triple is right, and
what is wrong is its time or its source, which these checks are not asked about.

Two passages by cause, one in English and one in French: this shows what a check can see, not how often."""
from __future__ import annotations

import argparse
import json
import tempfile
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from evaluation import verifier_arms_960 as arms
from evaluation import verifier_bench as vb

CASES = Path(__file__).with_suffix(".json")
Case = dict[str, Any]


def load() -> list[Case]:
    return json.loads(CASES.read_text(encoding="utf-8"))


def write_set(cases: Sequence[Case], root: Path) -> dict[str, Any]:
    """The cases as an annotated set under `root`, and the readings that say which relationship is right."""
    relations = []
    for number, case in enumerate(cases):
        folder = root / case["id"]
        folder.mkdir(parents=True)
        (folder / "source.txt").write_text(case["text"] + "\n", encoding="utf-8")
        source, verb, target = case["right"]
        (folder / "gold.json").write_text(json.dumps({
            "doc_id": case["id"], "format": 2, "status": "gold", "layers": ["relations"],
            "relations": [{"source": source, "type": verb, "target": target, "assertion": "stated"}],
        }, ensure_ascii=False), encoding="utf-8")
        for name in ("right", "wrong") if number % 2 == 0 else ("wrong", "right"):
            reading = {"verdict": name, "cause": None if name == "right" else case["cause"]}
            relations.append({"id": f"{case['id']}-{name}", "document": case["id"], "triple": case[name],
                              "in_gold": name == "right", "automatic": None, "kind": "relation",
                              "readers": [reading, reading], "arbitration": None})
    return {"run": "relation-causes-1022", "relations": relations}


def by_cause(report: dict[str, Any], cases: Sequence[Case]) -> dict[str, dict[str, list[list[str]]]]:
    """Cause -> arm -> [decision on the right one, decision on the wrong one] of each passage."""
    seen = {(i["doc_id"], i["vrai"]): i["verdicts"] for i in report["items"]}
    measured = [b for b in vb.BARRIERES if report["barrieres"][b]["state"] == vb.MESUREE]
    used = {a: checks for a, checks in arms.ARMS.items() if checks and set(checks) <= set(measured)}
    out: dict[str, dict[str, list[list[str]]]] = {}
    for case in cases:
        row = out.setdefault(case["cause"], {a: [] for a in used})
        for arm, checks in used.items():
            row[arm].append([arms.decision(seen[case["id"], right], checks) for right in (True, False)])
    return out


def markdown(causes: dict[str, dict[str, list[list[str]]]]) -> str:
    """By cause and arm: right ones kept, then wrong ones not kept.  A passage where one check gave no answer on one of
    its two relationships leaves every arm, and the number of passages read is given."""
    names = list(next(iter(causes.values())))
    read = {cause: [n for n in range(len(row[names[0]])) if all(arms.ERROR not in row[a][n] for a in names)]
            for cause, row in causes.items()}
    every = sum(len(row[names[0]]) for row in causes.values())
    lines = ["Right ones kept / wrong ones not kept:", "",
             "| Cause | Passages | " + " | ".join(names) + " |", "|---|--:|" + "---|" * len(names)]
    total = {a: [0, 0] for a in names}
    passages = 0
    for cause, row in causes.items():
        cells = []
        passages += len(read[cause])
        for arm in names:
            pairs = [row[arm][n] for n in read[cause]]
            kept = sum(right == arms.KEPT for right, _ in pairs)
            stopped = sum(wrong in (arms.REFUSED, arms.REVIEW, arms.MARKED) for _, wrong in pairs)
            total[arm][0] += kept
            total[arm][1] += stopped
            cells.append(f"{kept} / {stopped}")
        lines.append(f"| {cause} | {len(read[cause])} | " + " | ".join(cells) + " |")
    lines.append(f"| all | {passages} | " + " | ".join(f"{k} / {s}" for k, s in total.values()) + " |")
    lines += ["", f"{every - passages} of {every} passages left out: a check gave no readable answer."]
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--llm", choices=("off", "auto"), default="off")
    args = parser.parse_args(argv)
    cases = load()
    with tempfile.TemporaryDirectory() as tmp:
        readings = write_set(cases, Path(tmp))
        report = vb.run_bench(gold_root=Path(tmp), llm_mode=args.llm, lectures=readings,
                              llm_fn=vb.modele_document() if args.llm == "auto" else None)
    causes = by_cause(report, cases)
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "causes.json").write_text(json.dumps(causes, indent=1) + "\n", encoding="utf-8")
    (args.out / "bench.json").write_text(json.dumps(report, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    print(markdown(causes))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
