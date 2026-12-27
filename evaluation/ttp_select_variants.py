"""Three ways to present the candidate techniques to the selector, one at a time (issue #981).  Measurement only.

    python -m evaluation.ttp_select_variants run --variant distinct --split dev --name d981-r1-distinct
    python -m evaluation.ttp_select_variants compare --split dev --pair base-r1:new-r1 --pair base-r2:new-r2
    python -m evaluation.ttp_select_variants compare --inhouse --pair base:new

`run` is `python -m evaluation run` with the prompt of Stage 3f changed:

- **distinct**: under each candidate that has its parent or a sibling in the list, a line says which words of
  its ATT&CK definition none of them has ("unlike T1059, T1059.003: cmdlet, ..."), made from ATT&CK, no model;
- **few**: 15 candidates per chunk instead of 40, with their whole indexed definition and longer passages;
- **oracle**: as `few`, but the techniques of the gold come first.  No reranker can do better than that, so
  the difference with `few` is the most that a cross-encoder could give.  It reads the gold: never a result
  of the application.

`compare` pools the draws: the counts of a report are added over its draws, then whole reports are resampled.
With `--inhouse` it reads the bundles of two `inhouse-run`: AnnoCTR dev annotates no sub-technique, and half of
the techniques of the in-house gold are sub-techniques, which `inhouse-score` counts at the parent level only.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from collections import Counter
from functools import lru_cache
from pathlib import Path

from evaluation import metrics
from pipeline import stage3f_ttp_select as select

VARIANTS = ("distinct", "few", "oracle")
FEW = 15
FEW_ENV = {"TTP_DEFINITION_CHARS": "0", "TTP_HINT_CHARS": "400"}
_TERMS = 6
ATTACK_SOURCES = ("mitre-attack", "mitre-mobile-attack", "mitre-ics-attack")
_WORD = re.compile(r"[a-z][a-z-]{3,}")


@lru_cache(maxsize=1)
def _definitions() -> dict[str, Counter]:
    """The words of the whole ATT&CK definition of each technique, from the retrieval corpus."""
    corpus = Path(select.__file__).parent / "data" / "attack_retrieval_corpus.json"
    entries = json.loads(corpus.read_text(encoding="utf-8"))["entries"]
    return {e["id"].upper(): Counter(_WORD.findall(e["text"].lower())) for e in entries if e["kind"] == "description"}


def distinct_line(tid: str, offered: list[str], words: dict[str, Counter]) -> str | None:
    """The line that tells `tid` from its parent and siblings among the `offered` ids; None without one."""
    family = tid.split(".")[0]
    near = [o for o in offered if o != tid and o.split(".")[0] == family]
    if not near or tid not in words:
        return None
    theirs = set().union(*(words.get(o, Counter()) for o in near))
    own = sorted(((n, w) for w, n in words[tid].items() if w not in theirs), key=lambda x: (-x[0], x[1]))
    return f"    unlike {', '.join(near)}: {', '.join(w for _, w in own[:_TERMS])}" if own else None


def with_distinct_lines(cands) -> str:
    """`format_candidates` with the line of `distinct_line` under each candidate that has one."""
    offered = [c.attack_id.upper() for c in cands]
    out: list[str] = []
    for c in cands:
        out.append(_FORMAT([c]))
        line = distinct_line(c.attack_id.upper(), offered, _definitions())
        if line:
            out.append(line)
    return "\n".join(out)


_FORMAT = select.format_candidates
_MERGE = select.chunk_candidates


def oracle_order(retrieved: list, gold: set[str]) -> list:
    """The first `FEW` retrieved candidates once those of the gold, at the parent level, are put first."""
    parents = {g.split(".")[0] for g in gold}
    return sorted(retrieved, key=lambda c: c.attack_id.upper().split(".")[0] not in parents)[:FEW]


def install(variant: str, split: str) -> None:
    """Change the prompt of Stage 3f of this process.  For `oracle`, the gold of the report being run is read."""
    if variant == "distinct":
        select.format_candidates = with_distinct_lines
        return
    os.environ.update(FEW_ENV)
    if variant == "few":
        os.environ["TTP_CANDIDATES_PER_CHUNK"] = str(FEW)
        return
    import pipeline.orchestrator as orchestrator
    from evaluation.__main__ import _canonical_fn, _docs

    canonical, _ = _canonical_fn()        # the gold has old ids (T1562); the candidates have today's
    gold = {d.text: {c for t in d.technique_ids if (c := canonical(t))} for d in _docs(split, None)}
    current: dict[str, set[str]] = {}
    run_document = orchestrator.run_document

    def run(document, *args, **kwargs):
        current["gold"] = gold[document.text]
        return run_document(document, *args, **kwargs)

    orchestrator.run_document = run
    select.chunk_candidates = lambda retrieved, llm: _MERGE(oracle_order(list(retrieved), current["gold"]), llm)


def remember(folder: Path, variant: str) -> None:
    """Write the variant of a run beside it; stop when the run was begun with another one."""
    kept = folder / "variant.txt"
    if folder.exists() and (kept.read_text(encoding="utf-8") if kept.is_file() else None) != variant:
        raise SystemExit(f"{folder.name} was begun with another variant: take another --name")
    folder.mkdir(parents=True, exist_ok=True)
    kept.write_text(variant, encoding="utf-8")


def classify_bundles(run: str, _split: str) -> dict:
    """What `classify_run` gives, for the ATT&CK ids of the bundles of an `inhouse-run`."""
    from evaluation import __main__ as cli
    from evaluation import inhouse

    folder = cli._run_dir(cli.OUT / "inhouse-runs", run)
    canonical, _ = cli._canonical_fn(cli.run_release(json.loads((folder / "run.json").read_text(encoding="utf-8"))))

    def ids(raw) -> set[str]:
        return {c for t in raw if (c := canonical(t))}

    per_document = {}
    for doc in inhouse.load(inhouse.ROOT):
        bundle = json.loads((folder / "bundles" / f"{doc.doc_id}.json").read_text(encoding="utf-8"))
        per_document[doc.doc_id] = counts_by_level(ids(bundle_techniques(bundle)),
                                                   ids(t["id"] for t in doc.gold.get("techniques", [])))
    return {"per_document": per_document}


def bundle_techniques(bundle: dict) -> set[str]:
    return {r["external_id"] for o in bundle.get("objects", []) if o.get("type") == "attack-pattern"
            for r in o.get("external_references", []) if r.get("source_name") in ATTACK_SOURCES and "external_id" in r}


def counts_by_level(found: set[str], gold: set[str]) -> dict[str, dict[str, int]]:
    out = {}
    for level in ("parent", "exact"):
        f, g = ({i.split(".")[0] for i in s} if level == "parent" else s for s in (found, gold))
        out[level] = {"tp": len(f & g), "fp": len(f - g), "fn": len(g - f)}
    return out


def pooled(pairs: list[tuple[str, str]], split: str, classify=None) -> dict:
    """The paired bootstrap, B − A, at the parent and at the exact level, over the draws of `pairs`."""
    if classify is None:
        from evaluation.ttp_exact_errors import classify_run as classify
    sides = [[classify(run, split)["per_document"] for run in side] for side in zip(*pairs, strict=True)]
    docs = sorted(set.intersection(*(set(run) for side in sides for run in side)))
    out: dict = {"pairs": [list(p) for p in pairs], "split": split, "documents": len(docs), "levels": {}}
    for level in ("parent", "exact"):
        a, b = ([metrics.micro(metrics.Counts(*(run[d][level][k] for k in ("tp", "fp", "fn"))) for run in side)
                 for d in docs] for side in sides)
        out["levels"][level] = {
            "a": metrics.micro(a).as_dict(), "b": metrics.micro(b).as_dict(),
            "paired": {m: metrics.paired_bootstrap(a, b, m) for m in ("f1", "precision", "recall")}}
    return out


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("run")
    p.add_argument("--variant", choices=VARIANTS, required=True)
    p.add_argument("--split", choices=("train", "dev"), default="dev")     # never the test split
    p.add_argument("--name", required=True)
    p.add_argument("--disable", default="")
    p = sub.add_parser("compare")
    p.add_argument("--split", default="dev")
    p.add_argument("--pair", action="append", required=True, metavar="RUN_A:RUN_B")
    p.add_argument("--inhouse", action="store_true", help="the runs are inhouse-run, read from their bundles")
    args = parser.parse_args(argv)
    if args.command == "compare":
        pairs = [(a, b) for a, _, b in (p.partition(":") for p in args.pair)]
        report = pooled(pairs, "inhouse", classify_bundles) if args.inhouse else pooled(pairs, args.split)
        print(json.dumps(report, indent=1))
        return 0
    from evaluation import __main__ as cli

    remember(cli._run_dir(cli.OUT / "runs", args.name), args.variant)
    install(args.variant, args.split)
    sys.argv = ["evaluation", "run", "--split", args.split, "--name", args.name, "--disable", args.disable]
    cli.main()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
