"""How long is the longest Stage 3f selection answer that ends by itself (#1219)?

The value of `_SELECT_MAX_OUTPUT_TOKENS` rests on it (docs/eval/selection-loop-2026-10.md).
Same protocol: every chunk of the AnnoCTR **train** reports with retrieved candidates, one
selection call each through the production path (`select_chunk_ttps`), never the test split.
The calls run at a ceiling above the default, so a longer answer is seen and not cut.

    python -m evaluation.selection_ceiling_1219 run --name <name> --ceiling 8192
    python -m evaluation.selection_ceiling_1219 report --name <name>

`run` appends one line per call to data/eval/selection-ceiling/<name>.jsonl (git-ignored) and
resumes.  The rule was written before the results were read: the ceiling is the smallest power
of two at least 1.25 times the longest answer that ends by itself, on train.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import time
from pathlib import Path
from typing import Any

OUT = Path("data/eval/selection-ceiling")
MARGIN = 1.25


def path_of(name: str) -> Path:
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", name):
        sys.exit("--name: letters, digits, '.', '_' and '-' only")
    return OUT / f"{name}.jsonl"


def first_object_closes(raw: str) -> int | None:
    """Characters up to the end of the first complete JSON object, None when none closes."""
    decoder = json.JSONDecoder()
    for match in re.finditer(r"\{", raw):
        try:
            value, end = decoder.raw_decode(raw, match.start())
        except ValueError:
            continue
        if isinstance(value, dict) and "selected" in value:
            return end
    return None


def summary(calls: list[dict]) -> dict[str, Any]:
    """The figures of a run.  A failed call has no length, so it is counted apart."""
    answered = [c for c in calls if not c["failed"]]
    ended = sorted(c["tokens"] for c in answered if not c["at_ceiling"])
    cut = [c for c in answered if c["at_ceiling"]]
    longest = ended[-1] if ended else None
    ceiling = None
    if longest:
        ceiling = 1
        while ceiling < MARGIN * longest:
            ceiling *= 2
    return {
        "calls": len(calls), "failed": len(calls) - len(answered), "reports": len({c["doc_id"] for c in calls}),
        "ended": len(ended), "cut": len(cut),
        "cut_after_a_complete_object": sum(c["first_object_chars"] is not None for c in cut),
        "restarted": sum(c["first_object_chars"] is not None and c["chars"] - c["first_object_chars"] > 20
                         for c in answered),
        "median": ended[len(ended) // 2] if ended else None,
        "p95": ended[min(len(ended) - 1, int(0.95 * len(ended)))] if ended else None,
        "longest": longest, "ended_above_4096": sum(t > 4096 for t in ended),
        "ceiling_by_the_rule": ceiling, "seconds": round(sum(c["seconds"] for c in calls)),
    }


def read_calls(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def cmd_run(args: argparse.Namespace) -> None:
    from evaluation import annoctr
    from pipeline import llm_stats, stage3_llm
    from pipeline.orchestrator import chunk_size_for
    from pipeline.stage1_ingestion import chunk_text
    from pipeline.ttp_retrieval import candidates_for_chunks, retrieval_available

    if not retrieval_available():
        sys.exit("retrieval is not available: no candidates, nothing to measure")
    if args.ceiling > stage3_llm._MAX_OUTPUT_TOKENS:
        sys.exit(f"LLM_MAX_OUTPUT_TOKENS={stage3_llm._MAX_OUTPUT_TOKENS} is below --ceiling")
    import os
    os.environ["TTP_SELECT_MAX_OUTPUT_TOKENS"] = str(args.ceiling)
    path = path_of(args.name)
    path.parent.mkdir(parents=True, exist_ok=True)
    done = {(c["doc_id"], c["chunk"]) for c in read_calls(path) if not c["failed"]} if path.exists() else set()
    dispatch, last = stage3_llm._dispatch_llm, {}

    def recorded(*a: Any, **kw: Any) -> str:
        raw = dispatch(*a, **kw)
        last["raw"] = raw
        return raw

    stage3_llm._dispatch_llm = recorded
    docs = [d for d in annoctr.load(splits=("train",)) if "cyber" in d.layers]
    for n, doc in enumerate(docs[:args.limit], 1):
        chunks = chunk_text(doc.text, max_chars=chunk_size_for(len(doc.text)))
        for i, (chunk, candidates) in enumerate(zip(chunks, candidates_for_chunks(chunks), strict=True)):
            if not candidates or (doc.doc_id, i) in done:
                continue
            last["raw"] = ""
            before, start = llm_stats.snapshot(), time.monotonic()
            result = stage3_llm.select_chunk_ttps(chunk, candidates)
            used = llm_stats.delta(before, llm_stats.snapshot())
            raw = last["raw"]
            record = {
                "doc_id": doc.doc_id, "chunk": i, "candidates": len(candidates), "chosen": len(result.ttps),
                "ceiling": args.ceiling, "tokens": used.get("provider_completion_tokens", 0),
                "at_ceiling": llm_stats.last_call_at_ceiling(), "failed": llm_stats.last_call_failed() or not raw,
                "seconds": round(time.monotonic() - start, 2), "chars": len(raw),
                "first_object_chars": first_object_closes(raw), "raw": raw,
            }
            with path.open("a", encoding="utf-8") as f:
                f.write(json.dumps(record, ensure_ascii=False) + "\n")
        print(f"{n}/{len(docs)} {doc.doc_id}", flush=True)


def cmd_report(args: argparse.Namespace) -> None:
    # A call that failed and was made again on a resumed run counts once.
    calls = {(c["doc_id"], c["chunk"]): c for c in read_calls(path_of(args.name))}
    print(json.dumps(summary(list(calls.values())), indent=2))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    run = sub.add_parser("run")
    run.add_argument("--ceiling", type=int, default=8192)
    run.add_argument("--limit", type=int)
    run.set_defaults(func=cmd_run)
    report = sub.add_parser("report")
    report.set_defaults(func=cmd_report)
    for p in (run, report):
        p.add_argument("--name", required=True)
    args = parser.parse_args(argv)
    args.func(args)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
