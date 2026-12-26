#!/usr/bin/env python3
"""What the per-call JSON schema (LLM_JSON_SCHEMA, #955) changes, step by step.

    python -m evaluation.llm_schema_955 run --name <run> [--annoctr dev] [--control]
    python -m evaluation.llm_schema_955 report <run> [<run> ...] [--json <file>]
    python -m evaluation.llm_schema_955 repairs <run> [<run> ...]

`run` reads LLM_JSON_SCHEMA in the environment. It is `python -m evaluation inhouse-run` with a journal:
every answer of the model is kept as it came back, before any repair, in inhouse-runs/<run>/calls.jsonl (git-ignored,
like the rest of data/eval).  Resumable the same way: a document already recorded is
skipped, and the calls of an interrupted document are dropped when it starts again.
`--annoctr <split>` runs the reports of an AnnoCTR split instead, as `python -m evaluation run` does, under runs/<run>/.
`--control` ends every prompt with one more blank line: it asks nothing new, so what it
moves is what any change of the request moves, and the effect of the schema has to exceed it.

`report` reads journals only and classes each answer by step:

    whole      the answer is one JSON value and nothing else
    wrapped    a JSON value with text or a code fence around it
    broken     no complete JSON value: repair or salvage is the only way to read it
    empty      nothing came back
    conform    whole or wrapped, and valid against the schema of the call: no key
               synonym and no value outside a closed list for the normaliser to mend

`repairs` reads the journal of a run through the parsers of the pipeline again and counts the
answers each repair path had to mend: the list of the paths a constrained answer no longer needs."""
from __future__ import annotations

import argparse
import json
import re
import statistics
import sys
import threading
import time
from collections import defaultdict
from pathlib import Path
from typing import Any

from evaluation.__main__ import OUT, cmd_inhouse_run
from evaluation.coref_951 import MAX_RUN_BYTES, _read_capped

KINDS = ("whole", "wrapped", "broken", "empty")


def _journal_lines(path: Path) -> list[str]:
    """The non-empty lines of a calls.jsonl, read bounded like every run file (#1654).
    A line that is not JSON is refused by its number."""
    try:
        lines = _read_capped(path, MAX_RUN_BYTES).splitlines()
    except ValueError as exc:
        raise SystemExit(str(exc)) from None
    for n, line in enumerate(lines, 1):
        if not line.strip():
            continue
        try:
            json.loads(line)
        except ValueError:
            raise SystemExit(f"{path.name}: line {n} is not JSON") from None
    return [line for line in lines if line.strip()]


def read_answer(raw: str) -> tuple[str, Any]:
    """(kind, value) of an answer: one of KINDS, and the JSON value when it holds one."""
    text = raw.strip()
    if not text:
        return "empty", None
    try:
        return "whole", json.loads(text)
    except (ValueError, RecursionError):
        pass
    # The first brace or bracket, then the ones that open a code fence: a sentence before the answer may hold one.
    # Any other is inside a value, and reading it would hide that the answer was cut.
    for start in [m.end() - 1 for m in (re.search(r"[{\[]", text), *re.finditer(r"```\w*\s*[{\[]", text)) if m]:
        try:
            return "wrapped", json.JSONDecoder().raw_decode(text, start)[0]
        except (ValueError, RecursionError):
            continue
    return "broken", None


def conforms(value: Any, schema: dict | None) -> bool:
    """Whether `value` is valid against the schema of its call (False without a schema)."""
    import jsonschema

    if not schema:
        return False
    return bool(jsonschema.Draft202012Validator(schema).is_valid(value))


def journalled(dispatch: Any, path: Path, current: dict) -> Any:
    """`stage3_llm._dispatch_llm` with a line written to `path` after each call."""
    from pipeline import llm_stats
    from pipeline.llm_parse import effective_response_schema, provider_json_constraint, response_schema_ctx

    lock = threading.Lock()

    def call(prov: str, system: str, user: str, sampling: dict, max_output_tokens: int | None) -> str:
        schema = response_schema_ctx.get()
        sent = effective_response_schema()
        before, t0 = llm_stats.snapshot(), time.monotonic()
        raw = dispatch(prov, system, user, sampling, max_output_tokens)
        seconds = time.monotonic() - t0
        used = llm_stats.delta(before, llm_stats.snapshot())
        kind, value = read_answer(raw)
        record = {
            "doc_id": current.get("doc_id"),
            "step": str((schema or {}).get("title") or "no schema"),
            "constrained": bool(sent) and provider_json_constraint(prov, "response", sent or {})[1] != "none",
            "kind": kind, "conform": value is not None and conforms(value, schema),
            "at_ceiling": llm_stats.last_call_at_ceiling(), "failed": llm_stats.last_call_failed(),
            "seconds": round(seconds, 2), "tokens": used.get("provider_completion_tokens", 0),
            "prompt_chars": len(system) + len(user), "raw": raw,
        }
        with lock, path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(record, ensure_ascii=False) + "\n")
        return raw

    return call


def with_blank_line(dispatch: Any) -> Any:
    """`dispatch` with a blank line after the prompt: the neutral control."""
    def call(prov: str, system: str, user: str, sampling: dict, max_output_tokens: int | None) -> str:
        return dispatch(prov, system, user + "\n\n", sampling, max_output_tokens)

    return call


def cmd_run(args: argparse.Namespace) -> None:
    from evaluation import __main__ as main
    from pipeline import orchestrator, stage3_llm

    run_dir = OUT / ("runs" if args.annoctr else "inhouse-runs") / args.name
    path = run_dir / "calls.jsonl"
    path.parent.mkdir(parents=True, exist_ok=True)
    done = {p.stem for p in (run_dir / "docs").glob("*.json")}
    if path.exists():
        kept = [line for line in _journal_lines(path) if json.loads(line)["doc_id"] in done]
        path.write_text("".join(line + "\n" for line in kept), encoding="utf-8")
    current: dict = {}
    run_file = main._run_file

    def with_doc(source: Path, *rest: Any, **kw: Any) -> Any:
        current["doc_id"] = source.parent.name
        return run_file(source, *rest, **kw)

    run_document = orchestrator.run_document

    def with_annoctr_doc(document: Any, *rest: Any, **kw: Any) -> Any:
        current["doc_id"] = Path(document.original_filename).stem
        return run_document(document, *rest, **kw)

    dispatch = with_blank_line(stage3_llm._dispatch_llm) if args.control else stage3_llm._dispatch_llm
    stage3_llm._dispatch_llm = journalled(dispatch, path, current)
    if args.annoctr:
        orchestrator.run_document = with_annoctr_doc
        main.cmd_run(argparse.Namespace(name=args.name, disable=args.disable, split=args.annoctr,
                                        allow_degraded=False, limit=None))
        return
    main._run_file = with_doc  # type: ignore[assignment]
    cmd_inhouse_run(argparse.Namespace(name=args.name, disable=args.disable))


def summary(calls: list[dict]) -> dict:
    """The counts of one step, or of a whole run."""
    seconds, tokens = sum(c["seconds"] for c in calls), sum(c["tokens"] for c in calls)
    return {"calls": len(calls), **{k: sum(c["kind"] == k for c in calls) for k in KINDS},
            "conform": sum(c["conform"] for c in calls),
            "at_ceiling": sum(c["at_ceiling"] for c in calls),
            "failed": sum(c["failed"] for c in calls),
            "constrained": sum(c["constrained"] for c in calls),
            "seconds": round(seconds, 1), "tokens": tokens,
            "tokens_per_second": round(tokens / seconds, 1) if seconds else 0.0,
            "median_seconds": round(statistics.median(c["seconds"] for c in calls), 1) if calls else 0.0}


def reread(call: dict) -> dict:
    """A journal line with its `kind` and `conform` read again: a journal keeps what `read_answer` said that day.
    Only an answer that was `broken` can change, and only the 3d answers have their schema at hand here."""
    if call["kind"] != "broken" or "raw" not in call:
        return call
    kind, value = read_answer(call["raw"])
    if kind == "broken" or call["step"] != "verify_relationships":
        return {**call, "kind": kind}
    from pipeline.llm_parse import model_response_schema
    from pipeline.stage3d_verify import _VerifyItem

    schema = model_response_schema(_VerifyItem, name="verify_relationships", root_array=True)
    return {**call, "kind": kind, "conform": conforms(value, schema)}


def by_step(calls: list[dict]) -> dict[str, dict]:
    steps: dict[str, list[dict]] = defaultdict(list)
    for c in calls:
        steps[c["step"]].append(c)
    return {**{s: summary(v) for s, v in sorted(steps.items())}, "all": summary(calls)}


def journal(name: str) -> list[dict]:
    """The calls of a run, of either set."""
    paths = [OUT / folder / name / "calls.jsonl" for folder in ("inhouse-runs", "runs")]
    found = [p for p in paths if p.exists()]
    if not found:
        raise SystemExit(f"{name}: no calls.jsonl, this run was not made with `run`")
    if len(found) > 1:
        raise SystemExit(f"{name}: a run of this name exists in inhouse-runs and in runs, rename one")
    return [json.loads(line) for line in _journal_lines(found[0])]


def cmd_report(args: argparse.Namespace) -> None:
    out = {}
    for name in args.runs:
        out[name] = by_step([reread(call) for call in journal(name)])
    cols = ("calls", *KINDS, "conform", "at_ceiling", "failed", "tokens", "tokens_per_second", "seconds")
    for name, steps in out.items():
        print(f"\n{name}\n| step | " + " | ".join(cols) + " |\n|---|" + "---:|" * len(cols))
        for step, s in steps.items():
            print(f"| {step} | " + " | ".join(str(s[c]) for c in cols) + " |")
    if args.json:
        Path(args.json).write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")


REPAIRS = ("answers", "closed", "items_kept", "off_schema", "entries_dropped", "selection_salvaged", "unreadable")


def repairs(calls: list[dict]) -> dict[str, int]:
    """How many answers each repair path of the pipeline mended.

    closed              _try_complete_truncated_json closed a cut answer
    items_kept          _try_extract_complete_items kept its complete items
    off_schema          read, though a key, a shape or a value is not the schema's: _normalize_llm_json is what
                        makes it usable (it also adds default values to answers that have nothing to mend)
    entries_dropped     an entry the model of the answer refuses was left out
    selection_salvaged  salvage_selection kept the complete choices of a cut selection
    unreadable          no path read the answer"""
    from unittest import mock

    from pipeline import stage3_llm
    from pipeline.stage3f_ttp_select import parse_selection, salvage_selection

    out = dict.fromkeys(REPAIRS, 0)
    out["answers"] = len(calls)
    for c in calls:
        if c["step"] == "ttp_selection":
            salvaged = salvage_selection(c["raw"])
            out["selection_salvaged"] += salvaged is not None
            out["unreadable"] += salvaged is None and parse_selection(c["raw"]) is None
            continue
        if c["step"] not in ("extraction", "doc_relations"):
            continue
        used: dict[str, bool] = {}

        def noting(name: str, function: Any, used: dict[str, bool] = used) -> Any:
            def call(*args: Any) -> Any:
                got = function(*args)
                used[name] = used.get(name, False) or bool(got)
                return got
            return call

        with mock.patch.multiple(
                stage3_llm,
                _try_complete_truncated_json=noting("closed", stage3_llm._try_complete_truncated_json),
                _try_extract_complete_items=noting("items_kept", stage3_llm._try_extract_complete_items),
                _drop_invalid_entries=noting("entries_dropped", stage3_llm._drop_invalid_entries)):
            result = stage3_llm._parse_llm_response(c["raw"])
        used["closed"] = used.get("closed", False) and not used.get("items_kept", False)
        for name, hit in used.items():
            out[name] += hit
        out["off_schema"] += result is not None and c["kind"] in ("whole", "wrapped") and not c["conform"]
        out["unreadable"] += result is None
    return out


def cmd_repairs(args: argparse.Namespace) -> None:
    for name in args.runs:
        steps: dict[str, list[dict]] = defaultdict(list)
        for call in journal(name):
            steps[call["step"]].append(call)
        print(f"\n{name}\n| step | " + " | ".join(REPAIRS) + " |\n|---|" + "---:|" * len(REPAIRS))
        for step in ("extraction", "doc_relations", "ttp_selection"):
            counts = repairs(steps[step])
            print(f"| {step} | " + " | ".join(str(counts[r]) for r in REPAIRS) + " |")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    sub = parser.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("run")
    p.add_argument("--name", required=True)
    p.add_argument("--disable")
    p.add_argument("--control", action="store_true", help="end every prompt with one more blank line")
    p.add_argument("--annoctr", metavar="SPLIT", choices=("train", "dev"),
                   help="the reports of this AnnoCTR split instead of the in-house ones; test is not measured on")
    p.set_defaults(func=cmd_run)
    p = sub.add_parser("report")
    p.add_argument("runs", nargs="+")
    p.add_argument("--json")
    p.set_defaults(func=cmd_report)
    p = sub.add_parser("repairs")
    p.add_argument("runs", nargs="+")
    p.set_defaults(func=cmd_repairs)
    args = parser.parse_args(argv)
    args.func(args)
    return 0


if __name__ == "__main__":
    sys.exit(main())
