#!/usr/bin/env python3
"""CLI wrapper for bounded OFAT comparison of LLM inference settings (#1435).

Dry-run mode validates the matrix, ADR-0060 split policy, TLP egress rules, and
budget caps without contacting any provider:

    python scripts/compare_llm_inference.py \\
        --matrix matrix.json --corpus corpus.json --dry-run --markdown

Live provider calls are intentionally not hardcoded here; callers inject a
``provider_fn`` through ``evaluation.llm_inference_bench.run_comparison``.
"""
from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from evaluation.llm_inference_bench import (
    BenchError,
    BudgetCaps,
    format_plan_markdown,
    load_corpus_docs,
    load_matrix_spec,
    plan_matrix,
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Plan or validate a bounded OFAT LLM inference comparison matrix (#1435).",
    )
    parser.add_argument("--matrix", required=True, help="Path to the matrix JSON specification.")
    parser.add_argument("--corpus", required=True, help="Path to the evaluation corpus JSON file.")
    parser.add_argument(
        "--out-dir",
        default=None,
        help="Optional output directory (in --dry-run, writes plan.json / plan.md when set).",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Validate matrix and print execution plan with 0 provider calls.",
    )
    parser.add_argument(
        "--allow-diagnostic-only",
        action="store_true",
        help="Allow read-only diagnostic planning on test or inhouse splits (marked selectable: false).",
    )
    parser.add_argument(
        "--markdown",
        action="store_true",
        help="Render output as Markdown.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Render output as JSON.",
    )
    parser.add_argument("--max-variants", type=int, default=BudgetCaps.max_variants)
    parser.add_argument("--max-passes", type=int, default=BudgetCaps.max_passes)
    parser.add_argument("--max-total-tokens", type=int, default=BudgetCaps.max_total_tokens)
    parser.add_argument("--max-wall-seconds", type=float, default=BudgetCaps.max_wall_seconds)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if not args.dry_run:
        sys.stderr.write(
            "Refusing to run without --dry-run: no live provider adapter is configured in this CLI.\n"
            "Pass --dry-run to validate and inspect the plan, or call "
            "evaluation.llm_inference_bench.run_comparison(spec, docs, provider_fn, ...) from Python.\n"
        )
        return 2

    try:
        spec = load_matrix_spec(args.matrix)
        docs = load_corpus_docs(args.corpus)
        caps = BudgetCaps(
            max_variants=args.max_variants,
            max_passes=args.max_passes,
            max_total_tokens=args.max_total_tokens,
            max_wall_seconds=args.max_wall_seconds,
        )
        plan = plan_matrix(
            spec,
            docs,
            caps=caps,
            allow_diagnostic_only=bool(args.allow_diagnostic_only),
        )
    except (BenchError, OSError, json.JSONDecodeError) as exc:
        sys.stderr.write(f"error: {exc}\n")
        return 1

    want_md = bool(args.markdown)
    want_json = bool(args.json) or not want_md

    if args.out_dir:
        out_path = Path(args.out_dir)
        out_path.mkdir(parents=True, exist_ok=True)
        (out_path / "plan.json").write_text(json.dumps(plan, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        if want_md:
            (out_path / "plan.md").write_text(format_plan_markdown(plan), encoding="utf-8")

    if want_json:
        sys.stdout.write(json.dumps(plan, indent=2, sort_keys=True) + "\n")
    if want_md:
        if want_json:
            sys.stdout.write("\n")
        sys.stdout.write(format_plan_markdown(plan))

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
