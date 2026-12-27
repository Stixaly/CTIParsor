#!/usr/bin/env python3
# SPDX-FileCopyrightText: CTIParsor contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""Run the standalone conditional second-pass tool recall harness (#1378)."""
from __future__ import annotations

import argparse
import json
import math
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from evaluation.tool_recall_second_pass_eval import (
    DEFAULT_MODEL_NAME,
    DEFAULT_SEED,
    DEFAULT_WORKER_JOB_TIMEOUT_S,
    EVALUATION_SOURCE,
    build_synthetic_tool_recall_fixtures,
    evaluate_tool_recall_second_pass,
    load_tool_recall_input,
    render_markdown_report,
)


def build_parser() -> argparse.ArgumentParser:
    """Build the CLI argument parser for the #1378 tool recall harness."""
    parser = argparse.ArgumentParser(
        description=(
            "Evaluate conditional second-pass tool recall across baseline, closed "
            "system-tool, and general arms on fully-read non-truncated chunks (#1378)."
        )
    )
    parser.add_argument(
        "--input",
        type=Path,
        default=None,
        help="Optional JSON file of chunk records (defaults to synthetic offline fixture).",
    )
    parser.add_argument(
        "--timeout-budget-s",
        type=float,
        default=DEFAULT_WORKER_JOB_TIMEOUT_S,
        help=(
            "Second-phase latency budget representing WORKER_JOB_TIMEOUT "
            f"(default: {DEFAULT_WORKER_JOB_TIMEOUT_S:.1f}s)."
        ),
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print JSON output to stdout instead of Markdown.",
    )
    parser.add_argument(
        "--out-json",
        type=Path,
        default=None,
        help="Optional path to write the evaluation report as JSON.",
    )
    parser.add_argument(
        "--out-md",
        type=Path,
        default=None,
        help="Optional path to write the evaluation report as Markdown.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """Execute the offline conditional second-pass tool recall CLI."""
    args = build_parser().parse_args(argv)
    if not math.isfinite(args.timeout_budget_s) or args.timeout_budget_s < 0:
        print(
            f"error: --timeout-budget-s must be finite and >= 0, got {args.timeout_budget_s}",
            file=sys.stderr,
        )
        return 2

    try:
        if args.input is not None:
            chunks, source, real_llm_executed, model_name, seed = load_tool_recall_input(args.input)
        else:
            chunks = build_synthetic_tool_recall_fixtures()
            source = EVALUATION_SOURCE
            real_llm_executed = False
            model_name = DEFAULT_MODEL_NAME
            seed = DEFAULT_SEED
        result = evaluate_tool_recall_second_pass(
            chunks,
            source=source,
            real_llm_executed=real_llm_executed,
            model_name=model_name,
            seed=seed,
            timeout_budget_s=args.timeout_budget_s,
        )
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    markdown = render_markdown_report(result)
    rendered_json = json.dumps(result.to_dict(), indent=2, sort_keys=False) + "\n"

    if args.out_json is not None:
        args.out_json.parent.mkdir(parents=True, exist_ok=True)
        args.out_json.write_text(rendered_json, encoding="utf-8")

    if args.out_md is not None:
        args.out_md.parent.mkdir(parents=True, exist_ok=True)
        args.out_md.write_text(markdown, encoding="utf-8")

    if args.json:
        sys.stdout.write(rendered_json)
    else:
        sys.stdout.write(markdown)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
