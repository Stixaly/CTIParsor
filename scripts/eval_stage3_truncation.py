#!/usr/bin/env python3
# SPDX-FileCopyrightText: CTIParsor contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""Run the standalone Stage-3 truncation and bounded recovery evaluation harness (#1148)."""
from __future__ import annotations

import argparse
import json
import math
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from evaluation.stage3_truncation_eval import (
    DEFAULT_WORKER_JOB_TIMEOUT_S,
    EVALUATION_SOURCE,
    build_synthetic_truncation_fixtures,
    evaluate_stage3_truncation,
    load_truncation_input,
    render_markdown_report,
)


def build_parser() -> argparse.ArgumentParser:
    """Build the CLI argument parser for the Stage-3 truncation harness."""
    parser = argparse.ArgumentParser(
        description=(
            "Classify Stage-3 LLM truncation cut-offs (response_too_long vs "
            "looping_response vs upstream #971 skips) and compare bounded recovery "
            "strategies with ADR-0110 residual records (#1148)."
        )
    )
    parser.add_argument(
        "--input",
        type=Path,
        default=None,
        help="Optional JSON file of Stage-3 call records (defaults to synthetic offline fixture).",
    )
    parser.add_argument(
        "--timeout-budget-s",
        type=float,
        default=DEFAULT_WORKER_JOB_TIMEOUT_S,
        help=(
            "Recovery latency budget representing worker_job_timeout_s "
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
    """Execute the offline Stage-3 truncation evaluation CLI."""
    args = build_parser().parse_args(argv)
    if not math.isfinite(args.timeout_budget_s) or args.timeout_budget_s < 0:
        print(
            f"error: --timeout-budget-s must be finite and >= 0, got {args.timeout_budget_s}",
            file=sys.stderr,
        )
        return 2

    try:
        if args.input is not None:
            items, source, real_llm_executed = load_truncation_input(args.input)
        else:
            items = build_synthetic_truncation_fixtures()
            source = EVALUATION_SOURCE
            real_llm_executed = False
        result = evaluate_stage3_truncation(
            items,
            source=source,
            timeout_budget_s=args.timeout_budget_s,
            real_llm_executed=real_llm_executed,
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
