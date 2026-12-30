#!/usr/bin/env python3
# SPDX-FileCopyrightText: CTIParsor contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""Run the standalone offline evaluation harness for NLI second-opinion verification (#961)."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from evaluation.nli_second_opinion_eval import (
    DEFAULT_DOUBT_THRESHOLD,
    DEFAULT_LATENCY_BUDGET_MS_PER_CLAIM,
    DEFAULT_SEED,
    DEFAULT_SOURCE,
    evaluate_second_opinion,
    load_benchmark_cases,
    render_report_markdown,
)


def build_parser() -> argparse.ArgumentParser:
    """Build the CLI argument parser for the #961 offline evaluation harness."""
    parser = argparse.ArgumentParser(
        description=(
            "Compare stage3d_self_verify_only, stage3e_full_second_llm, "
            "nli_second_opinion_all, and nli_second_opinion_selective on a "
            "deterministic offline claim-passage benchmark (#961)."
        )
    )
    parser.add_argument(
        "--input",
        type=Path,
        default=None,
        help="Optional path to a JSON benchmark file (list of cases or {'cases': [...]}).",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=DEFAULT_SEED,
        help=f"Deterministic seed for input shuffling (default: {DEFAULT_SEED}).",
    )
    parser.add_argument(
        "--doubt-threshold",
        type=float,
        default=DEFAULT_DOUBT_THRESHOLD,
        help=(
            "Confidence threshold below which nli_second_opinion_selective routes "
            f"claims to NLI (0.0 to 1.0, default: {DEFAULT_DOUBT_THRESHOLD})."
        ),
    )
    parser.add_argument(
        "--latency-budget-ms",
        type=float,
        default=DEFAULT_LATENCY_BUDGET_MS_PER_CLAIM,
        help=(
            "Target mean latency budget in ms per claim "
            f"(default: {DEFAULT_LATENCY_BUDGET_MS_PER_CLAIM})."
        ),
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Write the JSON report to stdout instead of Markdown.",
    )
    parser.add_argument(
        "--json-out",
        type=Path,
        default=None,
        help="Optional path to save the evaluation report as JSON.",
    )
    parser.add_argument(
        "--markdown-out",
        type=Path,
        default=None,
        help="Optional path to save the evaluation report as Markdown.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """Execute the #961 offline evaluation CLI and optionally save output files."""
    args = build_parser().parse_args(argv)
    try:
        if args.input is not None:
            cases = load_benchmark_cases(args.input)
            source = "custom_json_offline_fixture"
        else:
            cases = None
            source = DEFAULT_SOURCE

        report = evaluate_second_opinion(
            cases,
            seed=args.seed,
            doubt_threshold=args.doubt_threshold,
            latency_budget_ms_per_claim=args.latency_budget_ms,
            source=source,
        )
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    rendered_json = json.dumps(report.to_dict(), indent=2, sort_keys=False) + "\n"
    rendered_md = render_report_markdown(report)

    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(rendered_json, encoding="utf-8")

    if args.markdown_out is not None:
        args.markdown_out.parent.mkdir(parents=True, exist_ok=True)
        args.markdown_out.write_text(rendered_md, encoding="utf-8")

    if args.json:
        sys.stdout.write(rendered_json)
    else:
        sys.stdout.write(rendered_md)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
