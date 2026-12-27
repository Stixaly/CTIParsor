#!/usr/bin/env python3
# SPDX-FileCopyrightText: CTIParsor contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""Run the standalone entity-type cross-citation evaluation harness (#1383)."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from evaluation.entity_type_cross_citation_eval import (
    DEFAULT_SEED,
    EVALUATION_SOURCE,
    EvalBudget,
    build_synthetic_fixtures,
    evaluate_cross_citations,
    load_eval_input,
    render_markdown_report,
)


def build_parser() -> argparse.ArgumentParser:
    """Build the CLI argument parser for the cross-citation evaluation harness."""
    parser = argparse.ArgumentParser(
        description=(
            "Compare disabled_baseline, single_pass_3t, targeted_local_excerpt, "
            "and targeted_bounded_retry offline with strict quote verification, "
            "repeated-excerpt invariance, and ADR-0121 adoption gate checks (#1383)."
        )
    )
    parser.add_argument(
        "--input",
        type=Path,
        default=None,
        help="Optional JSON replay file (defaults to bundled synthetic #1383 scenarios).",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=None,
        help=f"Optional deterministic seed override (default: {DEFAULT_SEED}).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print JSON output to stdout instead of Markdown.",
    )
    parser.add_argument(
        "--json-out",
        type=Path,
        default=None,
        help="Optional path to write the evaluation report as JSON.",
    )
    parser.add_argument(
        "--markdown-out",
        type=Path,
        default=None,
        help="Optional path to write the evaluation report as Markdown.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """Execute the offline entity-type cross-citation evaluation harness."""
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.input is not None:
            fixtures, budget, seed = load_eval_input(args.input)
            source = str(args.input)
        else:
            fixtures = build_synthetic_fixtures()
            budget = EvalBudget()
            seed = DEFAULT_SEED
            source = EVALUATION_SOURCE

        if args.seed is not None:
            seed = args.seed

        result = evaluate_cross_citations(
            fixtures=fixtures,
            budget=budget,
            seed=seed,
            source=source,
        )
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    json_text = json.dumps(result.to_dict(), indent=2, sort_keys=False) + "\n"
    md_text = render_markdown_report(result)

    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json_text, encoding="utf-8")
    if args.markdown_out is not None:
        args.markdown_out.parent.mkdir(parents=True, exist_ok=True)
        args.markdown_out.write_text(md_text, encoding="utf-8")

    sys.stdout.write(json_text if args.json else md_text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
