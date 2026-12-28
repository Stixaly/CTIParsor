#!/usr/bin/env python3
# SPDX-FileCopyrightText: CTIParsor contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""Run the standalone hypothetical relationship confidence harness (#1047)."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from evaluation.hypothetical_confidence_eval import (
    DEFAULT_SEED,
    EVALUATION_SOURCE,
    evaluate_hypothetical_confidence,
    load_eval_input,
    render_markdown_report,
)


def build_parser() -> argparse.ArgumentParser:
    """Build the CLI argument parser for the #1047 evaluation harness."""
    parser = argparse.ArgumentParser(
        description=(
            "Evaluate pre-registered hypothetical confidence policies offline against "
            "status_quo with #1406 temporal merge checks, #1407 polarity-aware scoring, "
            "ADR-0154 YARA slice sensitivity, fixed-review-volume cost analysis, and "
            "ATT&CK technique assertion feasibility (#1047)."
        )
    )
    parser.add_argument(
        "--input",
        type=Path,
        default=None,
        help="Optional JSON replay payload (defaults to bundled synthetic fixtures).",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=DEFAULT_SEED,
        help="Deterministic seed for synthetic fixture construction.",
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
    """Execute the offline hypothetical relationship confidence evaluation."""
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.input is not None:
            records, merge_cases = load_eval_input(args.input)
            source = str(args.input)
        else:
            records = None
            merge_cases = None
            source = EVALUATION_SOURCE

        result = evaluate_hypothetical_confidence(
            records=records,
            merge_cases=merge_cases,
            seed=args.seed,
            source=source,
        )
    except (OSError, ValueError, KeyError, json.JSONDecodeError) as exc:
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
