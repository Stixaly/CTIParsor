#!/usr/bin/env python3
"""Run the offline comparative evaluation for economic LLM verification modes (#668)."""
from __future__ import annotations

import argparse
import json
import math
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from evaluation.verification_budget_eval import (
    evaluate_verification_modes,
    render_evaluation_markdown,
)


def build_parser() -> argparse.ArgumentParser:
    """Build the CLI argument parser for the verification-budget evaluator."""
    parser = argparse.ArgumentParser(
        description=(
            "Evaluate full vs deterministic_sample vs impact_priority verification modes "
            "on synthetic offline CTI fixtures (#668)."
        )
    )
    parser.add_argument(
        "--sample-rate",
        type=float,
        default=0.5,
        help="Fraction of claims verified in economic modes (0.0 to 1.0, default: 0.5).",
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
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print the JSON report to stdout instead of Markdown.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """Execute the offline evaluation CLI and optionally write report files."""
    args = build_parser().parse_args(argv)
    if not math.isfinite(args.sample_rate) or args.sample_rate < 0.0 or args.sample_rate > 1.0:
        print(f"error: --sample-rate must be between 0.0 and 1.0, got {args.sample_rate}", file=sys.stderr)
        return 2

    report = evaluate_verification_modes(sample_rate=args.sample_rate)
    markdown = render_evaluation_markdown(report)
    rendered_json = json.dumps(report, indent=2, sort_keys=False) + "\n"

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
