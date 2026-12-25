#!/usr/bin/env python3
"""CLI harness for the offline stage ablation matrix (#1424).

Builds the curated synthetic ablation matrix (``real_llm_executed=False``),
validates each variant against non-disableable invariants, execution reports,
and cache compatibility rules, and prints either a Markdown summary table or
JSON report.  No stage is disabled by default.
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

from evaluation.ablation_matrix import (  # noqa: E402
    build_ablation_matrix,
    default_synthetic_ablation_inputs,
    render_ablation_matrix_markdown,
)


def build_parser() -> argparse.ArgumentParser:
    """Build the command-line argument parser for the ablation matrix harness."""
    parser = argparse.ArgumentParser(
        description=(
            "Run the offline synthetic stage ablation matrix harness (#1424). "
            "No real LLM calls are made and no stage is disabled by default."
        ),
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print the ablation matrix report as JSON to stdout instead of Markdown.",
    )
    parser.add_argument(
        "--out-json",
        default=None,
        help="Optional output path to write the ablation matrix report as JSON.",
    )
    parser.add_argument(
        "--out-md",
        default=None,
        help="Optional output path to write the ablation matrix summary as Markdown.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Execute the ablation matrix CLI and return the process exit code."""
    parser = build_parser()
    args = parser.parse_args(argv)

    baseline_runs, variants = default_synthetic_ablation_inputs()
    report = build_ablation_matrix(baseline_runs, variants)
    rendered_md = render_ablation_matrix_markdown(report)
    rendered_json = json.dumps(report.to_dict(), indent=2) + "\n"

    if args.out_json:
        out_json = Path(args.out_json)
        out_json.parent.mkdir(parents=True, exist_ok=True)
        out_json.write_text(rendered_json, encoding="utf-8")

    if args.out_md:
        out_md = Path(args.out_md)
        out_md.parent.mkdir(parents=True, exist_ok=True)
        out_md.write_text(rendered_md, encoding="utf-8")

    if args.json:
        sys.stdout.write(rendered_json)
    else:
        sys.stdout.write(rendered_md)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
