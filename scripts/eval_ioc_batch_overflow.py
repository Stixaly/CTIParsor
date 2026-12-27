#!/usr/bin/env python3
# SPDX-FileCopyrightText: CTIParsor contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""Run the standalone IoC cap-30 overflow batching evaluation harness (#1408)."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from evaluation.ioc_batch_overflow_eval import (
    DEFAULT_PERMUTATION_SEED,
    EVALUATION_SOURCE,
    OverflowBudget,
    build_synthetic_overflow_fixtures,
    evaluate_ioc_batch_overflow,
    load_overflow_input,
    render_markdown_report,
)


def build_parser() -> argparse.ArgumentParser:
    """Build the CLI argument parser for the IoC overflow evaluation harness."""
    parser = argparse.ArgumentParser(
        description=(
            "Compare baseline_cap_30, layout_evidence_1144, and bounded_overflow_batches "
            "offline with permutation invariance checks (#1393), explicit #1148 cut-off "
            "separation, and #1410-compatible counters (#1408)."
        )
    )
    parser.add_argument(
        "--input",
        type=Path,
        default=None,
        help="Optional JSON replay file (defaults to synthetic 29/30/31/90 offline fixtures).",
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
    """Execute the offline IoC cap-30 overflow batching evaluation harness."""
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.input is not None:
            fixtures, budget, seed = load_overflow_input(args.input)
            source = str(args.input)
        else:
            fixtures = build_synthetic_overflow_fixtures()
            budget = OverflowBudget()
            seed = DEFAULT_PERMUTATION_SEED
            source = EVALUATION_SOURCE

        result = evaluate_ioc_batch_overflow(
            fixtures=fixtures,
            budget=budget,
            permutation_seed=seed,
            source=source,
        )
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    json_text = json.dumps(result.to_dict(), indent=2, sort_keys=False) + "\n"
    md_text = render_markdown_report(result)

    if args.out_json is not None:
        args.out_json.parent.mkdir(parents=True, exist_ok=True)
        args.out_json.write_text(json_text, encoding="utf-8")
    if args.out_md is not None:
        args.out_md.parent.mkdir(parents=True, exist_ok=True)
        args.out_md.write_text(md_text, encoding="utf-8")

    sys.stdout.write(json_text if args.json else md_text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
