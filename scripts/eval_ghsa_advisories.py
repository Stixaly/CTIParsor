#!/usr/bin/env python3
# SPDX-FileCopyrightText: CTIParsor contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""Run the standalone offline GHSA advisory evaluation harness (#1401)."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from evaluation.ghsa_advisory_eval import (
    DEFAULT_REFERENCE_YEAR,
    DEFAULT_SEED,
    EVALUATION_SOURCE,
    build_synthetic_scenarios,
    evaluate_ghsa_advisories,
    load_ghsa_eval_input,
    render_markdown_report,
)


def build_parser() -> argparse.ArgumentParser:
    """Build the CLI argument parser for the GHSA advisory evaluation harness."""
    parser = argparse.ArgumentParser(
        description=(
            "Evaluate strict offline GHSA advisory recognition, advisory URL "
            "hostname validation, explicit GHSA/CVE linking, bibliography "
            "separation, #1143 enrichment gating, and deterministic STIX 2.1 "
            "vulnerability candidate IDs (#1401)."
        )
    )
    parser.add_argument(
        "--input",
        type=Path,
        default=None,
        help="Optional JSON scenario replay file (defaults to 13 synthetic offline scenarios).",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=None,
        help=f"Optional deterministic seed (default: {DEFAULT_SEED}).",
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
    """Execute the offline GHSA advisory evaluation harness."""
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.input is not None:
            scenarios, input_seed, reference_year = load_ghsa_eval_input(args.input)
            seed = args.seed if args.seed is not None else input_seed
            source = str(args.input)
        else:
            scenarios = build_synthetic_scenarios()
            seed = args.seed if args.seed is not None else DEFAULT_SEED
            reference_year = DEFAULT_REFERENCE_YEAR
            source = EVALUATION_SOURCE

        report = evaluate_ghsa_advisories(
            scenarios,
            seed=seed,
            reference_year=reference_year,
            source=source,
        )
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    json_text = json.dumps(report.to_dict(), indent=2, sort_keys=False) + "\n"
    md_text = render_markdown_report(report)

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
