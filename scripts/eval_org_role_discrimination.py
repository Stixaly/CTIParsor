#!/usr/bin/env python3
# SPDX-FileCopyrightText: CTIParsor contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""Run the standalone organization role discrimination evaluation harness (#1386)."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from evaluation.org_role_discrimination_eval import (
    DEFAULT_SEED,
    EVALUATION_SOURCE,
    build_synthetic_scenarios,
    evaluate_org_role_discrimination,
    load_org_role_input,
    render_markdown_report,
)


def build_parser() -> argparse.ArgumentParser:
    """Build the CLI argument parser for the #1386 evaluation harness."""
    parser = argparse.ArgumentParser(
        description=(
            "Evaluate per-passage organization role discrimination (victims vs. "
            "report authors, hosting vendors, cited references, and anonymous "
            "targets), explicit targets edge emission, TLP dissemination rules, "
            "and human review gating offline (#1386)."
        )
    )
    parser.add_argument(
        "--input",
        type=Path,
        default=None,
        help="Optional JSON scenario replay file (defaults to 10 synthetic bilingual scenarios).",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=None,
        help=f"Optional deterministic seed for shuffled rebuild checks (default: {DEFAULT_SEED}).",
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
    """Execute the offline organization role discrimination evaluation harness."""
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.input is not None:
            scenarios, input_seed = load_org_role_input(args.input)
            seed = args.seed if args.seed is not None else input_seed
            source = str(args.input)
        else:
            scenarios = build_synthetic_scenarios()
            seed = args.seed if args.seed is not None else DEFAULT_SEED
            source = EVALUATION_SOURCE

        result = evaluate_org_role_discrimination(
            scenarios,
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
