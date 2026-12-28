#!/usr/bin/env python3
# SPDX-FileCopyrightText: CTIParsor contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""Run the standalone offline office and input format qualification harness (#678)."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from evaluation.office_format_qualification import (
    DEFAULT_SEED,
    SUPPORTED_CLI_FORMATS,
    render_markdown_report,
    run_qualification_suite,
)


def build_parser() -> argparse.ArgumentParser:
    """Build the CLI argument parser for the format qualification harness."""
    parser = argparse.ArgumentParser(
        description=(
            "Run standalone offline prioritization, fidelity, hostile-input, parity, "
            "and dependency qualification checks for XLSX, PPTX, EML, and Image inputs (#678)."
        )
    )
    parser.add_argument(
        "--format",
        dest="format_name",
        default="all",
        choices=SUPPORTED_CLI_FORMATS,
        help="Target format to qualify (default: all).",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=DEFAULT_SEED,
        help=f"Non-negative deterministic seed for synthetic fixtures (default: {DEFAULT_SEED}).",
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
        help="Optional path to write the qualification report as JSON.",
    )
    parser.add_argument(
        "--markdown-out",
        type=Path,
        default=None,
        help="Optional path to write the qualification report as Markdown.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """Execute the standalone offline format qualification harness."""
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        result = run_qualification_suite(
            format_name=args.format_name,
            seed=args.seed,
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
