#!/usr/bin/env python3
# SPDX-FileCopyrightText: CTIParsor contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""CLI for the offline multi-report CTI dossier evaluation harness (#1426)."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from evaluation.multi_report_dossier_eval import (
    DEFAULT_SEED,
    build_default_suite,
    evaluate_dossier_suite,
    load_dossier_input,
    render_dossier_markdown,
)


def build_parser() -> argparse.ArgumentParser:
    """Build the argument parser for the multi-report dossier evaluation CLI."""
    parser = argparse.ArgumentParser(
        description=(
            "Evaluate read-only multi-report CTI dossier grouping offline across "
            "naive_count, documentary_dedup, and claim_origin_grouping modes (#1426)."
        )
    )
    parser.add_argument(
        "--input",
        type=Path,
        default=None,
        help="Optional JSON dossier suite file (defaults to the synthetic portable suite).",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=DEFAULT_SEED,
        help=f"Deterministic seed for order-invariance checks (default: {DEFAULT_SEED}).",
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
        help="Optional path to write the JSON evaluation report.",
    )
    parser.add_argument(
        "--markdown-out",
        type=Path,
        default=None,
        help="Optional path to write the Markdown evaluation report.",
    )
    return parser


def _write_outputs(
    json_text: str,
    md_text: str,
    *,
    json_out: Path | None,
    markdown_out: Path | None,
    print_json: bool,
) -> None:
    """Write optional output files and emit the requested format to stdout."""
    if json_out is not None:
        json_out.parent.mkdir(parents=True, exist_ok=True)
        json_out.write_text(json_text, encoding="utf-8")
    if markdown_out is not None:
        markdown_out.parent.mkdir(parents=True, exist_ok=True)
        markdown_out.write_text(md_text, encoding="utf-8")
    sys.stdout.write(json_text if print_json else md_text)


def main(argv: list[str] | None = None) -> int:
    """Run the CLI and return 0 on success or 2 on invalid input."""
    args = build_parser().parse_args(argv)
    try:
        suite = build_default_suite() if args.input is None else load_dossier_input(str(args.input))
    except (OSError, ValueError) as exc:
        sys.stderr.write(f"error: {exc}\n")
        return 2

    report = evaluate_dossier_suite(suite, seed=args.seed)
    json_text = json.dumps(report.to_dict(), indent=2, sort_keys=True, ensure_ascii=True) + "\n"
    md_text = render_dossier_markdown(report)
    _write_outputs(
        json_text,
        md_text,
        json_out=args.json_out,
        markdown_out=args.markdown_out,
        print_json=args.json,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
