#!/usr/bin/env python3
# SPDX-FileCopyrightText: CTIParsor contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""CLI runner for the offline table-row file/hash grouping harness (#1387).

Evaluates deterministic grouping of table rows (CSV, XLSX-like grids, reliable
PDF tables) into STIX 2.1 ``file`` SCOs with full cell provenance, strict hex
validation, and explicit abstention on contradictory or unsafe rows.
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

from evaluation.table_file_hash_eval import (  # noqa: E402
    evaluate_table_file_hash,
    render_markdown_report,
)


def build_parser() -> argparse.ArgumentParser:
    """Build the command-line argument parser for the #1387 evaluation CLI."""
    parser = argparse.ArgumentParser(
        description=(
            "Offline evaluation harness for grouping table-row filenames and hashes "
            "into STIX 2.1 file observables (#1387). Defaults to bundled synthetic "
            "fixtures with real_pipeline_executed=False."
        ),
    )
    parser.add_argument(
        "--input",
        default=None,
        help="Optional path to a JSON evaluation input payload with a 'rows' list.",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=13,
        help="Deterministic seed used for the row-order shuffle invariance check (default: 13).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print the evaluation report as JSON to stdout instead of Markdown.",
    )
    parser.add_argument(
        "--json-out",
        default=None,
        help="Optional output path to write the evaluation report as JSON.",
    )
    parser.add_argument(
        "--markdown-out",
        default=None,
        help="Optional output path to write the evaluation report as Markdown.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Run the table-row file/hash evaluation CLI and return an exit code.

    Returns ``0`` on success and ``2`` on invalid input or unreadable files.
    """
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        report = evaluate_table_file_hash(args.input, seed=args.seed)
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        sys.stderr.write(f"error: {exc}\n")
        return 2

    rendered_md = render_markdown_report(report)
    rendered_json = json.dumps(report.to_dict(), indent=2) + "\n"

    if args.json_out:
        out_json = Path(args.json_out)
        out_json.parent.mkdir(parents=True, exist_ok=True)
        out_json.write_text(rendered_json, encoding="utf-8")

    if args.markdown_out:
        out_md = Path(args.markdown_out)
        out_md.parent.mkdir(parents=True, exist_ok=True)
        out_md.write_text(rendered_md, encoding="utf-8")

    if args.json:
        sys.stdout.write(rendered_json)
    else:
        sys.stdout.write(rendered_md)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
