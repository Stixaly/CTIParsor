#!/usr/bin/env python3
# SPDX-FileCopyrightText: CTIParsor contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""CLI runner for the offline L1-L5 detection evidence matrix (#1726).

Runs offline on either the bundled synthetic fixtures
(``real_env_connected=False``, ``real_llm_executed=False``) or a JSON file
passed via ``--input``. Prints a Markdown report by default, or redacted JSON
with ``--json``.

Exit codes:
* ``0`` — Valid run.
* ``1`` — Input, JSON, schema validation, or I/O error.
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

from evaluation.detection_evidence_matrix import (  # noqa: E402
    evaluate_detection_matrix,
    redact_matrix_export,
    render_markdown_report,
)


def build_parser() -> argparse.ArgumentParser:
    """Build the argument parser for the detection evidence matrix CLI."""
    parser = argparse.ArgumentParser(
        description=(
            "Evaluate an offline read-only L1-L5 detection evidence matrix "
            "(#1726). Defaults to synthetic fixtures with "
            "real_env_connected=False and real_llm_executed=False."
        ),
    )
    parser.add_argument(
        "--input",
        default=None,
        help="Optional path to a JSON file of detection evidence records.",
    )
    parser.add_argument(
        "--as-of",
        dest="as_of",
        default=None,
        help="Optional reference date (YYYY-MM-DD) for expiration checks.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print the redacted JSON report to stdout instead of Markdown.",
    )
    parser.add_argument(
        "--out-json",
        default=None,
        help="Optional output path to write the redacted JSON report.",
    )
    parser.add_argument(
        "--out-md",
        default=None,
        help="Optional output path to write the Markdown report.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Execute the offline L1-L5 detection evidence matrix CLI."""
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        result = evaluate_detection_matrix(args.input, as_of_date=args.as_of)
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        sys.stderr.write(f"error: {exc}\n")
        return 1

    rendered_md = render_markdown_report(result)
    rendered_json = json.dumps(redact_matrix_export(result), indent=2) + "\n"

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
