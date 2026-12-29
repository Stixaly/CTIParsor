#!/usr/bin/env python3
# SPDX-FileCopyrightText: CTIParsor contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""CLI harness for offline non-relation temporal evaluation (#957).

Runs deterministically on bundled synthetic scenarios by default
(``real_llm_executed=False``) or on an archived JSON payload via ``--input``.
Returns exit code ``0`` on success and ``2`` on invalid input.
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

from evaluation.temporal_non_relation_eval import (  # noqa: E402
    DEFAULT_EXPORT_MODE,
    DEFAULT_SEED,
    EXPORT_MODES,
    evaluate_temporal_non_relations,
    render_markdown_report,
)


def build_parser() -> argparse.ArgumentParser:
    """Build the command-line argument parser for the #957 evaluation harness."""
    parser = argparse.ArgumentParser(
        description=(
            "Evaluate non-relation temporal assertions (object first_seen/last_seen, "
            "report-stated sightings, vulnerability dates, and 3-dimension scoring) offline (#957)."
        ),
    )
    parser.add_argument(
        "--input",
        default=None,
        help="Optional path to an archived JSON evaluation payload.",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=DEFAULT_SEED,
        help=f"Deterministic permutation seed used to verify order invariance (default: {DEFAULT_SEED}).",
    )
    parser.add_argument(
        "--export-mode",
        choices=EXPORT_MODES,
        default=DEFAULT_EXPORT_MODE,
        help=f"Native STIX timestamp export policy mode (default: {DEFAULT_EXPORT_MODE}).",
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
    """Run the non-relation temporal evaluation CLI and return an exit code."""
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        report = evaluate_temporal_non_relations(
            args.input,
            seed=args.seed,
            export_mode=args.export_mode,
        )
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        sys.stderr.write(f"error: {exc}\n")
        return 2

    rendered_md = render_markdown_report(report)
    rendered_json = json.dumps(report.to_dict(), indent=2) + "\n"

    if args.json_out:
        json_path = Path(args.json_out)
        json_path.parent.mkdir(parents=True, exist_ok=True)
        json_path.write_text(rendered_json, encoding="utf-8")

    if args.markdown_out:
        md_path = Path(args.markdown_out)
        md_path.parent.mkdir(parents=True, exist_ok=True)
        md_path.write_text(rendered_md, encoding="utf-8")

    if args.json:
        sys.stdout.write(rendered_json)
    else:
        sys.stdout.write(rendered_md)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
