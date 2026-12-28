#!/usr/bin/env python3
# SPDX-FileCopyrightText: CTIParsor contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""CLI harness for offline CVSS/OpenCTI, KEV, and EPSS evaluation (#1143).

Runs completely offline (zero network calls) on either bundled synthetic
scenarios or an input JSON file paired with optional dated KEV (JSON) and
EPSS (JSON/CSV) snapshot files.  Exits ``0`` on success and ``2`` on invalid
input or malformed snapshot files.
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

from evaluation.vuln_cvss_kev_epss_eval import (  # noqa: E402
    DEFAULT_AS_OF_DATE,
    DEFAULT_MAX_AGE_DAYS,
    DEFAULT_SEED,
    evaluate_vuln_cvss_kev_epss,
    render_markdown_report,
)


def build_parser() -> argparse.ArgumentParser:
    """Build the command-line argument parser for the #1143 evaluation harness."""
    parser = argparse.ArgumentParser(
        description=(
            "Offline evaluation harness for OpenCTI CVSS compatibility, KEV, "
            "and EPSS enrichment (#1143). Zero network calls."
        ),
    )
    parser.add_argument(
        "--input",
        default=None,
        help="Optional path to a JSON file containing vulnerability records to evaluate.",
    )
    parser.add_argument(
        "--kev-file",
        default=None,
        help="Optional path to an offline CISA KEV JSON snapshot file.",
    )
    parser.add_argument(
        "--epss-file",
        default=None,
        help="Optional path to an offline FIRST EPSS JSON or CSV snapshot file.",
    )
    parser.add_argument(
        "--as-of",
        default=DEFAULT_AS_OF_DATE,
        help=f"ISO-8601 reference date for snapshot freshness checks (default: {DEFAULT_AS_OF_DATE}).",
    )
    parser.add_argument(
        "--max-age-days",
        type=int,
        default=DEFAULT_MAX_AGE_DAYS,
        help=f"Maximum snapshot age in days before flagging stale_snapshot (default: {DEFAULT_MAX_AGE_DAYS}).",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=DEFAULT_SEED,
        help=f"Deterministic RNG seed for synthetic fixtures (default: {DEFAULT_SEED}).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print the evaluation report as JSON to stdout instead of Markdown.",
    )
    parser.add_argument(
        "--json-out",
        default=None,
        help="Optional path to write the evaluation report as JSON.",
    )
    parser.add_argument(
        "--markdown-out",
        default=None,
        help="Optional path to write the evaluation report as Markdown.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Execute the #1143 offline evaluation CLI and return an exit code."""
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        report = evaluate_vuln_cvss_kev_epss(
            args.input,
            kev_file=args.kev_file,
            epss_file=args.epss_file,
            as_of_date=args.as_of,
            max_age_days=args.max_age_days,
            seed=args.seed,
            repo_root=REPO_ROOT,
        )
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
