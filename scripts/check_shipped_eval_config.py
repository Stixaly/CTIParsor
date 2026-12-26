#!/usr/bin/env python3
# SPDX-FileCopyrightText: CTIParsor contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""CLI checker for shipped-config measurement manifests and drift (#1377).

Runs offline on either the bundled synthetic fixture pair
(``real_llm_executed=False``) or a JSON manifest file passed via ``--input``.
Prints a Markdown report by default, or JSON with ``--json``.

Exit codes:
* ``0`` — Valid run (and no drift detected when ``--strict-drift`` is set).
* ``1`` — Input, JSON, schema validation, or I/O error.
* ``2`` — Drift detected when ``--strict-drift`` is set.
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

from evaluation.shipped_config_manifest import (  # noqa: E402
    evaluate_manifests,
    render_markdown_report,
)


def build_parser() -> argparse.ArgumentParser:
    """Build the argument parser for the shipped-config drift checker CLI."""
    parser = argparse.ArgumentParser(
        description=(
            "Validate evaluation manifests against CTIParsor's shipped default "
            "configuration profile and detect silent drift (#1377). Defaults to "
            "offline synthetic fixtures with real_llm_executed=False."
        ),
    )
    parser.add_argument(
        "--input",
        default=None,
        help="Optional path to a JSON manifest or manifest-bundle file.",
    )
    parser.add_argument(
        "--strict-drift",
        action="store_true",
        help="Exit non-zero (code 2) when any configuration drift finding is detected.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print the report as JSON to stdout instead of Markdown.",
    )
    parser.add_argument(
        "--out-json",
        default=None,
        help="Optional output path to write the JSON report.",
    )
    parser.add_argument(
        "--out-md",
        default=None,
        help="Optional output path to write the Markdown report.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Execute the shipped-config manifest drift checker CLI."""
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        result = evaluate_manifests(args.input)
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        sys.stderr.write(f"error: {exc}\n")
        return 1

    rendered_md = render_markdown_report(result)
    rendered_json = json.dumps(result.to_dict(), indent=2) + "\n"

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

    if args.strict_drift and result.any_drift_detected:
        return 2

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
