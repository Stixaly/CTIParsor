#!/usr/bin/env python3
# SPDX-FileCopyrightText: CTIParsor contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""CLI harness for offline event-grouping vs enriched-triples evaluation (#1725).

Runs offline on either the bundled bilingual synthetic fixture dataset
(``real_llm_executed=False``) or a frozen intermediate-passage JSON payload
passed via ``--input``. Prints a Markdown summary by default, or JSON with
``--json``.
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

from evaluation.event_grouping_eval import (  # noqa: E402
    evaluate_event_grouping,
    render_markdown_report,
)


def build_parser() -> argparse.ArgumentParser:
    """Build the command-line argument parser for event-grouping evaluation."""
    parser = argparse.ArgumentParser(
        description=(
            "Compare current_triples, enriched_triples_1406, and event_grouped_roles "
            "on frozen intermediate passages (#1725). Defaults to bilingual synthetic "
            "offline fixtures with real_llm_executed=False."
        ),
    )
    parser.add_argument(
        "--input",
        default=None,
        help="Optional path to a frozen intermediate-passage JSON evaluation input payload.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print the evaluation report as JSON to stdout instead of Markdown.",
    )
    parser.add_argument(
        "--out-json",
        default=None,
        help="Optional output path to write the evaluation report as JSON.",
    )
    parser.add_argument(
        "--out-md",
        default=None,
        help="Optional output path to write the evaluation report as Markdown.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Execute the event-grouping evaluation CLI and return an exit code."""
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        result = evaluate_event_grouping(args.input)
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

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
