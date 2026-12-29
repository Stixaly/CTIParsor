#!/usr/bin/env python3
# SPDX-FileCopyrightText: CTIParsor contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""Run the standalone offline extended SCO objects evaluation harness (#1379)."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from evaluation.sco_extended_objects_eval import (
    DEFAULT_SEED,
    EVALUATION_SOURCE,
    SUPPORTED_TYPES,
    build_synthetic_scenarios,
    evaluate_scenarios,
    load_eval_input,
    render_markdown_report,
)


def build_parser() -> argparse.ArgumentParser:
    """Build the CLI argument parser for the #1379 extended SCO harness."""
    parser = argparse.ArgumentParser(
        description=(
            "Evaluate offline context-anchored extraction of email-message, "
            "x509-certificate, software, and optional tool_version objects (#1379)."
        )
    )
    parser.add_argument(
        "--input",
        type=Path,
        default=None,
        help="Optional JSON scenario replay file (defaults to synthetic offline scenarios).",
    )
    parser.add_argument(
        "--type",
        dest="object_type",
        choices=SUPPORTED_TYPES,
        default="all",
        help="Evaluate all object types or a single phase (default: all).",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=DEFAULT_SEED,
        help=f"Deterministic seed for shuffled STIX stability checks (default: {DEFAULT_SEED}).",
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
    """Execute the offline extended SCO objects evaluation CLI."""
    args = build_parser().parse_args(argv)
    try:
        if args.input is not None:
            scenarios, source = load_eval_input(args.input)
        else:
            scenarios = build_synthetic_scenarios()
            source = EVALUATION_SOURCE
        result = evaluate_scenarios(
            scenarios,
            selected_type=args.object_type,
            seed=args.seed,
            source=source,
            repo_root=ROOT,
        )
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    markdown = render_markdown_report(result)
    rendered_json = json.dumps(result.to_dict(), indent=2, sort_keys=False) + "\n"

    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(rendered_json, encoding="utf-8")

    if args.markdown_out is not None:
        args.markdown_out.parent.mkdir(parents=True, exist_ok=True)
        args.markdown_out.write_text(markdown, encoding="utf-8")

    if args.json:
        sys.stdout.write(rendered_json)
    else:
        sys.stdout.write(markdown)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
