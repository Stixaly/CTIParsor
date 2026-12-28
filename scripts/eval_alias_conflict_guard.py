#!/usr/bin/env python3
# SPDX-FileCopyrightText: CTIParsor contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""Run the standalone pre-merge alias conflict guard evaluation harness (#1384)."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from evaluation.alias_conflict_guard_eval import (
    EVALUATION_SOURCE,
    build_synthetic_scenarios,
    evaluate_alias_conflict_guard,
    load_scenarios_input,
    render_markdown_report,
)


def build_parser() -> argparse.ArgumentParser:
    """Build the CLI argument parser for the alias conflict guard evaluator."""
    parser = argparse.ArgumentParser(
        description=(
            "Evaluate pre-merge alias conflict detection offline against "
            "baseline_blind_canonical and ADR-0132 export rules (#1384)."
        )
    )
    parser.add_argument(
        "--input",
        type=Path,
        default=None,
        help="Optional JSON replay file (defaults to built-in synthetic scenarios).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print JSON output to stdout instead of the Markdown summary.",
    )
    parser.add_argument(
        "--json-out",
        type=Path,
        default=None,
        help="Optional path to write the full JSON evaluation report.",
    )
    parser.add_argument(
        "--markdown-out",
        type=Path,
        default=None,
        help="Optional path to write the Markdown summary report.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """Execute the offline alias conflict guard evaluation harness."""
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.input is not None:
            scenarios = load_scenarios_input(args.input)
            source = str(args.input)
        else:
            scenarios = build_synthetic_scenarios()
            source = EVALUATION_SOURCE

        result = evaluate_alias_conflict_guard(scenarios, source=source)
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
