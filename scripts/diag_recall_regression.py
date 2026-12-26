#!/usr/bin/env python3
# SPDX-FileCopyrightText: CTIParsor contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""CLI harness for constant-model IoC and tool recall regression diagnostics (#1365).

By default, runs against the bundled synthetic offline fixture
(``real_llm_executed=False``).  Pass ``--input`` to replay archived JSON
comparison outputs offline.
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

from evaluation.recall_regression_diag import (  # noqa: E402
    EVALUATION_SOURCE,
    build_synthetic_recall_fixtures,
    load_diagnostic_inputs_from_json,
    render_markdown_report,
    run_recall_diagnostics,
)


def build_parser() -> argparse.ArgumentParser:
    """Build the command-line argument parser for recall regression diagnostics."""
    parser = argparse.ArgumentParser(
        description=(
            "Run standalone constant-model IoC and tool recall regression diagnostics (#1365). "
            "Defaults to bundled synthetic offline fixtures (real_llm_executed=False)."
        ),
    )
    parser.add_argument(
        "--input",
        default=None,
        help="Optional path to a JSON file containing comparison pairs for offline replay.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print the diagnostics report as JSON to stdout instead of Markdown.",
    )
    parser.add_argument(
        "--out-json",
        default=None,
        help="Optional output path to write the diagnostics report as JSON.",
    )
    parser.add_argument(
        "--out-md",
        default=None,
        help="Optional output path to write the diagnostics summary as Markdown.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Execute the recall regression diagnostics CLI and return the exit code."""
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.input:
            input_path = Path(args.input)
            if not input_path.is_file():
                sys.stderr.write(f"error: input file not found: {input_path}\n")
                return 2
            pairs, source, real_llm_executed = load_diagnostic_inputs_from_json(input_path)
        else:
            pairs = build_synthetic_recall_fixtures()
            source = EVALUATION_SOURCE
            real_llm_executed = False

        result = run_recall_diagnostics(
            pairs,
            source=source,
            real_llm_executed=real_llm_executed,
        )
    except (OSError, ValueError) as exc:
        sys.stderr.write(f"error: {exc}\n")
        return 2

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
