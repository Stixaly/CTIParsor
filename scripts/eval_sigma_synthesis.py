#!/usr/bin/env python3
# SPDX-FileCopyrightText: CTIParsor contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""CLI harness for offline Sigma rule synthesis evaluation (#938).

Runs a read-only AST call-site audit on ``synthesize_sigma``, validates
synthetic or externally supplied Sigma draft governance scenarios offline
(``real_llm_executed=False``, ``real_env_connected=False``), and prints a
transparent Option A vs Option B decision rubric. Exit code ``0`` on success
and ``2`` on invalid input or I/O error.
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

from evaluation.sigma_synthesis_eval import (  # noqa: E402
    evaluate_sigma_synthesis,
    render_markdown_report,
)


def build_parser() -> argparse.ArgumentParser:
    """Build the command-line argument parser for the #938 evaluation harness."""
    parser = argparse.ArgumentParser(
        description=(
            "Audit synthesize_sigma call sites, validate Sigma draft governance "
            "gates offline, and compare Option A vs Option B (#938)."
        ),
    )
    parser.add_argument(
        "--root",
        default=None,
        help="Repository root to audit via AST (default: this checkout).",
    )
    parser.add_argument(
        "--input",
        default=None,
        help="Optional path to a JSON file containing custom draft scenarios.",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=938,
        help="Deterministic seed used to check permutation order invariance (default: 938).",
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
    """Run the #938 Sigma synthesis evaluation CLI and return an exit code."""
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        report = evaluate_sigma_synthesis(
            root=args.root,
            input_path=args.input,
            seed=args.seed,
        )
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
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        sys.stderr.write(f"error: {exc}\n")
        return 2

    if args.json:
        sys.stdout.write(rendered_json)
    else:
        sys.stdout.write(rendered_md)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
