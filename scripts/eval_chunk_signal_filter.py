#!/usr/bin/env python3
# SPDX-FileCopyrightText: CTIParsor contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""Run the standalone ``chunk_has_signals`` filter evaluation harness (#971)."""
from __future__ import annotations

import argparse
import json
import math
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from evaluation.chunk_signal_filter import (
    DEFAULT_MIN_LENGTH,
    DEFAULT_SCORER_THRESHOLD,
    EVALUATION_SOURCE,
    build_synthetic_chunk_fixtures,
    evaluate_chunk_signal_filters,
    load_chunks_from_json,
    render_markdown_report,
)


def build_parser() -> argparse.ArgumentParser:
    """Build the CLI argument parser for the chunk signal filter harness."""
    parser = argparse.ArgumentParser(
        description=(
            "Compare five chunk_has_signals selection variants and emit a visible "
            "discarded-chunk ledger (#971)."
        )
    )
    parser.add_argument(
        "--input",
        type=Path,
        default=None,
        help="Optional JSON file of exported chunks (defaults to synthetic offline fixture).",
    )
    parser.add_argument(
        "--min-length",
        type=int,
        default=DEFAULT_MIN_LENGTH,
        help=f"Minimum stripped character length threshold (default: {DEFAULT_MIN_LENGTH}).",
    )
    parser.add_argument(
        "--scorer-threshold",
        type=float,
        default=DEFAULT_SCORER_THRESHOLD,
        help=(
            "Decision threshold for threat_activity_scorer "
            f"(default: {DEFAULT_SCORER_THRESHOLD})."
        ),
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print JSON output to stdout instead of Markdown.",
    )
    parser.add_argument(
        "--out-json",
        type=Path,
        default=None,
        help="Optional path to write the evaluation report as JSON.",
    )
    parser.add_argument(
        "--out-md",
        type=Path,
        default=None,
        help="Optional path to write the evaluation report as Markdown.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """Execute the offline chunk signal filter evaluation CLI."""
    args = build_parser().parse_args(argv)
    if args.min_length < 0:
        print(f"error: --min-length must be >= 0, got {args.min_length}", file=sys.stderr)
        return 2
    if not math.isfinite(args.scorer_threshold):
        print(
            f"error: --scorer-threshold must be finite, got {args.scorer_threshold}",
            file=sys.stderr,
        )
        return 2

    try:
        if args.input is not None:
            chunks, source, real_llm_executed = load_chunks_from_json(args.input)
        else:
            chunks = build_synthetic_chunk_fixtures()
            source = EVALUATION_SOURCE
            real_llm_executed = False
        result = evaluate_chunk_signal_filters(
            chunks,
            source=source,
            min_length=args.min_length,
            scorer_threshold=args.scorer_threshold,
            real_llm_executed=real_llm_executed,
        )
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    markdown = render_markdown_report(result)
    rendered_json = json.dumps(result.to_dict(), indent=2, sort_keys=False) + "\n"

    if args.out_json is not None:
        args.out_json.parent.mkdir(parents=True, exist_ok=True)
        args.out_json.write_text(rendered_json, encoding="utf-8")

    if args.out_md is not None:
        args.out_md.parent.mkdir(parents=True, exist_ok=True)
        args.out_md.write_text(markdown, encoding="utf-8")

    if args.json:
        sys.stdout.write(rendered_json)
    else:
        sys.stdout.write(markdown)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
