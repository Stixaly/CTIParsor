#!/usr/bin/env python3
"""Run the clean-room public benchmark harness (#1156) on offline synthetic fixtures.

Supports human-readable Markdown output (default), JSON stdout (``--json``),
and optional file outputs (``--out-json``, ``--out-md``). Never downloads
external datasets and never executes live or paid LLM calls.
"""
from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from evaluation.public_benchmark import render_markdown_report, run_public_benchmark


def build_parser() -> argparse.ArgumentParser:
    """Build the CLI argument parser for the public benchmark harness."""
    parser = argparse.ArgumentParser(
        description=(
            "Run the clean-room public benchmark scoring harness (#1156) on "
            "offline synthetic fixtures (TLP:CLEAR, ADR-0060 protocol-first, "
            "no live LLM calls, no external dataset downloads)."
        )
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit the full benchmark payload as JSON on stdout instead of Markdown.",
    )
    parser.add_argument(
        "--out-json",
        type=Path,
        default=None,
        help="Optional path to write the full JSON benchmark payload.",
    )
    parser.add_argument(
        "--out-md",
        type=Path,
        default=None,
        help="Optional path to write the rendered Markdown report.",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=1156,
        help="Deterministic random seed for report-level bootstrap resampling (default: 1156).",
    )
    parser.add_argument(
        "--iterations",
        type=int,
        default=2000,
        help="Number of bootstrap iterations for 95%% confidence intervals (default: 2000).",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Execute the public benchmark CLI and return an exit status code."""
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.iterations < 1:
        parser.error("--iterations must be >= 1")

    payload = run_public_benchmark(seed=args.seed, iterations=args.iterations)
    json_text = json.dumps(payload, indent=2, sort_keys=True) + "\n"
    md_text = render_markdown_report(payload)

    if args.out_json is not None:
        args.out_json.parent.mkdir(parents=True, exist_ok=True)
        args.out_json.write_text(json_text, encoding="utf-8", newline="\n")
    if args.out_md is not None:
        args.out_md.parent.mkdir(parents=True, exist_ok=True)
        args.out_md.write_text(md_text, encoding="utf-8", newline="\n")

    if args.json:
        sys.stdout.write(json_text)
    else:
        sys.stdout.write(md_text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
