#!/usr/bin/env python3
# SPDX-FileCopyrightText: CTIParsor contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""CLI for the URL/domain scan growth benchmark and parity harness (#1413).

Usage:
    python scripts/bench_url_domain_scan.py [--sizes 50,200] [--repeats 3]
        [--json] [--out-json PATH] [--out-md PATH]
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from evaluation.url_domain_perf_bench import (  # noqa: E402
    DEFAULT_REPEATS,
    DEFAULT_SEED,
    DEFAULT_SIZES,
    VALID_MODES,
    VALID_ORDERS,
    render_markdown_report,
    run_url_domain_benchmark,
)


def _parse_sizes(raw: str) -> list[int]:
    """Parse a comma-separated list of positive integers."""
    parts = [part.strip() for part in raw.split(",") if part.strip()]
    if not parts:
        raise ValueError("--sizes must contain at least one positive integer")
    values: list[int] = []
    for part in parts:
        try:
            num = int(part)
        except ValueError as exc:
            raise ValueError(f"invalid integer in --sizes: {part!r}") from exc
        if num < 1:
            raise ValueError(f"sizes must be >= 1, got {num}")
        values.append(num)
    return values


def _parse_modes(raw: str) -> list[str]:
    """Parse a comma-separated list of layout modes."""
    parts = [part.strip() for part in raw.split(",") if part.strip()]
    if not parts:
        raise ValueError("--modes must contain at least one mode")
    for part in parts:
        if part not in VALID_MODES:
            raise ValueError(f"unsupported mode {part!r}; expected one of {VALID_MODES}")
    return parts


def _build_parser() -> argparse.ArgumentParser:
    """Build the command-line argument parser."""
    default_sizes = ",".join(str(s) for s in DEFAULT_SIZES)
    default_modes = ",".join(VALID_MODES)
    parser = argparse.ArgumentParser(
        description=(
            "Benchmark pure-Python URL/domain scan strategies (N vs 4N) "
            "and verify strict functional parity without modifying Stage 2 (#1413)."
        )
    )
    parser.add_argument(
        "--sizes",
        default=default_sizes,
        help=f"Comma-separated corpus sizes (default: {default_sizes}).",
    )
    parser.add_argument(
        "--repeats",
        type=int,
        default=DEFAULT_REPEATS,
        help=f"Timed repetitions per (strategy, size, mode) (default: {DEFAULT_REPEATS}).",
    )
    parser.add_argument(
        "--modes",
        default=default_modes,
        help=f"Comma-separated layout modes: {', '.join(VALID_MODES)} (default: {default_modes}).",
    )
    parser.add_argument(
        "--order",
        default="interleaved",
        choices=VALID_ORDERS,
        help="Ordering of synthetic corpus entries (default: interleaved).",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=DEFAULT_SEED,
        help=f"Deterministic seed for shuffled ordering (default: {DEFAULT_SEED}).",
    )
    parser.add_argument(
        "--no-live-parity",
        action="store_true",
        help="Skip read-only live pipeline.stage2_extraction parity checks.",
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
        help="Optional path to write the JSON benchmark report.",
    )
    parser.add_argument(
        "--out-md",
        type=Path,
        default=None,
        help="Optional path to write the Markdown benchmark report.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """Run the URL/domain scan benchmark CLI and return an exit status."""
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        sizes = _parse_sizes(args.sizes)
        modes = _parse_modes(args.modes)
        result = run_url_domain_benchmark(
            sizes,
            repeats=args.repeats,
            modes=modes,
            order=args.order,
            seed=args.seed,
            include_live_parity=not args.no_live_parity,
        )
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    json_text = json.dumps(result.to_dict(), indent=2) + "\n"
    md_text = render_markdown_report(result)

    if args.out_json is not None:
        args.out_json.parent.mkdir(parents=True, exist_ok=True)
        args.out_json.write_text(json_text, encoding="utf-8")
    if args.out_md is not None:
        args.out_md.parent.mkdir(parents=True, exist_ok=True)
        args.out_md.write_text(md_text, encoding="utf-8")

    sys.stdout.write(json_text if args.json else md_text)
    live_ok = True if result.live_parity is None else result.live_parity.passed
    return 0 if (result.all_parity_ok and live_ok) else 1


if __name__ == "__main__":
    raise SystemExit(main())
