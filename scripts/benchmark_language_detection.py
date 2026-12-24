#!/usr/bin/env python3
"""Benchmark built-in language detection or inspect a single file (#685).

Usage:
    python scripts/benchmark_language_detection.py [--repeats INT] [--out-json PATH] [--out-md PATH]
    python scripts/benchmark_language_detection.py --detect-file PATH [--backend STR]
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from evaluation.language_bench import render_benchmark_markdown, run_language_benchmark
from pipeline.language import detect_language


def build_parser() -> argparse.ArgumentParser:
    """Build the command-line parser for the language detection utility."""
    parser = argparse.ArgumentParser(
        description="Run the offline #685 language detection benchmark or inspect a single file."
    )
    parser.add_argument(
        "--out-json",
        type=Path,
        default=None,
        help="Optional path to write the benchmark report as JSON.",
    )
    parser.add_argument(
        "--out-md",
        type=Path,
        default=None,
        help="Optional path to write the benchmark summary as Markdown.",
    )
    parser.add_argument(
        "--detect-file",
        type=Path,
        default=None,
        help="Inspect a single UTF-8 file and print detection JSON without modifying it.",
    )
    parser.add_argument(
        "--repeats",
        type=int,
        default=5,
        help="Number of timing repetitions per fixture during benchmarking (default: 5).",
    )
    parser.add_argument(
        "--backend",
        type=str,
        default="builtin",
        help="Detector backend for --detect-file (default: builtin).",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """Execute the benchmark or single-file inspection CLI."""
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.repeats < 1:
        print("Error: --repeats must be >= 1", file=sys.stderr)
        return 2

    if args.detect_file is not None:
        if not args.detect_file.is_file():
            print(f"Error: file not found: {args.detect_file}", file=sys.stderr)
            return 1
        text = args.detect_file.read_text(encoding="utf-8")
        result = detect_language(text, detector_backend=args.backend)
        payload = json.dumps(result.to_dict(), indent=2, ensure_ascii=False)
        print(payload)
        return 0

    report = run_language_benchmark(repeats=args.repeats)
    markdown = render_benchmark_markdown(report)

    if args.out_json is not None:
        args.out_json.parent.mkdir(parents=True, exist_ok=True)
        args.out_json.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    if args.out_md is not None:
        args.out_md.parent.mkdir(parents=True, exist_ok=True)
        args.out_md.write_text(markdown, encoding="utf-8")

    print(markdown)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
