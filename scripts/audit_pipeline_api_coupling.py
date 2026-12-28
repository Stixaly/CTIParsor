#!/usr/bin/env python3
# SPDX-FileCopyrightText: CTIParsor contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""CLI runner for the AST-based ``pipeline/`` -> ``api/`` coupling audit (#1154)."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from evaluation.pipeline_api_coupling_audit import (
    check_no_new_coupling,
    format_markdown,
    format_summary,
    load_baseline_edges,
    scan_repository,
)


def _build_parser() -> argparse.ArgumentParser:
    """Create the argument parser for the coupling audit CLI."""
    parser = argparse.ArgumentParser(
        description="Measure static AST coupling between pipeline/ and api/ (#1154).",
    )
    parser.add_argument(
        "--root",
        type=Path,
        default=REPO_ROOT,
        help="Repository root containing pipeline/ and api/ (defaults to this repository).",
    )
    parser.add_argument(
        "--check-baseline",
        action="store_true",
        help="Fail with exit code 1 if any new pipeline/ -> api/ edge appears vs --baseline-in.",
    )
    parser.add_argument(
        "--baseline-in",
        type=Path,
        default=None,
        help="Baseline allowlist file (report JSON, JSON string list, or newline-delimited edge IDs).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="emit_json",
        help="Print the JSON report to stdout.",
    )
    parser.add_argument(
        "--json-out",
        type=Path,
        default=None,
        help="Write the JSON report to the given file path.",
    )
    parser.add_argument(
        "--markdown-out",
        type=Path,
        default=None,
        help="Write a Markdown summary report to the given file path.",
    )
    parser.add_argument(
        "--top",
        type=int,
        default=10,
        help="Number of top hub modules to display per direction (default: 10).",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """Run the coupling audit CLI and return exit code 0, 1 (ratchet violation), or 2 (invalid input)."""
    parser = _build_parser()
    args = parser.parse_args(argv)

    root = args.root.resolve()
    if not root.is_dir():
        print(f"error: root directory does not exist: {root}", file=sys.stderr)
        return 2
    if not (root / "pipeline").is_dir() and not (root / "api").is_dir():
        print(f"error: root directory contains neither pipeline/ nor api/: {root}", file=sys.stderr)
        return 2
    if args.top <= 0:
        print(f"error: --top must be positive, got {args.top}", file=sys.stderr)
        return 2
    if args.check_baseline and args.baseline_in is None:
        print("error: --check-baseline requires --baseline-in", file=sys.stderr)
        return 2

    baseline_edges: tuple[str, ...] | None = None
    if args.baseline_in is not None:
        if not args.baseline_in.is_file():
            print(f"error: baseline file does not exist: {args.baseline_in}", file=sys.stderr)
            return 2
        try:
            baseline_edges = load_baseline_edges(args.baseline_in)
        except (OSError, ValueError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2

    try:
        report = scan_repository(root, top_n=args.top)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if report.parse_errors:
        for err in report.parse_errors:
            print(f"error: parse failure: {err}", file=sys.stderr)
        return 2

    ratchet = (
        check_no_new_coupling(report, baseline_edges)
        if (args.check_baseline and baseline_edges is not None)
        else None
    )
    payload = report.to_dict()
    if ratchet is not None:
        payload["ratchet"] = ratchet.to_dict()

    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    if args.markdown_out is not None:
        args.markdown_out.parent.mkdir(parents=True, exist_ok=True)
        args.markdown_out.write_text(format_markdown(report, ratchet), encoding="utf-8")

    if args.emit_json:
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        print(format_summary(report, ratchet))

    if ratchet is not None and not ratchet.ok:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
