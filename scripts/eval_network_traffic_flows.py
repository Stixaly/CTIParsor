#!/usr/bin/env python3
# SPDX-FileCopyrightText: CTIParsor contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""Run the standalone offline evaluation for network-traffic flow proposals (#1388)."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from evaluation.network_traffic_flow_eval import (
    DEFAULT_SEED,
    evaluate_network_traffic_flows,
    load_scenarios_from_file,
    render_evaluation_markdown,
)


def build_parser() -> argparse.ArgumentParser:
    """Build the CLI argument parser for the #1388 network-traffic flow evaluator."""
    parser = argparse.ArgumentParser(
        description=(
            "Evaluate naive first-host parsing vs flow-aware review proposals "
            "on synthetic offline network-traffic fixtures (#1388)."
        )
    )
    parser.add_argument(
        "--input",
        type=Path,
        default=None,
        help="Optional JSON file containing custom evaluation scenarios.",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=DEFAULT_SEED,
        help=f"Deterministic evaluation shuffle seed (default: {DEFAULT_SEED}).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print the JSON report to stdout instead of Markdown.",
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
    """Execute the offline #1388 evaluation CLI and optionally write report files."""
    args = build_parser().parse_args(argv)
    if args.seed < 0:
        print(f"error: --seed must be non-negative, got {args.seed}", file=sys.stderr)
        return 2

    try:
        if args.input is not None:
            scenarios = load_scenarios_from_file(args.input)
            source = str(args.input)
        else:
            scenarios = None
            source = "synthetic_offline_fixture"
        report = evaluate_network_traffic_flows(scenarios=scenarios, seed=args.seed, source=source)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    markdown = render_evaluation_markdown(report)
    rendered_json = json.dumps(report, indent=2, sort_keys=False) + "\n"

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
