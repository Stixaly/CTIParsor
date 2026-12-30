#!/usr/bin/env python3
# SPDX-FileCopyrightText: CTIParsor contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""Run the standalone offline GLiNER extended labels evaluation harness (#672)."""
from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from evaluation.gliner_extended_labels_eval import (  # noqa: E402
    CUSTOM_SOURCE,
    DEFAULT_OVERLAP_IOU_THRESHOLD,
    DEFAULT_SEED,
    DEFAULT_SOURCE,
    evaluate_gliner_extended_labels,
    load_report_fixtures,
    render_markdown_report,
)


def build_parser() -> argparse.ArgumentParser:
    """Build the CLI argument parser for the #672 offline evaluation harness."""
    parser = argparse.ArgumentParser(
        description=(
            "Compare GLiNER identity,location vs identity,location,infrastructure, "
            "CyNER control, off/LLM witnesses, and unmeasured candidate arms offline (#672)."
        )
    )
    parser.add_argument(
        "--input",
        type=Path,
        default=None,
        help="Optional JSON file of report fixtures (list of reports or {'reports': [...]}).",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=DEFAULT_SEED,
        help=f"Deterministic seed for order-invariance shuffling (default: {DEFAULT_SEED}).",
    )
    parser.add_argument(
        "--overlap-iou",
        type=float,
        default=DEFAULT_OVERLAP_IOU_THRESHOLD,
        help=(
            "Fixed pre-read IoU threshold for tolerant span matching in (0.0, 1.0] "
            f"(default: {DEFAULT_OVERLAP_IOU_THRESHOLD})."
        ),
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Write the JSON evaluation report to stdout instead of Markdown.",
    )
    parser.add_argument(
        "--json-out",
        type=Path,
        default=None,
        help="Optional path to save the evaluation report as JSON.",
    )
    parser.add_argument(
        "--markdown-out",
        type=Path,
        default=None,
        help="Optional path to save the evaluation report as Markdown.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Execute the #672 offline evaluation CLI and optionally save output files."""
    args = build_parser().parse_args(argv)
    try:
        if args.input is not None:
            reports = load_report_fixtures(args.input)
            source = CUSTOM_SOURCE
        else:
            reports = None
            source = DEFAULT_SOURCE
        result = evaluate_gliner_extended_labels(
            reports,
            seed=args.seed,
            overlap_iou_threshold=args.overlap_iou,
            source=source,
        )
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    rendered_json = json.dumps(result.to_dict(), indent=2) + "\n"
    rendered_md = render_markdown_report(result)

    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(rendered_json, encoding="utf-8")

    if args.markdown_out is not None:
        args.markdown_out.parent.mkdir(parents=True, exist_ok=True)
        args.markdown_out.write_text(rendered_md, encoding="utf-8")

    if args.json:
        sys.stdout.write(rendered_json)
    else:
        sys.stdout.write(rendered_md)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
