#!/usr/bin/env python3
# SPDX-FileCopyrightText: CTIParsor contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""Run the standalone offline evaluation harness for object_property_infer (#1380)."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from evaluation.object_property_infer_eval import (
    DEFAULT_SEED,
    EVALUATION_SOURCE,
    evaluate_object_property_infer,
    load_eval_input,
    render_markdown_report,
)


def build_parser() -> argparse.ArgumentParser:
    """Build the CLI argument parser for the #1380 evaluation harness."""
    parser = argparse.ArgumentParser(
        description=(
            "Compare lexicon_only, wire_llm_default_off_mock, and retire_dead_parameter "
            "offline with quote/span verification, #1398 rebuild persistence checks, "
            "static AST wiring audit, and decision rubric (#1380)."
        )
    )
    parser.add_argument(
        "--input",
        type=Path,
        default=None,
        help="Optional JSON replay/annotated input file (defaults to synthetic fixtures).",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=DEFAULT_SEED,
        help=f"Deterministic seed for report ordering (default: {DEFAULT_SEED}).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print JSON output to stdout instead of Markdown.",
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
    """Execute the offline object_property_infer evaluation harness."""
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.input is not None:
            fixtures, is_annotated, real_llm, file_seed = load_eval_input(args.input)
            seed = file_seed if file_seed is not None and args.seed == DEFAULT_SEED else args.seed
            source = str(args.input)
        else:
            fixtures = None
            is_annotated = False
            real_llm = False
            seed = args.seed
            source = EVALUATION_SOURCE

        result = evaluate_object_property_infer(
            fixtures=fixtures,
            seed=seed,
            source=source,
            is_annotated_eval=is_annotated,
            real_llm_executed=real_llm,
            repo_root=ROOT,
        )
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
