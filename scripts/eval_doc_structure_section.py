#!/usr/bin/env python3
# SPDX-FileCopyrightText: CTIParsor contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""Run the standalone document structure and section-aware chunking evaluation (#965)."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from evaluation.doc_structure_section_eval import (
    DEFAULT_MAX_CHARS,
    DEFAULT_OVERLAP,
    DEFAULT_SEED,
    EVALUATION_SOURCE,
    build_synthetic_fixtures,
    evaluate_documents,
    load_input_json,
    render_markdown_report,
)


def build_parser() -> argparse.ArgumentParser:
    """Build the CLI argument parser for the #965 document structure harness."""
    parser = argparse.ArgumentParser(
        description=(
            "Evaluate heading detection, bilingual EN/FR section classification, "
            "continuous vs section-aware chunking, downstream #971/#958/#952 hooks, "
            "and offline layout-reader comparisons (#965)."
        )
    )
    parser.add_argument(
        "--input",
        type=Path,
        default=None,
        help="Optional JSON fixture file (defaults to bundled EN/FR synthetic fixtures).",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=None,
        help=f"Deterministic seed for synthetic fixtures (default: {DEFAULT_SEED}).",
    )
    parser.add_argument(
        "--max-chars",
        type=int,
        default=None,
        help=f"Maximum characters per chunk (default: {DEFAULT_MAX_CHARS}).",
    )
    parser.add_argument(
        "--overlap",
        type=int,
        default=None,
        help=f"Overlap characters between consecutive chunks (default: {DEFAULT_OVERLAP}).",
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
    """Execute the offline document structure and section-aware chunking harness."""
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.input is not None:
            docs, options = load_input_json(args.input)
            source = str(args.input)
        else:
            seed_for_synth = args.seed if args.seed is not None else DEFAULT_SEED
            docs = build_synthetic_fixtures(seed=seed_for_synth)
            options = {}
            source = EVALUATION_SOURCE

        seed = args.seed if args.seed is not None else int(options.get("seed", DEFAULT_SEED))
        max_chars = (
            args.max_chars
            if args.max_chars is not None
            else int(options.get("max_chars", DEFAULT_MAX_CHARS))
        )
        overlap = (
            args.overlap
            if args.overlap is not None
            else int(options.get("overlap", DEFAULT_OVERLAP))
        )

        result = evaluate_documents(
            docs,
            max_chars=max_chars,
            overlap=overlap,
            seed=seed,
            source=source,
        )
    except (ValueError, KeyError, TypeError) as exc:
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
