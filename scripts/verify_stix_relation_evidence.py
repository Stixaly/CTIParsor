#!/usr/bin/env python3
# SPDX-FileCopyrightText: CTIParsor contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""CLI for the offline external STIX relation evidence verifier (#1425)."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from evaluation.external_evidence_verifier import (
    DEFAULT_SEED,
    EVALUATION_SOURCE,
    MODE_BUNDLE_ONLY,
    MODE_BUNDLE_PLUS_NORMALIZED_OFFSET_MAP,
    MODE_BUNDLE_PLUS_SOURCE,
    VERIFICATION_MODES,
    evaluate_external_evidence,
    load_bundle_json,
    load_offset_map_json,
    load_scenarios_input,
    load_source_text,
    render_bundle_report_markdown,
    render_eval_markdown,
    verify_bundle_relations,
)


def build_parser() -> argparse.ArgumentParser:
    """Build the CLI argument parser for external STIX evidence verification."""
    parser = argparse.ArgumentParser(
        description=(
            "Audit STIX 2.1 relationship evidence offline across bundle_only, "
            "bundle_plus_source, and bundle_plus_normalized_text_with_offset_map "
            "modes without database access (#1425)."
        )
    )
    parser.add_argument(
        "--bundle",
        type=Path,
        default=None,
        help="Path to a single STIX 2.1 bundle JSON file to audit directly.",
    )
    parser.add_argument(
        "--source",
        type=Path,
        default=None,
        help="Optional UTF-8 source text (or normalized text) paired with --bundle.",
    )
    parser.add_argument(
        "--offset-map",
        type=Path,
        default=None,
        help="Optional JSON offset map mapping normalized spans to original page/cell positions.",
    )
    parser.add_argument(
        "--mode",
        type=str,
        default=None,
        help=(
            "Verification mode: bundle_only, bundle_plus_source, or "
            "bundle_plus_normalized_text_with_offset_map."
        ),
    )
    parser.add_argument(
        "--input",
        type=Path,
        default=None,
        help="Optional JSON evaluation suite file (defaults to synthetic portable scenarios).",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=DEFAULT_SEED,
        help=f"Deterministic seed for evaluation order-invariance checks (default: {DEFAULT_SEED}).",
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
        help="Optional path to write the JSON report.",
    )
    parser.add_argument(
        "--markdown-out",
        type=Path,
        default=None,
        help="Optional path to write the Markdown report.",
    )
    return parser


def _write_outputs(
    json_text: str,
    md_text: str,
    *,
    json_out: Path | None,
    markdown_out: Path | None,
    print_json: bool,
) -> None:
    """Write optional output files and emit selected format to stdout."""
    if json_out is not None:
        json_out.parent.mkdir(parents=True, exist_ok=True)
        json_out.write_text(json_text, encoding="utf-8")
    if markdown_out is not None:
        markdown_out.parent.mkdir(parents=True, exist_ok=True)
        markdown_out.write_text(md_text, encoding="utf-8")
    sys.stdout.write(json_text if print_json else md_text)


def main(argv: list[str] | None = None) -> int:
    """Run the offline STIX relation evidence verifier or evaluation harness."""
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.bundle is not None and args.input is not None:
            raise ValueError("Cannot combine --bundle and --input; choose one mode.")
        if (args.source is not None or args.offset_map is not None) and args.bundle is None:
            raise ValueError("--source and --offset-map require --bundle.")
        if args.offset_map is not None and args.source is None:
            raise ValueError("--offset-map requires --source.")
        if args.mode is not None and args.mode not in VERIFICATION_MODES:
            raise ValueError(
                f"Unknown --mode {args.mode!r}; allowed: {', '.join(VERIFICATION_MODES)}."
            )

        if args.bundle is not None:
            bundle = load_bundle_json(args.bundle)
            source_text = load_source_text(args.source) if args.source is not None else None
            offset_map = (
                load_offset_map_json(args.offset_map) if args.offset_map is not None else ()
            )
            if args.mode is not None:
                mode = args.mode
            elif args.offset_map is not None:
                mode = MODE_BUNDLE_PLUS_NORMALIZED_OFFSET_MAP
            elif args.source is not None:
                mode = MODE_BUNDLE_PLUS_SOURCE
            else:
                mode = MODE_BUNDLE_ONLY

            report = verify_bundle_relations(
                bundle,
                mode=mode,
                source_text=source_text,
                offset_map=offset_map,
                source_binding_id=args.source.name if args.source is not None else None,
            )
            json_text = json.dumps(report.to_dict(), indent=2, sort_keys=False) + "\n"
            md_text = render_bundle_report_markdown(report)
        else:
            if args.input is not None:
                scenarios, loaded_seed = load_scenarios_input(args.input)
                seed = args.seed if args.seed != DEFAULT_SEED else loaded_seed
                source_name = str(args.input)
            else:
                scenarios = None
                seed = args.seed
                source_name = EVALUATION_SOURCE

            modes: tuple[str, ...] = (args.mode,) if args.mode is not None else VERIFICATION_MODES
            result = evaluate_external_evidence(
                scenarios=scenarios,
                modes=modes,
                seed=seed,
                source=source_name,
            )
            json_text = json.dumps(result.to_dict(), indent=2, sort_keys=False) + "\n"
            md_text = render_eval_markdown(result)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    _write_outputs(
        json_text,
        md_text,
        json_out=args.json_out,
        markdown_out=args.markdown_out,
        print_json=args.json,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
