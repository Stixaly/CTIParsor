#!/usr/bin/env python3
"""Build, validate, and render the qualified evaluation summary artifact (#700).

Stdlib-only CLI so it runs with plain system ``python3``.

Exit codes:
    0  valid (and neither stale nor missing when strict flags are enabled)
    1  schema, policy, mock-LLM, leak, link, ATT&CK script, or I/O error
    2  stale or missing badge when --fail-on-stale / --fail-on-missing is set
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

_REPO_ROOT_DEFAULT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT_DEFAULT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT_DEFAULT))

from evaluation.qualified_summary import (
    DEFAULT_MAX_AGE_DAYS,
    build_default_qualified_summary,
    load_summary_from_dict,
    load_summary_from_json,
    render_summary_markdown,
    summary_to_json,
    validate_summary,
)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument(
        "--build-default",
        action="store_true",
        help="Build the default summary from checked-in docs/eval/ reports.",
    )
    source.add_argument(
        "--input",
        type=Path,
        metavar="PATH",
        help="Load an existing qualified evaluation summary JSON file.",
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=_REPO_ROOT_DEFAULT,
        metavar="PATH",
        help="Repository root used for report-link and script checks (default: this repo).",
    )
    parser.add_argument(
        "--reference-date",
        default=None,
        metavar="YYYY-MM-DD",
        help="Reference date used to evaluate freshness (default: summary date or today).",
    )
    parser.add_argument(
        "--max-age-days",
        type=int,
        default=DEFAULT_MAX_AGE_DAYS,
        metavar="INT",
        help=f"Maximum age in days before an executed entry becomes stale (default: {DEFAULT_MAX_AGE_DAYS}).",
    )
    parser.add_argument(
        "--validate",
        action="store_true",
        help="Run schema, policy, mock-LLM, leak, and report-link validation.",
    )
    parser.add_argument(
        "--check-repo",
        action="store_true",
        help="Also verify scripts/download_attack.py contains no AnnoCTR download logic.",
    )
    parser.add_argument(
        "--out-json",
        type=Path,
        default=None,
        metavar="PATH",
        help="Write the serialized summary JSON to PATH.",
    )
    parser.add_argument(
        "--out-md",
        type=Path,
        default=None,
        metavar="PATH",
        help="Write the rendered Markdown summary to PATH.",
    )
    parser.add_argument(
        "--fail-on-stale",
        action="store_true",
        help="Exit 2 when the computed badge status is 'stale'.",
    )
    parser.add_argument(
        "--fail-on-missing",
        action="store_true",
        help="Exit 2 when the computed badge status is 'missing'.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    repo_root = args.repo_root.resolve()

    try:
        if args.build_default:
            summary = build_default_qualified_summary(
                repo_root,
                reference_date=args.reference_date,
                max_age_days=args.max_age_days,
            )
        else:
            raw = args.input.read_text(encoding="utf-8")
            summary = load_summary_from_json(raw)
    except (OSError, ValueError, TypeError) as exc:
        print(f"ERROR: failed to load summary: {exc}", file=sys.stderr)
        return 1

    should_validate = bool(args.validate or args.check_repo or args.fail_on_stale or args.fail_on_missing)
    report = None
    if should_validate:
        report = validate_summary(
            summary,
            repo_root=repo_root,
            reference_date=args.reference_date,
            max_age_days=args.max_age_days,
            check_attack_script=args.check_repo,
        )
        summary_dict = summary.to_dict()
        summary_dict["badge"] = report.badge.to_dict()
        try:
            summary = load_summary_from_dict(summary_dict)
        except ValueError as exc:
            print(f"ERROR: internal serialization error: {exc}", file=sys.stderr)
            return 1

        if not report.valid:
            for line in (
                *report.errors,
                *report.leak_findings,
                *report.link_errors,
                *report.attack_script_errors,
            ):
                print(f"ERROR: {line}", file=sys.stderr)
            print(f"Badge: {report.badge.status} ({report.badge.label})", file=sys.stderr)
            return 1

    try:
        if args.out_json is not None:
            args.out_json.parent.mkdir(parents=True, exist_ok=True)
            args.out_json.write_text(summary_to_json(summary), encoding="utf-8")
        if args.out_md is not None:
            args.out_md.parent.mkdir(parents=True, exist_ok=True)
            args.out_md.write_text(render_summary_markdown(summary, report), encoding="utf-8")
    except OSError as exc:
        print(f"ERROR: failed to write output: {exc}", file=sys.stderr)
        return 1

    if report is not None:
        print(f"OK: valid qualified summary | badge={report.badge.status} ({report.badge.label})")
        if args.fail_on_missing and report.badge.status == "missing":
            print(
                f"MISSING: {', '.join(report.badge.reasons)}",
                file=sys.stderr,
            )
            return 2
        if args.fail_on_stale and report.badge.status == "stale":
            print(
                f"STALE: {', '.join(report.badge.reasons)}",
                file=sys.stderr,
            )
            return 2
    else:
        print(f"OK: wrote qualified summary ({len(summary.entries)} entries)")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
