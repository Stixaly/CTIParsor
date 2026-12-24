#!/usr/bin/env python3
"""Generate a reviewed enrichment proposal for legitimate observables (#674).

Reads analyst refusal observations (JSON or JSONL), applies safety and
corroboration rules from ``pipeline.benign_candidates``, verifies invariants
and positive/negative fixtures in memory, and writes review artifacts
(JSON, Markdown, unified diff).  Never modifies the base list in place.
"""
from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from pipeline.benign import _LEGIT_PATH  # noqa: E402
from pipeline.benign_candidates import (  # noqa: E402
    CorpusProvenance,
    default_negative_cases,
    default_positive_cases,
    generate_enrichment_proposal,
    load_observations,
    render_proposal_markdown,
    verify_proposal_non_regression,
)


def _load_fixtures(path: Path) -> tuple[list[tuple[str, str]], list[tuple[str, str]]]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"{path} must contain a JSON object with positive_cases and negative_cases")
    pos_raw = data.get("positive_cases", [])
    neg_raw = data.get("negative_cases", [])
    if not isinstance(pos_raw, list) or not isinstance(neg_raw, list):
        raise ValueError(f"{path}: positive_cases and negative_cases must be lists")

    def _convert(items: list[object], label: str) -> list[tuple[str, str]]:
        out: list[tuple[str, str]] = []
        for idx, item in enumerate(items, start=1):
            if isinstance(item, dict) and isinstance(item.get("entity_type"), str) and isinstance(
                item.get("value"), str
            ):
                out.append((item["entity_type"], item["value"]))
            elif isinstance(item, list) and len(item) == 2 and all(isinstance(x, str) for x in item):
                out.append((item[0], item[1]))
            else:
                raise ValueError(f"{path}: invalid {label} entry #{idx}")
        return out

    return _convert(pos_raw, "positive_cases"), _convert(neg_raw, "negative_cases")


def _refuse_base_overwrite(target: Path | None, base_path: Path, default_base: Path) -> bool:
    if target is None:
        return False
    resolved = target.resolve()
    return resolved == base_path.resolve() or resolved == default_base.resolve()


def _parse_args(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Build a review-only enrichment proposal for legitimate_observables.json (#674)."
    )
    parser.add_argument("--input", required=True, type=Path, help="Observations file (.json or .jsonl).")
    parser.add_argument("--corpus-id", required=True, help="Stable identifier for the source corpus.")
    parser.add_argument("--corpus-version", required=True, help="Version or date stamp of the source corpus.")
    parser.add_argument("--source-description", required=True, help="Description of how observations were gathered.")
    parser.add_argument(
        "--base-list",
        type=Path,
        default=_LEGIT_PATH,
        help="Base legitimate_observables.json path (read-only; default: pipeline/data/legitimate_observables.json).",
    )
    parser.add_argument(
        "--proposed-version",
        default=None,
        help="Version string (YYYY-MM-DD) for the proposed patch.",
    )
    parser.add_argument(
        "--min-reports",
        type=int,
        default=2,
        help="Minimum distinct reports required to propose a candidate (default: 2).",
    )
    parser.add_argument(
        "--verify-fixtures",
        type=Path,
        default=None,
        help="Optional JSON file defining positive_cases and negative_cases for non-regression checks.",
    )
    parser.add_argument("--out-json", type=Path, default=None, help="Output path for the proposal JSON.")
    parser.add_argument("--out-md", type=Path, default=None, help="Output path for the review Markdown.")
    parser.add_argument("--out-diff", type=Path, default=None, help="Output path for the unified diff.")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    """Run the proposal generator CLI and return an exit status."""
    args = _parse_args(argv)
    base_path: Path = args.base_list

    for out_path in (args.out_json, args.out_md, args.out_diff):
        if _refuse_base_overwrite(out_path, base_path, _LEGIT_PATH):
            print(
                f"ERROR: Refusing to overwrite base legitimate observables list: {out_path}",
                file=sys.stderr,
            )
            return 1

    try:
        observations = load_observations(args.input)
        provenance = CorpusProvenance(
            corpus_id=args.corpus_id,
            corpus_version=args.corpus_version,
            source_description=args.source_description,
            generated_at=datetime.now(timezone.utc).isoformat(),
            reviewer_required=True,
        )
        proposal = generate_enrichment_proposal(
            observations,
            provenance,
            base_list_path=base_path,
            proposed_version=args.proposed_version,
            min_distinct_reports=args.min_reports,
        )
        if args.verify_fixtures is not None:
            pos_cases, neg_cases = _load_fixtures(args.verify_fixtures)
        else:
            pos_cases = list(default_positive_cases())
            neg_cases = list(default_negative_cases())
        non_regression = verify_proposal_non_regression(proposal.proposed_list, pos_cases, neg_cases)
    except (OSError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    payload = proposal.to_dict()
    payload["non_regression"] = non_regression.to_dict()
    markdown = render_proposal_markdown(proposal, non_regression=non_regression)

    if args.out_json is not None:
        args.out_json.parent.mkdir(parents=True, exist_ok=True)
        args.out_json.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    if args.out_md is not None:
        args.out_md.parent.mkdir(parents=True, exist_ok=True)
        args.out_md.write_text(markdown, encoding="utf-8")
    if args.out_diff is not None:
        args.out_diff.parent.mkdir(parents=True, exist_ok=True)
        args.out_diff.write_text(proposal.unified_diff, encoding="utf-8")

    if args.out_json is None and args.out_md is None and args.out_diff is None:
        print(json.dumps(payload, indent=2, ensure_ascii=False))

    if not non_regression.passed:
        print("ERROR: Non-regression verification failed.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
