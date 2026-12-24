#!/usr/bin/env python3
"""CLI wrapper for measured extraction settings recommendations (#1458).

Reads a comparison report JSON produced by ``evaluation.llm_inference_bench``
(#1435) or a normalized variant evaluation JSON file, validates target
compatibility, ADR-0060 split eligibility, stability, reliability, and policy
constraints, and outputs either a human-reviewable recommendation or a
structured abstention.

Exit codes:
    0 — recommendation produced (``decision == "recommend"``)
    2 — abstained safely (``decision == "abstain"``)
    1 — invalid input, JSON parse error, or I/O error
"""
from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from evaluation.settings_recommender import (
    DECISION_RECOMMEND,
    VALID_OBJECTIVES,
    RecommendationPolicy,
    TargetEnvironment,
    recommend_settings,
    render_recommendation_markdown,
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Recommend measured extraction settings with strict abstention guards (#1458).",
    )
    parser.add_argument("--input", required=True, help="Path to the comparison report JSON file.")
    parser.add_argument("--provider", required=True, help="Target provider name.")
    parser.add_argument("--model", required=True, help="Target model identifier.")
    parser.add_argument("--corpus", required=True, help="Target evaluation corpus name.")
    parser.add_argument(
        "--hardware-profile",
        default=None,
        help="Optional target hardware profile; when set, the report must match it.",
    )
    parser.add_argument("--modality", default="text", help="Target modality (default: text).")
    parser.add_argument(
        "--objective",
        default="balanced",
        choices=list(VALID_OBJECTIVES),
        help="Selection objective (default: balanced).",
    )
    parser.add_argument(
        "--min-quality-f1",
        type=float,
        default=None,
        help="Optional minimum acceptable quality F1 in [0.0, 1.0].",
    )
    parser.add_argument(
        "--max-quality-regression",
        type=float,
        default=0.0,
        help="Maximum allowed F1 drop relative to baseline (default: 0.0).",
    )
    parser.add_argument(
        "--max-duration-s",
        type=float,
        default=None,
        help="Optional maximum acceptable total duration in seconds.",
    )
    parser.add_argument(
        "--max-total-tokens",
        type=int,
        default=None,
        help="Optional maximum acceptable total token count.",
    )
    parser.add_argument(
        "--min-passes",
        type=int,
        default=2,
        help="Minimum measured passes required for baseline and candidates (default: 2).",
    )
    parser.add_argument(
        "--max-quality-stddev",
        type=float,
        default=0.05,
        help="Maximum allowed quality F1 standard deviation (default: 0.05).",
    )
    parser.add_argument(
        "--out-json",
        default=None,
        help="Optional path to write the recommendation payload as JSON.",
    )
    parser.add_argument(
        "--out-md",
        default=None,
        help="Optional path to write the recommendation summary as Markdown.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print JSON output to stdout instead of Markdown.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        raw_text = Path(args.input).read_text(encoding="utf-8")
        payload = json.loads(raw_text)
        if not isinstance(payload, dict):
            raise ValueError("Input JSON root must be an object.")
        target = TargetEnvironment(
            provider=args.provider,
            model=args.model,
            corpus=args.corpus,
            hardware_profile=args.hardware_profile,
            modality=args.modality,
        )
        policy = RecommendationPolicy(
            objective=args.objective,
            min_quality_f1=args.min_quality_f1,
            max_quality_regression=args.max_quality_regression,
            max_duration_s=args.max_duration_s,
            max_total_tokens=args.max_total_tokens,
            min_passes=args.min_passes,
            max_quality_stddev=args.max_quality_stddev,
        )
        rec = recommend_settings(payload, target, policy)
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        sys.stderr.write(f"error: {exc}\n")
        return 1

    json_text = json.dumps(rec.to_dict(), indent=2, sort_keys=True) + "\n"
    md_text = render_recommendation_markdown(rec)

    try:
        if args.out_json:
            out_json = Path(args.out_json)
            out_json.parent.mkdir(parents=True, exist_ok=True)
            out_json.write_text(json_text, encoding="utf-8")
        if args.out_md:
            out_md = Path(args.out_md)
            out_md.parent.mkdir(parents=True, exist_ok=True)
            out_md.write_text(md_text, encoding="utf-8")
    except OSError as exc:
        sys.stderr.write(f"error: {exc}\n")
        return 1

    if args.json:
        sys.stdout.write(json_text)
    else:
        sys.stdout.write(md_text)

    return 0 if rec.decision == DECISION_RECOMMEND else 2


if __name__ == "__main__":
    raise SystemExit(main())
