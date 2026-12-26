#!/usr/bin/env python3
"""CLI wrapper for bounded OFAT comparison of LLM inference settings (#1435).

Dry-run mode validates the matrix, ADR-0060 split policy, TLP egress rules, and
budget caps without contacting any provider:

    python scripts/compare_llm_inference.py \\
        --matrix matrix.json --corpus corpus.json --dry-run --markdown

Without ``--dry-run`` the same matrix runs against a local server (vllm, ollama or
lmstudio on a private host), through the extraction of Stage 3
(``evaluation.llm_inference_live``).  ``--out-dir`` is then required.  Exit code: 0 when
every pass was scored, 3 when some were not, 1 on a refusal, 2 on a usage error.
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

from evaluation.llm_inference_bench import (
    BenchError,
    BudgetCaps,
    CorpusDoc,
    MatrixSpec,
    format_plan_markdown,
    format_report_markdown,
    load_corpus_docs,
    load_matrix_spec,
    plan_matrix,
    run_comparison,
)
from evaluation.llm_inference_live import LocalStage3, format_per_document, format_settings, with_texts


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Plan or validate a bounded OFAT LLM inference comparison matrix (#1435).",
    )
    parser.add_argument("--matrix", required=True, help="Path to the matrix JSON specification.")
    parser.add_argument("--corpus", required=True, help="Path to the evaluation corpus JSON file.")
    parser.add_argument(
        "--out-dir",
        default=None,
        help="Output directory: the plan in --dry-run (optional), the results of a live run (required).",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Validate matrix and print execution plan with 0 provider calls.",
    )
    parser.add_argument(
        "--allow-diagnostic-only",
        action="store_true",
        help="Allow read-only diagnostic planning on test or inhouse splits (marked selectable: false).",
    )
    parser.add_argument(
        "--markdown",
        action="store_true",
        help="Render output as Markdown.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Render output as JSON.",
    )
    parser.add_argument("--max-variants", type=int, default=BudgetCaps.max_variants)
    parser.add_argument("--max-passes", type=int, default=BudgetCaps.max_passes)
    parser.add_argument("--max-total-tokens", type=int, default=BudgetCaps.max_total_tokens)
    parser.add_argument("--max-wall-seconds", type=float, default=BudgetCaps.max_wall_seconds)
    return parser


def run_live(spec: MatrixSpec, docs: Sequence[CorpusDoc], caps: BudgetCaps, args: argparse.Namespace) -> int:
    """Run the matrix, write report.json, report.md and one result per variant, print the report."""
    out = Path(args.out_dir)
    if out.exists() and any(out.iterdir()):
        raise BenchError(f"{out} is not empty: the results of two runs would mix")
    stage3 = LocalStage3(spec, docs)
    stage3.warm_up(docs[0], spec)
    report = run_comparison(spec, docs, stage3, out, caps,
                            allow_diagnostic_only=bool(args.allow_diagnostic_only))
    results = {vid: json.loads((out / vid / "result.json").read_text(encoding="utf-8")) for vid in report["quality"]}
    report["provenance"]["settings"] = stage3.settings
    (out / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    parts = [format_report_markdown(report), format_per_document(results), format_settings(stage3.settings)]
    markdown = "\n".join(parts)
    (out / "report.md").write_text(markdown, encoding="utf-8")
    if args.json:
        sys.stdout.write(json.dumps(report, indent=2, sort_keys=True) + "\n")
    if args.markdown or not args.json:
        sys.stdout.write(markdown)
    failed = sum(p["failure_count"] for p in report["performance"].values())
    if failed:
        sys.stderr.write(f"{failed} passes were not scored: see their status in the report.\n")
    return 3 if failed else 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if not args.dry_run and not args.out_dir:
        sys.stderr.write("A live run needs --out-dir for its results (or pass --dry-run to inspect the plan).\n")
        return 2

    try:
        spec = load_matrix_spec(args.matrix)
        docs = load_corpus_docs(args.corpus)
        caps = BudgetCaps(
            max_variants=args.max_variants,
            max_passes=args.max_passes,
            max_total_tokens=args.max_total_tokens,
            max_wall_seconds=args.max_wall_seconds,
        )
        plan = plan_matrix(
            spec,
            docs,
            caps=caps,
            allow_diagnostic_only=bool(args.allow_diagnostic_only),
        )
        if not args.dry_run:
            return run_live(spec, with_texts(docs, Path(args.corpus).parent), caps, args)
    except (BenchError, OSError, json.JSONDecodeError) as exc:
        sys.stderr.write(f"error: {exc}\n")
        return 1

    want_md = bool(args.markdown)
    want_json = bool(args.json) or not want_md

    if args.out_dir:
        out_path = Path(args.out_dir)
        out_path.mkdir(parents=True, exist_ok=True)
        (out_path / "plan.json").write_text(json.dumps(plan, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        if want_md:
            (out_path / "plan.md").write_text(format_plan_markdown(plan), encoding="utf-8")

    if want_json:
        sys.stdout.write(json.dumps(plan, indent=2, sort_keys=True) + "\n")
    if want_md:
        if want_json:
            sys.stdout.write("\n")
        sys.stdout.write(format_plan_markdown(plan))

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
