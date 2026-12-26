#!/usr/bin/env python3
"""Offline synthetic evaluation runner for few-shot example selection (#956).

Compares all five experimental/control arms across ``k in (1, 2, 4)`` and both
example orderings (``ascending_proximity`` and ``descending_proximity``),
reports prompt-token budget displacement and multi-report diversity, and probes
the ADR-0060 SHA-256 leakage guard with a disguised ``dev`` example.

Does NOT execute any real LLM calls and does NOT modify ``pipeline/stage3_llm.py``.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from pipeline.fewshot_selector import (
    ARMS,
    DEFAULT_K_GRID,
    ORDERINGS,
    SelectionRequest,
    default_synthetic_fewshot_fixture,
    select_fewshot_examples,
)

DEFAULT_MAX_PROMPT_TOKENS = 1024
DEFAULT_INSTRUCTION_TOKENS = 400
DEFAULT_RESERVED_OUTPUT_TOKENS = 300


def run_evaluation(
    *,
    seed: int = 956,
    max_prompt_tokens: int = DEFAULT_MAX_PROMPT_TOKENS,
    instruction_tokens: int = DEFAULT_INSTRUCTION_TOKENS,
    reserved_output_tokens: int = DEFAULT_RESERVED_OUTPUT_TOKENS,
) -> dict[str, Any]:
    """Run the offline synthetic matrix across arms, ``k`` values, and orderings."""
    fixture = default_synthetic_fewshot_fixture()
    bank = fixture["examples"]
    forbidden = fixture["forbidden_document_sha256s"]
    target_passage = fixture["target_passage"]
    target_entity_types = fixture["target_entity_types"]
    explicit_guidelines = fixture["explicit_guidelines"]

    rows: list[dict[str, Any]] = []
    for arm in ARMS:
        k_values: tuple[int, ...] = (0,) if arm == "explicit_guidelines" else DEFAULT_K_GRID
        for k in k_values:
            for ordering in ORDERINGS:
                req = SelectionRequest(
                    target_passage=target_passage,
                    target_entity_types=target_entity_types,
                    arm=arm,
                    k=k,
                    ordering=ordering,
                    max_prompt_tokens=max_prompt_tokens,
                    instruction_tokens=instruction_tokens,
                    reserved_output_tokens=reserved_output_tokens,
                    max_per_report=1,
                    seed=seed,
                )
                result = select_fewshot_examples(
                    bank,
                    req,
                    forbidden_document_sha256s=forbidden,
                    explicit_guidelines=explicit_guidelines,
                )
                report_ids = [ex.report_id for ex in result.selected_examples]
                rows.append(
                    {
                        "arm": arm,
                        "k": k,
                        "ordering": ordering,
                        "selected_ids": [ex.example_id for ex in result.selected_examples],
                        "selected_count": len(result.selected_examples),
                        "unique_reports": len(set(report_ids)),
                        "negative_count": sum(1 for ex in result.selected_examples if ex.is_negative),
                        "guidelines_tokens": result.budget.guidelines_tokens,
                        "examples_tokens": result.budget.examples_tokens,
                        "remaining_passage_tokens": result.budget.remaining_passage_tokens,
                        "passage_tokens_full": result.budget.passage_tokens_full,
                        "displaced_passage_tokens": result.budget.displaced_passage_tokens,
                        "passage_truncated": result.budget.passage_truncated,
                        "leakage_checked": result.leakage_checked,
                        "warnings": list(result.warnings),
                    }
                )

    leaked_bank = (*bank, fixture["leaked_dev_example"])
    leakage_probe: dict[str, Any]
    try:
        select_fewshot_examples(
            leaked_bank,
            SelectionRequest(
                target_passage=target_passage,
                target_entity_types=target_entity_types,
                arm="proximity",
                k=1,
                max_prompt_tokens=max_prompt_tokens,
                instruction_tokens=instruction_tokens,
                reserved_output_tokens=reserved_output_tokens,
                seed=seed,
            ),
            forbidden_document_sha256s=forbidden,
        )
    except ValueError as exc:
        leakage_probe = {
            "caught": True,
            "injected_example_id": fixture["leaked_dev_example"].example_id,
            "error": str(exc),
        }
    else:
        raise RuntimeError("ADR-0060 leakage guard failed to reject injected dev example")

    return {
        "issue": 956,
        "real_llm_executed": False,
        "stage3_llm_unchanged": True,
        "runtime_default_changed": False,
        "seed": seed,
        "budget_config": {
            "max_prompt_tokens": max_prompt_tokens,
            "instruction_tokens": instruction_tokens,
            "reserved_output_tokens": reserved_output_tokens,
            "base_available_for_passage": max_prompt_tokens - instruction_tokens - reserved_output_tokens,
        },
        "k_grid": list(DEFAULT_K_GRID),
        "orderings": list(ORDERINGS),
        "arms": list(ARMS),
        "bank_size": len(bank),
        "bank_unique_reports": len({ex.report_id for ex in bank}),
        "bank_negative_count": sum(1 for ex in bank if ex.is_negative),
        "leakage_probe": leakage_probe,
        "rows": rows,
        "note": (
            "Offline synthetic fixture only; token counts use the pure-stdlib "
            "whitespace/punctuation estimator (not a model-specific tokenizer). "
            "No real LLM measurements on AnnoCTR dev/test or in-house gold were executed."
        ),
    }


def render_markdown(report: dict[str, Any]) -> str:
    """Render the evaluation summary report as Markdown tables."""
    cfg = report["budget_config"]
    probe = report["leakage_probe"]
    lines = [
        "# Few-shot selection offline evaluation (#956)",
        "",
        f"- `real_llm_executed`: `{report['real_llm_executed']}`",
        f"- `stage3_llm_unchanged`: `{report['stage3_llm_unchanged']}`",
        f"- `runtime_default_changed`: `{report['runtime_default_changed']}`",
        f"- `seed`: `{report['seed']}`",
        (
            f"- Budget: `max_prompt_tokens={cfg['max_prompt_tokens']}`, "
            f"`instruction_tokens={cfg['instruction_tokens']}`, "
            f"`reserved_output_tokens={cfg['reserved_output_tokens']}`, "
            f"`base_available_for_passage={cfg['base_available_for_passage']}`"
        ),
        (
            f"- Synthetic bank: `{report['bank_size']}` examples, "
            f"`{report['bank_unique_reports']}` unique reports, "
            f"`{report['bank_negative_count']}` negative examples"
        ),
        (
            f"- Leakage guard probe: `caught={probe['caught']}` "
            f"(example `{probe['injected_example_id']}`)"
        ),
        "",
        "> Caveat: offline synthetic fixture only. Real LLM evaluations on AnnoCTR "
        "dev/test or in-house gold were not executed, and `pipeline/stage3_llm.py` is unchanged.",
        "",
        "| Arm | k | Ordering | Selected IDs | Reports | Neg | Guide tok | Ex tok | Rem pass | Displaced | Trunc |",
        "|---|---:|---|---|---:|---:|---:|---:|---:|---:|---|",
    ]
    for row in report["rows"]:
        selected_str = ", ".join(row["selected_ids"]) if row["selected_ids"] else "(none)"
        lines.append(
            f"| `{row['arm']}` | {row['k']} | `{row['ordering']}` | {selected_str} | "
            f"{row['unique_reports']} | {row['negative_count']} | {row['guidelines_tokens']} | "
            f"{row['examples_tokens']} | {row['remaining_passage_tokens']} | "
            f"{row['displaced_passage_tokens']} | {row['passage_truncated']} |"
        )
    lines.append("")
    lines.append(f"Leakage probe error: `{probe['error']}`")
    return "\n".join(lines) + "\n"


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """Parse CLI arguments."""
    parser = argparse.ArgumentParser(
        description=(
            "Evaluate pure-stdlib few-shot selection arms, token-budget displacement, "
            "and ADR-0060 SHA-256 leakage guarding on the offline synthetic fixture (#956)."
        )
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print the full evaluation report as JSON to stdout instead of Markdown.",
    )
    parser.add_argument(
        "--out-json",
        type=Path,
        default=None,
        help="Write the full evaluation report as JSON to this file path.",
    )
    parser.add_argument(
        "--out-md",
        type=Path,
        default=None,
        help="Write the rendered Markdown summary report to this file path.",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=956,
        help="Deterministic RNG seed for the random_control arm (default: 956).",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    """Run the CLI evaluation and print or write requested outputs."""
    args = _parse_args(argv)
    report = run_evaluation(seed=args.seed)
    rendered_json = json.dumps(report, indent=2, sort_keys=False) + "\n"
    rendered_md = render_markdown(report)

    if args.out_json is not None:
        args.out_json.parent.mkdir(parents=True, exist_ok=True)
        args.out_json.write_text(rendered_json, encoding="utf-8")
    if args.out_md is not None:
        args.out_md.parent.mkdir(parents=True, exist_ok=True)
        args.out_md.write_text(rendered_md, encoding="utf-8")

    if args.json:
        sys.stdout.write(rendered_json)
    else:
        sys.stdout.write(rendered_md)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
