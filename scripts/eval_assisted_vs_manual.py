#!/usr/bin/env python3
"""Run the manual vs assisted STIX pilot protocol validator and paired evaluator (#1423).

Usage:
    python scripts/eval_assisted_vs_manual.py [--json] [--out-json PATH] [--out-md PATH]
                                              [--seed INT] [--iterations INT]
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from evaluation.assisted_vs_manual import (  # noqa: E402
    EVALUATION_SOURCE,
    PilotComparisonReport,
    PilotProtocolSpec,
    PilotSessionRecord,
    default_synthetic_pilot_fixture,
    evaluate_assisted_vs_manual,
    summarize_time_totals,
)


def _build_payload(
    spec: PilotProtocolSpec,
    sessions: tuple[PilotSessionRecord, ...],
    report: PilotComparisonReport,
) -> dict[str, Any]:
    """Assemble the full JSON payload including protocol metadata and time separation."""
    return {
        "protocol": spec.to_dict(),
        "report": report.to_dict(),
        "time_totals": summarize_time_totals(sessions),
        "session_count": len(sessions),
    }


def _render_markdown(
    spec: PilotProtocolSpec,
    sessions: tuple[PilotSessionRecord, ...],
    report: PilotComparisonReport,
) -> str:
    """Render a readable Markdown summary of the pilot comparison report."""
    val = report.protocol_validation
    time_totals = summarize_time_totals(sessions)

    lines: list[str] = [
        "# Manual vs Assisted STIX Pilot Evaluation (#1423)",
        "",
        f"> **Caveat:** `source={report.source}`, `human_pilot_executed={report.human_pilot_executed}`. "
        "No real human pilot was executed; the tables below come exclusively from the bundled synthetic fixture.",
        "",
        "## Protocol Validation",
        "",
        f"- Protocol ID: `{spec.protocol_id}`",
        f"- Schema version: `{report.schema_version}`",
        f"- Valid: `{val.valid}`",
        f"- Unique analysts: `{val.unique_analysts}` (required min: `{spec.required_min_analysts}`)",
        f"- Single-analyst bias risk: `{val.single_analyst_bias_risk}`",
        f"- Counterbalanced (AB/BA): `{val.counterbalanced}`",
        f"- Paired reports: `{report.paired_report_count}`",
        f"- Excluded unpaired reports: `{list(report.excluded_unpaired_reports)}`",
    ]
    if val.errors:
        lines.append("- Errors:")
        for err in val.errors:
            lines.append(f"  - {err}")
    if val.warnings:
        lines.append("- Warnings:")
        for warn in val.warnings:
            lines.append(f"  - {warn}")

    lines.extend([
        "",
        "## Time Separation (Total Seconds Across Sessions)",
        "",
        "| Mode | Active human (s) | Machine wait (s) | Pause (s) | Total elapsed (s) |",
        "| --- | ---: | ---: | ---: | ---: |",
    ])
    for mode in ("manual", "assisted"):
        t = time_totals[mode]
        lines.append(
            f"| {mode} | {t['active_human_seconds']:.1f} | {t['machine_wait_seconds']:.1f} | "
            f"{t['pause_seconds']:.1f} | {t['total_elapsed_seconds']:.1f} |"
        )

    lines.extend([
        "",
        "## Paired Time Deltas (Assisted - Manual, 95% Bootstrap CI)",
        "",
        "| Metric | Mean delta (s) | CI low (s) | CI high (s) | Iterations | Seed |",
        "| --- | ---: | ---: | ---: | ---: | ---: |",
    ])
    for label, ci in (
        ("active_human_seconds", report.active_time_delta_ci),
        ("total_elapsed_seconds", report.total_time_delta_ci),
    ):
        if ci is None:
            lines.append(f"| {label} | - | - | - | - | - |")
        else:
            lines.append(
                f"| {label} | {ci.mean:.1f} | {ci.low:.1f} | {ci.high:.1f} | {ci.iterations} | {ci.seed} |"
            )

    lines.extend([
        "",
        "## Analyst Action Totals",
        "",
        "| Mode | Accepted | Corrected | Rejected | Manual added | Bulk decided |",
        "| --- | ---: | ---: | ---: | ---: | ---: |",
    ])
    for mode in ("manual", "assisted"):
        a = report.action_totals[mode]
        lines.append(
            f"| {mode} | {a['accepted']} | {a['corrected']} | {a['rejected']} | "
            f"{a['manual_added']} | {a['bulk_decided']} |"
        )

    lines.extend([
        "",
        "## Per-Layer Quality Comparison",
        "",
        "| Layer | Manual P | Manual R | Manual F1 | Assisted P | Assisted R | Assisted F1 | Delta F1 |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ])
    for layer, row in report.per_layer_comparison.items():
        m = row["manual"]
        a = row["assisted"]
        d = row["delta"]
        lines.append(
            f"| {layer} | {m['precision']:.4f} | {m['recall']:.4f} | {m['f1']:.4f} | "
            f"{a['precision']:.4f} | {a['recall']:.4f} | {a['f1']:.4f} | {d['f1']:+.4f} |"
        )

    lines.extend([
        "",
        "## Limitations",
        "",
    ])
    for item in report.limitations:
        lines.append(f"- {item}")

    return "\n".join(lines) + "\n"


def _parse_args(argv: list[str] | None) -> argparse.Namespace:
    """Parse CLI arguments for the synthetic pilot evaluator."""
    parser = argparse.ArgumentParser(
        description=(
            "Validate the manual vs assisted STIX pilot protocol and evaluate the "
            "bundled synthetic fixture (#1423)."
        )
    )
    parser.add_argument("--json", action="store_true", help="Print the report payload as JSON to stdout.")
    parser.add_argument("--out-json", type=Path, default=None, help="Write the JSON payload to PATH.")
    parser.add_argument("--out-md", type=Path, default=None, help="Write the Markdown summary to PATH.")
    parser.add_argument("--seed", type=int, default=1423, help="Random seed for percentile bootstrap CIs.")
    parser.add_argument(
        "--iterations",
        type=int,
        default=2000,
        help="Number of bootstrap resampling iterations.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    """Execute the synthetic pilot protocol validation and comparison report CLI."""
    args = _parse_args(argv)
    spec, sessions = default_synthetic_pilot_fixture()
    report = evaluate_assisted_vs_manual(
        spec,
        sessions,
        seed=args.seed,
        iterations=args.iterations,
        source=EVALUATION_SOURCE,
        human_pilot_executed=False,
    )
    payload = _build_payload(spec, sessions, report)
    markdown = _render_markdown(spec, sessions, report)

    if args.out_json is not None:
        args.out_json.parent.mkdir(parents=True, exist_ok=True)
        args.out_json.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    if args.out_md is not None:
        args.out_md.parent.mkdir(parents=True, exist_ok=True)
        args.out_md.write_text(markdown, encoding="utf-8")

    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        print(markdown, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
