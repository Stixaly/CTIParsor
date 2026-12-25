#!/usr/bin/env python3
"""Inspect read-only multi-worker model inventory and lifecycle guard decisions (#699)."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from pipeline.worker_model_inventory import (  # noqa: E402
    LifecycleActionDecision,
    LifecycleActionRequest,
    WorkerInventorySnapshot,
    default_demo_inventory,
    default_demo_lifecycle_requests,
    evaluate_lifecycle_action,
)


def _fmt_models(models: tuple[str, ...]) -> str:
    return ", ".join(models) if models else "-"


def build_demo_report() -> tuple[WorkerInventorySnapshot, list[tuple[LifecycleActionRequest, LifecycleActionDecision]]]:
    """Build the deterministic demo snapshot and evaluated lifecycle guard decisions."""
    snapshot = default_demo_inventory()
    decisions = [
        (req, evaluate_lifecycle_action(req, snapshot.shared_cache, snapshot.disk_status))
        for req in default_demo_lifecycle_requests()
    ]
    return snapshot, decisions


def report_to_dict(
    snapshot: WorkerInventorySnapshot,
    decisions: list[tuple[LifecycleActionRequest, LifecycleActionDecision]],
) -> dict[str, Any]:
    """Convert snapshot and lifecycle decisions into a JSON-serializable report."""
    return {
        "inventory": snapshot.to_dict(),
        "lifecycle_decisions": [
            {"request": req.to_dict(), "decision": dec.to_dict()}
            for req, dec in decisions
        ],
    }


def render_markdown(
    snapshot: WorkerInventorySnapshot,
    decisions: list[tuple[LifecycleActionRequest, LifecycleActionDecision]],
) -> str:
    """Render inventory tables and lifecycle guard decisions as Markdown."""
    lines: list[str] = [
        f"## Worker Model Inventory ({snapshot.schema_version})",
        "",
        "| Worker | Health | Age (s) | Restarted | Configured | Cached | Loaded | Unknown Versions |",
        "| --- | --- | ---: | --- | --- | --- | --- | --- |",
    ]
    for worker in snapshot.workers:
        lines.append(
            f"| `{worker.worker_id}` | `{worker.health_state}` | "
            f"{worker.heartbeat_age_seconds:.1f} | "
            f"{'yes' if worker.restarted_detected else 'no'} | "
            f"{_fmt_models(worker.configured_models)} | "
            f"{_fmt_models(worker.cached_models)} | "
            f"{_fmt_models(worker.loaded_models)} | "
            f"{_fmt_models(worker.unknown_versions)} |"
        )

    lines.extend(
        [
            "",
            "## Shared Model Cache",
            "",
            "| Model | Version | Size (bytes) | In Use By | Provenance |",
            "| --- | --- | ---: | --- | --- |",
        ]
    )
    for entry in snapshot.shared_cache:
        lines.append(
            f"| `{entry.model_id}` | `{entry.version}` | {entry.size_bytes} | "
            f"{_fmt_models(entry.in_use_by_workers)} | `{entry.provenance}` |"
        )

    disk = snapshot.disk_status
    lines.extend(
        [
            "",
            "## Disk Quota Status",
            "",
            "| Cache Root | Free (bytes) | Used (bytes) | Quota (bytes) | Total (bytes) | Disk Full |",
            "| --- | ---: | ---: | ---: | ---: | --- |",
            (
                f"| `{disk.cache_root}` | {disk.free_bytes} | {disk.used_bytes} | "
                f"{disk.quota_bytes} | {disk.total_bytes} | {'yes' if disk.disk_full else 'no'} |"
            ),
            "",
            "## Lifecycle Guard Decisions (Demo)",
            "",
            "| Action | Model | Role | Allowed | Applies To | Lock Required | Reason |",
            "| --- | --- | --- | --- | --- | --- | --- |",
        ]
    )
    for req, dec in decisions:
        lines.append(
            f"| `{dec.action}` | `{req.model_id}@{req.version}` | `{req.actor_role}` | "
            f"{'yes' if dec.allowed else 'no'} | `{dec.applies_to}` | "
            f"{'yes' if dec.lock_required else 'no'} | {dec.reason} |"
        )

    if snapshot.warnings:
        lines.extend(["", "## Warnings", ""])
        for warning in snapshot.warnings:
            lines.append(f"- {warning}")

    return "\n".join(lines) + "\n"


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """Parse CLI arguments."""
    parser = argparse.ArgumentParser(
        description=(
            "Read-only multi-worker model inventory inspector and admin lifecycle "
            "guard demo (#699). Does not mutate running workers or api/worker.py."
        )
    )
    parser.add_argument(
        "--demo",
        action="store_true",
        help="Run the deterministic demo covering fresh, stale, restarted, shared cache, and disk-full states.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit JSON output to stdout instead of Markdown tables.",
    )
    parser.add_argument(
        "--out-json",
        type=Path,
        help="Write the JSON report to this path.",
    )
    parser.add_argument(
        "--out-md",
        type=Path,
        help="Write the Markdown report to this path.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    """CLI entry point."""
    args = parse_args(argv)
    # Without live worker heartbeats attached, the standalone inspector runs the deterministic demo.
    snapshot, decisions = build_demo_report()
    payload = report_to_dict(snapshot, decisions)
    json_text = json.dumps(payload, indent=2, sort_keys=True) + "\n"
    md_text = render_markdown(snapshot, decisions)

    if args.out_json is not None:
        args.out_json.parent.mkdir(parents=True, exist_ok=True)
        args.out_json.write_text(json_text, encoding="utf-8", newline="\n")
    if args.out_md is not None:
        args.out_md.parent.mkdir(parents=True, exist_ok=True)
        args.out_md.write_text(md_text, encoding="utf-8", newline="\n")

    sys.stdout.write(json_text if args.json else md_text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
