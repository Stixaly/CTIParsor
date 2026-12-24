#!/usr/bin/env python3
"""Deterministic offline simulation for bounded queue priority and aging fairness (#683).

Compares two policies over the same continuous high-priority arrival stream:
- Scenario A: strict priority without aging (``max_aging_boost=0``), where
  ordinary (``normal`` / ``low``) jobs starve under sustained high-priority load.
- Scenario B: bounded priority with aging (``aging_step_seconds=60.0``,
  ``max_aging_boost=4``), where ordinary jobs accumulate wait boosts and achieve
  bounded p95 / maximum wait times.

The workload profile is inspired by the operational load shapes tracked in #710.
"""
from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from pipeline.queue_priority import (
    DEFAULT_AGING_STEP_SECONDS,
    DEFAULT_LEASE_SECONDS,
    PRIORITY_HIGH,
    PRIORITY_LOW,
    PRIORITY_NORMAL,
    PRIORITY_URGENT,
    BoundedPriorityQueue,
    PriorityPolicy,
)


@dataclass
class _ManualClock:
    """Deterministic simulation clock advancing in fixed discrete steps."""

    now: float = 0.0

    def __call__(self) -> float:
        return self.now


def run_scenario(
    name: str,
    *,
    policy: PriorityPolicy,
    service_seconds: float = 20.0,
    high_arrival_interval: float = 20.0,
    total_steps: int = 40,
    initial_ordinary_jobs: tuple[tuple[str, int], ...] = (
        ("ord-low-01", PRIORITY_LOW),
        ("ord-low-02", PRIORITY_LOW),
        ("ord-norm-01", PRIORITY_NORMAL),
        ("ord-norm-02", PRIORITY_NORMAL),
    ),
) -> dict[str, Any]:
    """Run one deterministic discrete-time queue simulation scenario."""
    clock = _ManualClock(0.0)
    queue = BoundedPriorityQueue(policy, clock_fn=clock)

    for job_id, priority in initial_ordinary_jobs:
        queue.enqueue(job_id, priority=priority, actor_id="sim-user", actor_role="analyst")

    high_seq = 1
    # Seed one high-priority job at t=0 so high-priority load competes immediately.
    queue.enqueue(f"high-{high_seq:03d}", priority=PRIORITY_HIGH, actor_id="sim-lead", actor_role="lead_analyst")

    ordinary_ids = {job_id for job_id, _ in initial_ordinary_jobs}
    completed_order: list[str] = []
    ordinary_completion_times: dict[str, float] = {}
    ordinary_wait_times: dict[str, float] = {}
    urgent_injected = False

    next_arrival = high_arrival_interval
    for step in range(total_steps):
        clock.now = step * service_seconds

        # Continuous stream of high-priority arrivals keeps the queue saturated.
        while next_arrival <= clock.now:
            high_seq += 1
            queue.enqueue(
                f"high-{high_seq:03d}",
                priority=PRIORITY_HIGH,
                actor_id="sim-lead",
                actor_role="lead_analyst",
            )
            next_arrival += high_arrival_interval

        # Inject a single urgent job mid-run to verify urgent handling without preemption.
        if step == 20 and not urgent_injected:
            urgent_injected = True
            queue.enqueue("urgent-001", priority=PRIORITY_URGENT, actor_id="sim-admin", actor_role="admin")

        claimed = queue.claim_next("worker-1")
        if claimed is None:
            continue
        if claimed.job_id in ordinary_ids:
            ordinary_wait_times[claimed.job_id] = round(clock.now - claimed.enqueued_at, 4)
        clock.now += service_seconds
        queue.complete(claimed.job_id, "worker-1")
        completed_order.append(claimed.job_id)
        if claimed.job_id in ordinary_ids:
            ordinary_completion_times[claimed.job_id] = round(clock.now, 4)

    metrics = {label: value.to_dict() for label, value in queue.wait_metrics().items()}
    starved_ids = sorted(job_id for job_id in ordinary_ids if job_id not in ordinary_completion_times)
    completed_ordinary = sorted(ordinary_completion_times)

    return {
        "scenario": name,
        "policy": policy.to_dict(),
        "total_steps": total_steps,
        "service_seconds": service_seconds,
        "high_arrival_interval_seconds": high_arrival_interval,
        "horizon_seconds": total_steps * service_seconds,
        "high_jobs_enqueued": high_seq,
        "ordinary_jobs_total": len(ordinary_ids),
        "ordinary_jobs_completed": len(completed_ordinary),
        "ordinary_jobs_starved": len(starved_ids),
        "starved_job_ids": starved_ids,
        "ordinary_wait_times_seconds": ordinary_wait_times,
        "ordinary_completion_times_seconds": ordinary_completion_times,
        "class_metrics": metrics,
        "first_10_completed": completed_order[:10],
    }


def run_benchmark() -> dict[str, Any]:
    """Execute both baseline (no aging) and aging-fairness scenarios."""
    scenario_a = run_scenario(
        "A_strict_no_aging",
        policy=PriorityPolicy(
            aging_step_seconds=DEFAULT_AGING_STEP_SECONDS,
            max_aging_boost=0,
            lease_seconds=DEFAULT_LEASE_SECONDS,
        ),
    )
    scenario_b = run_scenario(
        "B_bounded_with_aging",
        policy=PriorityPolicy(
            aging_step_seconds=DEFAULT_AGING_STEP_SECONDS,
            max_aging_boost=4,
            lease_seconds=DEFAULT_LEASE_SECONDS,
        ),
    )
    return {
        "issue": 683,
        "profile_note": "Deterministic offline simulation inspired by #710 queue load profiles.",
        "scenarios": {
            "A_strict_no_aging": scenario_a,
            "B_bounded_with_aging": scenario_b,
        },
    }


def render_markdown(report: dict[str, Any]) -> str:
    """Format benchmark results as a concise Markdown table."""
    lines = [
        "# Queue Priority Simulation Summary (#683)",
        "",
        report["profile_note"],
        "",
        "| Scenario | Max Boost | Ordinary Completed | Ordinary Starved | Normal p95 Wait (s) | "
        "Normal Max Wait (s) | Low p95 Wait (s) | Low Max Wait (s) | High Max Wait (s) |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for key in ("A_strict_no_aging", "B_bounded_with_aging"):
        sc = report["scenarios"][key]
        m = sc["class_metrics"]
        lines.append(
            f"| `{key}` | {sc['policy']['max_aging_boost']} | "
            f"{sc['ordinary_jobs_completed']}/{sc['ordinary_jobs_total']} | "
            f"{sc['ordinary_jobs_starved']} | "
            f"{m['normal']['p95_wait_seconds']:.1f} | "
            f"{m['normal']['max_wait_seconds']:.1f} | "
            f"{m['low']['p95_wait_seconds']:.1f} | "
            f"{m['low']['max_wait_seconds']:.1f} | "
            f"{m['high']['max_wait_seconds']:.1f} |"
        )
    lines.append("")
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    """Build the CLI argument parser."""
    parser = argparse.ArgumentParser(
        description="Run deterministic offline simulation comparing strict priority vs aging fairness (#683)."
    )
    parser.add_argument("--out-json", type=Path, help="Optional path to write full JSON simulation report.")
    parser.add_argument("--out-md", type=Path, help="Optional path to write Markdown summary table.")
    parser.add_argument("--json", action="store_true", help="Print the full JSON report to stdout.")
    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint."""
    args = build_parser().parse_args(argv)
    report = run_benchmark()
    md = render_markdown(report)
    payload = json.dumps(report, indent=2, sort_keys=True) + "\n"

    if args.out_json is not None:
        args.out_json.parent.mkdir(parents=True, exist_ok=True)
        args.out_json.write_text(payload, encoding="utf-8")
    if args.out_md is not None:
        args.out_md.parent.mkdir(parents=True, exist_ok=True)
        args.out_md.write_text(md, encoding="utf-8")

    if args.json:
        sys.stdout.write(payload)
    else:
        sys.stdout.write(md)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
