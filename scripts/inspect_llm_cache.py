#!/usr/bin/env python3
"""Inspect, purge, and demonstrate the bounded LLM response cache (#669)."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from pipeline.llm_cache import BoundedLLMCache, CacheConfig, CacheKeySpec  # noqa: E402


def _make_demo_spec(prompt_fingerprint: str) -> CacheKeySpec:
    """Build a deterministic offline demo request specification."""
    return CacheKeySpec(
        call_path="stage3_chunk",
        content="Sample advisory text referencing TA0001.",
        effective_params={"temperature": 0.0, "max_tokens": 512},
        prompt_fingerprint=prompt_fingerprint,
        tools_fingerprint="tools-v1",
        provider="local",
        endpoint="http://127.0.0.1:0",
        model="demo-model",
        model_revision="rev-1",
        scope_id="demo-scope",
        tlp="TLP:CLEAR",
    )


def _cmd_stats(db_path: Path | None, as_json: bool) -> int:
    """Print cache statistics for ``db_path``."""
    if db_path is None:
        print("error: --db is required for stats", file=sys.stderr)
        return 2
    cache = BoundedLLMCache(CacheConfig(db_path=db_path))
    try:
        data = cache.stats().to_dict()
    finally:
        cache.close()
    if as_json:
        print(json.dumps(data, sort_keys=True, indent=2))
    else:
        for key, value in data.items():
            print(f"{key}: {value}")
    return 0


def _cmd_purge(
    db_path: Path | None,
    scope_id: str | None,
    model: str | None,
    call_path: str | None,
    as_json: bool,
) -> int:
    """Purge matching entries from ``db_path`` and print the result."""
    if db_path is None:
        print("error: --db is required for purge", file=sys.stderr)
        return 2
    cache = BoundedLLMCache(CacheConfig(db_path=db_path))
    try:
        purged = cache.purge(scope_id=scope_id, model=model, call_path=call_path)
        stats = cache.stats().to_dict()
    finally:
        cache.close()
    result = {
        "purged": purged,
        "filters": {
            "scope_id": scope_id,
            "model": model,
            "call_path": call_path,
        },
        "stats": stats,
    }
    if as_json:
        print(json.dumps(result, sort_keys=True, indent=2))
    else:
        print(f"purged: {purged}")
        print(f"entries_count: {stats['entries_count']}")
        print(f"total_bytes: {stats['total_bytes']}")
    return 0


def _cmd_demo(db_path: Path | None, as_json: bool) -> int:
    """Run an offline cold-miss, warm-hit, and invalidated-fingerprint demo."""
    cache = BoundedLLMCache(CacheConfig(db_path=db_path))
    call_counter = 0

    def fake_llm() -> tuple[dict[str, Any], dict[str, Any]]:
        nonlocal call_counter
        call_counter += 1
        return ({"entities": ["TA0001"], "call_number": call_counter}, {"finish_reason": "stop"})

    try:
        spec_v1 = _make_demo_spec("prompt-v1")
        spec_v2 = _make_demo_spec("prompt-v2")

        _, hit_cold = cache.get_or_compute(spec_v1, fake_llm)
        stats_after_cold = cache.stats().to_dict()

        _, hit_warm = cache.get_or_compute(spec_v1, fake_llm)
        stats_after_warm = cache.stats().to_dict()

        _, hit_invalidated = cache.get_or_compute(spec_v2, fake_llm)
        stats_after_invalidated = cache.stats().to_dict()
    finally:
        cache.close()

    steps: list[dict[str, Any]] = [
        {"step": "cold_miss", "cache_hit": hit_cold, "stats": stats_after_cold},
        {"step": "warm_hit", "cache_hit": hit_warm, "stats": stats_after_warm},
        {"step": "invalidated_fingerprint", "cache_hit": hit_invalidated, "stats": stats_after_invalidated},
    ]
    report: dict[str, Any] = {
        "steps": steps,
        "summary": {
            "cache_hits": stats_after_invalidated["cache_hits"],
            "cache_misses": stats_after_invalidated["cache_misses"],
            "checkpoint_restores": stats_after_invalidated["checkpoint_restores"],
            "live_calls": stats_after_invalidated["live_calls"],
        },
    }
    if as_json:
        print(json.dumps(report, sort_keys=True, indent=2))
    else:
        for step in steps:
            s = step["stats"]
            print(
                f"{step['step']}: hit={step['cache_hit']} "
                f"hits={s['cache_hits']} misses={s['cache_misses']} "
                f"live_calls={s['live_calls']} checkpoint_restores={s['checkpoint_restores']}"
            )
    return 0


def build_parser() -> argparse.ArgumentParser:
    """Build the CLI argument parser for ``inspect_llm_cache.py``."""
    parser = argparse.ArgumentParser(
        description="Inspect, purge, and demonstrate the bounded LLM response cache (#669)."
    )
    parser.add_argument("--db", type=Path, default=None, help="Path to the SQLite cache database.")
    subparsers = parser.add_subparsers(dest="command", required=True)

    stats_parser = subparsers.add_parser("stats", help="Show cache statistics.")
    stats_parser.add_argument("--json", action="store_true", help="Emit JSON output.")

    purge_parser = subparsers.add_parser("purge", help="Purge cached responses matching optional filters.")
    purge_parser.add_argument("--scope", default=None, help="Limit purge to a single scope_id.")
    purge_parser.add_argument("--model", default=None, help="Limit purge to a single model name.")
    purge_parser.add_argument("--call-path", default=None, help="Limit purge to a single call_path.")
    purge_parser.add_argument("--json", action="store_true", help="Emit JSON output.")

    demo_parser = subparsers.add_parser("demo", help="Run an offline cold/warm/invalidated demo.")
    demo_parser.add_argument("--json", action="store_true", help="Emit JSON output.")

    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entry point."""
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "stats":
        return _cmd_stats(args.db, args.json)
    if args.command == "purge":
        return _cmd_purge(args.db, args.scope, args.model, args.call_path, args.json)
    if args.command == "demo":
        return _cmd_demo(args.db, args.json)
    parser.error(f"unknown command: {args.command}")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
