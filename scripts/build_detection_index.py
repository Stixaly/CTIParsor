#!/usr/bin/env python3
"""Build the detection-rule store from local corpus clones (ADR-0006).

Reads detection_corpora.yaml, parses each enabled corpus with its adapter, and
upserts the rules into the SQLite detection_rules / rule_techniques tables.

Run scripts/sync_corpora.py first to fetch/update the local clones. This script
is offline — it only reads local files.

Usage:
    python scripts/build_detection_index.py [--config detection_corpora.yaml] [--strict]

A corpus skipped or a file that cannot be read is printed, and the store is built
from the rest.  --strict exits 1 in that case, for a caller that needs the whole
store (#1625).
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from api.db import get_rule_conn, init_db  # noqa: E402
from pipeline.detection.builder import rebuild_store  # noqa: E402
from pipeline.detection.registry import load_corpora  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser(description="Build the detection-rule store from local corpus clones.")
    ap.add_argument("--config", default=str(_ROOT / "detection_corpora.yaml"))
    ap.add_argument("--strict", action="store_true",
                    help="Exit 1 when a corpus was skipped or a file could not be read")
    args = ap.parse_args()

    init_db()
    conn = get_rule_conn()

    if not load_corpora(args.config):
        print(f"[build] no enabled corpora in {args.config} (or its .local overlay) — nothing to do.")
        print("[build] run scripts/sync_corpora.py first to fetch the clones.")
        return 0

    # Parsing ~14,000 rule files takes minutes. Reporting each corpus as it
    # starts turns that into visible progress instead of a silent terminal that
    # looks hung; flush because stdout is a pipe under setup.sh.
    def _progress(name: str, count: int | None) -> None:
        if name == "dedup":
            print("[build] deduplicating across corpora…", flush=True)
        elif count is None:
            print(f"[build] parsing {name}…", end="", flush=True)
        else:
            print(f" {count} rules", flush=True)

    summary = rebuild_store(conn, args.config, on_progress=_progress)
    if summary["skipped"]:
        print(f"[build] skipped (missing clone / unknown adapter): {', '.join(summary['skipped'])}")
        for corpus, reason in summary["skip_reasons"].items():
            print(f"[build] skipped {corpus}: {reason}")
    for corpus, errors in summary["file_errors"].items():
        for err in errors:
            print(f"[build] file error in {corpus}: {err['path']}: {err['error']}")

    print("─" * 50)
    for row in summary["counts"]:
        print(f"  {row['corpus']:<28} {row['rules']:>6} rules  ({row['license']})")
    print(f"[build] done — {summary['total']} rules across {len(summary['written'])} corpora.")
    if args.strict and (summary["skipped"] or any(summary["file_errors"].values())):
        print("[build] --strict: the store is partial (see the lines above).", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
