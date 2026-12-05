#!/usr/bin/env python3
"""Fetch/update local copies of detection-rule corpuses (ADR-0006, ADR-0015 §5).

For each enabled corpus in detection_corpora.yaml: a `git:` remote is cloned (if
the local `path` is missing) or pulled (if present); a `tarball:` URL is
downloaded, checked against its `.md5` sidecar when published, and extracted
into `path`. Uses your ambient git authentication (SSH agent /
credential.helper) — no credentials are stored here.

This is the ONLY networked step; build_detection_index.py is fully offline after.

Usage:
    python scripts/sync_corpora.py [--config detection_corpora.yaml]
"""
from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from pipeline.detection.registry import load_corpora  # noqa: E402
from pipeline.detection.sync import (  # noqa: E402
    clone_mismatch,
    fetch_tarball,
    git_command,
    git_environment,
    git_remote_refusal,
    git_resolve_pin,
)
from pipeline.web_capture import CaptureError  # noqa: E402


def _run(cmd: list[str]) -> bool:
    print("  $ " + " ".join(cmd))
    try:
        # Same transport policy as the API's sync: https only, no prompt.
        subprocess.run(cmd, check=True, env=git_environment())
        return True
    except (subprocess.CalledProcessError, FileNotFoundError) as e:
        print(f"  ! failed: {e}")
        return False


def main() -> int:
    ap = argparse.ArgumentParser(description="Sync local clones of detection-rule corpuses.")
    ap.add_argument("--config", default=str(_ROOT / "detection_corpora.yaml"))
    args = ap.parse_args()

    corpora = load_corpora(args.config)
    if not corpora:
        print(f"[sync] no enabled corpora in {args.config}.")
        return 0

    ok = 0
    failed = 0
    for corpus in corpora:
        name = corpus.get("name", "?")
        path = Path(corpus.get("path") or "")
        if corpus.get("tarball"):
            print(f"[sync] {name} → {path}  (tarball)")
            ok_one, detail = fetch_tarball(corpus)
            print(f"  {'✓' if ok_one else '!'} {detail}")
            ok += int(ok_one)
            failed += int(not ok_one)
            continue
        if corpus.get("git"):
            # Before git_command, which creates the clone's parent directory.
            refusal = git_remote_refusal(str(corpus["git"]))
            if refusal:
                # A refused remote is a failure, not a skip: package_offline_corpora.sh
                # reads the exit code to know every corpus it asked for was fetched.
                print(f"  ! {name}: {refusal}")
                failed += 1
                continue
            # A folder that is not the clone of this remote is a failure too (#367).
            mismatch = clone_mismatch(corpus)
            if mismatch:
                print(f"  ! {name}: {mismatch}")
                failed += 1
                continue
        # git connects to the address checked here, not to a second lookup (as the API's sync).
        try:
            pin = git_resolve_pin(str(corpus["git"])) if corpus.get("git") else None
        except CaptureError as e:
            print(f"  ! {name}: git remote refused: {e}")
            failed += 1
            continue
        try:
            cmd = git_command(corpus, pin=pin)
        except ValueError as e:
            print(f"[sync] {name}: {e} — skipped")
            continue
        if cmd is None:
            print(f"[sync] {name}: no git remote or tarball URL — assuming '{path}' is managed manually — skipped")
            continue
        print(f"[sync] {name} → {path}")
        ok_one = _run(cmd)
        ok += int(ok_one)
        failed += int(not ok_one)

    # A skipped corpus (no remote, or a path managed by hand) is not a failure.
    print(f"[sync] {ok}/{len(corpora)} corpora synced, {failed} failed. "
          "Now run: python scripts/build_detection_index.py")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
