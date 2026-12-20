"""Check that every BUNDLE_AFFECTING commit is in the history of HEAD.

    python scripts/check_bundle_registry.py

pipeline/bundle_revisions.py marks a stored bundle stale when it was built
before one of the commits it lists.  A commit that was rebased away marks
nothing, silently.  Exit 0: all are ancestors of HEAD; 1: at least one is not;
2: the history cannot be read (shallow clone, no git), so nothing was checked.
"""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from pipeline.bundle_revisions import BUNDLE_AFFECTING, is_ancestor  # noqa: E402


def _git(root: Path, *args: str) -> str:
    return subprocess.run(["git", *args], cwd=root, capture_output=True,  # noqa: S603 — fixed arguments
                          text=True, check=True, timeout=30).stdout.strip()


def missing(shas: list[str], root: Path = ROOT) -> list[str]:
    """The shas that are not ancestors of HEAD.  `is_ancestor` answers None for a
    commit git does not have, which a full clone gives for a rebased one."""
    head = _git(root, "rev-parse", "HEAD")
    return [sha for sha in shas if is_ancestor(sha, head, root) is not True]


def main(root: Path = ROOT, shas: list[str] | None = None) -> int:
    shas = [entry[0] for entry in BUNDLE_AFFECTING] if shas is None else shas
    try:
        if _git(root, "rev-parse", "--is-shallow-repository") != "false":
            print("shallow clone: the history is not here, nothing was checked", file=sys.stderr)
            return 2
        absent = missing(shas, root)
    except (OSError, subprocess.SubprocessError) as exc:
        print(f"cannot read the git history, nothing was checked: {exc}", file=sys.stderr)
        return 2
    for sha in absent:
        print(f"{sha}: not in the history of HEAD. After a rebase, write the commit's new sha "
              "in BUNDLE_AFFECTING (pipeline/bundle_revisions.py)", file=sys.stderr)
    if absent:
        return 1
    print(f"all {len(shas)} BUNDLE_AFFECTING commits are in the history")
    return 0


if __name__ == "__main__":
    sys.exit(main())
