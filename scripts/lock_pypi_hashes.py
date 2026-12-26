"""Give every pin of a PyPI lock the sha256 of PyPI's own files (ADR-0080).

`scripts/lock.sh` resolves with the PyTorch index next to PyPI, to get
torch's CPU build.  That index re-hosts common packages (markupsafe, jinja2,
colorama…) under PyPI's file names but not PyPI's bytes, and uv then records
those files' hashes, not PyPI's: markupsafe's Linux wheel had none of PyPI's.
The locks rewritten here name no index, so pip installs from PyPI; their
hashes must be PyPI's.  torch is left alone: requirements-torch.lock.txt
installs it from the PyTorch index first, and here it is already satisfied.

    python3 scripts/lock_pypi_hashes.py requirements/requirements.lock.txt [more locks…]
"""
from __future__ import annotations

import argparse
import json
import os
import re
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import quote

KEEP = {"torch"}            # installed from the PyTorch index, never from PyPI
PIN = re.compile(r"^([A-Za-z0-9_.-]+)==([^\s;\\]+)")
# Any line that pins a version, whatever PIN reads: a pin left out of the rewrite would keep no hashes (#1664).
PIN_LINE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.\[\],-]*==")
# Any algorithm pip accepts; a lock may carry sha512 or upper-case hex (#620).
HASH = re.compile(r"--hash=(sha256|sha384|sha512):([0-9a-fA-F]+)")


def pypi_hashes(name: str, version: str) -> list[str]:
    # The version is free text from the lock (`1.0/../x`, `1.0?x`): quoted, it stays one path segment.
    url = f"https://pypi.org/pypi/{quote(name, safe='')}/{quote(version, safe='')}/json"
    with urllib.request.urlopen(url, timeout=60) as response:
        files = json.load(response)["urls"]
    hashes = sorted({f["digests"]["sha256"] for f in files})
    if not hashes:
        raise SystemExit(f"{name}=={version}: PyPI lists no file for this release")
    return hashes


def sha256_of(block: list[str]) -> list[str]:
    """The sha256 digests of one pin's --hash lines, lower-cased; other algorithms are ignored (#620)."""
    return sorted(h.lower() for line in block for algo, h in HASH.findall(line) if algo == "sha256")


def rewrite(path: str) -> tuple[int, int]:
    lines = open(path, encoding="utf-8").read().split("\n")
    blocks: list[tuple[int, int, str, str]] = []      # (pin line, last hash line, name, version)
    i = 0
    while i < len(lines):
        m = PIN.match(lines[i])
        if m and lines[i].rstrip().endswith("\\"):
            j = i + 1
            while j < len(lines) and lines[j].lstrip().startswith("--hash="):
                j += 1
            blocks.append((i, j, m.group(1), m.group(2)))
            i = j
        elif PIN_LINE.match(lines[i]):
            raise SystemExit(f"{path}: line {i + 1} ({lines[i].strip()!r}) is a pin this script cannot rewrite "
                             "(a pin needs a plain name, and a backslash ending its line): nothing was changed.")
        else:
            i += 1
    wanted = [(n, v) for _, _, n, v in blocks if n.lower() not in KEEP]
    with ThreadPoolExecutor(12) as pool:
        found = dict(zip(wanted, pool.map(lambda nv: pypi_hashes(*nv), wanted), strict=True))
    changed = 0
    for start, end, name, version in reversed(blocks):
        if name.lower() in KEEP:
            continue
        new = found[(name, version)]
        if sha256_of(lines[start + 1:end]) != new:
            changed += 1
        hash_lines = [f"    --hash=sha256:{h} \\" for h in new]
        hash_lines[-1] = hash_lines[-1][:-2]
        lines[start + 1:end] = hash_lines
    # Through a temporary file: a crash mid-write must not leave a truncated lock (#1664).
    tmp = f"{path}.tmp"
    with open(tmp, "w", encoding="utf-8", newline="\n") as out:
        out.write("\n".join(lines))
    os.replace(tmp, path)
    return len(wanted), changed


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Rewrite the hashes of PyPI pins in lock files to PyPI's sha256.")
    parser.add_argument("locks", nargs="+", metavar="LOCK", help="lock file(s) to rewrite in place")
    args = parser.parse_args(argv)
    for lock in args.locks:
        total, changed = rewrite(lock)
        print(f"{lock}: {total} pins hashed from PyPI ({changed} differed from the resolver's)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
