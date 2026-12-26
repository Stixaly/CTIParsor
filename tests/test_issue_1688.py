"""scripts/release.py prepare (#1688): a write that fails part-way leaves the tree as it
was, so that a re-run cannot inline the same fragments into a second section."""
from __future__ import annotations

import datetime
import json

import pytest

from scripts import release

CHANGELOG = "# Changelog\n\n## [Unreleased]\n\n- **Old (#1).**\n\n## [0.2.0] - 2026-10-01\n\n- Older.\n"


def _tree(root):
    for rel, text in {
        "pipeline/__init__.py": '"""A pipeline."""\n\n__version__ = "0.2.0"\n',
        "frontend/package.json": json.dumps({"name": "x", "version": "0.2.0"}, indent=2) + "\n",
        "frontend/package-lock.json": json.dumps({"name": "x", "version": "0.2.0", "lockfileVersion": 3,
                                                  "packages": {"": {"name": "x", "version": "0.2.0"}}},
                                                 indent=2) + "\n",
        "CHANGELOG.md": CHANGELOG,
        "changelog.d/7.md": "- **New (#7).**\n",
    }.items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_bytes(text.encode("utf-8"))
    return root


def test_a_write_that_fails_part_way_leaves_the_tree_as_it_was(tmp_path, monkeypatch):
    _tree(tmp_path)
    before = {p.relative_to(tmp_path).as_posix(): p.read_bytes()
              for p in tmp_path.rglob("*") if p.is_file()}
    real_write = release._write
    calls = []

    def failing_write(root, rel, text):
        calls.append(rel)
        if len(calls) == 2:          # the changelog is written, the version file is not
            raise OSError("disk full")
        real_write(root, rel, text)
    monkeypatch.setattr(release, "_write", failing_write)

    with pytest.raises(release.ReleaseError, match="disk full"):
        release.prepare(tmp_path, "0.3.0", datetime.date(2026, 10, 20))

    after = {p.relative_to(tmp_path).as_posix(): p.read_bytes()
             for p in tmp_path.rglob("*") if p.is_file()}
    assert after == before
