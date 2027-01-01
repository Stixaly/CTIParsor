# SPDX-FileCopyrightText: CTIParsor contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""Tests for concurrent tarball sync isolation and error handling (#1881)."""
from __future__ import annotations

import hashlib
import io
import json
import tarfile
import tempfile
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pipeline.detection.sync as sync_mod
from pipeline.detection.sync import MANIFEST_NAME, fetch_tarball


def _tar_bytes(files: dict[str, str]) -> bytes:
    """Build an in-memory .tar.gz archive from {member_name: text}."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for member_name, content in files.items():
            data = content.encode("utf-8")
            info = tarfile.TarInfo(name=member_name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def _patch_basic_network(monkeypatch, archive_bytes: bytes) -> None:
    """Stub validate_url, _download, and _fetch_text with no network access."""
    def fake_download(url: str, dest: Path, *, timeout: int) -> int:
        dest.write_bytes(archive_bytes)
        return len(archive_bytes)

    monkeypatch.setattr(sync_mod, "validate_url", lambda url: url)
    monkeypatch.setattr(sync_mod, "_download", fake_download)
    monkeypatch.setattr(sync_mod, "_fetch_text", lambda url, timeout: None)


def test_concurrent_fetch_tarball_succeeds_without_leftovers(tmp_path: Path, monkeypatch) -> None:
    """Two overlapping syncs use distinct staging dirs and serialize their swaps."""
    archives = {
        "from-1": _tar_bytes({"rules/a.rules": "from-1"}),
        "from-2": _tar_bytes({"rules/a.rules": "from-2"}),
    }
    expected_sha256 = {key: hashlib.sha256(data).hexdigest() for key, data in archives.items()}
    dest = tmp_path / "et"

    counter_lock = threading.Lock()
    counter = 0
    barrier = threading.Barrier(2, timeout=10)
    staging_dirs: list[str] = []
    real_mkdtemp = tempfile.mkdtemp

    def fake_download(url: str, archive_dest: Path, *, timeout: int) -> int:
        nonlocal counter
        with counter_lock:
            counter += 1
            tag = f"from-{counter}"
        data = archives[tag]
        archive_dest.write_bytes(data)
        return len(data)

    def fake_fetch_text(url: str, *, timeout: int) -> str | None:
        # Hold both threads right after download so staging creation and swap overlap.
        barrier.wait()
        return None

    def tracking_mkdtemp(*args, **kwargs) -> str:
        created = real_mkdtemp(*args, **kwargs)
        with counter_lock:
            staging_dirs.append(created)
        return created

    monkeypatch.setattr(sync_mod, "validate_url", lambda url: url)
    monkeypatch.setattr(sync_mod, "_download", fake_download)
    monkeypatch.setattr(sync_mod, "_fetch_text", fake_fetch_text)
    monkeypatch.setattr(sync_mod.tempfile, "mkdtemp", tracking_mkdtemp)

    corpus = {"name": "et", "path": str(dest), "tarball": "https://x/e.tar.gz"}
    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [pool.submit(fetch_tarball, corpus) for _ in range(2)]
        results = [f.result(timeout=15) for f in futures]

    assert len(results) == 2
    for ok, detail in results:
        assert ok is True
        assert isinstance(detail, str)
        assert "1 files" in detail

    assert len(staging_dirs) == 2
    assert len(set(staging_dirs)) == 2
    assert all(Path(d).name.endswith(".staging") for d in staging_dirs)

    content = (dest / "rules" / "a.rules").read_text(encoding="utf-8")
    assert content in archives
    manifest = json.loads((dest / MANIFEST_NAME).read_text(encoding="utf-8"))
    assert manifest["sha256"] == expected_sha256[content]
    assert manifest["files"] == 1

    # No staging, previous, or temporary archive leftovers may remain.
    assert list(tmp_path.glob("*.staging")) == []
    assert list(tmp_path.glob("*.staging-*")) == []
    assert not (tmp_path / ".et.previous").exists()
    assert list(tmp_path.glob("corpus-*.tar")) == []


def test_fetch_tarball_cleans_only_its_own_staging_dir(tmp_path: Path, monkeypatch) -> None:
    """A sync never deletes another run's sibling staging directory."""
    archive = _tar_bytes({"rules/new.rules": "new"})
    _patch_basic_network(monkeypatch, archive)

    dest = tmp_path / "et"
    other_staging = tmp_path / ".et.other123.staging"
    other_staging.mkdir()
    sentinel = other_staging / "keep.txt"
    sentinel.write_text("in-flight", encoding="utf-8")

    ok, detail = fetch_tarball({"name": "et", "path": str(dest), "tarball": "https://x/e.tar.gz"})
    assert ok is True, detail
    assert sentinel.read_text(encoding="utf-8") == "in-flight"


def test_fetch_tarball_oserror_during_mkdir_returns_failed(tmp_path: Path, monkeypatch) -> None:
    """OSError preparing the corpus parent directory returns (False, detail) safely."""
    monkeypatch.setattr(sync_mod, "validate_url", lambda url: url)
    real_mkdir = Path.mkdir
    parent = tmp_path / "parent"
    dest = parent / "et"

    def fail_mkdir(self: Path, *args, **kwargs) -> None:
        if self == parent:
            raise OSError("permission denied /secret/path")
        real_mkdir(self, *args, **kwargs)

    monkeypatch.setattr(Path, "mkdir", fail_mkdir)
    ok, detail = fetch_tarball({"name": "et", "path": str(dest), "tarball": "https://x/e.tar.gz"})
    assert ok is False
    assert detail == "could not prepare corpus directory (details in the server log)"
    assert "/secret/path" not in detail
    assert "permission denied" not in detail


def test_fetch_tarball_oserror_during_temp_archive_returns_failed(tmp_path: Path, monkeypatch) -> None:
    """OSError creating the temporary archive returns (False, detail) safely."""
    monkeypatch.setattr(sync_mod, "validate_url", lambda url: url)

    def fail_tmp(*args, **kwargs):
        raise OSError("disk full /secret/tmp")

    monkeypatch.setattr(sync_mod.tempfile, "NamedTemporaryFile", fail_tmp)
    dest = tmp_path / "et"
    ok, detail = fetch_tarball({"name": "et", "path": str(dest), "tarball": "https://x/e.tar.gz"})
    assert ok is False
    assert detail == "could not create temporary archive (details in the server log)"
    assert "/secret/tmp" not in detail
    assert "disk full" not in detail


def test_fetch_tarball_oserror_during_mkdtemp_returns_failed(tmp_path: Path, monkeypatch) -> None:
    """OSError creating the per-run staging dir returns (False, detail) and cleans archive."""
    _patch_basic_network(monkeypatch, _tar_bytes({"rules/a.rules": "ok"}))

    def fail_mkdtemp(*args, **kwargs) -> str:
        raise OSError("read-only /secret/staging")

    monkeypatch.setattr(sync_mod.tempfile, "mkdtemp", fail_mkdtemp)
    dest = tmp_path / "et"
    ok, detail = fetch_tarball({"name": "et", "path": str(dest), "tarball": "https://x/e.tar.gz"})
    assert ok is False
    assert detail == "could not create staging directory (details in the server log)"
    assert "/secret/staging" not in detail
    assert "read-only" not in detail
    assert list(tmp_path.glob("corpus-*.tar")) == []


def test_fetch_tarball_oserror_during_manifest_write_returns_failed(tmp_path: Path, monkeypatch) -> None:
    """OSError writing MANIFEST_NAME returns (False, detail) and leaves previous copy intact."""
    _patch_basic_network(monkeypatch, _tar_bytes({"rules/new.rules": "new"}))
    dest = tmp_path / "et"
    (dest / "rules").mkdir(parents=True)
    (dest / "rules" / "old.rules").write_text("old", encoding="utf-8")

    real_write_text = Path.write_text

    def fail_manifest(self: Path, *args, **kwargs):
        if self.name == MANIFEST_NAME:
            raise OSError("quota exceeded /secret/manifest")
        return real_write_text(self, *args, **kwargs)

    monkeypatch.setattr(Path, "write_text", fail_manifest)
    ok, detail = fetch_tarball({"name": "et", "path": str(dest), "tarball": "https://x/e.tar.gz"})
    assert ok is False
    assert detail == "could not write the manifest (details in the server log)"
    assert "/secret/manifest" not in detail
    assert "quota exceeded" not in detail
    assert (dest / "rules" / "old.rules").read_text(encoding="utf-8") == "old"
    assert list(tmp_path.glob("*.staging")) == []
    assert list(tmp_path.glob("corpus-*.tar")) == []


def test_fetch_tarball_oserror_on_previous_restore_returns_failed(tmp_path: Path, monkeypatch) -> None:
    """OSError restoring an orphaned .previous directory returns (False, detail) safely."""
    monkeypatch.setattr(sync_mod, "validate_url", lambda url: url)
    dest = tmp_path / "et"
    previous = tmp_path / ".et.previous"
    previous.mkdir()
    real_rename = Path.rename

    def fail_restore(self: Path, target: Path):
        if self == previous:
            raise OSError("cannot rename /secret/prev")
        return real_rename(self, target)

    monkeypatch.setattr(Path, "rename", fail_restore)
    ok, detail = fetch_tarball({"name": "et", "path": str(dest), "tarball": "https://x/e.tar.gz"})
    assert ok is False
    assert detail == "could not restore the previous copy (details in the server log)"
    assert "/secret/prev" not in detail
    assert "cannot rename" not in detail


def test_fetch_tarball_oserror_on_lock_acquisition_returns_failed(tmp_path: Path, monkeypatch) -> None:
    """OSError acquiring the per-corpus swap lock returns (False, detail) safely."""
    _patch_basic_network(monkeypatch, _tar_bytes({"rules/a.rules": "ok"}))
    dest = tmp_path / "et"

    real_open = sync_mod.os.open

    def fail_open(path, *args, **kwargs):
        if str(path).endswith(".lock"):
            raise OSError("lock failed /secret/lock")
        return real_open(path, *args, **kwargs)

    monkeypatch.setattr(sync_mod.os, "open", fail_open)
    ok, detail = fetch_tarball({"name": "et", "path": str(dest), "tarball": "https://x/e.tar.gz"})
    assert ok is False
    assert detail == "could not lock corpus directory (details in the server log)"
    assert "/secret/lock" not in detail
    assert "lock failed" not in detail


def test_fetch_tarball_oserror_on_swap_lock_after_extract_cleans_up(tmp_path: Path, monkeypatch) -> None:
    """OSError acquiring the swap lock after extraction cleans up staging and archive."""
    _patch_basic_network(monkeypatch, _tar_bytes({"rules/new.rules": "new"}))
    dest = tmp_path / "et"
    (dest / "rules").mkdir(parents=True)
    (dest / "rules" / "old.rules").write_text("old", encoding="utf-8")

    real_open = sync_mod.os.open
    lock_calls = 0

    def fail_second_lock_open(path, *args, **kwargs):
        nonlocal lock_calls
        if str(path).endswith(".lock"):
            lock_calls += 1
            if lock_calls >= 2:
                raise OSError("flock open failed /secret/swap")
        return real_open(path, *args, **kwargs)

    monkeypatch.setattr(sync_mod.os, "open", fail_second_lock_open)
    ok, detail = fetch_tarball({"name": "et", "path": str(dest), "tarball": "https://x/e.tar.gz"})
    assert ok is False
    assert detail == "could not lock corpus directory (details in the server log)"
    assert "/secret/swap" not in detail
    assert (dest / "rules" / "old.rules").read_text(encoding="utf-8") == "old"
    assert list(tmp_path.glob("*.staging")) == []
    assert list(tmp_path.glob("corpus-*.tar")) == []
