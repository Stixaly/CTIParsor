"""Orphan `.ctiparsor-export-<16 hex>.tmp` files left by a killed finalize (#1089)."""
from __future__ import annotations

import logging
import os
import re
import signal
import subprocess
import sys
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

import pytest

from api import queue_loop
from api.paths import output_dir

_AGED_OFFSET_S = 86_400


def _spawn_killed_stage_export(out_dir: Path) -> Path:
    """Run stage_export in a child process that dies with SIGKILL before os.replace."""
    env = os.environ.copy()
    env["CTIPARSOR_OUTPUT_DIR"] = str(out_dir)
    repo_root = str(Path(__file__).resolve().parent.parent)
    code = (
        "import os, signal\n"
        "from pipeline.stage5_validation import VALIDATED, ValidationResult, stage_export\n"
        "tmp, _ = stage_export('{\"type\": \"bundle\", \"objects\": []}', "
        f"{str(out_dir / 'report_j1_bundle.json')!r}, ValidationResult(VALIDATED))\n"
        "os.kill(os.getpid(), signal.SIGKILL)\n"
    )
    proc = subprocess.run([sys.executable, "-c", code], cwd=repo_root, env=env, check=False)
    assert proc.returncode == -signal.SIGKILL
    tmps = list(out_dir.iterdir())
    assert len(tmps) == 1
    assert re.fullmatch(r"\.ctiparsor-export-[0-9a-f]{16}\.tmp", tmps[0].name)
    return tmps[0]


def _age_file(path: Path, age_s: float, *, now: float | None = None) -> None:
    ts = (time.time() if now is None else now) - age_s
    os.utime(path, (ts, ts))


def test_retention_sweep_removes_aged_orphan_export_tmp_when_retention_off(temp_db, monkeypatch):
    """(#1089) A killed finalize leaves `.ctiparsor-export-<16 hex>.tmp`; once aged,
    QueueLoop.sweep_if_due removes it even with JOB_RETENTION_DAYS=0."""
    out_dir = output_dir()
    out_dir.mkdir(parents=True, exist_ok=True)
    orphan = _spawn_killed_stage_export(out_dir)
    _age_file(orphan, _AGED_OFFSET_S)

    monkeypatch.setattr("api.routes.jobs.JOB_RETENTION_DAYS", 0)
    loop = queue_loop.WorkerLoop(max_concurrent=1, spawn=lambda *a: None)
    assert loop.sweep_if_due(time.monotonic() + queue_loop.RETENTION_SWEEP_S + 1) == 0

    assert not orphan.exists()


def test_retention_sweep_runs_export_tmp_sweep_before_and_despite_error(temp_db, monkeypatch, caplog):
    """(#1089) QueueLoop.sweep_if_due runs sweep_orphan_export_temps before
    sweep_expired_jobs, and a failure in the temp sweep never blocks job retention."""
    import api.export_tmp_sweep as export_tmp_sweep
    import api.routes.jobs as jobs_routes

    order: list[str] = []

    def boom():
        order.append("export_tmp")
        raise RuntimeError("injected temp sweep failure")

    def fake_expired():
        order.append("expired_jobs")
        return 3

    monkeypatch.setattr(export_tmp_sweep, "sweep_orphan_export_temps", boom)
    monkeypatch.setattr(jobs_routes, "sweep_expired_jobs", fake_expired)

    loop = queue_loop.WorkerLoop(max_concurrent=1, spawn=lambda *a: None)
    with caplog.at_level(logging.ERROR, logger="api.queue_loop"):
        assert loop.sweep_if_due(time.monotonic() + queue_loop.RETENTION_SWEEP_S + 1) == 3

    assert order == ["export_tmp", "expired_jobs"]
    assert "[cleanup]" in caplog.text
    assert "injected temp sweep failure" in caplog.text


def test_api_startup_removes_aged_orphan_export_tmp(temp_db):
    """(#1089) API startup sweeps aged orphan `.ctiparsor-export-*.tmp` files."""
    from fastapi.testclient import TestClient

    import api.main

    out_dir = output_dir()
    out_dir.mkdir(parents=True, exist_ok=True)
    orphan = out_dir / ".ctiparsor-export-0123456789abcdef.tmp"
    orphan.write_text("{}", encoding="utf-8")
    _age_file(orphan, _AGED_OFFSET_S)

    with patch("api.main.init_db"), patch("api.queue_loop.start_embedded"):
        with TestClient(api.main.app):
            pass

    assert not orphan.exists()


def test_api_startup_calls_export_tmp_sweep_and_survives_error(temp_db, monkeypatch, caplog):
    """(#1089) API startup invokes sweep_orphan_export_temps and logs without aborting if it fails."""
    from fastapi.testclient import TestClient

    import api.export_tmp_sweep as export_tmp_sweep
    import api.main

    calls = 0

    def failing_sweep():
        nonlocal calls
        calls += 1
        raise RuntimeError("boom at api startup")

    monkeypatch.setattr(export_tmp_sweep, "sweep_orphan_export_temps", failing_sweep)
    with caplog.at_level(logging.ERROR, logger="api.main"):
        with patch("api.main.init_db"), patch("api.queue_loop.start_embedded"):
            with TestClient(api.main.app):
                pass

    assert calls == 1
    assert "[cleanup]" in caplog.text
    assert "boom at api startup" in caplog.text


def test_worker_startup_removes_aged_orphan_export_tmp(temp_db, monkeypatch):
    """(#1089) Worker startup sweeps aged orphan `.ctiparsor-export-*.tmp` files before the loop runs."""
    out_dir = output_dir()
    out_dir.mkdir(parents=True, exist_ok=True)
    orphan = out_dir / ".ctiparsor-export-fedcba9876543210.tmp"
    orphan.write_text("{}", encoding="utf-8")
    _age_file(orphan, _AGED_OFFSET_S)

    existed_before_loop: list[bool] = []
    real_run_once = queue_loop.WorkerLoop.run_once

    def spy_run_once(self: queue_loop.WorkerLoop) -> int:
        existed_before_loop.append(orphan.exists())
        return real_run_once(self)

    monkeypatch.setattr(queue_loop, "_default_spawn", lambda *a: None)
    monkeypatch.setattr(queue_loop.WorkerLoop, "run_once", spy_run_once)
    assert queue_loop.main(["--once"]) == 0

    assert existed_before_loop == [False]
    assert not orphan.exists()


def test_worker_startup_calls_export_tmp_sweep_and_survives_error(temp_db, monkeypatch, caplog):
    """(#1089) Worker startup invokes sweep_orphan_export_temps and logs without aborting if it fails."""
    import api.export_tmp_sweep as export_tmp_sweep

    events: list[str] = []

    def failing_sweep():
        events.append("sweep")
        raise RuntimeError("boom at worker startup")

    def spy_run_once(self: queue_loop.WorkerLoop) -> int:
        events.append("run_once")
        return 0

    monkeypatch.setattr(export_tmp_sweep, "sweep_orphan_export_temps", failing_sweep)
    monkeypatch.setattr(queue_loop, "setup_logging", lambda: None)
    monkeypatch.setattr(queue_loop, "_default_spawn", lambda *a: None)
    monkeypatch.setattr(queue_loop.WorkerLoop, "run_once", spy_run_once)
    with caplog.at_level(logging.ERROR, logger="api.queue_loop"):
        assert queue_loop.main(["--once"]) == 0

    assert events == ["sweep", "run_once"]
    assert "[cleanup]" in caplog.text
    assert "boom at worker startup" in caplog.text


def test_sweep_keeps_recent_and_boundary_files_while_removing_aged(caplog):
    """(#1089) Only files strictly older than MIN_AGE_S are removed; recent or exact-age files stay."""
    from api.export_tmp_sweep import MIN_AGE_S, sweep_orphan_export_temps

    assert MIN_AGE_S == 3600

    out_dir = output_dir()
    out_dir.mkdir(parents=True, exist_ok=True)
    now = 1_700_000_000.0

    aged = out_dir / ".ctiparsor-export-0000000000000001.tmp"
    exact = out_dir / ".ctiparsor-export-0000000000000002.tmp"
    recent = out_dir / ".ctiparsor-export-0000000000000003.tmp"
    future = out_dir / ".ctiparsor-export-0000000000000004.tmp"

    for p in (aged, exact, recent, future):
        p.write_text("{}", encoding="utf-8")

    _age_file(aged, MIN_AGE_S + 1, now=now)
    _age_file(exact, MIN_AGE_S, now=now)
    _age_file(recent, MIN_AGE_S - 1, now=now)
    _age_file(future, -60, now=now)

    with caplog.at_level(logging.INFO, logger="api.export_tmp_sweep"):
        removed, failures = sweep_orphan_export_temps(now=now)

    assert (removed, failures) == (1, 0)
    assert not aged.exists()
    assert exact.exists()
    assert recent.exists()
    assert future.exists()
    assert "[cleanup]" in caplog.text
    assert "1" in caplog.text
    assert str(out_dir) not in caplog.text


def test_sweep_preserves_non_matching_names_dirs_symlinks_and_nested(tmp_path):
    """(#1089) Only regular files matching `^\\.ctiparsor-export-[0-9a-f]{16}\\.tmp$` at the
    top level of `output_dir()` are deleted; near-misses, checkpoints, dirs, symlinks and nested
    files stay untouched regardless of age."""
    from api.export_tmp_sweep import MIN_AGE_S, sweep_orphan_export_temps

    out_dir = output_dir()
    out_dir.mkdir(parents=True, exist_ok=True)
    now = 1_700_000_000.0
    old_age = MIN_AGE_S + 100

    valid_aged = out_dir / ".ctiparsor-export-abcdef0123456789.tmp"
    valid_aged.write_text("old", encoding="utf-8")
    _age_file(valid_aged, old_age, now=now)

    kept_files = [
        out_dir / ".ctiparsor-export-0123456789abcde.tmp",       # 15 hex chars
        out_dir / ".ctiparsor-export-0123456789abcdef0.tmp",     # 17 hex chars
        out_dir / ".ctiparsor-export-0123456789ABCDEF.tmp",      # uppercase hex
        out_dir / ".ctiparsor-export-0123456789abcdeg.tmp",      # non-hex char
        out_dir / ".ctiparsor-export-0123456789abcdef.tmp.bak",  # extra suffix
        out_dir / ".ctiparsor-export-0123456789abcdef.json",     # wrong suffix
        out_dir / ".ctiparsor-export-0123456789abcdef.tmp\n",    # trailing newline
        out_dir / "ctiparsor-export-0123456789abcdef.tmp",       # missing leading dot
        out_dir / "job123_stage3.ckpt.tmp",                      # stage3 checkpoint tmp
        out_dir / "report_job123_bundle.json",                   # real bundle
    ]
    for p in kept_files:
        p.write_text("keep", encoding="utf-8")
        _age_file(p, old_age, now=now)

    # Directory with matching name + matching file inside
    matching_dir = out_dir / ".ctiparsor-export-1111111111111111.tmp"
    matching_dir.mkdir()
    nested_in_matching_dir = matching_dir / ".ctiparsor-export-2222222222222222.tmp"
    nested_in_matching_dir.write_text("keep", encoding="utf-8")
    _age_file(nested_in_matching_dir, old_age, now=now)
    _age_file(matching_dir, old_age, now=now)

    # Normal subdirectory with matching file inside (must not recurse)
    sub_dir = out_dir / "nested"
    sub_dir.mkdir()
    nested_file = sub_dir / ".ctiparsor-export-3333333333333333.tmp"
    nested_file.write_text("keep", encoding="utf-8")
    _age_file(nested_file, old_age, now=now)

    # Symlink with matching name pointing to an external target (both must stay intact)
    target = tmp_path / "target_bundle.json"
    target.write_text("victim", encoding="utf-8")
    _age_file(target, old_age, now=now)
    symlink_file = out_dir / ".ctiparsor-export-4444444444444444.tmp"
    symlink_file.symlink_to(target)

    # Dangling symlink with matching name
    dangling_link = out_dir / ".ctiparsor-export-5555555555555555.tmp"
    dangling_link.symlink_to(tmp_path / "does_not_exist")

    removed, failures = sweep_orphan_export_temps(now=now)

    assert (removed, failures) == (1, 0)
    assert not valid_aged.exists()
    for p in kept_files:
        assert p.exists(), f"{p.name} should have been kept"
    assert matching_dir.is_dir()
    assert nested_in_matching_dir.exists()
    assert nested_file.exists()
    assert symlink_file.is_symlink()
    assert target.read_text(encoding="utf-8") == "victim"
    assert dangling_link.is_symlink()


def test_sweep_missing_output_dir_and_vanished_files(monkeypatch, caplog):
    """(#1089) Missing output_dir is a quiet no-op; FileNotFoundError between scandir
    and stat/unlink is ignored without incrementing failures."""
    from api.export_tmp_sweep import MIN_AGE_S, sweep_orphan_export_temps

    now = 1_700_000_000.0
    # 1. Absent output_dir()
    with caplog.at_level(logging.WARNING):
        assert sweep_orphan_export_temps(now=now) == (0, 0)
    assert caplog.records == []

    # 2. File vanishes between scandir and unlink, while another aged file is removed
    out_dir = output_dir()
    out_dir.mkdir(parents=True, exist_ok=True)
    vanishing = out_dir / ".ctiparsor-export-aaaaaaaaaaaaaaaa.tmp"
    survivor = out_dir / ".ctiparsor-export-bbbbbbbbbbbbbbbb.tmp"
    vanishing.write_text("{}", encoding="utf-8")
    survivor.write_text("{}", encoding="utf-8")
    _age_file(vanishing, MIN_AGE_S + 10, now=now)
    _age_file(survivor, MIN_AGE_S + 10, now=now)

    real_unlink = os.unlink

    def race_unlink(path, *, dir_fd=None):
        if dir_fd is not None and path == vanishing.name:
            real_unlink(path, dir_fd=dir_fd)
            raise FileNotFoundError(2, "No such file or directory", path)
        return real_unlink(path, dir_fd=dir_fd)

    monkeypatch.setattr(os, "unlink", race_unlink)
    with caplog.at_level(logging.ERROR):
        removed, failures = sweep_orphan_export_temps(now=now)

    assert (removed, failures) == (1, 0)
    assert not vanishing.exists()
    assert not survivor.exists()
    assert caplog.records == []


def test_sweep_handles_stat_vanished_and_stat_oserror(monkeypatch, caplog):
    """(#1089) FileNotFoundError during stat is ignored; other stat OSErrors are logged
    on one line with only the entry name, counted as failures, and do not stop other entries."""
    from api.export_tmp_sweep import MIN_AGE_S, sweep_orphan_export_temps

    out_dir = output_dir()
    out_dir.mkdir(parents=True, exist_ok=True)
    now = 1_700_000_000.0
    vanished = out_dir / ".ctiparsor-export-1111111111111111.tmp"
    bad = out_dir / ".ctiparsor-export-2222222222222222.tmp"
    survivor = out_dir / ".ctiparsor-export-eeeeeeeeeeeeeeee.tmp"
    for p in (vanished, bad, survivor):
        p.write_text("{}", encoding="utf-8")
        _age_file(p, MIN_AGE_S + 10, now=now)

    real_stat = os.stat

    def fake_stat(path, *, dir_fd=None, follow_symlinks=True):
        if dir_fd is not None and path == vanished.name:
            raise FileNotFoundError(2, "gone", path)
        if dir_fd is not None and path == bad.name:
            raise PermissionError(13, "denied\nforged line", path)
        return real_stat(path, dir_fd=dir_fd, follow_symlinks=follow_symlinks)

    monkeypatch.setattr(os, "stat", fake_stat)

    with caplog.at_level(logging.INFO, logger="api.export_tmp_sweep"):
        removed, failures = sweep_orphan_export_temps(now=now)

    assert (removed, failures) == (1, 1)
    assert not survivor.exists()
    assert vanished.exists()
    assert bad.exists()
    err_msgs = [r.message for r in caplog.records if r.levelno == logging.ERROR]
    assert len(err_msgs) == 1
    assert "[cleanup]" in err_msgs[0]
    assert bad.name in err_msgs[0]
    assert "denied\\nforged line" in err_msgs[0]
    assert "\n" not in err_msgs[0]
    assert str(out_dir) not in err_msgs[0]


def test_sweep_logs_and_counts_permission_failure_and_continues(monkeypatch, caplog):
    """(#1089) An unlink PermissionError is logged under [cleanup] on one line with only
    the filename, counted, and the remaining orphan files are still removed."""
    from api.export_tmp_sweep import MIN_AGE_S, sweep_orphan_export_temps

    out_dir = output_dir()
    out_dir.mkdir(parents=True, exist_ok=True)
    now = 1_700_000_000.0

    locked = out_dir / ".ctiparsor-export-cccccccccccccccc.tmp"
    removable = out_dir / ".ctiparsor-export-dddddddddddddddd.tmp"
    locked.write_text("{}", encoding="utf-8")
    removable.write_text("{}", encoding="utf-8")
    _age_file(locked, MIN_AGE_S + 10, now=now)
    _age_file(removable, MIN_AGE_S + 10, now=now)

    real_unlink = os.unlink

    def deny_locked(path, *, dir_fd=None):
        if dir_fd is not None and path == locked.name:
            raise PermissionError(13, "Permission denied\nforged", path)
        return real_unlink(path, dir_fd=dir_fd)

    monkeypatch.setattr(os, "unlink", deny_locked)
    with caplog.at_level(logging.INFO, logger="api.export_tmp_sweep"):
        removed, failures = sweep_orphan_export_temps(now=now)

    assert (removed, failures) == (1, 1)
    assert locked.exists()
    assert not removable.exists()
    err_msgs = [r.message for r in caplog.records if r.levelno == logging.ERROR]
    assert len(err_msgs) == 1
    assert "[cleanup]" in err_msgs[0]
    assert locked.name in err_msgs[0]
    assert "Permission denied\\nforged" in err_msgs[0]
    assert "\n" not in err_msgs[0]
    assert str(out_dir) not in err_msgs[0]
    assert any(
        r.levelno == logging.INFO and "[cleanup]" in r.message and "1" in r.message and str(out_dir) not in r.message
        for r in caplog.records
    )


def test_sweep_logs_unreadable_output_dir(caplog):
    """(#1089) An unreadable output_dir() is logged under [cleanup] without leaking path and does not raise."""
    from api.export_tmp_sweep import sweep_orphan_export_temps

    out_dir = output_dir()
    out_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(out_dir, 0o000)
    try:
        with caplog.at_level(logging.ERROR, logger="api.export_tmp_sweep"):
            removed, failures = sweep_orphan_export_temps()
    finally:
        os.chmod(out_dir, 0o755)

    assert (removed, failures) == (0, 1)
    assert any(
        r.levelno == logging.ERROR and "[cleanup]" in r.message and str(out_dir) not in r.message
        for r in caplog.records
    )


@pytest.mark.parametrize("count", [1, 5000])
def test_sweep_volume_1_and_5000_files(count: int):
    """(#1089) Volume: 1 and 5,000 aged orphan temp files are handled cleanly, leaving non-matching files."""
    from api.export_tmp_sweep import MIN_AGE_S, sweep_orphan_export_temps

    out_dir = output_dir()
    out_dir.mkdir(parents=True, exist_ok=True)
    now = 1_700_000_000.0
    old_ts = now - (MIN_AGE_S + 10)

    keeper = out_dir / "job_stage3.ckpt.tmp"
    keeper.write_text("keep", encoding="utf-8")
    os.utime(keeper, (old_ts, old_ts))

    for i in range(count):
        p = out_dir / f".ctiparsor-export-{i:016x}.tmp"
        p.touch()
        os.utime(p, (old_ts, old_ts))

    removed, failures = sweep_orphan_export_temps(now=now)

    assert (removed, failures) == (count, 0)
    assert [p.name for p in out_dir.iterdir()] == ["job_stage3.ckpt.tmp"]


def test_stage5_exports_matching_prefix_and_regex(tmp_path):
    """(#1089) stage5_validation exposes the exact prefix/regex used by stage_export."""
    from pipeline.stage5_validation import (
        EXPORT_TMP_PREFIX,
        EXPORT_TMP_RE,
        EXPORT_TMP_SUFFIX,
        VALIDATED,
        ValidationResult,
        stage_export,
    )

    tmp, _ = stage_export("{}", str(tmp_path / "bundle.json"), ValidationResult(VALIDATED))
    name = Path(tmp).name
    assert name.startswith(EXPORT_TMP_PREFIX)
    assert name.endswith(EXPORT_TMP_SUFFIX)
    assert EXPORT_TMP_RE.fullmatch(name)


@pytest.mark.parametrize("bad_min_age", [-1, float("nan"), float("inf"), float("-inf")])
def test_sweep_rejects_invalid_min_age(bad_min_age: float):
    """(#1089) Negative or non-finite min_age_s fails fast without touching fresh temp files."""
    from api.export_tmp_sweep import sweep_orphan_export_temps

    out_dir = output_dir()
    out_dir.mkdir(parents=True, exist_ok=True)
    fresh = out_dir / ".ctiparsor-export-0123456789abcdef.tmp"
    fresh.write_text("fresh", encoding="utf-8")

    with pytest.raises(ValueError):
        sweep_orphan_export_temps(min_age_s=bad_min_age)

    assert fresh.exists()


@pytest.mark.parametrize("bad_now", [float("nan"), float("inf"), float("-inf")])
def test_sweep_rejects_non_finite_now_without_touching_fresh_file(bad_now: float):
    """(#1089) Passing nan or +/-inf for `now` must raise ValueError instead of
    bypassing the age guard and deleting a brand-new temp file."""
    from api.export_tmp_sweep import sweep_orphan_export_temps

    out_dir = output_dir()
    out_dir.mkdir(parents=True, exist_ok=True)
    fresh = out_dir / ".ctiparsor-export-0123456789abcdef.tmp"
    fresh.write_text("fresh", encoding="utf-8")

    with pytest.raises(ValueError):
        sweep_orphan_export_temps(now=bad_now)

    assert fresh.exists()


def test_sweep_through_symlinked_output_dir_and_extra_hostile_entries(tmp_path, monkeypatch):
    """(#1089) Docker mounts output/ as a symlink into /app/state/output. Inside output/,
    FIFOs, symlinks to directories, Unicode digit lookalikes, and uppercase .TMP must stay."""
    from api.export_tmp_sweep import MIN_AGE_S, sweep_orphan_export_temps

    real_out = tmp_path / "real_state_output"
    real_out.mkdir()
    link_out = tmp_path / "symlink_output"
    link_out.symlink_to(real_out)
    monkeypatch.setenv("CTIPARSOR_OUTPUT_DIR", str(link_out))

    now = 1_700_000_000.0
    old_age = MIN_AGE_S + 100

    aged = real_out / ".ctiparsor-export-abcdef0123456789.tmp"
    aged.write_text("old", encoding="utf-8")
    _age_file(aged, old_age, now=now)

    fifo = real_out / ".ctiparsor-export-6666666666666666.tmp"
    os.mkfifo(fifo)
    _age_file(fifo, old_age, now=now)

    dir_target = tmp_path / "dir_target"
    dir_target.mkdir()
    (dir_target / "keep.txt").write_text("keep", encoding="utf-8")
    dir_link = real_out / ".ctiparsor-export-7777777777777777.tmp"
    dir_link.symlink_to(dir_target)

    keepers = [
        real_out / ".ctiparsor-export-\u0660123456789abcdef.tmp",  # Arabic-Indic digit
        real_out / ".ctiparsor-export-0123456789abcdef.TMP",       # uppercase suffix
        real_out / ".ctiparsor-export-0123456789abcdef.tmp.tmp",   # double .tmp
        real_out / " .ctiparsor-export-0123456789abcdef.tmp",      # leading space
        real_out / "abcd_stage3.ckpt.tmp",                         # stage3 ckpt tmp
    ]
    for k in keepers:
        k.write_text("keep", encoding="utf-8")
        _age_file(k, old_age, now=now)

    removed, failures = sweep_orphan_export_temps(now=now)
    assert (removed, failures) == (1, 0)
    assert not aged.exists()
    assert fifo.exists()
    assert dir_link.is_symlink()
    assert (dir_target / "keep.txt").exists()
    for k in keepers:
        assert k.exists(), f"{k.name!r} was deleted!"


def test_sweep_readonly_dir_real_permission_error(caplog):
    """(#1089) Real chmod 0o555 on output_dir allows scandir/lstat but causes real PermissionError on unlink."""
    from api.export_tmp_sweep import MIN_AGE_S, sweep_orphan_export_temps

    out_dir = output_dir()
    out_dir.mkdir(parents=True, exist_ok=True)
    now = 1_700_000_000.0
    f1 = out_dir / ".ctiparsor-export-1111111111111111.tmp"
    f1.write_text("x", encoding="utf-8")
    _age_file(f1, MIN_AGE_S + 10, now=now)

    os.chmod(out_dir, 0o555)
    try:
        with caplog.at_level(logging.ERROR, logger="api.export_tmp_sweep"):
            removed, failures = sweep_orphan_export_temps(now=now)
    finally:
        os.chmod(out_dir, 0o755)

    assert (removed, failures) == (0, 1)
    assert f1.exists()
    assert any(
        r.levelno == logging.ERROR and "[cleanup]" in r.message and f1.name in r.message
        for r in caplog.records
    )


def test_sweep_if_due_still_deletes_expired_jobs_when_output_dir_unreadable(temp_db, monkeypatch, caplog):
    """(#1089) Unreadable output_dir during sweep_if_due logs [cleanup] error and does NOT block sweep_expired_jobs."""
    out_dir = output_dir()
    out_dir.mkdir(parents=True, exist_ok=True)
    old_ts = (datetime.now(timezone.utc) - timedelta(days=10)).isoformat()
    with temp_db.get_conn() as conn:
        conn.execute(
            "INSERT INTO jobs (id, original_filename, status, created_at, updated_at) VALUES (?,?,?,?,?)",
            ("expired-1", "old.txt", "completed", old_ts, old_ts),
        )
        conn.commit()

    monkeypatch.setattr("api.routes.jobs.JOB_RETENTION_DAYS", 1)
    loop = queue_loop.WorkerLoop(max_concurrent=1, spawn=lambda *a: None)
    os.chmod(out_dir, 0o000)
    try:
        with caplog.at_level(logging.ERROR, logger="api.export_tmp_sweep"):
            deleted = loop.sweep_if_due(time.monotonic() + queue_loop.RETENTION_SWEEP_S + 1)
    finally:
        os.chmod(out_dir, 0o755)

    assert deleted == 1
    assert temp_db.get_conn().execute("SELECT COUNT(*) FROM jobs WHERE id='expired-1'").fetchone()[0] == 0
    assert "[cleanup]" in caplog.text


@pytest.mark.parametrize("bad_bool", [True, False])
def test_sweep_rejects_bool_for_min_age_and_now(bad_bool: bool):
    """(#1089) Booleans are ints in Python and must raise ValueError instead of
    acting as min_age_s=0/1 or now=0/1."""
    from api.export_tmp_sweep import sweep_orphan_export_temps

    out_dir = output_dir()
    out_dir.mkdir(parents=True, exist_ok=True)
    fresh = out_dir / ".ctiparsor-export-0123456789abcdef.tmp"
    fresh.write_text("fresh", encoding="utf-8")

    with pytest.raises(ValueError):
        sweep_orphan_export_temps(min_age_s=bad_bool)
    with pytest.raises(ValueError):
        sweep_orphan_export_temps(now=bad_bool)

    assert fresh.exists()


def _run_concurrent_dir_swap(tmp_path: Path, monkeypatch, dir_a: Path, dir_b: Path, now: float) -> None:
    from api.export_tmp_sweep import sweep_orphan_export_temps

    link_out = tmp_path / "output"
    link_out.symlink_to(dir_a)
    monkeypatch.setenv("CTIPARSOR_OUTPUT_DIR", str(link_out))

    stop = threading.Event()
    started = threading.Event()

    def flipper() -> None:
        i = 0
        while not stop.is_set():
            nxt = tmp_path / "output.next"
            try:
                nxt.unlink()
            except FileNotFoundError:
                pass
            nxt.symlink_to(dir_b if (i % 2 == 0) else dir_a)
            os.replace(nxt, link_out)
            if i == 0:
                started.set()
            i += 1

    thread = threading.Thread(target=flipper, daemon=True)
    thread.start()
    started.wait(timeout=2.0)
    try:
        for _ in range(3):
            if not list(dir_a.iterdir()):
                break
            sweep_orphan_export_temps(now=now)
    finally:
        stop.set()
        thread.join(timeout=2.0)


def test_toctou_symlinked_output_dir_swap_deletes_fresh_files_in_other_dir(tmp_path, monkeypatch):
    """(#1089) Pinning output_dir() with dir_fd prevents concurrent output/ symlink
    swaps between scandir/stat and unlink from deleting fresh files in dir_b."""
    from api.export_tmp_sweep import MIN_AGE_S

    dir_a = tmp_path / "dir_a"
    dir_b = tmp_path / "dir_b"
    dir_a.mkdir()
    dir_b.mkdir()
    now = 1_700_000_000.0
    count = 300

    for i in range(count):
        name = f".ctiparsor-export-{i:016x}.tmp"
        aged = dir_a / name
        aged.write_text("old", encoding="utf-8")
        os.utime(aged, (now - MIN_AGE_S - 100, now - MIN_AGE_S - 100))

        fresh = dir_b / name
        fresh.write_text("fresh", encoding="utf-8")
        os.utime(fresh, (now - 1, now - 1))

    _run_concurrent_dir_swap(tmp_path, monkeypatch, dir_a, dir_b, now)

    remaining = list(dir_b.iterdir())
    assert len(remaining) == count, (
        f"TOCTOU deleted {count - len(remaining)}/{count} fresh file(s) from dir_b"
    )


def test_toctou_symlinked_output_dir_swap_deletes_symlinks_in_other_dir(tmp_path, monkeypatch):
    """(#1089) Pinning output_dir() with dir_fd prevents concurrent output/ symlink
    swaps between scandir/stat and unlink from deleting symlinks in dir_b."""
    from api.export_tmp_sweep import MIN_AGE_S

    dir_a = tmp_path / "dir_a"
    dir_b = tmp_path / "dir_b"
    dir_a.mkdir()
    dir_b.mkdir()
    victim = tmp_path / "victim.txt"
    victim.write_text("keep", encoding="utf-8")
    now = 1_700_000_000.0
    count = 300

    for i in range(count):
        name = f".ctiparsor-export-{i:016x}.tmp"
        aged = dir_a / name
        aged.write_text("old", encoding="utf-8")
        os.utime(aged, (now - MIN_AGE_S - 100, now - MIN_AGE_S - 100))

        link = dir_b / name
        link.symlink_to(victim)

    _run_concurrent_dir_swap(tmp_path, monkeypatch, dir_a, dir_b, now)

    remaining = list(dir_b.iterdir())
    assert len(remaining) == count, (
        f"TOCTOU deleted {count - len(remaining)}/{count} symlink(s) from dir_b"
    )
    assert all(p.is_symlink() for p in remaining)
    assert victim.read_text(encoding="utf-8") == "keep"
