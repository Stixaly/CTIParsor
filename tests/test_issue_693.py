"""Tests for the atomic drop-folder inbox and quarantine contract (#693)."""
from __future__ import annotations

import errno
import json
import os
import shutil
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import pytest

from pipeline.inbox_drop import (
    DEFAULT_ALLOWED_EXTENSIONS,
    DEFAULT_MAX_FILE_BYTES,
    INBOX_SCHEMA_VERSION,
    DepositReceipt,
    InboxConfig,
    InboxDropProcessor,
    InboxLayout,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
WORKER_SCRIPT = REPO_ROOT / "scripts" / "inbox_drop_worker.py"


def _make_fake_enqueue(calls: list[tuple[Path, dict[str, Any]]] | None = None):
    counter = 0

    def enqueue(claim_path: Path, metadata: dict[str, Any]) -> str:
        nonlocal counter
        counter += 1
        job_id = f"job-{counter:04d}-{metadata['sha256'][:8]}"
        if calls is not None:
            calls.append((claim_path, dict(metadata)))
        return job_id

    return enqueue


def _usage_tuple(free: int) -> shutil._ntuple_diskusage:
    return shutil._ntuple_diskusage(total=free * 2, used=free, free=free)


def test_partial_and_hidden_files_are_skipped_without_touching_incoming(tmp_path: Path) -> None:
    calls: list[tuple[Path, dict[str, Any]]] = []
    config = InboxConfig(root_dir=tmp_path / "inbox", worker_id="w1", deposit_mode="atomic_rename")
    processor = InboxDropProcessor(config, _make_fake_enqueue(calls))

    (processor.layout.incoming / "report.pdf.part").write_bytes(b"partial")
    (processor.layout.incoming / "notes.txt.tmp").write_bytes(b"temp")
    (processor.layout.incoming / ".hidden.pdf").write_bytes(b"staging")

    receipts = processor.process_once()
    assert len(receipts) == 3
    assert all(r.status == "skipped_partial" for r in receipts)
    assert not calls
    assert sorted(p.name for p in processor.layout.incoming.iterdir()) == [
        ".hidden.pdf",
        "notes.txt.tmp",
        "report.pdf.part",
    ]

    ready_config = InboxConfig(root_dir=tmp_path / "ready_inbox", worker_id="w1", deposit_mode="ready_marker")
    ready_calls: list[tuple[Path, dict[str, Any]]] = []
    ready_proc = InboxDropProcessor(ready_config, _make_fake_enqueue(ready_calls))
    (ready_proc.layout.incoming / "advisory.txt").write_text("awaiting marker", encoding="utf-8")

    ready_receipts = ready_proc.process_once()
    assert len(ready_receipts) == 1
    assert ready_receipts[0].status == "skipped_partial"
    assert ready_receipts[0].reason_code == "missing_ready_marker"
    assert (ready_proc.layout.incoming / "advisory.txt").exists()
    assert not ready_calls


def test_atomic_rename_and_ready_marker_deposits_enqueue_and_move_to_done(tmp_path: Path) -> None:
    calls: list[tuple[Path, dict[str, Any]]] = []
    config = InboxConfig(
        root_dir=tmp_path / "atomic",
        worker_id="w1",
        deposit_mode="atomic_rename",
        actor_identity="feed-alpha",
        default_tlp="TLP:GREEN",
    )
    processor = InboxDropProcessor(config, _make_fake_enqueue(calls))

    staging = processor.layout.incoming / ".advisory.txt.staging"
    target = processor.layout.incoming / "advisory.txt"
    staging.write_text("atomic threat advisory", encoding="utf-8")
    os.replace(staging, target)

    receipts = processor.process_once()
    assert len(receipts) == 1
    receipt = receipts[0]
    assert receipt.status == "enqueued"
    assert receipt.actor_identity == "feed-alpha"
    assert receipt.tlp == "TLP:GREEN"
    assert receipt.job_id is not None
    assert not target.exists()
    assert (processor.layout.done / "advisory.txt").exists()
    assert len(calls) == 1
    assert calls[0][1]["actor_identity"] == "feed-alpha"
    assert calls[0][1]["tlp"] == "TLP:GREEN"

    ready_config = InboxConfig(
        root_dir=tmp_path / "ready",
        worker_id="w2",
        deposit_mode="ready_marker",
        actor_identity="feed-beta",
        default_tlp="TLP:AMBER",
    )
    ready_calls: list[tuple[Path, dict[str, Any]]] = []
    ready_proc = InboxDropProcessor(ready_config, _make_fake_enqueue(ready_calls))
    (ready_proc.layout.incoming / "brief.md").write_text("# Brief\ncontent", encoding="utf-8")
    (ready_proc.layout.incoming / "brief.md.ready").write_text("", encoding="utf-8")

    ready_receipts = ready_proc.process_once()
    assert len(ready_receipts) == 1
    assert ready_receipts[0].status == "enqueued"
    assert (ready_proc.layout.done / "brief.md").exists()
    assert not (ready_proc.layout.incoming / "brief.md").exists()
    assert not (ready_proc.layout.incoming / "brief.md.ready").exists()
    assert len(ready_calls) == 1


def test_per_file_tlp_sidecar_valid_and_invalid(tmp_path: Path) -> None:
    calls: list[tuple[Path, dict[str, Any]]] = []
    config = InboxConfig(root_dir=tmp_path / "inbox", worker_id="w1", default_tlp="TLP:AMBER")
    processor = InboxDropProcessor(config, _make_fake_enqueue(calls))

    (processor.layout.incoming / "red.txt").write_text("restricted intel", encoding="utf-8")
    (processor.layout.incoming / "red.txt.tlp").write_text("tlp:red\n", encoding="utf-8")

    (processor.layout.incoming / "bad.txt").write_text("invalid sidecar intel", encoding="utf-8")
    (processor.layout.incoming / "bad.txt.tlp").write_text("TLP:PURPLE\n", encoding="utf-8")

    receipts = {r.filename: r for r in processor.process_once()}
    assert receipts["red.txt"].status == "enqueued"
    assert receipts["red.txt"].tlp == "TLP:RED"
    assert (processor.layout.done / "red.txt").exists()
    assert not (processor.layout.incoming / "red.txt.tlp").exists()

    assert receipts["bad.txt"].status == "rejected"
    assert receipts["bad.txt"].reason_code == "invalid_tlp_sidecar"
    assert (processor.layout.rejected / "bad.txt").exists()
    reason = json.loads((processor.layout.rejected / "bad.txt.reason.json").read_text(encoding="utf-8"))
    assert reason["reason_code"] == "invalid_tlp_sidecar"
    assert len(calls) == 1
    assert calls[0][1]["tlp"] == "TLP:RED"


def test_concurrent_workers_enqueue_each_file_exactly_once(tmp_path: Path) -> None:
    root = tmp_path / "shared"
    enqueued_digests: list[str] = []
    lock_free_append_target = root / "test_calls.txt"

    def shared_enqueue(claim_path: Path, metadata: dict[str, Any]) -> str:
        digest = str(metadata["sha256"])
        enqueued_digests.append(digest)
        with lock_free_append_target.open("a", encoding="utf-8") as handle:
            handle.write(f"{metadata['original_name']}:{digest}\n")
        return f"job-{digest[:10]}"

    cfg1 = InboxConfig(root_dir=root, worker_id="worker-a")
    cfg2 = InboxConfig(root_dir=root, worker_id="worker-b")
    p1 = InboxDropProcessor(cfg1, shared_enqueue)
    p2 = InboxDropProcessor(cfg2, shared_enqueue)

    for idx in range(12):
        (p1.layout.incoming / f"report_{idx:02d}.txt").write_text(f"unique report body {idx}", encoding="utf-8")

    with ThreadPoolExecutor(max_workers=2) as pool:
        f1 = pool.submit(p1.process_once)
        f2 = pool.submit(p2.process_once)
        r1 = f1.result()
        r2 = f2.result()

    all_enqueued = [r for r in (*r1, *r2) if r.status == "enqueued"]
    assert len(all_enqueued) == 12
    assert len(enqueued_digests) == 12
    assert len(set(enqueued_digests)) == 12
    assert list(p1.layout.incoming.iterdir()) == []
    assert list(p1.layout.processing.iterdir()) == []
    assert len(list(p1.layout.done.iterdir())) == 12


def test_crash_before_enqueue_preserves_and_recovers_to_incoming(tmp_path: Path) -> None:
    now = [1_000.0]

    def failing_enqueue(claim_path: Path, metadata: dict[str, Any]) -> str:
        raise RuntimeError("simulated worker crash before enqueue")

    config = InboxConfig(root_dir=tmp_path / "inbox", worker_id="w1", claim_stale_seconds=60.0)
    crashing_proc = InboxDropProcessor(config, failing_enqueue, clock_fn=lambda: now[0])
    (crashing_proc.layout.incoming / "report.txt").write_text("must not be lost", encoding="utf-8")

    with pytest.raises(RuntimeError, match="simulated worker crash"):
        crashing_proc.process_once()

    assert not (crashing_proc.layout.incoming / "report.txt").exists()
    processing_files = sorted(p.name for p in crashing_proc.layout.processing.iterdir())
    assert len(processing_files) == 2
    assert any(name.endswith(".meta.json") for name in processing_files)

    # Not stale yet -> no recovery.
    assert crashing_proc.recover_stale_claims(now_epoch=1_030.0) == []

    # Advance past stale threshold -> returns to incoming/.
    recovered = crashing_proc.recover_stale_claims(now_epoch=1_100.0)
    assert len(recovered) == 1
    assert recovered[0].status == "recovered"
    assert recovered[0].reason_code == "returned_to_incoming"
    assert (crashing_proc.layout.incoming / "report.txt").exists()
    assert list(crashing_proc.layout.processing.iterdir()) == []

    calls: list[tuple[Path, dict[str, Any]]] = []
    healthy_proc = InboxDropProcessor(config, _make_fake_enqueue(calls), clock_fn=lambda: 1_105.0)
    replay_receipts = healthy_proc.process_once()
    assert len(replay_receipts) == 1
    assert replay_receipts[0].status == "enqueued"
    assert (healthy_proc.layout.done / "report.txt").exists()
    assert len(calls) == 1


def test_crash_after_enqueue_completes_move_to_done_without_reenqueue(tmp_path: Path) -> None:
    calls: list[tuple[Path, dict[str, Any]]] = []
    config = InboxConfig(root_dir=tmp_path / "inbox", worker_id="w1", claim_stale_seconds=60.0)
    processor = InboxDropProcessor(config, _make_fake_enqueue(calls), clock_fn=lambda: 2_000.0)

    claim_name = "incident.w1.abcdef123456.claim.txt"
    claim_path = processor.layout.processing / claim_name
    claim_path.write_text("already enqueued content", encoding="utf-8")
    meta_path = processor.layout.processing / f"{claim_name}.meta.json"
    meta_path.write_text(
        json.dumps(
            {
                "schema_version": INBOX_SCHEMA_VERSION,
                "original_name": "incident.txt",
                "claim_filename": claim_name,
                "worker_id": "w1",
                "claimed_at": "2026-01-01T00:00:00+00:00",
                "claimed_at_epoch": 1_000.0,
                "actor_identity": "inbox-drop",
                "tlp": "TLP:AMBER",
                "sha256": "a" * 64,
                "size_bytes": 24,
                "enqueued_job_id": "job-existing-999",
                "ready_marker_name": None,
                "tlp_sidecar_name": None,
            }
        ),
        encoding="utf-8",
    )

    recovered = processor.recover_stale_claims(now_epoch=1_200.0)
    assert len(recovered) == 1
    assert recovered[0].status == "recovered"
    assert recovered[0].reason_code == "completed_after_enqueue_crash"
    assert recovered[0].job_id == "job-existing-999"
    assert (processor.layout.done / "incident.txt").exists()
    assert list(processor.layout.processing.iterdir()) == []
    assert not calls


def test_duplicate_content_is_rejected_with_prior_job_id(tmp_path: Path) -> None:
    calls: list[tuple[Path, dict[str, Any]]] = []
    config = InboxConfig(root_dir=tmp_path / "inbox", worker_id="w1")
    processor = InboxDropProcessor(config, _make_fake_enqueue(calls))

    payload = b"identical advisory body for dedup"
    (processor.layout.incoming / "first.txt").write_bytes(payload)
    first_receipts = processor.process_once()
    assert len(first_receipts) == 1
    assert first_receipts[0].status == "enqueued"
    prior_job_id = first_receipts[0].job_id
    assert prior_job_id is not None

    (processor.layout.incoming / "second_copy.txt").write_bytes(payload)
    second_receipts = processor.process_once()
    assert len(second_receipts) == 1
    dup = second_receipts[0]
    assert dup.status == "duplicate"
    assert dup.reason_code == "duplicate_content"
    assert dup.job_id == prior_job_id
    assert len(calls) == 1
    assert (processor.layout.rejected / "second_copy.txt").exists()
    reason = json.loads((processor.layout.rejected / "second_copy.txt.reason.json").read_text(encoding="utf-8"))
    assert reason["prior_job_id"] == prior_job_id
    assert reason["sha256"] == dup.sha256


def test_hostile_files_symlinks_extensions_empty_oversized_and_subdirs(tmp_path: Path) -> None:
    secret_target = tmp_path / "secret_outside.txt"
    secret_target.write_text("TOP SECRET", encoding="utf-8")

    calls: list[tuple[Path, dict[str, Any]]] = []
    config = InboxConfig(
        root_dir=tmp_path / "inbox",
        worker_id="w1",
        max_file_bytes=32,
        allowed_extensions=DEFAULT_ALLOWED_EXTENSIONS,
        recursive=False,
    )
    processor = InboxDropProcessor(config, _make_fake_enqueue(calls))

    os.symlink(secret_target, processor.layout.incoming / "evil_link.txt")
    (processor.layout.incoming / "payload.exe").write_bytes(b"MZ...")
    (processor.layout.incoming / "script.sh").write_text("#!/bin/sh\necho hi\n", encoding="utf-8")
    (processor.layout.incoming / "empty.txt").write_bytes(b"")
    (processor.layout.incoming / "huge.txt").write_bytes(b"x" * 64)
    subdir = processor.layout.incoming / "nested"
    subdir.mkdir()
    (subdir / "hidden_inside.txt").write_text("must not be read", encoding="utf-8")

    receipts = {r.filename: r for r in processor.process_once()}
    assert not calls

    assert receipts["evil_link.txt"].status == "rejected"
    assert receipts["evil_link.txt"].reason_code == "symlink_refused"
    assert secret_target.exists()
    assert secret_target.read_text(encoding="utf-8") == "TOP SECRET"
    assert os.path.islink(processor.layout.rejected / "evil_link.txt")
    assert (processor.layout.rejected / "evil_link.txt.reason.json").exists()

    assert receipts["payload.exe"].reason_code == "disallowed_extension"
    assert receipts["script.sh"].reason_code == "disallowed_extension"
    assert receipts["empty.txt"].reason_code == "empty_file"
    assert receipts["huge.txt"].reason_code == "file_too_large"

    assert receipts["nested"].status == "rejected"
    assert receipts["nested"].reason_code == "subdirectory_not_allowed"
    assert subdir.is_dir()
    assert (subdir / "hidden_inside.txt").exists()
    assert (processor.layout.rejected / "nested.reason.json").exists()


def test_disk_full_protection_proactive_and_enospc(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[Path, dict[str, Any]]] = []
    config = InboxConfig(root_dir=tmp_path / "low_disk", worker_id="w1", min_free_bytes=1024)
    low_proc = InboxDropProcessor(config, _make_fake_enqueue(calls), disk_usage_fn=lambda _: _usage_tuple(100))
    source = low_proc.layout.incoming / "report.txt"
    source.write_text("keep me safe", encoding="utf-8")

    receipts = low_proc.process_once()
    assert len(receipts) == 1
    assert receipts[0].status == "deferred_disk_full"
    assert receipts[0].reason_code == "insufficient_disk_space"
    assert source.exists()
    assert not calls

    # Simulate OSError(errno.ENOSPC) during enqueue/write.
    enospc_cfg = InboxConfig(root_dir=tmp_path / "enospc", worker_id="w1", min_free_bytes=0)

    def enospc_enqueue(claim_path: Path, metadata: dict[str, Any]) -> str:
        raise OSError(errno.ENOSPC, "No space left on device")

    enospc_proc = InboxDropProcessor(enospc_cfg, enospc_enqueue, disk_usage_fn=lambda _: _usage_tuple(10_000_000))
    enospc_source = enospc_proc.layout.incoming / "report2.txt"
    enospc_source.write_text("do not delete on enospc", encoding="utf-8")

    enospc_receipts = enospc_proc.process_once()
    assert len(enospc_receipts) == 1
    assert enospc_receipts[0].status == "deferred_disk_full"
    assert enospc_receipts[0].reason_code == "enospc"
    assert enospc_source.exists()
    assert enospc_source.read_text(encoding="utf-8") == "do not delete on enospc"
    assert list(enospc_proc.layout.processing.iterdir()) == []


def test_config_and_receipt_validation(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="worker_id"):
        InboxConfig(root_dir=tmp_path, worker_id="   ")
    with pytest.raises(ValueError, match="actor_identity"):
        InboxConfig(root_dir=tmp_path, worker_id="w1", actor_identity="")
    with pytest.raises(ValueError, match="default_tlp"):
        InboxConfig(root_dir=tmp_path, worker_id="w1", default_tlp="TLP:INVALID")
    with pytest.raises(ValueError, match="deposit_mode"):
        InboxConfig(root_dir=tmp_path, worker_id="w1", deposit_mode="sleep_2s")
    with pytest.raises(ValueError, match="max_file_bytes"):
        InboxConfig(root_dir=tmp_path, worker_id="w1", max_file_bytes=-1)
    with pytest.raises(ValueError, match="claim_stale_seconds"):
        InboxConfig(root_dir=tmp_path, worker_id="w1", claim_stale_seconds=0)

    cfg = InboxConfig(root_dir=tmp_path, worker_id="w1", max_file_bytes=DEFAULT_MAX_FILE_BYTES)
    assert cfg.to_dict()["schema_version"] == INBOX_SCHEMA_VERSION
    layout = InboxLayout(tmp_path)
    assert layout.to_dict()["root_dir"] == str(tmp_path)

    with pytest.raises(ValueError, match="Invalid status"):
        DepositReceipt(
            filename="a.txt",
            status="unknown",
            reason_code="x",
            sha256=None,
            size_bytes=None,
            actor_identity="inbox-drop",
            tlp="TLP:AMBER",
            job_id=None,
            source_path=str(tmp_path / "a.txt"),
            destination_path=None,
            worker_id="w1",
            processed_at="2026-01-01T00:00:00+00:00",
        )


def test_cli_dry_run_real_run_and_recover_stale(tmp_path: Path) -> None:
    root = tmp_path / "cli_inbox"
    incoming = root / "incoming"
    incoming.mkdir(parents=True)
    (incoming / "report.txt").write_text("cli smoke report", encoding="utf-8")

    dry = subprocess.run(
        [
            sys.executable,
            str(WORKER_SCRIPT),
            "--root",
            str(root),
            "--worker-id",
            "cli-w1",
            "--tlp",
            "TLP:GREEN",
            "--actor",
            "cli-actor",
            "--dry-run",
            "--json",
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    dry_payload = json.loads(dry.stdout)
    assert dry_payload["dry_run"] is True
    assert len(dry_payload["receipts"]) == 1
    assert dry_payload["receipts"][0]["status"] == "enqueued"
    assert dry_payload["receipts"][0]["reason_code"] == "dry_run_ready"
    assert (incoming / "report.txt").exists()

    # Stage a stale unenqueued claim in processing/ and recover it via --recover-stale.
    processing = root / "processing"
    processing.mkdir(parents=True, exist_ok=True)
    stale_claim = "stale.cli-w1.deadbeef1234.claim.txt"
    (processing / stale_claim).write_text("stale report content", encoding="utf-8")
    (processing / f"{stale_claim}.meta.json").write_text(
        json.dumps(
            {
                "schema_version": INBOX_SCHEMA_VERSION,
                "original_name": "stale.txt",
                "claim_filename": stale_claim,
                "worker_id": "cli-w1",
                "claimed_at": "2020-01-01T00:00:00+00:00",
                "claimed_at_epoch": 1.0,
                "actor_identity": "cli-actor",
                "tlp": "TLP:AMBER",
                "sha256": "b" * 64,
                "size_bytes": 20,
                "enqueued_job_id": None,
            }
        ),
        encoding="utf-8",
    )

    real = subprocess.run(
        [
            sys.executable,
            str(WORKER_SCRIPT),
            "--root",
            str(root),
            "--worker-id",
            "cli-w1",
            "--tlp",
            "TLP:GREEN",
            "--actor",
            "cli-actor",
            "--stale-seconds",
            "10",
            "--recover-stale",
            "--json",
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    real_payload = json.loads(real.stdout)
    assert len(real_payload["recovered"]) == 1
    assert real_payload["recovered"][0]["reason_code"] == "returned_to_incoming"
    statuses = {r["filename"]: r["status"] for r in real_payload["receipts"]}
    assert statuses == {"report.txt": "enqueued", "stale.txt": "enqueued"}
    assert (root / "done" / "report.txt").exists()
    assert (root / "done" / "stale.txt").exists()
    enqueued_lines = (root / "state" / "enqueued.jsonl").read_text(encoding="utf-8").splitlines()
    assert len(enqueued_lines) == 2
