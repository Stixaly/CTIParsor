"""The drop-folder inbox keeps going and loses nothing (#1658, #1662, #1668, #1672)."""
from __future__ import annotations

import errno
import json
import os
import time
from concurrent.futures import ThreadPoolExecutor

import pytest

from pipeline import inbox_drop
from pipeline.inbox_drop import InboxConfig, InboxDropProcessor, InboxLayoutError, append_json_line
from scripts import inbox_drop_worker


def _processor(root, jobs=None, **kwargs):
    jobs = [] if jobs is None else jobs

    def enqueue(_path, metadata):
        jobs.append(metadata["original_name"])
        return f"job-{metadata['sha256'][:8]}"

    return InboxDropProcessor(InboxConfig(root_dir=root, worker_id="w1", min_free_bytes=0), enqueue, **kwargs)


def _stale_claim(processor, meta, *, content="claimed text"):
    claim = processor.layout.processing / "report.w1.abcdef123456.claim.txt"
    claim.write_text(content, encoding="utf-8")
    meta_path = claim.with_name(claim.name + ".meta.json")
    meta_path.write_text(meta if isinstance(meta, str) else json.dumps(meta), encoding="utf-8")
    os.utime(meta_path, (1_000, 1_000))
    return claim, meta_path


# ── #1658: two files of one name ─────────────────────────────────────────────

def test_files_of_one_name_moved_at_once_are_all_kept(tmp_path, monkeypatch):
    processor = _processor(tmp_path)
    real = inbox_drop._unique_dest_path

    def slow_probe(target_dir, filename):       # long enough for another thread to pick the same name
        dest = real(target_dir, filename)
        time.sleep(0.02)
        return dest

    monkeypatch.setattr(inbox_drop, "_unique_dest_path", slow_probe)
    sources = [tmp_path / f"source-{i}" for i in range(24)]
    for source in sources:
        source.write_text(source.name, encoding="utf-8")
    with ThreadPoolExecutor(8) as pool:
        moved = list(pool.map(lambda s: processor._move_into(s, processor.layout.done, "report.txt"), sources))
    assert len(set(moved)) == 24
    assert {p.read_text(encoding="utf-8") for p in processor.layout.done.iterdir()} == {s.name for s in sources}


def test_a_claim_given_back_does_not_overwrite_a_new_deposit(tmp_path, monkeypatch):
    processor = _processor(tmp_path)
    claim, _ = _stale_claim(processor, {})
    real = inbox_drop._unique_dest_path
    calls = []

    def deposit_after_the_probe(target_dir, filename):
        dest = real(target_dir, filename)
        if not calls:
            dest.write_text("deposited meanwhile", encoding="utf-8")
        calls.append(dest)
        return dest

    monkeypatch.setattr(inbox_drop, "_unique_dest_path", deposit_after_the_probe)
    restored = processor._restore_claim_to_incoming(claim, "report.txt")
    assert restored.name == "report.2.txt" and restored.read_text(encoding="utf-8") == "claimed text"
    assert (processor.layout.incoming / "report.txt").read_text(encoding="utf-8") == "deposited meanwhile"
    assert not claim.exists()


def test_a_claim_is_given_back_without_hard_links(tmp_path, monkeypatch):
    processor = _processor(tmp_path)
    claim, _ = _stale_claim(processor, {})

    def no_link(*_args, **_kwargs):
        raise OSError(errno.EPERM, "no hard links here")

    monkeypatch.setattr(os, "link", no_link)
    assert processor._restore_claim_to_incoming(claim, "report.txt").name == "report.txt"
    assert not claim.exists()


def test_an_error_that_is_not_about_hard_links_is_not_a_reason_to_rename(tmp_path, monkeypatch):
    processor = _processor(tmp_path)
    claim, _ = _stale_claim(processor, {})

    def fail(*_args, **_kwargs):
        raise OSError(errno.EIO, "I/O error")

    monkeypatch.setattr(os, "link", fail)
    with pytest.raises(OSError, match="I/O error"):
        processor._restore_claim_to_incoming(claim, "report.txt")
    assert claim.exists()


# ── A full disk ──────────────────────────────────────────────────────────────

def _full(*_args, **_kwargs):
    raise OSError(errno.ENOSPC, "No space left on device")


def test_a_disk_full_after_the_enqueue_does_not_enqueue_twice(tmp_path, monkeypatch):
    jobs = []
    processor = _processor(tmp_path, jobs)
    (processor.layout.incoming / "a.txt").write_text("x", encoding="utf-8")
    with monkeypatch.context() as patch:
        patch.setattr(processor, "_append_ledger", _full)
        [receipt] = processor.process_once()
    assert receipt.status == "deferred_disk_full" and receipt.job_id
    [recovered] = processor.recover_stale_claims(now_epoch=9e12)
    assert recovered.reason_code == "completed_after_enqueue_crash"
    assert processor.process_once() == [] and jobs == ["a.txt"]


def test_a_file_moved_to_rejected_is_reported_there_without_room_for_the_reason(tmp_path, monkeypatch):
    processor = _processor(tmp_path)
    (processor.layout.incoming / "a.sh").write_text("x", encoding="utf-8")
    monkeypatch.setattr(processor, "_write_reason_sidecar", _full)
    [receipt] = processor.process_once()
    assert receipt.status == "rejected" and receipt.destination_path.endswith("a.sh")


def test_a_missing_done_folder_is_not_taken_for_a_recovered_claim(tmp_path):
    def enqueue(_path, _metadata):
        processor.layout.done.rmdir()
        return "job-1"

    processor = InboxDropProcessor(InboxConfig(root_dir=tmp_path, worker_id="w1", min_free_bytes=0), enqueue)
    (processor.layout.incoming / "a.txt").write_text("x", encoding="utf-8")
    with pytest.raises(FileNotFoundError):
        processor.process_once()
    assert len(list(processor.layout.processing.iterdir())) == 2      # the claim and its journal


# ── #1662: what a crash leaves ───────────────────────────────────────────────

def test_a_partial_ledger_line_stops_neither_the_reading_nor_the_next_record(tmp_path):
    jobs = []
    processor = _processor(tmp_path, jobs)
    (processor.layout.incoming / "a.txt").write_text("first", encoding="utf-8")
    processor.process_once()
    with processor.layout.ledger_path.open("ab") as handle:
        handle.write(b'{"sha256": "abc\xff')                      # cut in the middle, no line end
    (processor.layout.incoming / "b.txt").write_text("second", encoding="utf-8")
    assert [r.status for r in processor.process_once()] == ["enqueued"]
    for name, content in (("a2.txt", "first"), ("b2.txt", "second")):
        (processor.layout.incoming / name).write_text(content, encoding="utf-8")
    assert [r.status for r in processor.process_once()] == ["duplicate", "duplicate"]
    assert jobs == ["a.txt", "b.txt"]


def test_append_json_line_leaves_a_whole_file_as_it_is(tmp_path):
    path = tmp_path / "state" / "x.jsonl"
    append_json_line(path, {"n": 1})
    append_json_line(path, {"n": 2})
    assert path.read_bytes() == b'{"n": 1}\n{"n": 2}\n'


@pytest.mark.parametrize("meta", ["", '{"original_name": "rep', "[]"])
def test_a_claim_with_an_unreadable_journal_is_quarantined(tmp_path, meta):
    processor = _processor(tmp_path)
    claim, meta_path = _stale_claim(processor, meta)
    assert processor.recover_stale_claims(now_epoch=1_010) == []           # not stale yet
    [receipt] = processor.recover_stale_claims(now_epoch=5_000)
    assert (receipt.status, receipt.reason_code) == ("rejected", "unreadable_claim_metadata")
    assert not claim.exists() and not meta_path.exists()
    assert (processor.layout.rejected / claim.name).read_text(encoding="utf-8") == "claimed text"
    assert list(processor.layout.incoming.iterdir()) == []


@pytest.mark.parametrize("epoch", [None, "yesterday", float("nan"), {}])
def test_an_unusable_claim_date_falls_back_on_the_journal_s(tmp_path, epoch):
    processor = _processor(tmp_path)
    _stale_claim(processor, {"original_name": "report.txt", "claimed_at_epoch": epoch})
    assert processor.recover_stale_claims(now_epoch=1_010) == []
    assert [r.reason_code for r in processor.recover_stale_claims(now_epoch=5_000)] == ["returned_to_incoming"]


# ── #1668: a file that is gone, a file from another filesystem ───────────────

@pytest.mark.parametrize("job_id", [None, "job-1"])
def test_a_claim_another_worker_recovered_is_skipped(tmp_path, monkeypatch, job_id):
    processor = _processor(tmp_path)
    claim, _ = _stale_claim(processor, {"original_name": "report.txt", "claimed_at_epoch": 1,
                                        "enqueued_job_id": job_id})
    real = inbox_drop._unique_dest_path

    def recovered_meanwhile(target_dir, filename):
        claim.unlink(missing_ok=True)
        return real(target_dir, filename)

    monkeypatch.setattr(inbox_drop, "_unique_dest_path", recovered_meanwhile)
    assert processor.recover_stale_claims(now_epoch=5_000) == []


def test_a_claim_recovered_after_the_enqueue_keeps_its_receipt(tmp_path):
    def enqueue(path, _metadata):
        path.unlink()
        return "job-1"

    processor = InboxDropProcessor(InboxConfig(root_dir=tmp_path, worker_id="w1", min_free_bytes=0), enqueue)
    (processor.layout.incoming / "a.txt").write_text("x", encoding="utf-8")
    [receipt] = processor.process_once()
    assert (receipt.status, receipt.job_id, receipt.destination_path) == ("enqueued", "job-1", None)


@pytest.mark.parametrize("name", ["report.txt", "script.sh"])
def test_a_deposit_from_another_filesystem_stays_and_says_why(tmp_path, monkeypatch, name):
    processor = _processor(tmp_path)
    source = processor.layout.incoming / name
    source.write_text("x", encoding="utf-8")
    real = os.replace

    def replace(src, dst):
        if str(src) == str(source):
            raise OSError(errno.EXDEV, "Invalid cross-device link")
        real(src, dst)

    monkeypatch.setattr(os, "replace", replace)
    [receipt] = processor.process_once()
    assert receipt.status == "rejected" and receipt.destination_path is None and source.exists()
    [reason] = processor.layout.rejected.glob("*.reason.json")
    assert "another filesystem" in json.loads(reason.read_text(encoding="utf-8"))["detail"]


def test_directories_on_two_filesystems_are_refused(tmp_path, monkeypatch, capsys):
    processor = _processor(tmp_path)
    real = os.stat

    def stat(path, *args, **kwargs):
        result = real(path, *args, **kwargs)
        if str(path) == str(processor.layout.done):
            return os.stat_result((*result[:2], result.st_dev + 1, *result[3:10]))
        return result

    monkeypatch.setattr(os, "stat", stat)
    with pytest.raises(InboxLayoutError, match="done and processing"):
        processor.process_once()
    assert inbox_drop_worker.main(["--root", str(tmp_path)]) == 2
    assert "different filesystems" in capsys.readouterr().err


# ── #1672: the exit code ─────────────────────────────────────────────────────

def test_the_worker_exits_1_when_a_deposit_waits_for_disk_space(tmp_path, capsys):
    incoming = tmp_path / "incoming"
    incoming.mkdir()
    (incoming / "a.txt").write_text("x", encoding="utf-8")
    assert inbox_drop_worker.main(["--root", str(tmp_path), "--min-free-bytes", str(2**62)]) == 1
    (incoming / "b.sh").write_text("x", encoding="utf-8")
    ready = ["--root", str(tmp_path), "--min-free-bytes", "0"]
    assert inbox_drop_worker.main(ready) == 0       # one refused, one enqueued
    assert inbox_drop_worker.main(ready) == 0       # nothing to do
    capsys.readouterr()
