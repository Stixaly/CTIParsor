"""The drop folder creates real reports, once, whatever moment it is stopped at (#693)."""
import os
import threading
from pathlib import Path

import psycopg
import pytest

from api import db, inbox
from api.routes import _common
from pipeline import inbox_drop
from pipeline.inbox_drop import InboxConfig, InboxLayout


class Crash(BaseException):
    """The process dies here: no `except Exception` sees it."""


def _inbox(root: Path, username=None, **config) -> inbox.Inbox:
    return inbox.Inbox(InboxConfig(root_dir=root, worker_id="w", min_free_bytes=0,
                                   claim_stale_seconds=1e-9, **config), username)


def _deposit(root: Path, name="report.txt", text="APT29 used Mimikatz.", tlp=None) -> Path:
    incoming = InboxLayout(root).incoming
    incoming.mkdir(parents=True, exist_ok=True)
    if tlp:
        (incoming / f"{name}.tlp").write_text(tlp)
    (incoming / name).write_text(text)
    return incoming / name


def _jobs() -> list:
    return db.get_conn().execute(
        "SELECT id, original_filename, status, tlp_level, imported_by FROM jobs ORDER BY created_at").fetchall()


def _files(folder: Path) -> list[str]:
    return sorted(p.name for p in folder.iterdir() if not p.name.startswith(".")) if folder.exists() else []


@pytest.fixture
def uploads(temp_db, tmp_path, monkeypatch):
    monkeypatch.setenv("CTIPARSOR_ROLE", "api")
    monkeypatch.setenv("AUTH_MODE", "off")
    monkeypatch.setenv("CTIPARSOR_UPLOADS_DIR", str(tmp_path / "uploads"))
    return tmp_path / "uploads"


def test_a_deposited_file_is_a_report_of_the_application(uploads, temp_db_client, tmp_path):
    _deposit(tmp_path / "in", tlp="TLP:RED")
    [receipt] = _inbox(tmp_path / "in").run_once()
    assert receipt.status == "enqueued"
    [job] = _jobs()
    assert (job["id"], job["original_filename"], job["status"], job["tlp_level"]) == (
        receipt.job_id, "report.txt", "queued", "RED")
    assert (uploads / f"{job['id']}.txt").read_text() == "APT29 used Mimikatz."
    assert receipt.job_id in temp_db_client.get("/api/jobs").text
    layout = InboxLayout(tmp_path / "in")
    assert _files(layout.done) == ["report.txt"] and not _files(layout.incoming) and not _files(layout.processing)


_STEPS = [(inbox_drop, "_atomic_write_json"), (inbox_drop, "append_json_line"),
          (inbox_drop, "_remove_file_if_present"), (inbox, "start_job"), (os, "replace"), (os, "link"), (os, "fsync"),
          (Path, "unlink")]


def _crash_at(monkeypatch, step: int, when: str) -> list[str]:
    """Stop the process before, or after, the `step`-th thing it writes."""
    calls: list[str] = []
    for module, name in _STEPS:
        real = getattr(module, name)

        def write(*args, _real=real, _name=name, **kwargs):
            calls.append(_name)
            mine = len(calls) == step
            if mine and when == "before":
                raise Crash
            result = _real(*args, **kwargs)
            if mine:
                raise Crash
            return result

        monkeypatch.setattr(module, name, write)
    return calls


@pytest.mark.parametrize("mode", ["atomic_rename", "ready_marker"])
@pytest.mark.parametrize("when", ["before", "after"])
def test_a_crash_at_any_step_loses_nothing_and_creates_one_report(uploads, tmp_path, monkeypatch, when, mode):
    step, crashed = 0, set()
    while True:
        step += 1
        root, text = tmp_path / f"in{step}", f"Report {when} {step}"
        source = _deposit(root, text=text, tlp="TLP:RED")
        if mode == "ready_marker":
            source.with_name("report.txt.ready").touch()
        before = len(_jobs())
        with monkeypatch.context() as patch:
            calls = _crash_at(patch, step, when)
            try:
                _inbox(root, deposit_mode=mode).run_once()
            except Crash:
                crashed.add(calls[step - 1])
            else:
                break                                   # fewer steps than that: every one was tried
        for _ in range(3):                              # the service starts again
            _inbox(root, deposit_mode=mode).run_once()
        layout, where = InboxLayout(root), f"crash {when} step {step} ({calls[step - 1]})"
        assert len(_jobs()) == before + 1, where
        assert _jobs()[-1]["tlp_level"] == "RED", where
        assert (uploads / f"{_jobs()[-1]['id']}.txt").read_text() == text, where
        assert [(layout.done / n).read_text() for n in _files(layout.done)] == [text], where
        assert _files(layout.incoming) == _files(layout.processing) == _files(layout.rejected) == [], where
    assert {"replace", "start_job", "append_json_line", "_atomic_write_json"} <= crashed


@pytest.mark.parametrize("when", ["before", "after"])
def test_a_crash_while_a_file_is_given_back_loses_nothing(uploads, tmp_path, monkeypatch, when):
    step = 0
    while True:
        step += 1
        root, text = tmp_path / f"in{step}", f"Report {when} {step}"
        _deposit(root, text=text, tlp="TLP:RED")
        before = len(_jobs())
        with monkeypatch.context() as patch:
            _full_queue(patch)
            calls = _crash_at(patch, step, when)
            crashed = False
            try:
                _inbox(root).run_once()
            except Crash:
                crashed = True
        db.get_conn().execute("DELETE FROM jobs WHERE id = 'other'")
        for _ in range(3):
            _inbox(root).run_once()
        layout, where = InboxLayout(root), f"crash {when} step {step} ({calls[-1]})"
        assert len(_jobs()) == before + 1 and _jobs()[-1]["tlp_level"] == "RED", where
        assert _files(layout.done) == ["report.txt"], where
        assert _files(layout.incoming) == _files(layout.processing) == _files(layout.rejected) == [], where
        if not crashed:
            break
    assert "link" in calls and "unlink" in calls


def test_the_file_of_a_slow_service_is_left_to_it(uploads, tmp_path, monkeypatch):
    root = tmp_path / "in"
    _deposit(root)
    started, go, receipts = threading.Event(), threading.Event(), []
    real = inbox.start_job

    def slow(*args, **kwargs):
        started.set()
        assert go.wait(30)
        return real(*args, **kwargs)

    monkeypatch.setattr(inbox, "start_job", slow)

    def run():
        try:
            receipts.extend(_inbox(root).run_once())
        finally:
            db.reset_connections()

    worker = threading.Thread(target=run)
    worker.start()
    assert started.wait(30)
    assert _inbox(root).run_once() == []            # the claim is older than --stale, its owner is alive
    go.set()
    worker.join()
    assert [r.status for r in receipts] == ["enqueued"] and len(_jobs()) == 1
    assert _files(InboxLayout(root).done) == ["report.txt"]


def test_a_file_the_service_may_not_read_is_refused(uploads, tmp_path, monkeypatch):
    root = tmp_path / "in"
    _deposit(root).chmod(0)
    if os.geteuid() == 0:
        pytest.skip("root reads every file")
    [receipt] = _inbox(root).run_once()
    assert (receipt.status, receipt.reason_code) == ("rejected", "unreadable_file")
    assert _files(InboxLayout(root).processing) == []


def test_a_file_that_cannot_be_copied_waits(uploads, tmp_path):
    uploads.write_text("a file where the folder should be")
    _deposit(tmp_path / "in")
    [receipt] = _inbox(tmp_path / "in").run_once()
    assert receipt.status == "deferred" and _files(InboxLayout(tmp_path / "in").incoming) == ["report.txt"]


def test_the_same_content_again_is_a_duplicate(uploads, tmp_path):
    root = tmp_path / "in"
    _deposit(root)
    [first] = _inbox(root).run_once()
    _deposit(root, name="copy.txt")
    [again] = _inbox(root).run_once()
    assert (again.status, again.job_id) == ("duplicate", first.job_id) and len(_jobs()) == 1
    # Even with the inbox's own records lost, the content still gives the same report.
    InboxLayout(root).ledger_path.unlink()
    _deposit(root, name="copy2.txt")
    assert _inbox(root).run_once()[0].job_id == first.job_id and len(_jobs()) == 1


def test_a_report_uploaded_by_hand_is_not_imported_twice(uploads, temp_db_client, tmp_path):
    job = temp_db_client.post("/api/upload", files={"file": ("r.txt", b"APT29 used Mimikatz.", "text/plain")}).json()
    _deposit(tmp_path / "in")
    [receipt] = _inbox(tmp_path / "in").run_once()
    assert (receipt.status, receipt.reason_code, receipt.job_id) == ("duplicate", "already_imported", job["job_id"])
    assert len(_jobs()) == 1 and len(_files(uploads)) == 1
    assert _files(InboxLayout(tmp_path / "in").rejected) == ["report.txt", "report.txt.reason.json"]


def test_a_file_that_is_not_what_its_name_says_is_refused(uploads, tmp_path):
    _deposit(tmp_path / "in", name="report.pdf", text="not a PDF")
    [receipt] = _inbox(tmp_path / "in").run_once()
    assert (receipt.status, receipt.reason_code) == ("rejected", "content_refused")
    assert _jobs() == [] and _files(uploads) == []


def _full_queue(monkeypatch):
    monkeypatch.setattr("api.worker._QUEUE_MAX_DEPTH", 1)
    db.get_conn().execute("INSERT INTO jobs (id, original_filename, status, created_at, updated_at) "
                          "VALUES ('other', 'o', 'queued', '2026-01-01', '2026-01-01')")


def _no_database(monkeypatch):
    def down():
        raise psycopg.OperationalError("down")

    monkeypatch.setattr(inbox, "get_conn", down)


@pytest.mark.parametrize("stop", [_full_queue, _no_database])
def test_a_file_waits_in_incoming_until_the_application_can_take_it(uploads, tmp_path, monkeypatch, stop):
    root = tmp_path / "in"
    _deposit(root, tlp="TLP:RED")
    with monkeypatch.context() as patch:
        stop(patch)
        [receipt] = _inbox(root).run_once()
        assert (receipt.status, receipt.reason_code) == ("deferred", "service_unavailable")
        assert _files(InboxLayout(root).incoming) == ["report.txt", "report.txt.tlp"]
        assert _files(InboxLayout(root).processing) == []
    [receipt] = _inbox(root).run_once()
    assert receipt.status == "enqueued" and _jobs()[-1]["tlp_level"] == "RED"


def test_an_answer_lost_after_the_commit_is_not_a_second_report(uploads, tmp_path, monkeypatch):
    def lost(*args, **kwargs):
        _common.start_job(*args, **kwargs)
        raise _common.ImportOutcomeUnknown()

    monkeypatch.setattr(inbox, "start_job", lost)
    _deposit(tmp_path / "in")
    [receipt] = _inbox(tmp_path / "in").run_once()
    assert receipt.status == "enqueued" and [j["id"] for j in _jobs()] == [receipt.job_id]


def test_a_file_still_written_to_waits(uploads, tmp_path, monkeypatch):
    real = inbox._copy_source
    monkeypatch.setattr(inbox, "_copy_source", lambda claim, dest, digest: (
        claim.write_text("more"), real(claim, dest, digest)))
    _deposit(tmp_path / "in")
    [receipt] = _inbox(tmp_path / "in").run_once()
    assert receipt.status == "deferred" and _jobs() == [] and list(uploads.iterdir()) == []


def test_a_file_given_back_under_another_name_keeps_its_marking(uploads, tmp_path, monkeypatch):
    root = tmp_path / "in"
    _deposit(root, tlp="TLP:RED")
    with monkeypatch.context() as patch:
        patch.setattr(inbox, "start_job", lambda *a, **k: (_ for _ in ()).throw(Crash()))
        with pytest.raises(Crash):
            _inbox(root).run_once()
    (InboxLayout(root).incoming / "report.txt.tlp").unlink()
    _deposit(root, text="Another report, of the default marking.")
    _inbox(root).run_once()
    assert sorted((j["tlp_level"]) for j in _jobs()) == ["AMBER", "RED"]


def test_the_reports_belong_to_the_account_given(uploads, make_user, tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("AUTH_MODE", "local")
    monkeypatch.setattr(inbox, "setup_logging", lambda: None)
    make_user("reader", "rita")
    make_user("analyst", "ana")
    root = tmp_path / "in"
    for args in ([], ["--user", "rita"], ["--user", "nobody"]):
        assert inbox.main(["--dir", str(root), "--once", *args]) == 2
    assert "--user" in capsys.readouterr().err and not root.exists()
    _deposit(root)
    [receipt] = _inbox(root, "ana").run_once()
    assert receipt.status == "enqueued"
    owner = db.get_conn().execute("SELECT username FROM users WHERE id = ?", (_jobs()[0]["imported_by"],)).fetchone()
    assert owner[0] == "ana"
    from api.auth import store
    store.set_disabled("ana")
    _deposit(root, text="Another one.")
    assert _inbox(root, "ana").run_once()[0].status == "deferred" and len(_jobs()) == 1


def test_a_waiting_file_is_said_once(uploads, tmp_path, monkeypatch, caplog):
    _deposit(tmp_path / "in")
    _full_queue(monkeypatch)
    box = _inbox(tmp_path / "in")
    for _ in range(3):
        box.run_once()
    assert caplog.text.count("deferred: report.txt") == 1


def test_the_command_line_runs_one_pass(uploads, tmp_path, monkeypatch):
    monkeypatch.setenv("UPLOAD_MIN_FREE_MB", "0")
    monkeypatch.setattr(inbox, "setup_logging", lambda: None)
    monkeypatch.setattr(inbox.signal, "signal", lambda *_: None)
    _deposit(tmp_path / "in")
    alive = tmp_path / "alive"
    assert inbox.main(["--dir", str(tmp_path / "in"), "--once", "--alive-file", str(alive)]) == 0
    assert len(_jobs()) == 1 and alive.exists()


def test_the_service_is_in_no_default_deployment():
    compose = (Path(__file__).parent.parent / "compose.yaml").read_text(encoding="utf-8")
    assert "api.inbox" not in compose
