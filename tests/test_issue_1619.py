"""scripts/check_backup_restore.py and scripts/check_migration_from.py (#1619): a hung
command has a timeout, and a failed clean-up DROP does not hide the verdict.

No database is touched: psycopg.connect and the checks are replaced."""
from __future__ import annotations

from types import SimpleNamespace

import psycopg

import scripts.check_backup_restore as cbr
import scripts.check_migration_from as cmf


class _Admin:
    """A connection whose clean-up DROP fails, as when the server goes away at the end."""

    info = SimpleNamespace(server_version=170000)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def execute(self, sql):
        if sql.startswith("DROP"):
            raise psycopg.OperationalError("server closed the connection unexpectedly")


class _Done:
    returncode = 0
    stdout = b""
    stderr = b""


def _record_run(monkeypatch, module):
    calls = []

    def fake_run(*args, **kwargs):
        calls.append(kwargs)
        return _Done()
    monkeypatch.setattr(module.subprocess, "run", fake_run)
    return calls


def test_a_backup_command_has_a_timeout(monkeypatch, tmp_path):
    calls = _record_run(monkeypatch, cbr)

    cbr.tool(["pg_dump", "--version"], None)

    assert calls[0]["timeout"] == cmf.COMMAND_TIMEOUT


def test_a_migration_command_has_a_timeout(monkeypatch, tmp_path):
    calls = _record_run(monkeypatch, cmf)

    cmf.run(["python", "-V"], tmp_path, {})

    assert calls[0]["timeout"] == cmf.COMMAND_TIMEOUT


def test_a_failed_clean_up_does_not_hide_the_backup_verdict(monkeypatch):
    monkeypatch.setattr(psycopg, "connect", lambda *a, **k: _Admin())
    monkeypatch.setattr(cbr, "tools", lambda *a, **k: None)
    monkeypatch.setattr(cbr, "_check", lambda *a, **k: [])

    assert cbr.check("postgresql://u:p@127.0.0.1:1/db", None) is True


def test_a_failed_clean_up_does_not_hide_the_migration_verdict(monkeypatch):
    monkeypatch.setattr(psycopg, "connect", lambda *a, **k: _Admin())
    monkeypatch.setattr(cmf, "_check", lambda *a, **k: [])

    assert cmf.check("HEAD", "0" * 40, "postgresql://u:p@127.0.0.1:1/db") is True
