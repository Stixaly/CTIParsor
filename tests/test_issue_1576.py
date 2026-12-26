"""#1576 — a database error logged by the routes carries its class and SQLSTATE, never its text.

A PostgreSQL error message can quote the report (its DETAIL line), and a multi-line message
forges log lines.  The routes log `type(exc).__name__` and `sqlstate`, as start_job and the
rerun route do.  The error below carries a report excerpt on a second line.
"""
from __future__ import annotations

import logging
from pathlib import Path

import psycopg
import pytest

from api.logging_config import error_text
from api.routes import _common, jobs

SECRET = "TLP:RED report excerpt SECRETVALUE"


class FakeServerError(Exception):
    """A database error: its text quotes a row, as a psycopg DETAIL does."""

    sqlstate = "22001"

    def __init__(self) -> None:
        super().__init__(f"value too long\nDETAIL:  Failing row contains ({SECRET}).")


def _broken_store(*args, **kwargs):
    raise FakeServerError()


@pytest.fixture()
def broken_store(monkeypatch):
    monkeypatch.setattr(jobs, "get_conn", _broken_store)
    monkeypatch.setattr(_common, "get_conn", _broken_store)


def _logged(caplog) -> str:
    return "\n".join(record.getMessage() for record in caplog.records if record.levelno >= logging.WARNING)


def test_the_bundle_read_logs_no_database_text(broken_store, caplog):
    with caplog.at_level(logging.DEBUG):
        assert jobs._job_bundle_json("job-1576") is None

    text = _logged(caplog)
    assert "FakeServerError" in text and "22001" in text
    assert SECRET not in text and "DETAIL" not in text


def test_the_unqueued_job_failure_logs_no_database_text(broken_store, caplog):
    with caplog.at_level(logging.DEBUG):
        assert _common._fail_unqueued_job("job-1576") is None

    text = _logged(caplog)
    assert "FakeServerError" in text and "22001" in text
    assert SECRET not in text and "DETAIL" not in text


def test_a_failed_start_and_the_metrics_log_no_database_text(monkeypatch, caplog):
    from api import queue_loop
    from api.routes import metrics

    monkeypatch.setattr(queue_loop, "role", lambda: "all")
    monkeypatch.setattr(queue_loop, "start_embedded", _broken_store)
    monkeypatch.setattr(metrics, "get_conn", _broken_store)
    with caplog.at_level(logging.DEBUG):
        _common._kick_checked_import("job-1576")
        metrics._collect()

    text = _logged(caplog)
    assert text.count("22001") == 2
    assert SECRET not in text and "DETAIL" not in text


def test_a_connection_error_keeps_its_reason():
    exc = psycopg.OperationalError("connection refused\nIs the server running?")
    assert error_text(exc) == "OperationalError: connection refused\\nIs the server running?"
    assert error_text(psycopg.DataError("a value")) == "DataError (SQLSTATE None)"


def test_an_error_that_is_not_the_database_keeps_its_text_on_one_line():
    assert error_text(OSError("no space\nleft")) == "OSError: no space\\nleft"
    assert SECRET not in error_text(FakeServerError())


def test_the_queue_gives_no_text_of_a_database_error():
    from api.queue_loop import _safe_error

    refused = psycopg.errors.UniqueViolation("Key (value)=(secret finding) already exists")
    assert _safe_error(refused) == "UniqueViolation (SQLSTATE 23505)"
    url = "postgresql://u:hunter22@db/x"
    assert _safe_error(psycopg.OperationalError(f"cannot reach {url}"), url=url) == (
        "OperationalError: cannot reach <redacted DATABASE_URL>")


@pytest.mark.parametrize("module", ["queue_loop.py", "db_identity.py", "routes/policy.py", "main.py"])
def test_a_module_that_uses_the_database_logs_no_raw_exception(module):
    """The errors listed are our own: their text quotes no report."""
    ours = ("Launch abandoned for job", '"[startup] %s", exc')
    source = (Path(__file__).parents[1] / "api" / module).read_text(encoding="utf-8")
    raw = [line.strip() for line in source.splitlines()
           if "logger." in line and ("{exc}" in line or line.rstrip().endswith(", exc)"))]
    assert [line for line in raw if not any(known in line for known in ours)] == []
