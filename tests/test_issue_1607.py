"""A DATABASE_URL with an unsupported scheme stops the start with a clean SystemExit (#1607).

`_require_database_url` checked only that the variable was set, so `role_banner()` raised the
ValueError of `backend_from_url` before uvicorn started, as a raw traceback. The message of that
ValueError also holds the whole URL, password included, so the refusal must not repeat it.
"""
from __future__ import annotations

import pytest

import run_api

SECRET = "S3cret-PW"


def test_a_mysql_url_is_refused_with_a_clean_exit_and_no_password_issue_1607(monkeypatch):
    monkeypatch.setenv("DATABASE_URL", f"mysql://ctiparsor:{SECRET}@db.local/cti")
    with pytest.raises(SystemExit) as refused:
        run_api._require_database_url()
    message = str(refused.value)
    assert "postgresql://" in message
    assert SECRET not in message
    assert "mysql" not in message


def test_a_postgresql_url_passes_the_check_issue_1607(monkeypatch):
    monkeypatch.setenv("DATABASE_URL", "postgresql://ctiparsor@db.local/cti")
    run_api._require_database_url()
