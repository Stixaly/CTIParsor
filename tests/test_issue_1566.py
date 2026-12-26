"""A failing unlock does not hide the migration error it follows (#1566).

`upgrade` releases the advisory lock in a `finally`. When the connection is gone by then, that
release raised a second error, which replaced the one that made the migration fail, so the log
named the unlock and not the cause.
"""
from __future__ import annotations

import os
from typing import Any
from uuid import uuid4

import psycopg
import pytest

from api import db_identity, migrate
from api.db_backend import PgConnection


@pytest.fixture()
def schema():
    """An empty PostgreSQL schema and connections whose search_path is it."""
    url = (os.getenv("CTIPARSOR_TEST_DATABASE_URL") or "").strip()
    if not url:
        pytest.fail("CTIPARSOR_TEST_DATABASE_URL is required (ADR-0053)")
    name = "m1566_" + uuid4().hex[:12]
    with psycopg.connect(url, autocommit=True) as admin:
        admin.execute(f'CREATE SCHEMA "{name}"')
    conns: list[PgConnection] = []

    def connect() -> PgConnection:
        c = PgConnection(url, schema=name)
        conns.append(c)
        return c

    yield connect
    for c in conns:
        c.close()
    with psycopg.connect(url, autocommit=True) as admin:
        admin.execute(f'DROP SCHEMA "{name}" CASCADE')


class _ConnectionLostAtUnlock:
    """The connection as it is when the server drops it: the unlock fails, everything else runs."""

    def __init__(self, inner: PgConnection):
        self._inner = inner

    def execute(self, sql: str, params: Any = None) -> Any:
        if "pg_advisory_unlock" in sql:
            raise psycopg.OperationalError("server closed the connection unexpectedly")
        return self._inner.execute(sql, params)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)


def test_an_unlock_that_fails_alone_is_an_error(schema):
    # Swallowed, it would leave the lock to this process and block every other one.
    with pytest.raises(psycopg.OperationalError):
        migrate.upgrade(_ConnectionLostAtUnlock(schema()))


def test_a_lost_connection_at_unlock_does_not_hide_the_migration_error_issue_1566(schema, monkeypatch):
    def failing_identity(conn, version):
        raise RuntimeError("the migration failed here")

    monkeypatch.setattr(db_identity, "record", failing_identity)
    conn = _ConnectionLostAtUnlock(schema())
    with pytest.raises(RuntimeError, match="the migration failed here"):
        migrate.upgrade(conn)
