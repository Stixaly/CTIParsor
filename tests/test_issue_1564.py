"""transaction() refuses to nest, and a failing rollback keeps the error that started it (#1564).

The block opens with BEGIN and commits at its end, so a `transaction()` opened inside another one
commits the outer block's work too: a rollback of the outer block then undoes nothing. No call site
nests today (grep of api/ and pipeline/), so the refusal is a guard for the next one.
"""
from __future__ import annotations

import psycopg
import pytest


def test_a_nested_transaction_is_refused_and_the_outer_work_is_rolled_back_issue_1564(temp_db):
    conn = temp_db.get_conn()
    conn.execute_script("CREATE TABLE t1564 (x integer)")
    with pytest.raises(RuntimeError, match="nested"):
        with temp_db.transaction(conn):
            conn.execute("INSERT INTO t1564 (x) VALUES (?)", (1,))
            with temp_db.transaction(conn):
                pass
    assert conn.execute("SELECT count(*) FROM t1564").fetchone()[0] == 0


def test_a_failing_rollback_does_not_replace_the_error_of_the_block_issue_1564(temp_db, monkeypatch):
    conn = temp_db.get_conn()

    def dead_rollback():
        raise psycopg.OperationalError("server closed the connection unexpectedly")

    monkeypatch.setattr(conn, "rollback", dead_rollback)
    with pytest.raises(ValueError, match="the block failed"):
        with temp_db.transaction(conn):
            raise ValueError("the block failed")
