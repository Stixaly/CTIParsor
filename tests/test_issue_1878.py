# SPDX-FileCopyrightText: CTIParsor contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""Issue #1878 -- a date PATCH reads its relationship before the row lock.

`update_relationship` read the row (to merge the other bound into `times_json`)
outside the transaction, under `_lock` only. That lock is per process: with two
API processes, two PATCHes on the two bounds of one relationship both read the
old row, and the last UPDATE of `times_json` drops the other bound. The read now
runs inside the transaction with `FOR UPDATE`, so the second PATCH waits for the
first to commit and validates against what it stored.

Another process is simulated by a second connection that locks the row and
writes a bound without committing. The PATCH runs in a thread and must wait
for it. Each test fails on the base, where the PATCH answers from the row it
read before the wait.
"""
from __future__ import annotations

import threading
import time

import psycopg

from pipeline.temporal import analyst_assertion, times_from_json, times_to_json

WAIT = 10.0


def _job_and_relationship(temp_db, temp_db_client) -> tuple[str, str]:
    job_id = "job-1878"
    with temp_db.get_conn() as conn:
        conn.execute(
            "INSERT INTO jobs (id, original_filename, status, report_text, created_at, updated_at) "
            "VALUES (?,?,?,?,?,?)",
            (job_id, "r.txt", "reviewing", "APT29 used WellMess.", temp_db.now_iso(), temp_db.now_iso()),
        )
        conn.commit()
    rid = temp_db_client.post(
        f"/api/jobs/{job_id}/relationships",
        json={"source_value": "A", "relationship_type": "uses", "target_value": "B"},
    ).json()["id"]
    return job_id, rid


def _other_process(dbmod):
    """A second connection, as another API process would hold one: no commit yet."""
    return psycopg.connect(dbmod.DATABASE_URL, autocommit=False,
                           options=f"-c search_path={dbmod._PG_SCHEMA}")


def _stored_bounds(dbmod, rid: str) -> list[tuple[str, str]]:
    with dbmod.get_conn() as conn:
        row = conn.execute("SELECT times_json FROM relationships WHERE id=?", (rid,)).fetchone()
    return sorted((t.role, t.value) for t in times_from_json(row["times_json"]))


def _wait_until_blocked(dbmod) -> bool:
    """True once a backend of this database waits on a lock while reading or writing relationships."""
    observer = psycopg.connect(dbmod.DATABASE_URL, autocommit=True)
    try:
        deadline = time.time() + WAIT
        while time.time() < deadline:
            waiting = observer.execute(
                "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() "
                "AND wait_event_type = 'Lock' AND query ILIKE '%relationships%'"
            ).fetchone()[0]
            if waiting:
                return True
            time.sleep(0.05)
        return False
    finally:
        observer.close()


def _patch_in_thread(client, url: str, body: dict):
    outcome: dict = {}

    def call():
        try:
            outcome["resp"] = client.patch(url, json=body)
        except Exception as exc:  # noqa: BLE001
            outcome["error"] = repr(exc)

    t = threading.Thread(target=call, daemon=True)
    t.start()
    return t, outcome


def test_start_patch_waits_for_the_stop_another_process_stores(temp_db, temp_db_client):
    job_id, rid = _job_and_relationship(temp_db, temp_db_client)
    other = _other_process(temp_db)
    try:
        # The other process locks the row and stores the stop bound, uncommitted.
        other.execute("SELECT id FROM relationships WHERE id=%s FOR UPDATE", (rid,)).fetchall()
        other.execute("UPDATE relationships SET times_json=%s WHERE id=%s",
                      (times_to_json([analyst_assertion("end", "2023-06-01")]), rid))
        t, outcome = _patch_in_thread(temp_db_client, f"/api/jobs/{job_id}/relationships/{rid}",
                                      {"start_time": "2021-01-01"})
        try:
            assert _wait_until_blocked(temp_db), "the PATCH never waited for the row lock"
            assert t.is_alive(), f"the PATCH answered while the other process held the row: {outcome}"
        finally:
            other.commit()
    finally:
        other.close()
    t.join(timeout=WAIT)
    assert not t.is_alive(), "the PATCH never finished after the other process committed"
    assert outcome.get("resp") is not None and outcome["resp"].status_code == 200, outcome
    # Both bounds: the PATCH merged its start into the stop that was stored meanwhile.
    assert _stored_bounds(temp_db, rid) == [("end", "2023-06-01"), ("start", "2021-01-01")]


def test_start_patch_later_than_a_stored_stop_is_refused_and_keeps_the_row(temp_db, temp_db_client):
    job_id, rid = _job_and_relationship(temp_db, temp_db_client)
    other = _other_process(temp_db)
    try:
        other.execute("SELECT id FROM relationships WHERE id=%s FOR UPDATE", (rid,)).fetchall()
        other.execute("UPDATE relationships SET times_json=%s WHERE id=%s",
                      (times_to_json([analyst_assertion("end", "2021-01-01")]), rid))
        t, outcome = _patch_in_thread(temp_db_client, f"/api/jobs/{job_id}/relationships/{rid}",
                                      {"start_time": "2021-06-01"})
        try:
            assert _wait_until_blocked(temp_db), "the PATCH never waited for the row lock"
            assert t.is_alive(), f"the PATCH answered while the other process held the row: {outcome}"
        finally:
            other.commit()
    finally:
        other.close()
    t.join(timeout=WAIT)
    assert not t.is_alive(), "the PATCH never finished after the other process committed"
    # The stop the other process stored is the one the start is checked against: 400, row unchanged.
    assert outcome.get("resp") is not None and outcome["resp"].status_code == 400, outcome
    assert _stored_bounds(temp_db, rid) == [("end", "2021-01-01")]
    # The refused PATCH rolled back and let go of the row lock: a lock taken now does not wait.
    probe = _other_process(temp_db)
    try:
        probe.execute("SELECT id FROM relationships WHERE id=%s FOR UPDATE NOWAIT", (rid,)).fetchall()
    finally:
        probe.rollback()
        probe.close()


def test_a_patch_cancelled_to_end_a_deadlock_is_run_again(temp_db, temp_db_client, monkeypatch):
    import api.routes.relationships as rel_route

    job_id, rid = _job_and_relationship(temp_db, temp_db_client)
    real, calls = rel_route.renew_retention, []

    def cancelled_once(conn, jid):
        calls.append(jid)
        if len(calls) == 1:
            raise psycopg.errors.DeadlockDetected("deadlock detected")
        return real(conn, jid)

    monkeypatch.setattr(rel_route, "renew_retention", cancelled_once)
    resp = temp_db_client.patch(f"/api/jobs/{job_id}/relationships/{rid}", json={"start_time": "2021-01-01"})

    assert resp.status_code == 200, resp.text
    assert len(calls) == 2
    assert _stored_bounds(temp_db, rid) == [("start", "2021-01-01")]
