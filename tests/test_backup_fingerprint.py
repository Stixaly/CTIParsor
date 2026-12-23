"""The table fingerprint of scripts/check_backup_restore_docker.sh, run on a real database.

The script compares the source stack and the restored one while a worker runs in each.  A table a
running worker writes by itself is compared by name only, or the check fails now and then (#1442:
worker_diagnostics was compared by its rows, and failed the container-image job)."""
import re
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "check_backup_restore_docker.sh"


def _fingerprint(conn) -> dict[str, str]:
    """{table: the rest of its line}, from the SQL of the script itself."""
    sql = re.search(r'^FINGERPRINT_SQL="(.*?)"$', SCRIPT.read_text(encoding="utf-8"), re.DOTALL | re.MULTILINE)[1]
    raw = conn.raw if hasattr(conn, "raw") else conn
    lines = [next(iter(dict(row).values())) for row in raw.execute(sql).fetchall()]
    return dict(line.split(" ", 1) for line in lines)


def _insert(conn, table: str, **values) -> None:
    """One row of `table`: `values`, and a filler for each other column that must have one."""
    for column in conn.execute(
            "SELECT column_name, data_type FROM information_schema.columns WHERE table_schema = current_schema() "
            "AND table_name = ? AND is_nullable = 'NO' AND column_default IS NULL AND is_identity = 'NO'",
            (table,)).fetchall():
        values.setdefault(column["column_name"], "x" if column["data_type"] == "text" else 1)
    marks = ", ".join("?" for _ in values)
    conn.execute(f"INSERT INTO {table} ({', '.join(values)}) VALUES ({marks})", tuple(values.values()))


@pytest.mark.parametrize("table", ["worker_heartbeats", "worker_diagnostics"])
def test_what_a_running_worker_writes_does_not_change_the_fingerprint(temp_db, table):
    conn = temp_db.get_conn()
    before = _fingerprint(conn)
    _insert(conn, table, worker_id="host:1:abc")
    assert conn.execute(f"SELECT COUNT(*) AS n FROM {table}").fetchone()["n"] == 1
    assert _fingerprint(conn) == before
    assert before[table] == "(running workers)"        # still listed: a restore that loses the table fails


def test_every_other_table_is_compared_by_its_rows(temp_db):
    conn = temp_db.get_conn()
    before = _fingerprint(conn)
    assert {name for name, rest in before.items() if rest == "(running workers)"} == {
        "worker_heartbeats", "worker_diagnostics"}
    _insert(conn, "jobs", id="job-1")
    after = _fingerprint(conn)
    assert {name for name in before if before[name] != after[name]} == {"jobs"}
    assert after["jobs"].startswith("1 ")
