"""The `temp_db` fixture builds its schema with a shortcut (conftest.create_current_schema):
it must leave exactly what the migration runner leaves, or every test that uses
the fixture runs on a schema production never has."""
from __future__ import annotations

from uuid import uuid4

from api import migrate
from api import migrations as history
from api.db_backend import PgConnection
from scripts.migration_compare import schema_objects, sequence_states


def _state(conn: PgConnection) -> tuple[dict[str, str], dict[str, str], list[tuple], dict[str, int]]:
    def plain(objects: dict[str, str]) -> dict[str, str]:
        return {name: str(text).replace(str(conn.schema), "SCHEMA") for name, text in objects.items()}

    records = [(r["version"], r["name"], r["checksum"], r["how"]) for r in conn.execute(
        "SELECT version, name, checksum, how FROM schema_migrations ORDER BY version").fetchall()]
    tables = [r["name"] for r in conn.execute(
        "SELECT tablename AS name FROM pg_tables WHERE schemaname = current_schema() ORDER BY 1").fetchall()]
    rows = {t: conn.execute(f'SELECT count(*) AS n FROM "{t}"').fetchone()["n"] for t in tables}
    return plain(schema_objects(conn)), plain(sequence_states(conn)), records, rows


def test_temp_db_has_the_schema_the_migration_runner_builds(temp_db):
    name = "t_" + uuid4().hex[:12]
    shortcut = temp_db.get_conn()
    shortcut.execute(f'CREATE SCHEMA "{name}"')
    runner = PgConnection(temp_db.DATABASE_URL, schema=name)
    try:
        assert migrate.upgrade(runner).applied == list(range(1, history.latest_version() + 1))
        expected, got = _state(runner), _state(shortcut)
    finally:
        runner.close()
        shortcut.execute(f'DROP SCHEMA "{name}" CASCADE')
    assert len(expected[0]) > 100                           # the comparison saw a real schema
    assert got == expected
