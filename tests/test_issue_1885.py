# SPDX-FileCopyrightText: CTIParsor contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""Read-only bundle audit scripts must never apply migrations (#1885)."""
from __future__ import annotations

import ast
import os
from contextlib import contextmanager
from pathlib import Path
from uuid import uuid4

import psycopg
import pytest

from api import db, migrate
from api import migrations as history
from scripts import audit_bundle_invariants as audit_script
from scripts import rebuild_bundle_provenance as provenance_script

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS = (
    ROOT / "scripts" / "audit_bundle_invariants.py",
    ROOT / "scripts" / "rebuild_bundle_provenance.py",
)


def _test_db_url() -> str:
    url = (os.getenv("CTIPARSOR_TEST_DATABASE_URL") or "").strip()
    if not url:
        pytest.fail("CTIPARSOR_TEST_DATABASE_URL is required for PostgreSQL schema tests")
    return url


@contextmanager
def _isolated_schema(monkeypatch):
    """Create a disposable PostgreSQL schema without migrating it, and drop it on exit."""
    url = _test_db_url()
    schema = f"t1885_{uuid4().hex[:12]}"
    monkeypatch.setattr(db, "DATABASE_URL", url)
    monkeypatch.setattr(db, "_PG_SCHEMA", schema)
    admin = psycopg.connect(url, autocommit=True)
    admin.execute(f'CREATE SCHEMA "{schema}"')
    admin.close()
    db.reset_connections()
    try:
        yield url, schema
    finally:
        db.reset_connections()
        admin = psycopg.connect(url, autocommit=True)
        try:
            admin.execute(f'DROP SCHEMA IF EXISTS "{schema}" CASCADE')
        finally:
            admin.close()


def _tables_in_schema(url: str, schema: str) -> set[str]:
    with psycopg.connect(url, autocommit=True) as admin:
        rows = admin.execute(
            "SELECT table_name FROM information_schema.tables WHERE table_schema = %s",
            (schema,),
        ).fetchall()
    return {r[0] for r in rows}


def _versions_in_schema(url: str, schema: str) -> list[int]:
    if "schema_migrations" not in _tables_in_schema(url, schema):
        return []
    with psycopg.connect(url, autocommit=True) as admin:
        rows = admin.execute(f'SELECT version FROM "{schema}".schema_migrations ORDER BY version').fetchall()
    return [r[0] for r in rows]


def _run_script(monkeypatch, script_mod) -> int:
    if script_mod is audit_script:
        return script_mod.main([])
    monkeypatch.setattr(script_mod.sys, "argv", ["rebuild_bundle_provenance.py", "--job", "missing-job"])
    return script_mod.main()


def test_audit_scripts_do_not_import_or_call_init_db_or_migrate_upgrade():
    for path in SCRIPTS:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom):
                imported = {alias.name for alias in node.names}
                assert "init_db" not in imported, f"{path.name} imports init_db"
                if node.module == "api.migrate":
                    assert "upgrade" not in imported, f"{path.name} imports api.migrate.upgrade"
            elif isinstance(node, ast.Call):
                func = node.func
                if isinstance(func, ast.Name):
                    assert func.id not in {"init_db", "upgrade"}, f"{path.name} calls {func.id}()"
                elif isinstance(func, ast.Attribute):
                    assert func.attr not in {"init_db", "upgrade"}, f"{path.name} calls .{func.attr}()"


@pytest.mark.parametrize("script_mod", [audit_script, provenance_script])
def test_empty_schema_is_refused_without_creating_tables(monkeypatch, capsys, script_mod):
    with _isolated_schema(monkeypatch) as (url, schema):
        assert _tables_in_schema(url, schema) == set()

        rc = _run_script(monkeypatch, script_mod)
        err = capsys.readouterr().err

        assert rc == 2
        assert "schema_migrations" in err
        assert "python -m api.migrate up" in err
        assert _tables_in_schema(url, schema) == set()


@pytest.mark.parametrize("script_mod", [audit_script, provenance_script])
def test_behind_schema_is_refused_without_applying_migrations(monkeypatch, capsys, script_mod):
    known = history.load()
    assert len(known) >= 2
    pending_version = known[-1].version

    with _isolated_schema(monkeypatch) as (url, schema):
        conn = db.get_conn()
        conn.execute(migrate._VERSION_TABLE_DDL)
        for mg in known[:-1]:
            migrate._apply(conn, mg, None)

        before_tables = _tables_in_schema(url, schema)
        before_versions = _versions_in_schema(url, schema)
        assert pending_version not in before_versions

        rc = _run_script(monkeypatch, script_mod)
        err = capsys.readouterr().err

        assert rc == 2
        assert str(pending_version) in err
        assert "python -m api.migrate up" in err
        assert _versions_in_schema(url, schema) == before_versions
        assert _tables_in_schema(url, schema) == before_tables


@pytest.mark.parametrize("script_mod", [audit_script, provenance_script])
def test_ahead_schema_is_refused_without_modifying_versions(monkeypatch, capsys, script_mod):
    known = history.load()
    future_version = len(known) + 1

    with _isolated_schema(monkeypatch) as (url, schema):
        conn = db.get_conn()
        conn.execute(migrate._VERSION_TABLE_DDL)
        for mg in known:
            migrate._apply(conn, mg, None)
        conn.execute(
            "INSERT INTO schema_migrations (version, name, checksum, how, applied_at, duration_ms, app_revision) "
            "VALUES (?,?,?,?,?,?,?)",
            (future_version, "future_migration", "deadbeef", "applied", "2026-12-30T00:00:00+00:00", 0, None),
        )
        before_versions = _versions_in_schema(url, schema)

        rc = _run_script(monkeypatch, script_mod)
        err = capsys.readouterr().err

        assert rc == 2
        assert str(future_version) in err
        assert "ahead of this code" in err
        assert "python -m api.migrate up" not in err
        assert _versions_in_schema(url, schema) == before_versions


def test_up_to_date_schema_passes_check_for_both_scripts(temp_db, monkeypatch, capsys):
    assert audit_script.main([]) == 0
    out = capsys.readouterr().out
    assert "invariants" in out

    monkeypatch.setattr(provenance_script.sys, "argv", ["rebuild_bundle_provenance.py", "--job", "missing-job"])
    with pytest.raises(SystemExit) as excinfo:
        provenance_script.main()
    assert excinfo.value.code == 1
    assert "not found or not replayable" in capsys.readouterr().err


@pytest.mark.parametrize("script_mod", [audit_script, provenance_script])
def test_db_error_is_sanitized_and_returns_2(monkeypatch, capsys, script_mod):
    def boom():
        raise RuntimeError("postgresql://alice:super-secret@db.internal:5432/prod")

    monkeypatch.setattr(script_mod, "get_conn", boom)
    rc = _run_script(monkeypatch, script_mod)
    err = capsys.readouterr().err

    assert rc == 2
    assert "super-secret" not in err
    assert "alice" not in err
    assert "RuntimeError" in err
