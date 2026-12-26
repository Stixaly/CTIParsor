#!/usr/bin/env python3
"""
Migrate the job store from an existing cti_stix.db into PostgreSQL (ADR-0045).

This script copies the job store tables (jobs, entities, relationships,
progress_events, relationship_policy, report_figures, figure_reads, cve_cache)
from a SQLite database into a PostgreSQL database. It is intended to be run
once when switching an existing installation to use DATABASE_URL for the job
store.

The rule store (corpus of rules) is a separate table set migrated by the
sibling script scripts/migrate_rules_to_postgres.py (ADR-0053), not this one.
The source SQLite file is opened read-only and is never modified.

A child row (entities, relationships, report_figures) whose job the source does
not hold is left out and reported. The decision_origin backfill of migration v0006
runs after the copy, on the copied rows.

Usage:
    python scripts/migrate_jobs_to_postgres.py [--sqlite PATH] [--postgres URL]
                                               [--dry-run] [--append] [--batch N]

    --sqlite    source cti_stix.db (default: ./cti_stix.db)
    --postgres  target URL (default: $DATABASE_URL); required one way or the other
    --dry-run   do everything inside one transaction, print the counts, then ROLLBACK
    --append    allow a target that already holds jobs (rows whose key exists are skipped)
    --batch     rows per executemany (default 500)
"""

from __future__ import annotations

import argparse
import os
import sqlite3
import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from api import migrations as history  # noqa: E402
from api.db import _JOB_STORE_DDL_POSTGRES  # noqa: E402
from pipeline.regex_safety import compile_pattern

# api.db no longer knows about SQLite (ADR-0053) -- this is the legacy,
# pre-migration single-file layout's historical location, used only as this
# script's own default source path.
_DEFAULT_SQLITE_PATH = _ROOT / "cti_stix.db"

TABLES: tuple[str, ...] = (
    "jobs",
    "entities",
    "relationships",
    "progress_events",
    "relationship_policy",
    "report_figures",
    "figure_reads",
    "cve_cache",
    "model_thresholds",   # ADR-0051 -- calibrated NER confidence cutoffs
    "entity_overrides",   # ADR-0052 -- analyst-grown deny/promote lists
)

_IDENT_RE = compile_pattern(r"^[a-z_][a-z0-9_]*$")

# The tables whose job_id REFERENCES jobs(id) in the target: a row whose job the
# source does not hold cannot be inserted (ForeignKeyViolation), so copy_table
# leaves it out and says how many.  progress_events has no such key: copied whole.
JOB_CHILD_TABLES: frozenset[str] = frozenset({"entities", "relationships", "report_figures"})


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Migrate job store from SQLite to PostgreSQL")
    parser.add_argument("--sqlite", type=str, default=None,
                         help="Source cti_stix.db path (default: ./cti_stix.db)")
    parser.add_argument("--postgres", type=str, default=None, help="Target PostgreSQL URL")
    parser.add_argument("--dry-run", action="store_true", help="Rollback after printing counts")
    parser.add_argument("--append", action="store_true", help="Allow appending to existing target")
    parser.add_argument("--batch", type=int, default=500, help="Rows per executemany batch")
    args = parser.parse_args(argv)
    if args.batch < 1:
        parser.error("--batch must be >= 1")
    return args


def open_source(path: Path) -> sqlite3.Connection:
    if not path.exists():
        raise SystemExit(f"[migrate] source not found: {path}")
    conn = sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    return conn


def source_tables(src: sqlite3.Connection) -> set[str]:
    cur = src.execute("SELECT name FROM sqlite_master WHERE type='table'")
    return {row[0] for row in cur.fetchall()}


def source_columns(src: sqlite3.Connection, table: str) -> list[str]:
    if not _IDENT_RE.match(table):
        raise RuntimeError(f"Invalid table name: {table}")
    cur = src.execute(f"PRAGMA table_info({table})")
    return [row[1] for row in cur.fetchall()]


def target_columns(pg_cur, table: str) -> list[str]:
    if not _IDENT_RE.match(table):
        raise RuntimeError(f"Invalid table name: {table}")
    cur = pg_cur.execute(
        "SELECT column_name FROM information_schema.columns "
        "WHERE table_schema = current_schema() AND table_name = %s "
        "ORDER BY ordinal_position",
        (table,),
    )
    return [row[0] for row in cur.fetchall()]


def source_filter(table: str, src_cols: list[str]) -> str:
    """The WHERE clause that leaves out a row whose parent the source does not hold."""
    if table in JOB_CHILD_TABLES and "job_id" in src_cols:
        return " WHERE job_id IN (SELECT id FROM jobs)"
    return ""


def missing_rows(src: sqlite3.Connection, pg_cur, table: str, where: str, *, batch: int) -> int:
    """How many source rows have no row with their primary key in the target: `ON CONFLICT
    DO NOTHING` also drops a row that conflicts on another unique constraint (#1691).
    The job is compared too: progress_events numbers its rows, so the same id may be
    another job's event.  0 when the source lacks a column of that key; the counts are then the only check."""
    pg_cur.execute(
        "SELECT a.attname, a.atttypid::regtype::text FROM pg_index i JOIN pg_attribute a "
        "ON a.attrelid = i.indrelid AND a.attnum = ANY(i.indkey) "
        "WHERE i.indisprimary AND i.indrelid = %s::regclass ORDER BY a.attnum",
        (table,),
    )
    columns = pg_cur.fetchall()
    key = [row[0] for row in columns]
    if not key or not set(key) <= set(source_columns(src, table)):
        return 0
    if "job_id" in source_columns(src, table) and "job_id" not in key:
        key.append("job_id")
    cols = ",".join(key)
    rows = src.execute(f"SELECT {cols} FROM {table}{where}")
    missing = 0
    while chunk := rows.fetchmany(batch):
        # As text: SQLite may hold a number where the target column is text.
        wanted = {tuple(map(str, row)) for row in chunk}
        pg_cur.execute(f"SELECT {cols} FROM {table} WHERE {key[0]} = ANY(%s::text[]::{columns[0][1]}[])",
                       ([k[0] for k in wanted],))
        missing += len(wanted - {tuple(map(str, row)) for row in pg_cur.fetchall()})
    return missing


def copy_table(src: sqlite3.Connection, pg_cur, table: str, *, batch: int) -> tuple[int, int]:
    src_cols = source_columns(src, table)
    tgt_cols = target_columns(pg_cur, table)
    tgt_set = set(tgt_cols)
    common_cols = [c for c in src_cols if c in tgt_set]

    if not common_cols:
        return (0, 0)

    cols_str = ",".join(common_cols)
    placeholders = ",".join(["%s"] * len(common_cols))
    insert_sql = f"INSERT INTO {table} ({cols_str}) VALUES ({placeholders}) ON CONFLICT DO NOTHING"

    where = source_filter(table, src_cols)
    if where:
        orphans = src.execute(
            f"SELECT COUNT(*) FROM {table} WHERE job_id IS NULL OR job_id NOT IN (SELECT id FROM jobs)"
        ).fetchone()[0]
        if orphans:
            print(f"[migrate] {table}: {orphans} row(s) whose job is absent from the source - skipped",
                  file=sys.stderr)

    cur = src.execute(f"SELECT {cols_str} FROM {table}{where}")
    source_rows = 0
    inserted_rows = 0
    while True:
        batch_rows = cur.fetchmany(batch)
        if not batch_rows:
            break
        source_rows += len(batch_rows)
        rows = [tuple(r) for r in batch_rows]
        pg_cur.executemany(insert_sql, rows)
        inserted_rows += pg_cur.rowcount
        if source_rows % 10000 < len(batch_rows):
            print(f"[migrate] {table}: {source_rows} rows processed", file=sys.stderr)

    return (source_rows, inserted_rows)


def decision_backfill_statements() -> tuple[str, ...]:
    """The decision_origin backfill of migration v0006 ('legacy' for the decisions
    made before the column existed), taken from the migration itself.  It must run
    after the copy: the DDL above runs it on tables that are still empty (#466)."""
    mg = next(m for m in history.load() if m.version == 6)
    return tuple(s for s in mg.statements if s.lstrip().upper().startswith("UPDATE "))


def realign_identity(pg_cur, table: str, column: str) -> None:
    if not _IDENT_RE.match(table) or not _IDENT_RE.match(column):
        raise RuntimeError("Invalid table or column name for realign_identity")
    pg_cur.execute(
        f"SELECT setval(pg_get_serial_sequence(%s, %s), "
        f"COALESCE((SELECT MAX({column}) FROM {table}), 0) + 1, false)",
        (table, column),
    )


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)

    url = args.postgres or os.getenv("DATABASE_URL")
    if not url:
        print("[migrate] --postgres or DATABASE_URL is required", file=sys.stderr)
        return 2
    if not (url.startswith("postgresql://") or url.startswith("postgres://")):
        print(f"[migrate] not a PostgreSQL URL: {url}", file=sys.stderr)
        return 2

    sqlite_path = Path(args.sqlite) if args.sqlite else _DEFAULT_SQLITE_PATH
    src = open_source(sqlite_path)
    pg = None

    try:
        import psycopg

        pg = psycopg.connect(url, autocommit=False)
        cur = pg.cursor()
        # _JOB_STORE_DDL_POSTGRES is a tuple of individual statements (api/db.py
        # split it so init_db can isolate a failing statement instead of
        # aborting the whole schema on one bad one) -- run each in turn rather
        # than handing the tuple itself to execute(), which expects a query
        # string, not a sequence of them. All still land in this one
        # transaction, matching the --dry-run rollback contract below.
        for _ddl_stmt in _JOB_STORE_DDL_POSTGRES:
            cur.execute(_ddl_stmt)

        cur.execute("SELECT COUNT(*) FROM jobs")
        existing_jobs = cur.fetchone()[0]
        if existing_jobs > 0 and not args.append:
            print(
                f"[migrate] target already holds {existing_jobs} jobs - use --append to add the "
                "missing rows (existing keys are skipped)",
                file=sys.stderr,
            )
            pg.rollback()
            return 1

        src_tables = source_tables(src)
        results: list[tuple[str, int, int]] = []

        for table in TABLES:
            if table not in src_tables:
                print(f"[migrate] {table:<20} absent in source - skipped")
                continue
            source_rows, inserted = copy_table(src, cur, table, batch=args.batch)
            results.append((table, source_rows, inserted))

        realign_identity(cur, "progress_events", "id")

        for statement in decision_backfill_statements():
            cur.execute(statement)
            print(f"[migrate] {statement.split()[1]}: decision_origin backfilled on {cur.rowcount} row(s)")

        print(f"{'table':<20} {'source':>10} {'inserted':>10} {'target':>10}")
        print("-" * 52)
        ok = True
        total_source = 0
        total_inserted = 0
        total_target = 0

        for table, source_rows, inserted in results:
            cur.execute(f"SELECT COUNT(*) FROM {table}")
            target_count = cur.fetchone()[0]
            print(f"{table:<20} {source_rows:>10} {inserted:>10} {target_count:>10}")
            total_source += source_rows
            total_inserted += inserted
            total_target += target_count
            # The counts alone hide a lost row behind the rows the target already held (#1691).
            missing = missing_rows(src, cur, table, source_filter(table, source_columns(src, table)),
                                   batch=args.batch)
            if missing:
                print(f"[migrate] {table}: {missing} source row(s) absent from the target - they conflict "
                      "with a row it already holds", file=sys.stderr)
            if missing or target_count < source_rows:
                ok = False

        print("-" * 52)
        print(f"{'TOTAL':<20} {total_source:>10} {total_inserted:>10} {total_target:>10}")

        if args.dry_run:
            pg.rollback()
            print("[migrate] dry run - rolled back, nothing written")
        else:
            pg.commit()
            print("[migrate] committed")

        if not ok:
            print(
                "[migrate] WARNING: some source rows are not in the target - "
                "inspect before deleting the SQLite job rows",
                file=sys.stderr,
            )
            return 1

        return 0

    except Exception:
        if pg is not None:
            try:
                pg.rollback()
            except Exception:
                pass
        raise
    finally:
        if pg is not None:
            try:
                pg.close()
            except Exception:
                pass
        src.close()


if __name__ == "__main__":
    raise SystemExit(main())
