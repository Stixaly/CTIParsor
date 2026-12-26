"""Bring the database to this code's schema version (ADR-0077).

At every start of the API, of a worker and of `bootstrap` (`api.db.init_db`):

1. take a PostgreSQL advisory lock, so two processes never migrate at once —
   the second waits, then finds nothing left to do;
2. read `schema_migrations`, the record of every version this database has;
3. refuse a database whose version is newer than this code knows (an older
   image started after a newer one migrated), and a database where an applied
   migration's checksum no longer matches its file (an applied migration was
   edited);
4. on a database created before this history existed (CTIParsor's tables, no
   record), recognise how far it had got: each migration whose check
   (`is_applied`) sees its changes is recorded as `recognised`;
5. apply every other migration in order, each in one transaction — snapshot
   of the tables it declares, statements, data step, then its own check, then
   the record; a failure rolls the whole version back and stops the start;
6. refuse an EMPTY database that the state volume knew on another cluster with
   data (a PostgreSQL upgrade that left the data behind), and record this
   database's cluster and version for the next start (`api.db_identity`).

    python -m api.migrate status     # where the database is, what is pending
    python -m api.migrate up         # apply what is pending
    python -m api.migrate check      # exit 1 unless the database is at this code's version
"""
from __future__ import annotations

import argparse
import functools
import sys
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from api import db_identity
from api import migrations as history
from api.logging_config import get_logger, one_line
from pipeline.env_flags import env_int

logger = get_logger(__name__)

VERSION_TABLE = "schema_migrations"
_VERSION_TABLE_DDL = """CREATE TABLE IF NOT EXISTS schema_migrations (
    version      INTEGER PRIMARY KEY,
    name         TEXT NOT NULL,
    checksum     TEXT NOT NULL,
    how          TEXT NOT NULL,
    applied_at   TEXT NOT NULL,
    duration_ms  INTEGER NOT NULL DEFAULT 0,
    app_revision TEXT
)"""
# Only CTIParsor creates these: present without a record, they mean a database
# from before ADR-0077 whose version has to be recognised, not assumed empty.
_OWN_TABLES = ("jobs", "detection_rules")
# One lock per schema: the application uses one, every test its own.
_LOCK_KEY = "hashtext('ctiparsor.migrations'), hashtext(current_schema())"


class MigrationError(RuntimeError):
    """The database cannot be brought to this code's version.  `upgrade()` raises it, and
    `api.db.init_db` (run at each start of the API, of a worker and of bootstrap) lets it stop
    the process.  `python -m api.migrate up` prints `migration refused: <message>` and exits 1."""


class DatabaseNewerThanCode(MigrationError):
    pass


class ChecksumMismatch(MigrationError):
    pass


class VerificationFailed(MigrationError):
    pass


class ClusterChanged(MigrationError):
    """An empty database on another cluster than the one its data was on."""


@dataclass
class Report:
    before: int                                       # version found
    after: int                                        # version left
    target: int                                       # this code's version
    applied: list[int] = field(default_factory=list)
    recognised: list[int] = field(default_factory=list)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


@functools.cache
def _revision() -> str | None:
    """The code revision recorded with each version; one `git` call per process."""
    from api.run_config import _resolve_git_rev
    return _resolve_git_rev()


def _records(conn: Any) -> dict[int, Any]:
    if not history.table_exists(conn, VERSION_TABLE):
        return {}
    rows = conn.execute(f"SELECT version, name, checksum, how FROM {VERSION_TABLE} ORDER BY version").fetchall()
    return {row["version"]: row for row in rows}


def _verify_records(records: dict[int, Any], known: list[history.Migration]) -> None:
    target = len(known)
    newer = sorted(v for v in records if v > target)
    if newer:
        top = records[newer[-1]]
        raise DatabaseNewerThanCode(
            f"the database is at schema version {newer[-1]} ({top['name']}) and this code knows up to "
            f"{target}: an older image was started after a newer one migrated it. Deploy the newer image, "
            f"or restore the backup taken before that migration.")
    for mg in known:
        row = records.get(mg.version)
        if row is not None and row["checksum"] != mg.checksum:
            raise ChecksumMismatch(
                f"schema version {mg.version} ({mg.name}) was {row['how']} with other statements than "
                f"api/migrations now holds for it: an applied migration was edited. Restore the file as "
                f"it was and put the change in a new migration.")


def _record(conn: Any, mg: history.Migration, how: str, duration_ms: int, revision: str | None) -> None:
    conn.execute(f"INSERT INTO {VERSION_TABLE} (version, name, checksum, how, applied_at, duration_ms, "
                 "app_revision) VALUES (?,?,?,?,?,?,?)",
                 (mg.version, mg.name, mg.checksum, how, _now(), duration_ms, revision))


def _format_migration_error(exc: BaseException) -> str:
    """One-line, secret-free summary of a migration failure for `[db]` logs.

    PostgreSQL server errors log only `sqlstate` and exception class name
    (never `diag.message_primary`, `DETAIL` or `CONTEXT`, which can quote
    failing row values such as tokens, URLs or untrusted report text). Any
    other exception (such as a client-side DSN `ProgrammingError`) logs only
    its class name.
    """
    sqlstate = getattr(exc, "sqlstate", None)
    if isinstance(sqlstate, str) and sqlstate:
        return f"{one_line(sqlstate, limit=16)} {type(exc).__name__}"
    return type(exc).__name__


def _apply(
    conn: Any,
    mg: history.Migration,
    revision: str | None,
    *,
    how: str = "applied",
) -> None:
    from api.db import transaction

    t0 = time.monotonic()
    with transaction(conn):
        for table in mg.snapshot_tables:
            snapshot = f"_pre_v{mg.version:04d}_{table}"
            conn.execute_script(f'DROP TABLE IF EXISTS "{snapshot}"')
            conn.execute_script(f'CREATE TABLE "{snapshot}" AS TABLE "{table}"')
        for statement in mg.statements:
            conn.execute_script(statement)
        if mg.data is not None:
            mg.data(conn)
        if not mg.is_applied(conn):
            raise VerificationFailed(f"schema version {mg.version} ({mg.name}) ran, but its check does not "
                                     f"find its changes: rolled back")
        _record(conn, mg, how, int((time.monotonic() - t0) * 1000), revision)
    logger.info(f"[db] schema version {mg.version} applied: {mg.name} ({int((time.monotonic() - t0) * 1000)} ms)")


def _clean_up(conn: Any, sql: str) -> None:
    """Run `sql` in a `finally`.  On a dead connection it fails too, and must not replace the
    error that the `finally` runs under (#1566).  Alone, its error is raised: a lock that is
    still held stops every other process."""
    failing = sys.exception() is not None
    try:
        conn.execute(sql)
    except Exception as exc:
        if not failing:
            raise
        logger.warning(f"[db] {sql!r} failed after the error: {one_line(exc)}")


def upgrade(conn: Any = None) -> Report:
    """Apply every migration this database lacks.  Raises MigrationError when
    it cannot be brought to this code's version."""
    if conn is None:
        from api.db import _postgres_conn
        conn = _postgres_conn()
    known = history.load()
    timeout_s = env_int("DB_MIGRATION_LOCK_TIMEOUT_S", default=600)
    if isinstance(timeout_s, bool) or not isinstance(timeout_s, int):
        raise TypeError(f"DB_MIGRATION_LOCK_TIMEOUT_S must be an int, got {timeout_s!r}")
    # Issues #443 & #1085: keep DB_MIGRATION_LOCK_TIMEOUT_S in force across the
    # advisory lock, _VERSION_TABLE_DDL, unversioned recognition, every
    # migration's _apply and db_identity, until pg_advisory_unlock, so DDL and
    # data backfills do not wait forever behind an open transaction. The single
    # outer finally resets lock_timeout even if pg_advisory_lock or a migration
    # fails (with autocommit and transaction() rollback on error, no transaction
    # stays open).
    conn.execute(f"SET lock_timeout = '{timeout_s}s'")
    phase = "advisory lock"
    try:
        try:
            conn.execute(f"SELECT pg_advisory_lock({_LOCK_KEY})")
            phase = "schema migrations"
            try:
                conn.execute_script(_VERSION_TABLE_DDL)
                records = _records(conn)
                _verify_records(records, known)
                report = Report(before=max(records, default=0), after=0, target=len(known))
                unversioned = not records and any(history.table_exists(conn, t) for t in _OWN_TABLES)
                # Keep recognition active across restarts if an earlier run left
                # `recognised` or `applied_while_recognising` rows before failing
                # mid-way, so already-present versions are still recognised rather
                # than re-applied even if interruption occurs before the first
                # `recognised` row.
                recognising = unversioned or any(
                    row["how"] in ("recognised", "applied_while_recognising")
                    for row in records.values()
                )
                # ADR-0077 part B: an empty database where the state volume says data
                # existed on another cluster is a PostgreSQL upgrade that left the
                # data behind; migrating would turn it into a fresh install.
                why = db_identity.refusal(conn, empty=not records and not unversioned)
                if why:
                    raise ClusterChanged(why)
                revision = _revision() if len(records) < len(known) else None
                for mg in known:
                    if mg.version in records:
                        continue
                    if recognising:
                        phase = f"recognising version {mg.version} ({mg.name})"
                        if mg.is_applied(conn):
                            _record(conn, mg, "recognised", 0, revision)
                            report.recognised.append(mg.version)
                            continue
                    phase = f"schema version {mg.version} ({mg.name})"
                    if recognising:
                        _apply(conn, mg, revision, how="applied_while_recognising")
                    else:
                        _apply(conn, mg, revision)
                    report.applied.append(mg.version)
                if recognising:
                    phase = "finalising migration records"
                    conn.execute(
                        f"UPDATE {VERSION_TABLE} SET how = 'applied' "
                        "WHERE how = 'applied_while_recognising'"
                    )
                phase = "cluster identity"
                report.after = report.target
                db_identity.record(conn, report.after)
                phase = "advisory unlock"
            finally:
                _clean_up(conn, f"SELECT pg_advisory_unlock({_LOCK_KEY})")
        except Exception as exc:
            logger.error(
                f"[db] migration failed during {one_line(phase)} (timeout {timeout_s}s): "
                f"{_format_migration_error(exc)}"
            )
            raise
    finally:
        _clean_up(conn, "RESET lock_timeout")
    if report.recognised:
        logger.info(f"[db] database from before versioned migrations: recognised versions "
                    f"{_span(report.recognised)}")
    if report.applied or report.recognised:
        logger.info(f"[db] schema version {report.before} -> {report.after}")
    else:
        logger.info(f"[db] schema at version {report.after}, nothing to migrate")
    return report


def status(conn: Any = None) -> dict:
    """Where the database is and what this code would do; changes nothing."""
    if conn is None:
        from api.db import _postgres_conn
        conn = _postgres_conn()
    known = history.load()
    records = _records(conn)
    current = max(records, default=0)
    unversioned = not records and any(history.table_exists(conn, t) for t in _OWN_TABLES)
    recognising = unversioned or any(
        row["how"] in ("recognised", "applied_while_recognising")
        for row in records.values()
    )
    return {
        "current": current,
        "target": len(known),
        "unversioned": unversioned,
        "recognising": recognising,
        "pending": [mg.version for mg in known if mg.version not in records],
        "newer_than_code": sorted(v for v in records if v > len(known)),
        "edited": [mg.version for mg in known
                   if mg.version in records and records[mg.version]["checksum"] != mg.checksum],
        "history": [{"version": mg.version, "name": mg.name, "description": mg.description,
                     "how": records[mg.version]["how"] if mg.version in records else "pending"}
                    for mg in known],
    }


def _span(versions: list[int]) -> str:
    """[1, 2, 3, 5, 7, 8] -> '1-3, 5, 7-8': a gap in what was recognised shows."""
    runs: list[list[int]] = []
    for v in versions:
        if runs and v == runs[-1][-1] + 1:
            runs[-1].append(v)
        else:
            runs.append([v])
    return ", ".join(f"{r[0]}-{r[-1]}" if len(r) > 1 else str(r[0]) for r in runs)


def main(argv: list[str] | None = None) -> int:
    """Entry point of `python -m api.migrate`. `status` prints the schema history, `up` applies the pending migrations,
    `check` verifies that the schema is at this code's version. Return 1 when `up` is refused or `check` fails, 0
    otherwise."""
    from api.logging_config import setup_logging

    parser = argparse.ArgumentParser(prog="python -m api.migrate", description=__doc__.split("\n\n")[0])
    parser.add_argument("command", choices=["status", "up", "check"])
    args = parser.parse_args(argv)
    setup_logging()
    if args.command == "up":
        try:
            report = upgrade()
        except MigrationError as exc:
            print(f"migration refused: {exc}", file=sys.stderr)
            return 1
        print(f"schema version {report.before} -> {report.after}; applied {report.applied or '-'}, "
              f"recognised {report.recognised or '-'}")
        return 0
    st = status()
    if args.command == "status":
        how_width = max((len(row["how"]) for row in st["history"]), default=10)
        how_width = max(10, how_width)
        for row in st["history"]:
            print(f"  {row['version']:>4}  {row['how']:<{how_width}}  {row['name']:<40} {row['description']}")
        note = ""
        if st["unversioned"]:
            note = " (unversioned: versions will be recognised)"
        elif st["recognising"] and st["pending"]:
            note = " (recognising: pending versions will be checked)"
        print(f"database at version {st['current']}, this code at {st['target']}{note}")
        for key in ("newer_than_code", "edited"):
            if st[key]:
                print(f"  {key.replace('_', ' ')}: {st[key]}")
        return 0
    ok = st["current"] == st["target"] and not st["pending"] and not st["newer_than_code"] and not st["edited"]
    print("up to date" if ok else f"not at this code's version: {st['current']} / {st['target']}, "
                                  f"pending {st['pending']}")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
