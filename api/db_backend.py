"""Database connection layer: the DBConnection protocol that the API, the worker and the pipeline use,
and PgConnection, its PostgreSQL implementation on psycopg (ADR-0053: PostgreSQL is the only backend).
The module also holds the URL check, the translation of '?' placeholders to psycopg's '%s', and the
row class that gives name access to a row."""
from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Sequence
from functools import lru_cache
from typing import Any, Protocol


class DBConnection(Protocol):
    """What routes, the worker and the pipeline rely on — satisfied by both
    sqlite3.Connection and PgConnection."""

    # Parameter types are Any on purpose: typeshed's sqlite3.Connection.execute
    # takes SupportsLenAndGetItem | Mapping, and a Protocol member must accept
    # at least what its implementations accept for them to satisfy it.
    def execute(self, sql: str, params: Any = ..., /) -> Any:
        """Run one SQL statement, with optional parameters, and return the result."""
        ...
    def executemany(self, sql: str, seq_of_params: Any, /) -> Any:
        """Run one SQL statement once for each parameter set."""
        ...
    def commit(self) -> None:
        """Commit the current transaction."""
        ...
    def rollback(self) -> None:
        """Roll back the current transaction."""
        ...
    def close(self) -> None:
        """Close the connection."""
        ...
    def __enter__(self) -> Any: ...
    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> Any: ...


def backend_from_url(url: str | None) -> str:
    """Determine the backend type from the database URL.

    CTIParsor no longer supports SQLite (ADR-0053): DATABASE_URL is mandatory
    and must be a postgresql:// URL, for both the job store and the rule
    store. An unset or malformed value fails loudly here rather than
    silently falling back to a file that is no longer maintained.
    """
    if url is None or not url.strip():
        raise RuntimeError(
            "DATABASE_URL is not set. CTIParsor requires PostgreSQL — "
            "postgresql://user@host:5432/dbname — see ADR-0053; SQLite is no "
            "longer supported."
        )
    stripped = url.strip()
    if stripped.startswith("postgresql://") or stripped.startswith("postgres://"):
        return "postgresql"
    # Without the URL: it may hold the password, and this message ends in the log (#1558).
    raise ValueError("Unsupported DATABASE_URL scheme (expected postgresql://...)")


# One alternative per SQL lexical region that can hold a literal '?': the scan
# matches the leftmost region first, so a quote inside a comment (or a '--' inside
# a string) is consumed as part of the enclosing token. The lone '?' and '%'
# alternatives are the only tokens that are rewritten outside regions.
_SQL_TOKEN = re.compile(
    r"--[^\n]*"                                              # line comment, up to the newline
    r"|/\*.*?\*/"                                            # block comment (not nested)
    r"|'(?:[^']|'')*'"                                       # string literal, '' escapes a quote
    r'|"[^"]*"'                                              # quoted identifier
    r"|(?<![\w$])\$(?P<tag>[A-Za-z_]\w*|)\$.*?\$(?P=tag)\$"  # dollar-quoted body, $$ or $tag$
    r"|%\([A-Za-z_]\w*\)[sbt]"                               # named placeholder %(name)s (#524)
    r"|[?%]",
    re.DOTALL,
)


@lru_cache(maxsize=1024)
def translate_placeholders(sql: str) -> str:
    """Convert sqlite3 qmark placeholders to psycopg format placeholders.

    psycopg's placeholder scanner is a plain text scan for '%s'/'%b'/'%t' (see
    psycopg._queries._split_query) -- it is NOT aware of SQL structure, so a
    literal '%' must be doubled to '%%' everywhere in the query text, including
    inside a quoted string literal (e.g. `LIKE '%foo%'`), a comment or a
    dollar-quoted body, or psycopg raises "only '%s', '%b', '%t' are allowed as
    placeholders". The '?' is different: it is only a placeholder outside SQL
    comments, quoted strings, quoted identifiers and dollar-quoted bodies (#440),
    so `_SQL_TOKEN` skips those regions and rewrites '?' only elsewhere.

    A named placeholder '%(name)s' (psycopg's dict-parameter form, #524) outside
    a region is left intact: escaping it would turn it into a literal '%(name)s'.
    """

    def _translate(match: re.Match[str]) -> str:
        text = match.group(0)
        if text == "?":
            return "%s"
        if text.startswith("%("):
            return text
        return text.replace("%", "%%")

    return _SQL_TOKEN.sub(_translate, sql)


@lru_cache(maxsize=256)
def row_class(names: tuple[str, ...]) -> type:
    """Create a row class with name-based access."""
    class Row(tuple):
        __slots__ = ()
        _names = names
        _index = {name: i for i, name in enumerate(names)}

        def __getitem__(self, key):
            if isinstance(key, str):
                try:
                    return tuple.__getitem__(self, self._index[key])
                except KeyError:
                    raise IndexError("No item with that key") from None
            return tuple.__getitem__(self, key)

        def keys(self) -> list[str]:
            """Return the column names of the row, in order."""
            return list(self._names)

    return Row


def pg_row_factory(cursor: Any) -> Callable[[Sequence[Any]], Any]:
    """Row factory for psycopg cursors."""
    if cursor.description is None:
        return tuple
    names = tuple(col.name for col in cursor.description)
    return row_class(names)


class PgConnection:
    """One PostgreSQL connection with the calling conventions of sqlite3.Connection.

    - `?` placeholders are translated to `%s` (only when parameters are passed;
      a bare DDL string goes through untouched, so `%` in it is not special).
    - rows come back as Row (tuple + name access), like sqlite3.Row.
    - autocommit, like the sqlite3 connection this replaces (isolation_level=None);
      `transaction()` in api.db issues explicit BEGIN/COMMIT.
    - `with conn:` never closes the connection — psycopg's own context manager
      does, which would destroy the per-thread cache on the first route.
    - a connection the server dropped is reopened transparently on next use.
    """

    # How many transaction() blocks are open on this connection (api.db): an exception leaving a nested `with`
    # block must not roll back the outer transaction (#750). A class default, so an instance built without
    # __init__ (tests) still has it.
    _tx_depth = 0

    def __init__(self, url: str, *, schema: str | None = None, application_name: str = "ctiparsor"):
        self.url = url
        self.schema = schema
        self.application_name = application_name
        self._conn: Any = None   # psycopg.Connection, imported lazily in _connect
        self._connect()

    def _connect(self):
        try:
            import psycopg
        except ImportError:
            raise RuntimeError(
                "DATABASE_URL points at PostgreSQL but psycopg is not installed - "
                "pip install 'psycopg[binary]'"
            ) from None
        kwargs: dict[str, Any] = {"autocommit": True, "row_factory": pg_row_factory,
                                  "application_name": self.application_name}
        if self.schema:
            kwargs["options"] = f"-c search_path={self.schema}"
        try:
            self._conn = psycopg.connect(self.url, **kwargs)
        except psycopg.ProgrammingError:
            # libpq quotes the part it cannot read, which may be the password (#1558).
            raise psycopg.ProgrammingError("DATABASE_URL is not a valid connection URL: a special character "
                                           "of the user name or password must be percent-encoded") from None

    def _ensure(self):
        if self._conn is None or self._conn.closed or self._conn.broken:
            self._connect()
        return self._conn

    @property
    def closed(self) -> bool:
        """True when the connection is closed or was never opened."""
        return self._conn is None or self._conn.closed

    def execute(self, sql: str, params: Sequence[Any] | None = None) -> Any:
        """Run one statement. Without parameters the SQL is sent unchanged; with parameters the '?' placeholders are
        translated first. Return the psycopg cursor."""
        conn = self._ensure()
        if params is None:
            return conn.execute(sql)
        return conn.execute(translate_placeholders(sql), tuple(params) if not isinstance(params, dict) else params)

    def executemany(self, sql: str, seq_of_params: Iterable[Sequence[Any]]) -> Any:
        """Run the statement once for each parameter sequence and return the cursor."""
        cur = self._ensure().cursor()
        cur.executemany(translate_placeholders(sql), [tuple(p) for p in seq_of_params])
        return cur

    def execute_script(self, sql: str) -> None:
        """Run SQL text without parameters and without placeholder translation; the result is discarded."""
        self._ensure().execute(sql)

    def cursor(self) -> Any:
        """Return a new cursor on the connection."""
        return self._ensure().cursor()

    def commit(self) -> None:
        """Commit the current transaction when the connection is open."""
        if self._conn is not None and not self._conn.closed:
            self._conn.commit()

    def rollback(self) -> None:
        """Roll back the current transaction when the connection is open."""
        if self._conn is not None and not self._conn.closed:
            self._conn.rollback()

    def close(self) -> None:
        """Close the connection when it is open, and forget it. A later use opens it again."""
        if self._conn is not None and not self._conn.closed:
            self._conn.close()
        self._conn = None

    def __enter__(self) -> Any:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> Any:
        # Inside transaction(): the exception goes on to transaction(), which rolls back. Rolling back here would
        # undo the outer transaction behind a caller that caught the exception (#750).
        if exc_type is not None and self._tx_depth == 0:
            try:
                self.rollback()
            except Exception:  # noqa: S110 — `exc` propagates; a failed rollback must not mask it
                pass
        return False
