"""The API's rate limiter (slowapi), kept apart from `api.main` (issue #863).

The route modules decorate their endpoints with `@limiter.limit(...)`.  They took the
limiter from `api.main`, which imports them in turn, so a route module imported first
met a half-initialised `api.main`.  The limiter has no dependency of its own, so it
lives here; `api.main` re-exports it and `api.main.limiter` is still the same object.

The key is the signed-in user when there is one, the client address otherwise
(issue #697): behind a proxy or a NAT the whole team arrives from one address, and
one address must not spend the quota of every user.  The key also carries the database
namespace this process serves (`api.db._PG_SCHEMA`, None in production): the quota
belongs to one installation, so two namespaces of one database do not share a bucket —
the test suite gives each test its own disposable schema, and each test starts with an
empty bucket instead of inheriting the previous test's (#1182).

The counters are in PostgreSQL (`rate_limits`, #1577), so every API process counts in the
same place and a restart does not give the quota back.  When the database does not answer,
the process counts in its own memory until it does: a limit never disappears.
"""
from typing import Any

import psycopg
from limits.storage import MemoryStorage, Storage
from slowapi import Limiter
from slowapi.util import get_remote_address
from starlette.requests import Request

import api.db as db
from api.logging_config import get_logger

logger = get_logger(__name__)

_NOW = "extract(epoch FROM clock_timestamp())"


def _namespace() -> str:
    """`@<schema>` when this process serves a dedicated PostgreSQL schema, `""` in
    production (`api.db._PG_SCHEMA` is None there; only the test fixture sets it)."""
    schema = db._PG_SCHEMA
    return f"@{schema}" if schema else ""


def client_key(request: Request) -> str:
    """The rate-limit key of a request: `user:<id>` for the user it resolved, the client
    address otherwise, each suffixed with the database namespace (see the module
    docstring).  `request.state.user` is set by `api/auth/deps.py` only after the
    identity, the CSRF and the role are checked; no cookie, no `Authorization` header
    and no `X-Forwarded-For` is read here.  The parameter is named `request`: slowapi
    looks for that name."""
    ns = _namespace()
    user = getattr(request.state, "user", None)
    if user is not None:
        return f"user:{user.id}{ns}"
    return get_remote_address(request) + ns


class PostgresStorage(Storage):
    """The counters of the fixed-window limits, in the table `rate_limits` (migration v0039)."""

    STORAGE_SCHEME = ["ctiparsor-postgresql"]

    def __init__(self, uri: str | None = None, wrap_exceptions: bool = False, **options: Any) -> None:
        super().__init__(uri, wrap_exceptions, **options)
        self._memory = MemoryStorage()
        self._down = False

    @property
    def base_exceptions(self) -> type[Exception] | tuple[type[Exception], ...]:
        """What says that the database does not answer; RuntimeError: DATABASE_URL is not set (api.db)."""
        return psycopg.Error, RuntimeError

    def _fall_back(self, exc: Exception) -> MemoryStorage:
        """This process's own counters, while the database does not answer.  Said once per outage."""
        if not self._down:
            self._down = True
            logger.warning("[rate-limit] counters in the memory of this process until the database answers (%s)",
                           type(exc).__name__)
        return self._memory

    def _row(self, key: str) -> tuple[int, float] | None:
        row = db.get_conn().execute(
            f"SELECT hits, expires_at FROM rate_limits WHERE key = ? AND expires_at > {_NOW}", (key,)).fetchone()
        self._down = False
        return (int(row[0]), float(row[1])) if row is not None else None

    def incr(self, key: str, expiry: int, amount: int = 1) -> int:
        """Count `amount` requests in the window of `key`, opening a new one when the last is over."""
        try:
            conn = db.get_conn()
            row = conn.execute(
                f"INSERT INTO rate_limits (key, hits, expires_at) VALUES (?, ?, {_NOW} + ?) "
                "ON CONFLICT (key) DO UPDATE SET "
                f"hits = CASE WHEN rate_limits.expires_at <= {_NOW} THEN excluded.hits "
                "ELSE rate_limits.hits + excluded.hits END, "
                f"expires_at = CASE WHEN rate_limits.expires_at <= {_NOW} THEN excluded.expires_at "
                "ELSE rate_limits.expires_at END RETURNING hits", (key, amount, expiry)).fetchone()
            hits = int(row[0])
            if hits == amount:              # a window opens: the moment to drop those that are over
                conn.execute(f"DELETE FROM rate_limits WHERE expires_at <= {_NOW}")
        except self.base_exceptions as exc:
            return self._fall_back(exc).incr(key, expiry, amount)
        self._down = False
        return hits

    def get(self, key: str) -> int:
        """The requests counted in the open window of `key`."""
        try:
            row = self._row(key)
        except self.base_exceptions as exc:
            return self._fall_back(exc).get(key)
        return row[0] if row is not None else 0

    def get_expiry(self, key: str) -> float:
        """When the open window of `key` ends (epoch seconds), 0 without one."""
        try:
            row = self._row(key)
        except self.base_exceptions as exc:
            return self._fall_back(exc).get_expiry(key)
        return row[1] if row is not None else 0

    def check(self) -> bool:
        """Does the database answer?"""
        try:
            self._row("")
        except self.base_exceptions:
            return False
        return True

    def reset(self) -> int | None:
        """Forget every counter, of every process."""
        self._memory.reset()
        try:
            return db.get_conn().execute("DELETE FROM rate_limits").rowcount
        except self.base_exceptions as exc:
            self._fall_back(exc)
            return None

    def clear(self, key: str) -> None:
        """Forget the counter of `key`."""
        self._memory.clear(key)
        try:
            db.get_conn().execute("DELETE FROM rate_limits WHERE key = ?", (key,))
        except self.base_exceptions as exc:
            self._fall_back(exc)


limiter = Limiter(key_func=client_key, storage_uri="ctiparsor-postgresql://")
