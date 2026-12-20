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
"""
from slowapi import Limiter
from slowapi.util import get_remote_address
from starlette.requests import Request

import api.db as db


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


limiter = Limiter(key_func=client_key)
