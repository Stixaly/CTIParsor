"""Start the API server with the bind address taken from `.env`.

`uvicorn api.main:app` parses its own arguments before any `load_dotenv()` can
run, so the listen address could not be configured from `.env` at all — it was
hard-wired to uvicorn's 127.0.0.1 default. This entry point loads `.env` first,
then starts uvicorn programmatically, so the same file that configures the
pipeline also configures the socket.

    python run_api.py

The default stays 127.0.0.1: binding to every interface is opt-in, and beyond loopback it is
refused unless authentication is on AND TLS is declared in front of the API (ADR-0097, Network
posture) — a proxy named in FORWARDED_ALLOW_IPS, or ALLOW_PLAINTEXT_HTTP=1.
"""
from __future__ import annotations

import os
from pathlib import Path

import uvicorn
from dotenv import load_dotenv

from api.auth import config as auth_config
from api.db_backend import backend_from_url
from pipeline.env_flags import env_bool

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8000

# Hosts that only ever accept connections from the machine itself. "0.0.0.0" and
# "::" are deliberately absent: they are the wildcards that expose the port.
LOOPBACK_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "::1", "localhost"})

# Absolute, because the launcher must work from any working directory: under
# systemd the cwd is not the repository. uvicorn's reload and multi-worker
# modes re-import the app in fresh processes, which need this on sys.path.
REPO_ROOT = str(Path(__file__).resolve().parent)


def _resolve_host() -> str:
    raw = os.getenv("API_HOST")
    if raw is None:
        return DEFAULT_HOST
    stripped = raw.strip()
    if not stripped:
        return DEFAULT_HOST
    return stripped


def _resolve_port() -> int:
    raw = os.getenv("API_PORT")
    if raw is None:
        return DEFAULT_PORT
    stripped = raw.strip()
    if not stripped:
        return DEFAULT_PORT
    try:
        port = int(stripped)
    except ValueError:
        raise SystemExit(f"API_PORT must be an integer between 1 and 65535, got: {raw!r}") from None
    if port < 1 or port > 65535:
        raise SystemExit(f"API_PORT must be an integer between 1 and 65535, got: {raw!r}")
    return port


def _resolve_workers() -> int:
    raw = os.getenv("API_WORKERS")
    if raw is None:
        return 1
    stripped = raw.strip()
    if not stripped:
        return 1
    try:
        workers = int(stripped)
    except ValueError:
        raise SystemExit(f"API_WORKERS must be an integer >= 1, got: {raw!r}") from None
    if workers < 1:
        raise SystemExit(f"API_WORKERS must be an integer >= 1, got: {raw!r}")
    return workers


def is_exposed(host: str) -> bool:
    """Return True if binding to *host* makes the port reachable from other machines."""
    h = host.strip().lower()
    if h in LOOPBACK_HOSTS:
        return False
    if h.startswith("127."):
        return False
    return True


def exposure_warning(host: str, port: int) -> list[str]:
    """Return warning lines if the bind exposes the port to other machines.

    With authentication on, the start guard (api/auth/config.py check_startup) has already
    refused a plain-HTTP exposure without a declared TLS proxy: what is left to say here is
    which declaration made the start acceptable — ALLOW_PLAINTEXT_HTTP=1, or the proxy named
    in FORWARDED_ALLOW_IPS, whose X-Forwarded-Proto marks the requests that arrived over TLS.
    """
    if not is_exposed(host):
        return []
    if auth_config.enabled():
        lines = [
            "",
            f"  NOTE: listening on {host}:{port} - reachable from other machines, with "
            f"AUTH_MODE={auth_config.auth_mode()}.",
        ]
        if auth_config.allow_plaintext_http():
            lines += [
                "  ALLOW_PLAINTEXT_HTTP=1: the API serves plain HTTP beyond loopback — sessions",
                "  and tokens travel in clear text. Only for a trusted network.",
            ]
        elif auth_config.forwarded_allow_ips():
            lines += [
                f"  TLS is terminated in front by the proxy declared in FORWARDED_ALLOW_IPS="
                f"{auth_config.forwarded_allow_ips()!r} (it sends X-Forwarded-Proto, read for the",
                "  Secure cookie); this socket itself is plain HTTP.",
            ]
        else:
            lines += [
                "  Serve it behind TLS (the `proxy` profile, docs/deployment.md): sessions and",
                "  tokens travel in clear text over plain HTTP.",
            ]
        return lines + [""]
    return [
        "",
        "  " + "=" * 68,
        f"  WARNING: listening on {host}:{port} — reachable from other machines.",
        "  " + "=" * 68,
        "  This application has no authentication, no sessions and no job",
        "  ownership. Anyone who can reach this port can read, edit, finalise and",
        "  delete every report, change the pipeline policy, and submit URLs for",
        "  the server to fetch.",
        "",
        "  Only do this on a trusted network. See docs/deployment.md.",
        "  " + "=" * 68,
        "",
    ]


def _store_address(url: str) -> str:
    """host:port/database of DATABASE_URL, or "" when it does not parse (#1558).

    The password is never read out of the URL: libpq accepts it in the user part, as `%40`,
    in `?password=`, or as `password=` in the key=value form, so only the parsed host, port
    and database are shown, and a URL that fails to parse shows nothing at all.
    """
    from psycopg import ProgrammingError
    from psycopg.conninfo import conninfo_to_dict

    try:
        info = conninfo_to_dict(url)
    except ProgrammingError:
        return ""
    host, port, dbname = str(info.get("host", "")), str(info.get("port", "")), str(info.get("dbname", ""))
    # A password with an unescaped / or @ is parsed as a port, a host or a database name.
    if not (host or port or dbname) or (port and not port.isdigit()) or "@" in host + dbname:
        return ""
    return f"{host}{':' + port if port else ''}/{dbname}"


def role_banner() -> list[str]:
    """Who runs the pipeline and where reports are stored (ADR-0044/0045/0046).

    The container entrypoint prints the equivalent line for `docker compose
    logs`; a host install gets it here, so `CTIPARSOR_ROLE=api` with no
    worker process — a silent way to leave every report stuck `queued` — is
    visible in the startup log instead of only in the symptom.
    """
    from api import queue_loop
    from api.db import DATABASE_URL, backend

    role = queue_loop.role()
    address = _store_address(DATABASE_URL or "")
    store = f"{backend()} ({address})" if address else backend()
    line = f"  role={role}  job store={store}"
    if role == "api":
        line += "  — reports are queued here but run by a separate `worker` process"
    return [line]


def _require_database_url() -> None:
    """Fail fast with a clear message, not a traceback from inside uvicorn.

    ADR-0053: CTIParsor no longer supports SQLite. DATABASE_URL is mandatory
    for both stores; api.db.backend() would raise the same RuntimeError
    lazily on first connection, deep inside the app — checking it here, before
    role_banner() or uvicorn ever start, keeps the failure at the same place
    every other misconfiguration (bad API_PORT, bad API_WORKERS) is reported.
    A malformed scheme is refused here too (#1607); its message leaves the URL out,
    since the URL may carry the password.
    """
    if not (os.getenv("DATABASE_URL") or "").strip():
        raise SystemExit(
            "DATABASE_URL is not set. CTIParsor requires PostgreSQL — "
            "postgresql://user@host:5432/dbname — see ADR-0053; SQLite is no "
            "longer supported."
        )
    try:
        backend_from_url(os.getenv("DATABASE_URL"))
    except ValueError:
        raise SystemExit(
            "DATABASE_URL must start with postgresql:// (or postgres://) — see ADR-0053; "
            "SQLite is no longer supported."
        ) from None


def _worker_warning(workers: int) -> list[str]:
    if workers <= 1:
        return []
    return [
        f"  NOTE: API_WORKERS={workers}. The concurrent-job limit is a per-process",
        "  counter, so WORKER_MAX_CONCURRENT is multiplied by the worker count and",
        "  so is peak model memory. Raise workers only if you have measured the RAM.",
    ]


def main() -> int:
    """Load `.env`, resolve settings, print warnings, and start uvicorn."""
    load_dotenv(Path(REPO_ROOT) / ".env")
    _require_database_url()
    host = _resolve_host()
    port = _resolve_port()
    workers = _resolve_workers()
    try:
        auth_config.check_startup(host)
    except auth_config.AuthConfigError as exc:
        raise SystemExit(f"refusing to start: {exc}") from None
    reload = env_bool("API_RELOAD", default=False)
    if reload and workers > 1:
        workers = 1
        print("  NOTE: API_RELOAD is on, forcing API_WORKERS=1 (uvicorn cannot reload with multiple workers).")
    print(f"  CTIParsor API → http://{host}:{port}")
    print(f"  authentication: AUTH_MODE={auth_config.auth_mode()}"
          + ("  (single analyst, loopback only; not for sharing)" if not auth_config.enabled() else ""))
    for line in role_banner():
        print(line)
    for line in exposure_warning(host, port):
        print(line)
    for line in _worker_warning(workers):
        print(line)
    uvicorn.run(
        "api.main:app",
        host=host,
        port=port,
        workers=workers,
        reload=reload,
        app_dir=REPO_ROOT,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
