"""The FastAPI application (`app`): its lifespan, its middlewares and exception handlers, the routers under /api,
/api/health, and the built web UI mounted at the root when the frontend has been built."""
import json
import math
import os
import re
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from fastapi import Depends, FastAPI, Request
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from slowapi.errors import RateLimitExceeded
from starlette.datastructures import Headers
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.middleware.trustedhost import TrustedHostMiddleware
from starlette.types import Receive, Scope, Send

# Initialize logging before importing other modules
from api.logging_config import (
    REQUEST_ID_SCOPE_KEY,
    clear_request_id,
    error_text,
    get_logger,
    one_line,
    request_id_for,
    set_request_id,
    setup_logging,
)
from pipeline import __version__

setup_logging()
logger = get_logger(__name__)

from api.audit import AuditMiddleware
from api.auth import config as auth_config
from api.auth.deps import current_user
from api.auth.middleware import AuthGateMiddleware, ReachGuardMiddleware
from api.body_limit import DEFAULT_BUDGET_BYTES, BodyLimitMiddleware
from api.db import get_conn, init_db
from api.paths import output_dir, uploads_dir

# The rate limiter lives in api/rate_limit.py, so the route modules can import it without
# importing this module (issue #863).  Re-exported here: `api.main.limiter` is the same object.
from api.rate_limit import limiter
from api.routes import (
    admin,
    admin_settings,
    attack,
    audit,
    auth,
    baselines,
    coverage,
    entities,
    export,
    extraction_scope,
    ingest,
    jobs,
    llm,
    metrics,
    overrides,
    policy,
    progress,
    queue,
    related,
    relationships,
    rerun,
    search,
    settings,
    thresholds,
    upload,
    webhooks,
)


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Startup/shutdown hook (replaces the deprecated @app.on_event("startup")).

    Startup: create the DB schema and ensure the working directories exist.
    Tests patch `api.main.init_db`; the patch still applies here because the
    name is resolved from the module namespace at call time.
    """
    # A bad AUTH_MODE, authentication off beyond loopback, or OIDC without its
    # settings stops the process here (ADR-0097, Network posture).
    try:
        auth_config.reached_refusal.cache_clear()     # the settings may differ from an earlier start (tests)
        auth_config.check_startup()
    except auth_config.AuthConfigError as exc:
        logger.error("[startup] %s", exc)
        raise
    if auth_config.enabled():
        logger.info("[startup] authentication: AUTH_MODE=%s", auth_config.auth_mode())
    else:
        logger.warning("[startup] authentication is OFF (AUTH_MODE=off): single-analyst use on loopback only; "
                       "anyone who reaches the port has full access")
        if not (os.environ.get("API_HOST") or "").strip() and not auth_config.published_host():
            # Started by hand (a bare `uvicorn --host ...`): the guard above judged the default
            # loopback, which is not what the socket may be bound to.  ReachGuardMiddleware judges
            # the socket, request by request (#1579).
            logger.warning("[startup] neither API_HOST nor API_PUBLISHED_HOST is set, so the start guard cannot "
                           "know the bind address: a request that comes from another machine will be refused. "
                           "Start the API with `python run_api.py` or the Compose stack, the only supported launches")
    # A bad STIX_TLP stops the process here, not at the first bundle — a
    # marking is never guessed (ADR-0073).
    from pipeline.stage4_stix_mapping import tlp_default
    logger.info("[startup] default TLP: %s", tlp_default())
    # Likewise a bad ATTACK_RELEASE (ADR-0087), which this call fixes for the process.
    from pipeline import attack_data
    logger.info("[startup] ATT&CK release: %s", attack_data.current().version)
    init_db()
    uploads_dir().mkdir(parents=True, exist_ok=True)
    output_dir().mkdir(parents=True, exist_ok=True)
    # The files of deleted jobs that an earlier run could not remove are retried first (#724).
    from api.routes.jobs import retry_pending_cleanups
    retry_pending_cleanups()
    # Orphan `.ctiparsor-export-*.tmp` files left by a killed finalize (#1089).
    try:
        from api.export_tmp_sweep import sweep_orphan_export_temps
        sweep_orphan_export_temps()
    except Exception as exc:
        logger.error(f"[cleanup] orphan export temp sweep failed: {one_line(exc)}")
    # Exports whose publication stopped between the rename and the commit (#1508).
    from api.export_reconcile import settle_marked_exports
    settle_marked_exports()
    # Who runs the pipeline depends on CTIPARSOR_ROLE (ADR-0046).  `all`, the
    # host-install default: this process, through the queue loop in a background
    # thread — and a job left `processing` at boot is an orphan of a restart,
    # since nothing else could have been running it.  `api`: worker containers
    # own the queue; this process only enqueues, and must NOT requeue, because
    # a `processing` row is very likely a job a worker is running right now.
    from api import queue_loop
    _role = queue_loop.role()
    if _role == "all":
        # Unconditional requeue (touch every `processing` row, not just ones
        # whose lease expired) would only be safe if this were provably the
        # ONE process that could have left a job `processing`. PostgreSQL
        # (ADR-0045, ADR-0053) exists specifically so multiple independent
        # `role=all` replicas can share one DATABASE_URL -- this process can
        # never rule out a sibling still running a job on its own, so it
        # always falls back to the lease-based requeue (only touches a row
        # whose heartbeat has actually expired), the same requeue a
        # `worker`-role container's own startup uses.
        queue_loop.requeue_orphans()
        queue_loop.start_embedded()
    else:
        if _role == "worker":
            logger.warning("[startup] CTIPARSOR_ROLE=worker on the API process - treated as 'api'; "
                           "run `python -m api.queue_loop` for the worker")
        logger.info("[startup] CTIPARSOR_ROLE=%s - jobs are processed by worker containers", _role)
    # A filesystem check only, so a missing browser is a log line at boot
    # instead of a 500 on the first URL capture a user tries. Run off-thread:
    # Playwright's sync API refuses to run on a thread with a running asyncio
    # loop, which this coroutine is on — it would otherwise always fail with
    # "Sync API inside the asyncio loop" instead of the real answer.
    import asyncio

    from pipeline.web_capture import check_chromium_installed
    chromium_hint = await asyncio.to_thread(check_chromium_installed)
    if chromium_hint is not None:
        logger.warning("[startup] %s", chromium_hint)
    yield
    # Shutdown: stop the embedded queue loop (a no-op unless role `all` started
    # one); its running subprocesses are children of this process and end with
    # it, and the lease requeues their jobs for the next start.
    from api import queue_loop as _ql
    _ql.stop_embedded()
    from api.audit import anonymous_lines
    anonymous_lines.flush()


app = FastAPI(title="CTI to STIX", version=__version__, lifespan=lifespan)

# Add rate limiting middleware
app.state.limiter = limiter

@app.exception_handler(RateLimitExceeded)
async def rate_limit_exceeded_handler(request: Request, exc: RateLimitExceeded):
    """Answer a rate-limited request with 429 and a Retry-After header: the window of the limit that was hit, or 60
    seconds when it is unknown."""
    try:
        wait = int(exc.limit.limit.get_expiry()) if exc.limit else 60     # the window of the limit that was hit
    except (AttributeError, TypeError, ValueError):
        wait = 60
    return JSONResponse(
        status_code=429,
        content={"detail": "Too many requests. Please try again later."},
        headers={"Retry-After": str(wait)},
    )


def _finite(value: Any) -> Any:
    """`value` with each NaN or infinity written as its text: JSON has no spelling for them."""
    if isinstance(value, float) and not math.isfinite(value):
        return repr(value)
    if isinstance(value, dict):
        return {k: _finite(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_finite(v) for v in value]
    return value


@app.exception_handler(RequestValidationError)
async def request_validation_handler(request: Request, exc: RequestValidationError):
    # FastAPI's default answer echoes each refused value back as `input`, and its
    # JSON encoder refuses NaN and Infinity: a body with one of them would answer 500.
    # ensure_ascii: `input` can hold a lone surrogate (a `\ud800` escape in the
    # body), which Starlette's UTF-8 rendering cannot encode.
    """Answer a request that fails validation with 422 and the list of its errors. Non-finite numbers are written as
    text, so the answer can always be encoded. The settings routes get no `input`: what was sent may hold a secret
    typed under a wrong name, and a refused setting is never answered back (ADR-0149)."""
    errors = exc.errors()
    if request.url.path.startswith("/api/settings/llm"):
        errors = [{key: error[key] for key in ("type", "loc", "msg")} for error in errors]
    return Response(
        status_code=422,
        content=json.dumps(
            {"detail": jsonable_encoder(_finite(errors))}, ensure_ascii=True
        ),
        media_type="application/json",
    )

@app.middleware("http")
async def refuse_nul_in_path(request: Request, call_next):
    """A NUL byte in the path names no row: PostgreSQL refuses it in a text
    parameter, so every route that looks an id up would answer 500. Answer as
    for an unknown id, before any route runs (#386)."""
    path = request.url.path
    if "\x00" in path:
        detail = "Job not found" if path.startswith("/api/jobs/") else "Not found"
        return JSONResponse({"detail": detail}, status_code=404)
    return await call_next(request)


# Request ID middleware for tracing
@app.middleware("http")
async def add_request_id(request: Request, call_next):
    """Add a unique request ID to each request for tracing."""
    # The audit middleware (api/audit.py) runs outside this one and has already chosen the id,
    # so the audit record and the log lines of a request agree.  The header is validated there
    # too, before it reaches a log line (log injection).
    request_id = request.scope.get(REQUEST_ID_SCOPE_KEY) or request_id_for(request.headers.get("x-request-id", ""))
    set_request_id(request_id)
    logger.debug(f"Request started: {request.method} {request.url.path}")

    try:
        response = await call_next(request)
        return response
    finally:
        clear_request_id()
        logger.debug(f"Request completed: {request.method} {request.url.path}")


# ---------------------------------------------------------------------------
# Who may talk to this API from a browser (audit B 8.2.1).
#
# The app has no authentication, and the same-origin policy below only stops a
# page on another origin from READING responses — it does not stop the
# browser from SENDING the request.  Two attacks follow from that alone:
#   * CSRF: a page the analyst visits submits a multipart form to /api/upload
#     (a "simple" request, no preflight) and a job is created — LLM cost,
#     a polluted workspace, a prompt-injection vector;
#   * DNS rebinding: the attacker's page points its own hostname at
#     127.0.0.1 and then calls this API as *same origin* — reads and edits
#     everything, TLP:RED reports included, even over an SSH tunnel.
# `TrustedHostMiddleware` closes rebinding: a request whose Host header is
# not one of API_ALLOWED_HOSTS gets 400 before any handler.  The write guard
# closes CSRF: a mutating request a browser marks as cross-site
# (`Sec-Fetch-Site`) or stamps with a foreign `Origin` gets 403.  Neither
# touches curl, scripts or the nginx `proxy` profile (which forwards Host),
# and a browser request from this app's own page carries a same-origin
# `Origin` (or `null` with Sec-Fetch-Site, behind nginx's no-referrer policy)
# or no `Origin` at all.
# ---------------------------------------------------------------------------

def allowed_hosts() -> list[str]:
    """Hostnames this API answers to: API_ALLOWED_HOSTS, comma-separated, port
    ignored; "*" disables the check (nothing safer than the network then).
    The public name behind a proxy, or the address API_HOST=0.0.0.0 is
    reached on, has to be listed — see docs/deployment.md."""
    raw = os.environ.get("API_ALLOWED_HOSTS", "localhost,127.0.0.1,[::1]")
    hosts = [h.strip().lower() for h in raw.split(",") if h.strip()]
    return hosts or ["localhost", "127.0.0.1", "[::1]"]


_ALLOWED_HOSTS = allowed_hosts()
_MUTATING = frozenset({"POST", "PUT", "PATCH", "DELETE"})


def _host_allowed(hostname: str | None) -> bool:
    if "*" in _ALLOWED_HOSTS:
        return True
    h = (hostname or "").lower()
    for pattern in _ALLOWED_HOSTS:
        if pattern.startswith("*.") and h.endswith(pattern[1:]):
            return True
        if h == pattern or (pattern.startswith("[") and h == pattern.strip("[]")):
            return True
    return False


# An IPv6 address in a Host header: in brackets, then the port if there is one.
_IPV6_HOST_RE = re.compile(r"(\[[0-9A-Fa-f:.]+\])(?::[0-9]+)?")


class HostGuard(TrustedHostMiddleware):
    """TrustedHostMiddleware cuts the Host header at its first ":", so an IPv6 address never
    matched, not even the [::1] of the default API_ALLOWED_HOSTS (#1567)."""

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] in ("http", "websocket"):
            host = _IPV6_HOST_RE.fullmatch(Headers(scope=scope).get("host", ""))
            if host and host.group(1).lower() in self.allowed_hosts:
                await self.app(scope, receive, send)
                return
        await super().__call__(scope, receive, send)


@app.middleware("http")
async def refuse_cross_site_writes(request: Request, call_next):
    """A browser on another origin can still SEND a request (no CORS needed
    for a multipart POST); refuse it before any handler runs."""
    if request.method in _MUTATING:
        site = request.headers.get("sec-fetch-site")
        if site and site not in ("same-origin", "none"):
            return JSONResponse({"detail": "cross-site request refused"}, status_code=403)
        origin = request.headers.get("origin")
        # `Origin: null` is also what a same-origin POST carries under nginx's
        # `Referrer-Policy: no-referrer` (docker/nginx/default.conf), so it is refused
        # only when no Sec-Fetch-Site vouches for the request.
        if origin == "null" and not site:
            return JSONResponse({"detail": "origin not allowed"}, status_code=403)
        if origin and origin != "null":
            try:
                origin_allowed = _host_allowed(urlsplit(origin).hostname)
            except ValueError:
                # urlsplit rejects a malformed IPv6 host such as `http://[`
                origin_allowed = False
            if not origin_allowed:
                return JSONResponse({"detail": "origin not allowed"}, status_code=403)
    return await call_next(request)


# ---------------------------------------------------------------------------
# Content-Security-Policy on the web UI's pages (issue #1235).
#
# The UI renders text that comes from the analysed documents — reports written
# by threat actors — so the CSP is defense in depth behind React's escaping: a
# markup injection that slips through must not be able to load a remote script
# or read the page back out.  One policy covers BOTH serving modes: sent here,
# it reaches the browser unchanged on the host port (127.0.0.1:8000, plain
# HTTP, no nginx in front) and through the nginx `proxy` profile, which hides
# no header (docker/nginx/default.conf).  HSTS is the proxy's alone — only it
# terminates TLS — and the app never sends it.
# ---------------------------------------------------------------------------

#: The policy of the UI's HTML pages, tuned to what the built app actually loads
#: (frontend/dist): Vite's module bundles, stylesheet and the pdf.js worker asset
#: are same-origin, so scripts and workers are 'self' (blob: kept for a worker
#: instantiated from an object URL); React's inline `style` attributes and the
#: scoped <style> blocks of MarkdownPreview/TriageTable need 'unsafe-inline' for
#: STYLES only — never for scripts, and there is no 'unsafe-eval' (the production
#: bundles use no eval); markdown images are data: URIs only (markdownImages.ts)
#: and downloads use blob: object URLs; fonts are the Fontsource woff2 files
#: under /fonts/; fetch and the progress EventSource go to /api on this origin;
#: the source viewer's sandboxed iframe loads /api/jobs/{id}/source, which carries
#: its own stricter CSP.  pdf.js loads no WebAssembly here: react-pdf sets no
#: `wasmUrl`, so the worker falls back to its JavaScript path without a network
#: fetch, and no 'wasm-unsafe-eval' is needed.
_UI_CSP = (
    "default-src 'self'; "
    "script-src 'self'; "
    "worker-src 'self' blob:; "
    "style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data: blob:; "
    "font-src 'self' data:; "
    "connect-src 'self'; "
    "frame-src 'self' blob:; "
    "object-src 'none'; "
    "base-uri 'none'; "
    "form-action 'self'; "
    "frame-ancestors 'self'"
)

# Pages that must NOT carry the UI policy: the API's own answers (the source and
# summary routes set their own, stricter CSP — api/routes/jobs.py) and the
# Swagger/ReDoc pages, whose assets FastAPI loads from a CDN by default and which
# a 'self'-only script policy would break.  Whole paths: `/docs/x` or `/apix` is no
# route, so it gets the SPA's page, with the policy.
_CSP_EXEMPT_PATHS = frozenset({"/api", "/docs", "/docs/oauth2-redirect", "/redoc"})


def _csp_exempt(path: str) -> bool:
    return path in _CSP_EXEMPT_PATHS or path.startswith("/api/")


@app.middleware("http")
async def content_security_policy_on_ui_pages(request: Request, call_next):
    """Send the UI's CSP on every HTML page the app serves: the SPA's index.html,
    the SPA fallback for unknown non-API paths, and the "frontend not built"
    notice.  A response that already carries a policy keeps it (a stricter one
    wins over this default)."""
    response = await call_next(request)
    if _csp_exempt(request.scope["path"]):        # not `url.path`, which ends at a decoded `?` or `#`
        return response
    if "text/html" not in response.headers.get("content-type", "").lower():
        return response
    if "content-security-policy" not in response.headers:
        response.headers["Content-Security-Policy"] = _UI_CSP
    return response


# What a body may weigh (api/body_limit.py): 413 on the `Content-Length`, or the
# moment a body sent without one passes the budget, before FastAPI spools a form
# to disk or reads a JSON body whole.  The routes that take a report or a STIX
# bundle, and the export whose rule ids grow with the store, have budgets of
# their own; every other request has the default.  The nginx `proxy` profile
# allows the largest of them (docker/nginx/default.conf).  Runs second, after
# the Host check.
app.add_middleware(BodyLimitMiddleware, budgets={
    ("POST", "/api/upload"): upload.body_budget,
    ("POST", "/api/baselines/inspect"): baselines.body_budget,
    ("POST", "/api/ingest/text"): ingest.text_body_budget,
    ("POST", "/api/ingest/url"): ingest.url_body_budget,
    ("POST", "/api/jobs/{job_id}/detections/export"): coverage.export_body_budget,
}, default=lambda: DEFAULT_BUDGET_BYTES)

# Before the body is read: an anonymous request for /api gets 401 here when authentication is on
# (api/auth/middleware.py).  Added after the budgets, so it runs before them.
app.add_middleware(AuthGateMiddleware)

# The audit trail (ADR-0097 item 17): one record per state-changing request to /api, with its
# status, including the 401 and 403 answers of the gate above.  Outside the gate, so it sees
# what the gate decided; inside the Host check, so a refused Host writes no row.
app.add_middleware(AuditMiddleware)

# Added after the others, so it runs before them: an unknown Host is answered 400 before the
# request-id middleware or the write guard see it.
app.add_middleware(HostGuard, allowed_hosts=_ALLOWED_HOSTS, www_redirect=False)

# Before everything: the address the connection arrived at is judged as the start guard judges
# API_HOST, which a bare `uvicorn --host 0.0.0.0` does not set (#1579).
app.add_middleware(ReachGuardMiddleware)

# No CORSMiddleware: one uvicorn process serves both the API and the built
# React UI (see the SPA mount below), so the browser only ever calls this API
# from the same origin it loaded the page from -- there is no cross-origin
# caller to allow. `frontend/vite.config.ts` proxies `/api` through the Vite
# dev server for the same reason, so this holds in development too. Without
# this middleware the browser's own same-origin policy is what it is
# everywhere else: no `Access-Control-Allow-Origin` header means a page on
# any OTHER origin cannot read this API's responses, even though the app has
# no authentication of its own to stop the request from being sent. A
# previous `allow_origins=["*"]` here defeated that protection for every
# request with no offsetting benefit -- nothing in this codebase makes a
# cross-origin browser call to this API.


# API routes.  Every router gets the access check once, here: the minimum role of
# each operation is in api/auth/permissions.py, and a router added without it
# would be open.  `GET /api/health`, below, is the one open route.
_ROUTERS = (jobs, llm, upload, ingest, entities, relationships, progress, policy, coverage, settings, queue,
            thresholds, overrides, attack, baselines, auth, admin, audit, search, related, export,
            extraction_scope, rerun, admin_settings, webhooks)
for _module in _ROUTERS:
    app.include_router(_module.router, dependencies=[Depends(current_user)])
# Routers with their own access rule instead of a user's role. `/metrics`: loopback,
# or the METRICS_TOKEN bearer for Prometheus, which holds no user account; it is
# outside `/api`, so the gate does not apply either (ADR-0097 work item 18).
_OWN_RULE_ROUTERS = (metrics,)
for _module in _OWN_RULE_ROUTERS:
    app.include_router(_module.router)


@app.get("/api/health")
def health():
    """Liveness AND readiness: the Docker HEALTHCHECK (and the equivalent host
    monitoring) only checks the HTTP status, so a DB outage must fail this
    with a non-200 rather than report "ok" while every real request 500s."""
    try:
        with get_conn() as conn:
            conn.execute("SELECT 1")
    except Exception as exc:
        logger.error(f"[health] job store unreachable: {error_text(exc)}")
        return JSONResponse({"status": "degraded", "detail": "job store unreachable"}, status_code=503)
    return {"status": "ok"}


# ---------------------------------------------------------------------------
# SPA-aware static file server
# Starlette's stock StaticFiles returns 404 for unknown paths, which breaks
# React Router on hard-refresh (e.g. navigating to /jobs/123 directly).
# This subclass catches those 404s and falls back to index.html so the
# client-side router can take over.
# ---------------------------------------------------------------------------

class _SPAStaticFiles(StaticFiles):
    async def get_response(self, path: str, scope):  # type: ignore[override]
        """Serve a static file. A path outside /api that is not found gets the single-page app's index.html instead of
        a 404."""
        try:
            return await super().get_response(path, scope)
        except StarletteHTTPException as exc:
            # An unknown /api path is a JSON 404 for the API client, not the SPA page
            if exc.status_code == 404 and Path(path).parts[:1] != ("api",):
                # Fall back to the SPA entry point
                return await super().get_response("index.html", scope)
            raise


# Serve built frontend (production) — only mounted if dist/ exists
_dist = Path(__file__).parent.parent / "frontend" / "dist"
if _dist.exists():
    app.mount("/", _SPAStaticFiles(directory=str(_dist), html=True), name="static")
else:
    from fastapi.responses import HTMLResponse

    @app.get("/", response_class=HTMLResponse, include_in_schema=False)
    def frontend_not_built():
        """Answer the root page with a short notice, for when the frontend has not been built."""
        return HTMLResponse("""
        <html><body style="font-family:monospace;padding:2rem;background:#0f172a;color:#94a3b8">
        <h2 style="color:#f8fafc">CTI → STIX API is running ✓</h2>
        <p>Frontend not built yet. Run:</p>
        <pre style="background:#1e293b;padding:1rem;border-radius:8px;color:#7dd3fc">
cd frontend && npm ci && npm run build && cd ..
python run_api.py</pre>
        <p>API docs: <a href="/docs" style="color:#60a5fa">/docs</a></p>
        </body></html>
        """, status_code=200)
