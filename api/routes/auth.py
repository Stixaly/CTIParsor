"""Sign-in, sign-out and "who am I" for the web interface (ADR-0097 item 15).

A local sign-in answers with the session cookie; an unknown username and a wrong
password get the same 401, and five failures for a (username, client address)
couple lock that couple for fifteen minutes (api/auth/store.py) — a burst from
one address cannot lock the account for every address (#1216).  Nothing here
logs a password, a session id or a token; a failed sign-in logs the username,
cut to 64 characters, with `%r`.
"""
from __future__ import annotations

import math
import os
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from fastapi.responses import RedirectResponse
from pydantic import BaseModel
from slowapi.util import get_remote_address

from api.auth import config, oidc, store
from api.auth.deps import SESSION_COOKIE, authenticate, cookie_secure, current_user, set_session_cookie
from api.logging_config import get_logger, one_line
from api.rate_limit import limiter
from api.response_models.auth import Me, SignedOut, SignInMethods
from api.routes._common import storable_text

logger = get_logger(__name__)

router = APIRouter(prefix="/api/auth", tags=["auth"])


class LoginRequest(BaseModel):
    username: str
    password: str


def login_rate_limit() -> str:
    """Sign-in requests per client address, a slowapi limit (LOGIN_RATE_LIMIT, default 10/minute)."""
    return (os.getenv("LOGIN_RATE_LIMIT") or "").strip() or "10/minute"


def _me(user: store.User | None, csrf_token: str | None) -> dict:
    return {
        "auth_mode": config.auth_mode(),
        "username": user.username if user else None,
        "display_name": user.display_name if user else None,
        "role": user.role if user else None,
        "auth_source": user.auth_source if user else None,
        "csrf_token": csrf_token,
    }


@router.post("/login", response_model=Me, responses={
    401: {"description": "Wrong username or password (the same answer for an unknown username)."},
    403: {"description": "Local accounts are not enabled (AUTH_MODE is oidc)."},
    404: {"description": "Authentication is off (AUTH_MODE=off)."},
    429: {"description": "Five failed attempts for this username in 15 minutes, or too many requests from "
                         "this address; try again after Retry-After seconds."},
})
@limiter.limit(login_rate_limit, key_func=get_remote_address)
def login(body: LoginRequest, request: Request, response: Response):
    """Sign in with a username and a password. On success, set the session cookie and answer with the account. Answer
    401 for a wrong username or password, 403 when local sign-in is off, and 429 after too many failed attempts."""
    mode = config.auth_mode()
    if mode == "off":
        raise HTTPException(404, "Authentication is off")
    if not config.local_enabled():
        raise HTTPException(403, "Local sign-in is not enabled")
    # What the audit record may say about the name typed: the account it names, or nothing (api/audit.py).
    label = _label(body.username)
    request.state.audit_attempted = None if label == _UNKNOWN else label
    # A NUL byte or a lone surrogate is in no account's name, and PostgreSQL refuses it: the answer is the
    # wrong-password one, before the database sees it (#615).
    if not _storable_username(body.username):
        logger.warning("[auth] failed sign-in for %s", label)
        raise HTTPException(401, "Invalid username or password")
    # The attempt is counted before the password is checked, under a lock per (username, address):
    # a burst from one address locks only that couple, not the account for every address — the
    # username alone was a DoS on any known name, the admin's included (#1216).  A request that
    # already holds a valid session of this account is not counted at all: the lockout must not
    # keep a signed-in browser out.
    address = get_remote_address(request)
    if not _holds_session_of(request, body.username):
        until = store.begin_attempt(body.username, address)
        if until is not None:
            logger.warning("[auth] sign-in refused, username locked from this address: %s", label)
            raise _locked(until)
    # No stored password holds a lone surrogate (the password policy refuses one), so it is a wrong password,
    # counted as one above, with no argon2 call (#615).  A NUL byte is a valid password character.
    user = None if _lone_surrogate(body.password) else store.check_credentials(body.username, body.password)
    if user is None:
        logger.warning("[auth] failed sign-in for %s", label)
        raise HTTPException(401, "Invalid username or password")
    try:
        session_id, session = store.create_session(user.id, verified_hash=user.verified_hash)
    except store.AuthError:
        logger.warning("[auth] failed sign-in for %s", label)
        raise HTTPException(401, "Invalid username or password") from None
    store.clear_failures(body.username, address)
    store.mark_login(user.id)
    set_session_cookie(response, session_id, cookie_secure(request))
    request.state.user = user                       # the audit record names the account that signed in
    return _me(user, session.csrf_token)


_UNKNOWN = "<unknown>"


def _holds_session_of(request: Request, username: str) -> bool:
    """True when the request already carries a valid session of `username`: this address is
    signed in as that account, so the lockout must not refuse its attempts (#1216).  A session
    of another account does not count."""
    cookie = request.cookies.get(SESSION_COOKIE)
    if not cookie:
        return False
    session = store.find_session(cookie)
    if session is None:
        return False
    try:
        return session.user.username == store.normalise_username(username)
    except store.AuthError:
        return False


def _storable_username(username: str) -> bool:
    """False for a username PostgreSQL cannot hold: a NUL byte or a lone UTF-16 surrogate (#615)."""
    try:
        storable_text(username)
    except ValueError:
        return False
    return True


def _lone_surrogate(text: str) -> bool:
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        return True
    return False


def _label(username: str) -> str:
    """What a log line may say about a typed username: the name of an existing account,
    else `<unknown>`.  The field can hold anything, a password included."""
    known = store.find_user(username)
    return known.username if known else _UNKNOWN


def _locked(until: datetime) -> HTTPException:
    wait = max(1, math.ceil((until - datetime.now(timezone.utc)).total_seconds()))
    return HTTPException(429, "Too many failed sign-in attempts; try again later",
                         headers={"Retry-After": str(wait)})


@router.get("/methods", response_model=SignInMethods)
def methods():
    """How the sign-in page may sign a user in; open, so it can be asked before a sign-in."""
    mode = config.auth_mode()
    return {"auth_mode": mode, "local": config.local_enabled(), "oidc": mode in ("oidc", "both")}


@router.post("/logout", response_model=SignedOut)
def logout(request: Request, response: Response, _user: store.User | None = Depends(current_user)):
    """End the session of this request, if it has one, and clear its cookie."""
    cookie = request.cookies.get(SESSION_COOKIE)
    if cookie:
        store.delete_session(cookie)
    response.delete_cookie(SESSION_COOKIE, path="/", httponly=True, samesite="strict",
                           secure=cookie_secure(request))
    return {"signed_out": True}


@router.get("/me", response_model=Me)
def me(request: Request, user: store.User | None = Depends(current_user)):
    """Describe the caller: the signed-in account and its CSRF token for a session, or the anonymous view when nobody
    is signed in."""
    csrf = None
    if user is not None:
        _, session = authenticate(request)
        csrf = session.csrf_token if session else None
    return _me(user, csrf)



# ── Sign-in with an identity provider (api/auth/oidc.py) ─────────────────────

def _oidc_available() -> None:
    mode = config.auth_mode()
    if mode == "off":
        raise HTTPException(404, "Authentication is off")
    if not config.oidc_enabled():
        raise HTTPException(403, "OIDC sign-in is not enabled")


def _redirect(url: str) -> RedirectResponse:
    return RedirectResponse(url, status_code=302, headers={"Cache-Control": "no-store"})


OIDC_COOKIE = "ctiparsor_oidc"
OIDC_COOKIE_PATH = "/api/auth/oidc"


def _clear_binding(answer: RedirectResponse, request: Request) -> RedirectResponse:
    answer.delete_cookie(OIDC_COOKIE, path=OIDC_COOKIE_PATH, httponly=True, samesite="lax",
                         secure=cookie_secure(request))
    return answer


def _refused(code: str, detail: str, request: Request | None = None) -> RedirectResponse:
    """Back to the sign-in page with a fixed code; the log has the reason, never a token.
    With `request` (the callback), the binding cookie is deleted in the same answer."""
    logger.warning("[auth] OIDC sign-in refused (%s): %s", code, one_line(detail))
    answer = _redirect(f"/login?error={code}")
    return _clear_binding(answer, request) if request is not None else answer


@router.get("/oidc/login", status_code=302, responses={
    302: {"description": "To the identity provider's authorization endpoint, or to /login?error=<code>."},
    403: {"description": "OIDC sign-in is not enabled (AUTH_MODE is local)."},
    404: {"description": "Authentication is off (AUTH_MODE=off)."},
}, response_class=RedirectResponse)
@limiter.limit(login_rate_limit, key_func=get_remote_address)
def oidc_login(request: Request, next_path: str = Query("/", alias="next")):
    """Start the OIDC sign-in: redirect to the identity provider and bind the login to this browser with a cookie.
    Answer 404 when authentication is off and 403 when OIDC is off."""
    _oidc_available()
    try:
        url, binding = oidc.begin_login(next_path)
    except oidc.OidcError as exc:
        return _refused(exc.code, str(exc))
    except config.AuthConfigError as exc:
        return _refused("config", str(exc))
    answer = _redirect(url)
    # Lax, not Strict: the identity provider sends the browser back with a cross-site GET.
    answer.set_cookie(OIDC_COOKIE, binding, max_age=int(store.OIDC_LOGIN_TTL.total_seconds()), httponly=True,
                      samesite="lax", secure=cookie_secure(request), path=OIDC_COOKIE_PATH)
    return answer


@router.get("/oidc/callback", status_code=302, responses={
    302: {"description": "To the page asked for, with the session cookie set, or to /login?error=<code>."},
    403: {"description": "OIDC sign-in is not enabled (AUTH_MODE is local)."},
    404: {"description": "Authentication is off (AUTH_MODE=off)."},
}, response_class=RedirectResponse)
@limiter.limit(login_rate_limit, key_func=get_remote_address)
def oidc_callback(request: Request, code: str | None = None, state: str | None = None,
                  error: str | None = None):
    """Finish the OIDC sign-in: check the answer of the identity provider, create the session, and redirect to the page
    the sign-in started from. A refused sign-in redirects to /login with an error code."""
    _oidc_available()
    if error:                                       # the identity provider refused; its text is not passed on
        if state:
            store.consume_oidc_login(state, request.cookies.get(OIDC_COOKIE))
        return _refused("denied", f"the identity provider answered error={error[:64]!r}", request)
    try:
        user, next_path = oidc.complete_login(code, state, request.cookies.get(OIDC_COOKIE))
    except oidc.OidcError as exc:
        return _refused(exc.code, str(exc), request)
    except config.AuthConfigError as exc:
        return _refused("config", str(exc), request)
    session_id, _ = store.create_session(user.id)
    answer = _clear_binding(_redirect(next_path), request)
    set_session_cookie(answer, session_id, cookie_secure(request))
    return answer
