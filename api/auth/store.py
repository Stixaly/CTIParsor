"""Users, sessions, API tokens and the sign-in lockout, in the tables of migration 18.

A session id and an API token are random secrets shown once; the database holds
only their SHA-256 (`hash_secret`), so a copy of it signs nobody in.  Nothing
here logs a password, a token or a session id.
"""
from __future__ import annotations

import hashlib
import hmac
import secrets
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta, timezone
from typing import Any
from uuid import uuid4

import psycopg

from api.auth import passwords
from api.auth.config import DEFAULT_TOKEN_DAYS, ROLE_RANK, ROLES, oidc_role_max_age_hours, session_ttl_hours
from api.db import get_conn, transaction
from pipeline.regex_safety import compile_pattern

TOKEN_PREFIX = "ctp_"                      # noqa: S105 - the start of every token, not a secret
LOCK_FAILURES = 5                       # failures for one username ...
LOCK_WINDOW = timedelta(minutes=15)     # ... within this window lock it for this long
_TOUCH_EVERY = timedelta(minutes=1)     # a session's or token's last-seen time is written at most this often
_USERNAME_RE = compile_pattern(r"[a-z0-9][a-z0-9._@-]{0,63}")


class AuthError(ValueError):
    """A request to change accounts or tokens that is refused: a bad username, role, password,
    token name or lifetime, or an unknown user.  The message is for the operator.
    The admin routes (api/routes/admin.py) answer 400 with it; the admin CLI (api/admin.py)
    prints `refused: <message>` and exits 1.  The OIDC sign-in catches it to try another
    username (api/auth/oidc.py)."""


class UsernameTakenError(AuthError):
    """The username of a new account is taken.  POST /api/admin/users answers 409 with the message."""


class LastAdminError(AuthError):
    """A role or disabled change that would leave no enabled admin.  PATCH /api/admin/users/{user_id}
    answers 409 with the message; the admin CLI prints it as `refused` (exit 1)."""


@dataclass(frozen=True)
class User:
    id: str
    username: str
    display_name: str
    auth_source: str
    role: str
    disabled: bool
    #: The password hash `check_credentials` verified, for `create_session`; None elsewhere.
    verified_hash: str | None = field(default=None, compare=False, repr=False)

    def has_role(self, minimum: str) -> bool:
        """True when the account's role is at least `minimum`, in the order reader, analyst, admin."""
        return ROLE_RANK[self.role] >= ROLE_RANK[minimum]


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _ts(moment: datetime) -> str:
    # Fixed width, so the text compares as the time does (api.db.now_iso drops zero microseconds).
    return moment.astimezone(timezone.utc).isoformat(timespec="microseconds")


def _parse(value: str) -> datetime:
    return datetime.fromisoformat(value)


def hash_secret(secret: str) -> str:
    """The SHA-256 of a secret, as hex. The database keeps this hash in place of a session id or a token."""
    return hashlib.sha256(secret.encode("utf-8")).hexdigest()


def normalise_username(username: str) -> str:
    """The stored form of a username (lower case, no surrounding spaces).  Raises
    AuthError for one that is empty, too long or holds a character outside
    letters, digits and `._@-`."""
    name = username.strip().lower()
    try:
        matched = _USERNAME_RE.fullmatch(name)
    except UnicodeEncodeError:                  # a lone surrogate: re2 cannot encode it, so it is no name (#616)
        matched = None
    if not matched:
        raise AuthError("a username has 1 to 64 characters: letters, digits and . _ @ - (not first)")
    return name


_USER_COLUMNS = "id, username, display_name, auth_source, role, disabled"


def _user(row) -> User:
    return User(row["id"], row["username"], row["display_name"], row["auth_source"], row["role"],
                bool(row["disabled"]))


# ── Accounts ─────────────────────────────────────────────────────────────────

def create_user(username: str, role: str, *, password: str | None = None, display_name: str = "",
                auth_source: str = "local", oidc_subject: str | None = None) -> User:
    """Insert an account.  A local one needs a password; an OIDC one a subject and
    no password.  Raises AuthError for a bad role, a bad username or a password the
    policy refuses, and for a username already taken."""
    if role not in ROLES:
        raise AuthError(f"the role must be one of {', '.join(ROLES)}")
    name = normalise_username(username)
    if auth_source == "local":
        if password is None:
            raise AuthError("a local account needs a password")
        try:
            hashed: str | None = passwords.hash_password(password)
        except ValueError as exc:
            raise AuthError(str(exc)) from None
    elif auth_source == "oidc":
        if not oidc_subject:
            raise AuthError("an OIDC account needs a subject")
        hashed = None
    else:
        raise AuthError("auth_source must be local or oidc")
    conn = get_conn()
    if conn.execute("SELECT 1 FROM users WHERE username=?", (name,)).fetchone():
        raise UsernameTakenError(f"the username {name!r} is taken")
    uid = str(uuid4())
    try:
        conn.execute(
            "INSERT INTO users (id, username, display_name, auth_source, oidc_subject, password_hash, role, "
            "disabled, created_at) VALUES (?,?,?,?,?,?,?,0,?)",
            (uid, name, display_name.strip() or name, auth_source, oidc_subject, hashed, role, _ts(_now())))
    except psycopg.errors.UniqueViolation as exc:
        # A concurrent create of the same name passed the check above (#740).  The subject clash is not a
        # name clash: the OIDC callback handles it itself (api/auth/oidc.py).
        if "oidc_subject" in (exc.diag.constraint_name or ""):
            raise
        raise UsernameTakenError(f"the username {name!r} is taken") from None
    return User(uid, name, display_name.strip() or name, auth_source, role, False)


def get_user(user_id: str) -> User | None:
    """The account with this id, or None."""
    row = get_conn().execute(f"SELECT {_USER_COLUMNS} FROM users WHERE id=?", (user_id,)).fetchone()
    return _user(row) if row else None


def find_user(username: str) -> User | None:
    """The account with this username, or None. A name that is not a valid username matches no account."""
    try:
        name = normalise_username(username)
    except AuthError:
        return None
    row = get_conn().execute(f"SELECT {_USER_COLUMNS} FROM users WHERE username=?", (name,)).fetchone()
    return _user(row) if row else None


def list_users() -> list[dict]:
    """Every account, ordered by username, as dicts that have no password field."""
    rows = get_conn().execute(
        "SELECT id, username, display_name, auth_source, role, disabled, created_at, last_login_at "
        "FROM users ORDER BY username").fetchall()
    return [dict(zip(r.keys(), r, strict=True)) for r in rows]


def user_record(user_id: str) -> dict | None:
    """One row of `list_users`, or None."""
    row = get_conn().execute(
        "SELECT id, username, display_name, auth_source, role, disabled, created_at, last_login_at "
        "FROM users WHERE id=?", (user_id,)).fetchone()
    return dict(zip(row.keys(), row, strict=True)) if row else None


def _lock_admins(conn) -> None:
    """Take the lock that serialises every change of an account's role or disabled flag.
    It is transaction-scoped: it is released at the commit or the rollback."""
    conn.execute("SELECT pg_advisory_xact_lock(hashtext('ctiparsor.admins'))")


def _refuse_if_last_admin(conn, user: User, new_role: str, new_disabled: bool) -> None:
    """Raise LastAdminError when the change takes an enabled admin's rights or access away and no
    other enabled admin is left.  `user` must be read under the admins lock (see _lock_admins)."""
    if user.role == "admin" and not user.disabled and (new_role != "admin" or new_disabled):
        others = conn.execute("SELECT 1 FROM users WHERE role='admin' AND disabled=0 AND id<>?",
                              (user.id,)).fetchone()
        if others is None:
            raise LastAdminError("this is the last enabled admin; make another admin first")


def _revoke_access(conn, user_id: str) -> None:
    """End every session of the account and revoke its API tokens, in the caller's transaction."""
    conn.execute("DELETE FROM sessions WHERE user_id=?", (user_id,))
    conn.execute("UPDATE api_tokens SET revoked_at=? WHERE user_id=? AND revoked_at IS NULL",
                 (_ts(_now()), user_id))


def revoke_access(user_id: str) -> None:
    """End every session of the account and revoke its API tokens."""
    conn = get_conn()
    with transaction(conn):
        _revoke_access(conn, user_id)


def update_user(user_id: str, *, role: str | None = None, disabled: bool | None = None,
                display_name: str | None = None) -> User:
    """Change an account's role, disabled flag and display name (what is None stays).
    A change of role ends the account's sessions and revokes its tokens.
    Disabling ends the account's sessions; its tokens stay in the table but are refused
    while it is disabled, and work again when it is enabled.  Raises AuthError for an
    unknown user or role, and LastAdminError when the change would leave no enabled admin.

    The account is read under the admins lock, in the same transaction as the write, so a
    field left as None keeps the value that is committed when the change runs, not the one
    read before a concurrent change.  Two changes that overlap are applied one after the other."""
    if role is not None and role not in ROLES:
        raise AuthError(f"the role must be one of {', '.join(ROLES)}")
    conn = get_conn()
    with transaction(conn):
        _lock_admins(conn)
        row = conn.execute(f"SELECT {_USER_COLUMNS} FROM users WHERE id=? FOR UPDATE", (user_id,)).fetchone()
        if row is None:
            raise AuthError("no such user")
        user = _user(row)
        name = user.display_name if display_name is None else display_name.strip() or user.username
        new_role = user.role if role is None else role
        new_disabled = user.disabled if disabled is None else disabled
        _refuse_if_last_admin(conn, user, new_role, new_disabled)
        conn.execute("UPDATE users SET role=?, disabled=?, display_name=? WHERE id=?",
                     (new_role, 1 if new_disabled else 0, name, user_id))
        if new_role != user.role:
            _revoke_access(conn, user_id)
        elif new_disabled:
            conn.execute("DELETE FROM sessions WHERE user_id=?", (user_id,))
    return User(user.id, user.username, name, user.auth_source, new_role, new_disabled)


def admin_exists() -> bool:
    """True when an enabled admin account exists."""
    return get_conn().execute(
        "SELECT 1 FROM users WHERE role='admin' AND disabled=0").fetchone() is not None


def set_password(username: str, password: str) -> None:
    """Replace a local account's password, end its sessions and revoke its API tokens.
    Raises AuthError."""
    user = find_user(username)
    if user is None or user.auth_source != "local":
        raise AuthError("no local account with that username")
    try:
        hashed = passwords.hash_password(password)
    except ValueError as exc:
        raise AuthError(str(exc)) from None
    conn = get_conn()
    with transaction(conn):
        conn.execute("UPDATE users SET password_hash=? WHERE id=?", (hashed, user.id))
        _revoke_access(conn, user.id)
    clear_failures(user.username)


def set_disabled(username: str, disabled: bool = True) -> None:
    """Disable (or re-enable) an account; disabling ends its sessions and refuses its tokens.
    Raises AuthError for an unknown username, and LastAdminError when disabling would leave no
    enabled admin.  Runs under the same admins lock and last-admin rule as `update_user`."""
    found = find_user(username)
    if found is None:
        raise AuthError("no account with that username")
    conn = get_conn()
    with transaction(conn):
        _lock_admins(conn)
        row = conn.execute(f"SELECT {_USER_COLUMNS} FROM users WHERE id=? FOR UPDATE", (found.id,)).fetchone()
        if row is None:
            raise AuthError("no account with that username")
        user = _user(row)
        _refuse_if_last_admin(conn, user, user.role, disabled)
        conn.execute("UPDATE users SET disabled=? WHERE id=?", (1 if disabled else 0, user.id))
        if disabled:
            conn.execute("DELETE FROM sessions WHERE user_id=?", (user.id,))


def check_credentials(username: str, password: str) -> User | None:
    """The user a local sign-in names, or None.  The same work for an unknown
    username, a wrong password, an account with no password and a disabled one,
    so the answer tells none of them apart."""
    name = username.strip().lower()[:256]
    row = get_conn().execute(
        "SELECT id, username, display_name, auth_source, role, disabled, password_hash FROM users "
        "WHERE username=? AND auth_source='local'", (name,)).fetchone()
    ok = passwords.verify(password, row["password_hash"] if row else None)
    if not (ok and row and not row["disabled"]):
        return None
    verified = row["password_hash"]
    if passwords.needs_rehash(verified):
        # Only over the hash just verified: a password set meanwhile is never overwritten.
        new = passwords.rehash(password)
        if get_conn().execute("UPDATE users SET password_hash=? WHERE id=? AND password_hash=?",
                              (new, row["id"], verified)).rowcount:
            verified = new
        else:                               # changed meanwhile: another sign-in's rehash, or a new password
            current = get_conn().execute("SELECT password_hash FROM users WHERE id=?", (row["id"],)).fetchone()
            verified = current["password_hash"] if current else None
            if not passwords.verify(password, verified):
                return None
    return replace(_user(row), verified_hash=verified)


def mark_login(user_id: str) -> None:
    """Record the time of a successful sign-in on the account."""
    get_conn().execute("UPDATE users SET last_login_at=? WHERE id=?", (_ts(_now()), user_id))


# ── Lockout ──────────────────────────────────────────────────────────────────

#: Separates the username from the client address in a lockout key.  The unit separator is in no
#: username (the username pattern allows letters, digits and . _ @ - only), so a key of one
#: username can never be the prefix of another's.
_ADDR_SEP = "\x1f"


def _failure_key(username: str, address: str | None = None) -> str:
    """The lockout key: the username, or `username<US>address` when the caller knows the client
    address.  Counting per couple (name, address) keeps a burst from one address from locking the
    account for every address — the username alone was a DoS on any known name, the admin's
    included (#1216)."""
    key = username.strip().lower()[:256]
    if address is not None:
        key = f"{key}{_ADDR_SEP}{address.strip()[:128]}"
    return key


def begin_attempt(username: str, address: str | None = None) -> datetime | None:
    """Count a sign-in attempt for `username` (from `address` when known) BEFORE its password
    is checked.

    Returns when the lockout of the couple (username, address) ends if it is locked
    (LOCK_FAILURES attempts within LOCK_WINDOW; the attempt is then refused and not counted),
    else None after recording the attempt: the caller checks the password, and `clear_failures`
    on a success.  The count and the insert run in one transaction under a per-key lock, so a
    burst of parallel requests makes at most LOCK_FAILURES password checks.
    Unknown usernames are counted too, so the lock does not tell which exist.
    """
    key = _failure_key(username, address)
    now = _now()
    conn = get_conn()
    with transaction(conn):
        conn.execute("SELECT pg_advisory_xact_lock(hashtext('ctiparsor.login'), hashtext(?))", (key,))
        conn.execute("DELETE FROM login_failures WHERE attempted_at < ?", (_ts(now - 2 * LOCK_WINDOW),))
        rows = conn.execute("SELECT attempted_at FROM login_failures WHERE username=? ORDER BY attempted_at",
                            (key,)).fetchall()
        until = _lock_end([_parse(r["attempted_at"]) for r in rows], now)
        if until is None:
            conn.execute("INSERT INTO login_failures (username, attempted_at) VALUES (?,?)", (key, _ts(now)))
    return until


def clear_failures(username: str, address: str | None = None) -> None:
    """Forget the failed sign-in attempts recorded for this username: only the couple
    (username, address) when `address` is given (a successful sign-in from that address),
    every address when it is None (`set_password` — the admin unlock)."""
    key = _failure_key(username, address)
    if address is None:
        get_conn().execute("DELETE FROM login_failures WHERE username=? OR starts_with(username, ?)",
                           (key, key + _ADDR_SEP))
    else:
        get_conn().execute("DELETE FROM login_failures WHERE username=?", (key,))


def locked_until(username: str, address: str | None = None) -> datetime | None:
    """When the lockout ends, or None if there is none: LOCK_FAILURES failures within
    LOCK_WINDOW lock until LOCK_WINDOW after the last of them.  With `address`, only the
    couple (username, address) is judged — another address may still sign in (#1216).  Without
    it, the username as a whole: locked when any of its couples is.  Unknown usernames count
    too, so the lock does not tell which exist."""
    now = _now()
    base = _failure_key(username)
    if address is None:
        rows = get_conn().execute(
            "SELECT username, attempted_at FROM login_failures "
            "WHERE username=? OR starts_with(username, ?) ORDER BY attempted_at",
            (base, base + _ADDR_SEP)).fetchall()
        by_key: dict[str, list[datetime]] = {}
        for r in rows:
            by_key.setdefault(r["username"], []).append(_parse(r["attempted_at"]))
        until = None
        for times in by_key.values():
            end = _lock_end(times, now)
            if end is not None and (until is None or end > until):
                until = end
        return until if until is not None and until > now else None
    rows = get_conn().execute(
        "SELECT attempted_at FROM login_failures WHERE username=? AND attempted_at > ? ORDER BY attempted_at",
        (_failure_key(username, address), _ts(now - 2 * LOCK_WINDOW))).fetchall()
    return _lock_end([_parse(r["attempted_at"]) for r in rows], now)


def _lock_end(times: list[datetime], now: datetime) -> datetime | None:
    until = None
    for i in range(LOCK_FAILURES - 1, len(times)):
        if times[i] - times[i - LOCK_FAILURES + 1] <= LOCK_WINDOW:
            end = times[i] + LOCK_WINDOW
            if until is None or end > until:
                until = end
    return until if until is not None and until > now else None


# ── Sessions ─────────────────────────────────────────────────────────────────

@dataclass(frozen=True)
class Session:
    user: User
    csrf_token: str
    expires_at: datetime
    refreshed: bool = False       # find_session slid the expiry: the browser's cookie needs the new Max-Age


def create_session(user_id: str, *, verified_hash: str | None = None) -> tuple[str, Session]:
    """A new session for `user_id`: (the session id for the cookie, the session).
    The id is returned once; the database keeps its hash.  `verified_hash` is the password
    hash a local sign-in was checked against (`check_credentials`): AuthError when the
    account no longer has it."""
    user = get_user(user_id)
    if user is None:
        raise AuthError("no such user")
    session_id = secrets.token_urlsafe(32)
    csrf = secrets.token_urlsafe(32)
    now = _now()
    expires = now + timedelta(hours=session_ttl_hours())
    conn = get_conn()
    conn.execute("DELETE FROM sessions WHERE expires_at < ?", (_ts(now),))
    with transaction(conn):
        if verified_hash is not None:
            # The row lock orders this against set_password: it then deletes this session, or is seen here.
            row = conn.execute("SELECT password_hash FROM users WHERE id=? FOR UPDATE", (user_id,)).fetchone()
            if row is None or row["password_hash"] != verified_hash:
                raise AuthError("the password changed during the sign-in")
        conn.execute("INSERT INTO sessions (id_hash, user_id, csrf_token, created_at, expires_at, last_seen_at) "
                     "VALUES (?,?,?,?,?,?)",
                     (hash_secret(session_id), user_id, csrf, _ts(now), _ts(expires), _ts(now)))
    return session_id, Session(user, csrf, expires)


def _oidc_stale(row, now: datetime) -> bool:
    """True for an OIDC account whose last sign-in at the identity provider is older than
    OIDC_ROLE_MAX_AGE_HOURS: its role is read only there, so it must sign in again."""
    if row["auth_source"] != "oidc":
        return False
    last = row["last_login_at"]
    return last is None or now - _parse(last) >= timedelta(hours=oidc_role_max_age_hours())


def find_session(session_id: str) -> Session | None:
    """The live session for a cookie value, or None (unknown, expired, user disabled,
    or an OIDC account that must sign in again).
    A hit slides the expiry by the session lifetime."""
    row = get_conn().execute(
        "SELECT s.id_hash, s.csrf_token, s.expires_at, s.last_seen_at, u.id, u.username, u.display_name, "
        "u.auth_source, u.role, u.disabled, u.last_login_at FROM sessions s JOIN users u ON u.id = s.user_id "
        "WHERE s.id_hash=?", (hash_secret(session_id),)).fetchone()
    if row is None:
        return None
    now = _now()
    expires = _parse(row["expires_at"])
    if expires <= now or row["disabled"] or _oidc_stale(row, now):
        return None
    refreshed = now - _parse(row["last_seen_at"]) >= _TOUCH_EVERY
    if refreshed:
        expires = now + timedelta(hours=session_ttl_hours())
        get_conn().execute("UPDATE sessions SET last_seen_at=?, expires_at=? WHERE id_hash=?",
                           (_ts(now), _ts(expires), row["id_hash"]))
    return Session(_user(row), row["csrf_token"], expires, refreshed)


def delete_session(session_id: str) -> None:
    """Delete the session with this id."""
    get_conn().execute("DELETE FROM sessions WHERE id_hash=?", (hash_secret(session_id),))


def csrf_matches(session: Session, sent: str | None) -> bool:
    """True when the sent CSRF token is the session's token, compared in constant time;
    False when no token was sent."""
    return bool(sent) and hmac.compare_digest(session.csrf_token.encode(), (sent or "").encode())


# ── API tokens ───────────────────────────────────────────────────────────────

def create_token(user_id: str, name: str, *, days: int = DEFAULT_TOKEN_DAYS) -> tuple[str, str]:
    """A bearer token for `user_id`: (the token, its id).  The token is returned
    once; the database keeps its hash.  Raises AuthError for an unknown user, an
    empty name or a lifetime under one day."""
    if get_user(user_id) is None:
        raise AuthError("no such user")
    name = name.strip()
    if not name or len(name) > 128:
        raise AuthError("a token needs a name of 1 to 128 characters")
    if days < 1:
        raise AuthError("a token lasts at least one day")
    token = TOKEN_PREFIX + secrets.token_urlsafe(32)
    token_id = str(uuid4())
    now = _now()
    get_conn().execute(
        "INSERT INTO api_tokens (id, user_id, name, token_hash, created_at, expires_at) VALUES (?,?,?,?,?,?)",
        (token_id, user_id, name, hash_secret(token), _ts(now), _ts(now + timedelta(days=days))))
    return token, token_id


def find_token_user(token: str) -> User | None:
    """The user a bearer token belongs to, or None (unknown, revoked, expired, user disabled,
    or an OIDC account that must sign in again)."""
    if not token.startswith(TOKEN_PREFIX):
        return None
    row = get_conn().execute(
        "SELECT t.id AS token_id, t.expires_at, t.revoked_at, t.last_used_at, u.id, u.username, u.display_name, "
        "u.auth_source, u.role, u.disabled, u.last_login_at FROM api_tokens t JOIN users u ON u.id = t.user_id "
        "WHERE t.token_hash=?", (hash_secret(token),)).fetchone()
    if row is None or row["revoked_at"] is not None or row["disabled"]:
        return None
    now = _now()
    if _parse(row["expires_at"]) <= now or _oidc_stale(row, now):
        return None
    if row["last_used_at"] is None or now - _parse(row["last_used_at"]) >= _TOUCH_EVERY:
        get_conn().execute("UPDATE api_tokens SET last_used_at=? WHERE id=?", (_ts(now), row["token_id"]))
    return _user(row)


_SELECT_API_TOKENS = ("SELECT t.id, t.name, t.user_id, u.username, t.created_at, t.expires_at, t.revoked_at, "
                 "t.last_used_at FROM api_tokens t JOIN users u ON u.id = t.user_id")


def list_tokens(username: str | None = None, *, user_id: str | None = None) -> list[dict]:
    """The tokens (never the secrets), newest first; those of one user when `username`
    or `user_id` is given."""
    sql = _SELECT_API_TOKENS
    params: tuple[Any, ...] = ()
    if username is not None:
        sql += " WHERE u.username=?"
        params = (normalise_username(username),)
    elif user_id is not None:
        sql += " WHERE t.user_id=?"
        params = (user_id,)
    rows = get_conn().execute(sql + " ORDER BY t.created_at DESC", params).fetchall()
    return [dict(zip(r.keys(), r, strict=True)) for r in rows]


def get_token(token_id: str) -> dict | None:
    """One token's record (never the secret), or None."""
    row = get_conn().execute(_SELECT_API_TOKENS + " WHERE t.id=?", (token_id,)).fetchone()
    return dict(zip(row.keys(), row, strict=True)) if row else None


def revoke_token(token_id: str, *, user_id: str | None = None) -> bool:
    """Revoke a token that is not revoked yet; with `user_id`, only if it is that user's.
    False when there is nothing to revoke."""
    sql = "UPDATE api_tokens SET revoked_at=? WHERE id=? AND revoked_at IS NULL"
    params: tuple[Any, ...] = (_ts(_now()), token_id)
    if user_id is not None:
        sql += " AND user_id=?"
        params += (user_id,)
    return get_conn().execute(sql, params).rowcount > 0


# ── Sign-in with an identity provider (api/auth/oidc.py) ─────────────────────

OIDC_LOGIN_TTL = timedelta(minutes=10)
OIDC_LOGIN_CAP = 2000                       # pending requests at most: the login route is open


def begin_oidc_login(state: str, nonce: str, code_verifier: str, next_path: str, binding: str) -> bool:
    """Remember a pending authorization request for 10 minutes, under the SHA-256 of
    `state`, with the SHA-256 of `binding` (the value of the browser's cookie).  Returns False,
    storing nothing, when OIDC_LOGIN_CAP are already pending."""
    now = _now()
    conn = get_conn()
    conn.execute("DELETE FROM oidc_logins WHERE expires_at < ?", (_ts(now),))
    if conn.execute("SELECT COUNT(*) AS n FROM oidc_logins").fetchone()["n"] >= OIDC_LOGIN_CAP:
        return False
    conn.execute("INSERT INTO oidc_logins (state_hash, nonce, code_verifier, next_path, binding_hash, created_at, "
                 "expires_at) VALUES (?,?,?,?,?,?,?)",
                 (hash_secret(state), nonce, code_verifier, next_path, hash_secret(binding), _ts(now),
                  _ts(now + OIDC_LOGIN_TTL)))
    return True


def consume_oidc_login(state: str, binding: str | None = None) -> dict | None:
    """The pending request for `state` as {nonce, code_verifier, next_path}, deleted in the
    same statement so that it is read once; None when unknown, used, expired, or when
    `binding` (the browser's cookie) is missing or is not the one the request started with.
    A request found with the wrong binding is deleted all the same."""
    row = get_conn().execute(
        "DELETE FROM oidc_logins WHERE state_hash=? "
        "RETURNING nonce, code_verifier, next_path, binding_hash, expires_at", (hash_secret(state),)).fetchone()
    if row is None or _parse(row["expires_at"]) <= _now():
        return None
    if not binding or not hmac.compare_digest(hash_secret(binding).encode(), row["binding_hash"].encode()):
        return None
    return {"nonce": row["nonce"], "code_verifier": row["code_verifier"], "next_path": row["next_path"]}


def find_oidc_user(subject: str) -> User | None:
    """The OIDC account whose subject (the identity provider's id for the user) is this one, or None."""
    row = get_conn().execute(f"SELECT {_USER_COLUMNS} FROM users WHERE auth_source='oidc' AND oidc_subject=?",
                             (subject,)).fetchone()
    return _user(row) if row else None


def set_role(user_id: str, role: str) -> None:
    """Set the role of an account, the role the OIDC sign-in syncs from the groups claim (api/auth/oidc.py).
    A change of role ends the account's sessions and revokes its tokens.
    Raise AuthError when the role is not one of ROLES, and LastAdminError when the change takes the
    admin role from the last enabled admin: the role is then left as it is.

    The account is read under the admins lock, in the same transaction as the write, like `update_user`."""
    if role not in ROLES:
        raise AuthError(f"the role must be one of {', '.join(ROLES)}")
    conn = get_conn()
    with transaction(conn):
        _lock_admins(conn)                 # a concurrent last-admin check sees this change
        row = conn.execute(f"SELECT {_USER_COLUMNS} FROM users WHERE id=? FOR UPDATE", (user_id,)).fetchone()
        if row is None:
            return
        user = _user(row)
        _refuse_if_last_admin(conn, user, role, user.disabled)
        conn.execute("UPDATE users SET role=? WHERE id=?", (role, user_id))
        if role != user.role:
            _revoke_access(conn, user_id)


