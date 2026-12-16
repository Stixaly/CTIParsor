"""#1113 — behind the delivered nginx password gate with AUTH_MODE=local, a client's
`Authorization: Basic` (the credential the browser sends to nginx's `auth_basic`)
must not fail the application's own authentication.

The delivered `docker/nginx/default.conf` is read here as it is: the `map` it
declares decides which `Authorization` the proxy forwards to the app, and each
request below is sent with exactly the header that map leaves.  With
AUTH_MODE=local the app authenticates too — session cookie, or `Authorization:
Bearer ctp_...` for an API token — so behind the gate the three cases of the
issue are: session OK, API token OK, refused without identity.  A forged
X-Forwarded-For still grants nothing.
"""
from __future__ import annotations

import base64
import re
from pathlib import Path

from api.auth import store

ROOT = Path(__file__).resolve().parent.parent
CONF = ROOT / "docker" / "nginx" / "default.conf"

_TEXT = ("APT29 deployed SUNBURST against SolarWinds targets and contacted "
         "185.220.101.45 for command and control.")
_BASIC = "Basic " + base64.b64encode(b"alice:htpasswd-password").decode()


# ── The delivered nginx configuration ───────────────────────────────────────

def _map_block() -> tuple[str, str, list[tuple[str, bool, str]]]:
    """(target variable, default value, [(regex, case_insensitive, value)]) of the
    `map $http_authorization …` block of the delivered conf."""
    text = CONF.read_text(encoding="utf-8")
    m = re.search(r"map\s+\$http_authorization\s+(\$\w+)\s*\{([^}]*)\}", text)
    assert m, "docker/nginx/default.conf declares no map on $http_authorization"
    target, body = m.group(1), m.group(2)
    default = ""
    entries: list[tuple[str, bool, str]] = []
    for line in body.splitlines():
        line = line.strip().rstrip(";").strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("default"):
            default = line[len("default"):].strip().strip('"')
            continue
        token, _, rest = line.partition(" ")
        if token.startswith('"') and token.endswith('"'):
            token = token[1:-1]
        if token.startswith("~*"):
            entries.append((token[2:], True, rest.strip()))
        elif token.startswith("~"):
            entries.append((token[1:], False, rest.strip()))
        else:
            entries.append((re.escape(token), False, rest.strip()))
    return target, default, entries


def _forwarded(header: str) -> str:
    """The Authorization the proxy sends the app for this client header, per the
    delivered map: an empty result means nginx drops the header entirely."""
    for pattern, insensitive, value in _map_block()[2]:
        if re.search(pattern, header, re.IGNORECASE if insensitive else 0):
            return header if value == "$http_authorization" else value.strip('"')
    return _map_block()[1]


def _proxying_locations() -> dict[str, list[str]]:
    text = CONF.read_text(encoding="utf-8")
    blocks = {m.group(1).strip(): m.group(2) for m in re.finditer(r"location\s+([^{]+)\{([^}]*)\}", text)}
    out: dict[str, list[str]] = {}
    for header, body in blocks.items():
        directives = [line.strip() for line in body.splitlines()
                      if line.strip() and not line.strip().startswith("#")]
        if any(d.startswith("proxy_pass") for d in directives):
            out[header] = directives
    return out


def test_the_delivered_conf_forwards_only_a_bearer_authorization_to_the_app():
    target, default, entries = _map_block()
    assert default == "", "the map's default must drop the header (empty value)"
    assert any(re.search(p, "Bearer ctp_abc", re.IGNORECASE if ci else 0) for p, ci, _ in entries), entries
    # What the gate does to each header a client sends:
    assert _forwarded(_BASIC) == ""                      # the gate's own Basic never reaches the app
    assert _forwarded("Bearer ctp_abc") == "Bearer ctp_abc"   # an API token does, unchanged
    assert _forwarded("bearer ctp_abc") == "bearer ctp_abc"     # scheme case does not matter
    assert _forwarded("") == ""
    assert _forwarded("Digest xyz") == ""


def test_every_location_that_proxies_the_app_sets_the_mapped_authorization():
    target, _, _ = _map_block()
    locations = _proxying_locations()
    assert locations, "no proxying location found in docker/nginx/default.conf"
    for header, directives in locations.items():
        normalised = [re.sub(r"\s+", " ", d) for d in directives]
        assert f"proxy_set_header Authorization {target};" in normalised, header


# ── The app behind the gate, AUTH_MODE=local ─────────────────────────────────

def test_session_ok_behind_the_gate(auth_client, make_user, sign_in):
    user = make_user("analyst")
    csrf = sign_in(user)                      # POST /api/auth/login answers 200
    # A browser behind auth_basic sends its Basic credential on every request;
    # the delivered conf drops it before the app sees it:
    assert _forwarded(_BASIC) == ""
    via_proxy = {k: v for k, v in csrf.items()}
    response = auth_client.post("/api/ingest/text", headers=via_proxy, json={"text": _TEXT})
    assert response.status_code == 200, response.text
    # And even when a Basic header does reach the app (another proxy, the
    # published port), the session cookie still wins — it used to answer 401:
    direct = auth_client.post("/api/ingest/text", headers={**csrf, "Authorization": _BASIC},
                              json={"text": _TEXT})
    assert direct.status_code == 200, direct.text


def test_api_token_ok_behind_the_gate(auth_client, make_user):
    user = make_user("analyst")
    token, _ = store.create_token(user.id, "ci")
    bearer = f"Bearer {token}"
    assert _forwarded(bearer) == bearer        # the conf lets a Bearer through
    response = auth_client.get("/api/jobs", headers={"Authorization": bearer})
    assert response.status_code == 200, response.text
    # A token request needs no CSRF token and no cookie:
    assert auth_client.get("/api/auth/me", headers={"Authorization": bearer}).status_code == 200


def test_no_identity_is_refused_behind_the_gate(auth_client):
    assert auth_client.get("/api/jobs").status_code == 401
    # As the gate forwards it (Basic dropped), a request without a session:
    assert _forwarded(_BASIC) == ""
    assert auth_client.get("/api/jobs", headers={"Authorization": _BASIC}).status_code == 401


def test_a_forged_x_forwarded_for_grants_nothing(auth_client, monkeypatch, tmp_path):
    monkeypatch.setenv("BACKUP_STATUS_FILE", str(tmp_path / "no-such-status.json"))
    monkeypatch.setenv("CTIPARSOR_STATE_DIR", str(tmp_path / "state"))
    forged = {"X-Forwarded-For": "127.0.0.1"}
    assert auth_client.get("/api/jobs", headers=forged).status_code == 401
    assert auth_client.get("/metrics", headers=forged).status_code == 403


# ── Adversarial edge cases of the Authorization handling (#1113 review) ──────

def test_map_edge_cases_of_the_delivered_conf():
    # No whitespace after the scheme: not a Bearer, dropped.
    assert _forwarded("BearerX ctp_abc") == ""
    assert _forwarded("Bearer") == ""
    # A tab counts as \s for the map (nginx forwards it); the app refuses it as a
    # token — fail closed, see test_a_tab_separated_bearer_is_not_a_token.
    assert _forwarded("Bearer\tctp_abc") == "Bearer\tctp_abc"
    # Anything else the gate could see is dropped.
    assert _forwarded("Negotiate xyz") == ""
    # Forwarded whole; the app then reads a token that cannot match anything.
    assert _forwarded("Bearer ctp_a, Basic xyz") == "Bearer ctp_a, Basic xyz"


def test_bearer_scheme_case_and_extra_spaces_still_read_the_token(auth_client, make_user):
    user = make_user("analyst")
    token, _ = store.create_token(user.id, "ci")
    assert auth_client.get("/api/jobs", headers={"Authorization": f"bearer {token}"}).status_code == 200
    assert auth_client.get("/api/jobs", headers={"Authorization": f"Bearer  {token}"}).status_code == 200
    assert auth_client.get("/api/jobs", headers={"Authorization": f"BEARER {token}"}).status_code == 200


def test_a_bearer_header_without_token_is_refused_even_with_a_session(auth_client, make_user, sign_in):
    user = make_user("analyst")
    csrf = sign_in(user)
    # A refused bearer is not retried as a cookie (documented in deps.py).
    assert auth_client.get("/api/jobs", headers={**csrf, "Authorization": "Bearer"}).status_code == 401
    assert auth_client.get("/api/jobs", headers={**csrf, "Authorization": "Bearer "}).status_code == 401


def test_a_tab_separated_bearer_is_not_a_token_and_grants_nothing(auth_client, make_user, sign_in):
    user = make_user("analyst")
    token, _ = store.create_token(user.id, "ci")
    csrf = sign_in(user)
    # The tab is not the scheme's SP: the header is not read as a token…
    auth_client.cookies.clear()
    assert auth_client.get("/api/jobs", headers={"Authorization": f"Bearer\t{token}"}).status_code == 401
    sign_in(user)  # restore the session for the next assertion
    # …and it is not an outer gate either: with a session cookie the request passes.
    assert auth_client.get("/api/jobs", headers={**csrf, "Authorization": f"Bearer\t{token}"}).status_code == 200


def test_other_schemes_never_shadow_the_cookie_and_never_authenticate(auth_client, make_user, sign_in):
    user = make_user("analyst")
    csrf = sign_in(user)
    for header in ("Digest xyz", "Negotiate xyz", "Basic dGVzdDp0ZXN0", "BearerX ctp_nope", "basic dGVzdA=="):
        # With a session: the cookie decides, the odd scheme is ignored.
        assert auth_client.get("/api/jobs", headers={**csrf, "Authorization": header}).status_code == 200, header
        # Without one: no identity, refused — the outer gate's credential is no app credential.
        auth_client.cookies.clear()
        assert auth_client.get("/api/jobs", headers={"Authorization": header}).status_code == 401, header
        sign_in(user)  # restore the session for the next header


def test_a_refused_bearer_is_not_retried_as_a_cookie(auth_client, make_user, sign_in):
    user = make_user("analyst")
    csrf = sign_in(user)
    assert auth_client.get("/api/jobs", headers={**csrf, "Authorization": "Bearer ctp_not_a_token"}).status_code == 401
