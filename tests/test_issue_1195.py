"""Issue #1195: a credentialed probe never follows a redirect.

`urllib.request.urlopen` follows 301/302/303/307/308 with its default
`HTTPRedirectHandler`, which recopies the request's headers — the
`Authorization: Bearer <key>` among them — to whatever host the `Location`
header names.  The local-host check of the diagnostic's probes
(`egress.is_local`) covers only the FIRST host, so a local server answering
302 leaked the configured API key to the redirect's target.

Every request that carries a key now goes through an opener built WITHOUT
`HTTPRedirectHandler` (`pipeline/vlm._OPENER`): a 3xx answer raises
`vlm.RedirectRefused`, the target is never contacted, and the diagnostic
reports the probe as unreachable because the redirect was refused.

Local sockets only, and every key below is a fake value.
"""
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from pipeline import egress

#: Not a real credential — a value that must never leave the process.
FAKE_KEY = "ctp-fake-KEY-0000111122223333"

_ENV_VARS = (
    "LLM_PROVIDER", "LLM_LOCAL_HOSTS", "STIX_TLP", "VLLM_BASE_URL", "OLLAMA_BASE_URL",
    "LMSTUDIO_BASE_URL", "ANTHROPIC_BASE_URL", "VLLM_MODEL", "VISION_PROVIDER", "VISION_MODEL",
    "VISION_ASSUME_CAPABLE", "PIPELINE_DISABLED_STAGES", "ANTHROPIC_API_KEY", "GEMINI_API_KEY",
    "MISTRAL_API_KEY", "VLLM_API_KEY", "ANTHROPIC_MODEL", "GEMINI_MODEL", "MISTRAL_MODEL",
    "OLLAMA_MODEL", "LMSTUDIO_MODEL", "NO_PROXY", "no_proxy",
    *(v for p in ("HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY") for v in (p, p.lower())),
)


@pytest.fixture(autouse=True)
def _egress_open():
    """The real rule, not conftest's allow-all (same name: it overrides that fixture)."""


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    # Import the whole chain FIRST, then delete, so the deletions hold when
    # temp_db_client later imports api.main (same dance as
    # tests/test_llm_diagnostic.py).
    import api.main  # noqa: F401

    for var in _ENV_VARS:
        monkeypatch.delenv(var, raising=False)
    egress._WARNED.clear()
    from pipeline import llm_diagnostic, vlm
    llm_diagnostic.reset_cache()
    vlm.reset_backend_cache()


def _provider(monkeypatch, name, **env):
    monkeypatch.setattr("pipeline.stage3_llm._PROVIDER", name)
    monkeypatch.setenv("LLM_PROVIDER", name)
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    from pipeline import llm_diagnostic
    llm_diagnostic.reset_cache()


# ── two local servers: a redirector and the spy it points at ──────────────────

class _Servers:
    """A `redirector` that answers every request with `status` + a Location
    pointing at the `spy`, and a `spy` that records each request it receives
    (path and Authorization header) and answers 200.  Both on 127.0.0.1,
    ephemeral ports."""

    def __init__(self, status: int = 302):
        self.spy_seen: list[tuple[str, str | None]] = []
        spy_seen = self.spy_seen

        class Spy(BaseHTTPRequestHandler):
            def _answer(self):
                spy_seen.append((self.path, self.headers.get("Authorization")))
                body = json.dumps({"data": [{"id": "m"}]}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            do_GET = _answer
            do_POST = _answer

            def log_message(self, *args):
                pass

        class Redirector(BaseHTTPRequestHandler):
            def _redirect(self):
                self.send_response(status)
                self.send_header("Location", f"http://127.0.0.1:{spy_port}/v1/models")
                self.send_header("Content-Length", "0")
                self.end_headers()

            do_GET = _redirect
            do_POST = _redirect

            def log_message(self, *args):
                pass

        self._spy = HTTPServer(("127.0.0.1", 0), Spy)
        spy_port = self._spy.server_address[1]
        self._redirector = HTTPServer(("127.0.0.1", 0), Redirector)
        self._threads = []
        for server in (self._spy, self._redirector):
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            self._threads.append(thread)
        self.spy_url = f"http://127.0.0.1:{spy_port}"
        self.redirector_url = f"http://127.0.0.1:{self._redirector.server_address[1]}"

    def close(self):
        for server, thread in zip((self._spy, self._redirector), self._threads, strict=True):
            server.shutdown()
            thread.join(timeout=5)
            server.server_close()


@pytest.fixture()
def redirect_servers():
    """A factory of `_Servers(status)`; all closed after the test."""
    made: list[_Servers] = []

    def make(status: int = 302) -> _Servers:
        servers = _Servers(status)
        made.append(servers)
        return servers

    yield make
    for servers in made:
        servers.close()


# ── the diagnostic route: a 302 target is never contacted, and the answer says why ──

def test_a_redirect_is_refused_and_the_key_never_reaches_the_target(temp_db_client, monkeypatch,
                                                                     redirect_servers):
    servers = redirect_servers(302)
    _provider(monkeypatch, "vllm", VLLM_BASE_URL=servers.redirector_url, VLLM_MODEL="m",
              VLLM_API_KEY=FAKE_KEY)

    resp = temp_db_client.get("/api/llm/diagnostic")
    assert resp.status_code == 200
    raw = resp.text
    body = json.loads(raw)

    # The redirect's target received NO second request — with or without the key.
    assert servers.spy_seen == []
    # The diagnostic says why: the probe was refused a redirect, not followed.
    probe = body["model_probe"]
    assert probe["probed"] is True
    assert probe["reachable"] is False
    assert "redirect refused" in probe["detail"]
    assert "302" in probe["detail"]
    # And the key is nowhere in the served answer.
    assert FAKE_KEY not in raw
    assert "Bearer" not in raw


# ── the vlm HTTP helpers: every 3xx is refused ────────────────────────────────

@pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
def test_the_vlm_http_helpers_refuse_every_redirect_status(redirect_servers, status):
    from pipeline import vlm

    servers = redirect_servers(status)
    headers = {"Authorization": f"Bearer {FAKE_KEY}"}

    with pytest.raises(RuntimeError, match="redirect refused") as excinfo:
        vlm._http_get_json(f"{servers.redirector_url}/v1/models", headers, 3.0)
    assert FAKE_KEY not in str(excinfo.value)
    with pytest.raises(RuntimeError, match="redirect refused"):
        vlm._http_json(f"{servers.redirector_url}/v1/chat/completions", {"model": "m"}, headers, 3.0)

    assert servers.spy_seen == []


def test_served_models_never_follows_a_redirect(redirect_servers):
    """`_served_models` itself must refuse the 302 (on the unfixed code it
    silently returns the redirect target's model list: DID NOT RAISE)."""
    from pipeline import llm_diagnostic

    servers = redirect_servers(302)
    with pytest.raises(Exception, match="(?i)redirect refused"):
        llm_diagnostic._served_models(servers.redirector_url, FAKE_KEY, 3.0)
    assert servers.spy_seen == []


# ── a plain (non-redirect) answer still works through the same opener ─────────

def test_a_plain_200_still_answers_through_the_no_redirect_opener(redirect_servers):
    from pipeline import vlm

    servers = redirect_servers()
    # The spy answers 200 directly: the opener must not break the normal path.
    data = vlm._http_get_json(f"{servers.spy_url}/v1/models",
                              {"Authorization": f"Bearer {FAKE_KEY}"}, 3.0)
    assert data == {"data": [{"id": "m"}]}
    # The key went to the intended host — and only there.
    assert servers.spy_seen == [("/v1/models", f"Bearer {FAKE_KEY}")]
