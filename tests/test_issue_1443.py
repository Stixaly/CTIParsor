"""Issue #1443: the install diagnostic proposes the model ids a local server serves.

When VLLM_MODEL (or VISION_MODEL) names a model the server does not list, the
diagnostic lists what the server serves and proposes one correction for the
`.env` — only when ONE served id plausibly matches (same name ignoring case, same
part after the last `/`, a truncated name, a provider prefix, or difflib ratio
0.9 or more).  Several candidates: no suggestion, never an arbitrary pick.  The
model and the image probes are told apart by `status`; a model that is listed
but refuses an image is `incompatible`, never `ok`.  Redirects stay refused
(#1195) and the served ids are bounded and redacted (ADR-0112).

Local sockets only (127.0.0.1), and every key below is a fake value.
"""
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from pipeline import egress

#: Not a real credential — a value that must never leave the process.
FAKE_KEY = "ctp-fake-KEY-1443ffff"

_ENV_VARS = (
    "LLM_PROVIDER", "LLM_LOCAL_HOSTS", "STIX_TLP", "VLLM_BASE_URL", "OLLAMA_BASE_URL",
    "LMSTUDIO_BASE_URL", "ANTHROPIC_BASE_URL", "VLLM_MODEL", "OLLAMA_MODEL", "LMSTUDIO_MODEL",
    "VISION_PROVIDER", "VISION_MODEL", "VISION_ASSUME_CAPABLE", "PIPELINE_DISABLED_STAGES",
    "ANTHROPIC_API_KEY", "GEMINI_API_KEY", "MISTRAL_API_KEY", "VLLM_API_KEY", "ANTHROPIC_MODEL",
    "GEMINI_MODEL", "MISTRAL_MODEL", "NO_PROXY", "no_proxy", "LLM_PROBE_TIMEOUT_S", "VISION_PROBE_TIMEOUT_S",
    *(v for p in ("HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY") for v in (p, p.lower())),
)

JSON_HEADERS = {"Content-Type": "application/json"}


class FakeServer:
    """A local OpenAI-style server on 127.0.0.1.  `routes` maps a path to
    (status, body bytes, extra headers); a body of None drips one byte every 0.2 s
    for as long as the server lives (a server that never finishes its answer).
    Every request is recorded with its Authorization header."""

    def __init__(self, routes: dict):
        self.routes = routes
        self.requests: list[tuple[str, str | None]] = []
        self.closing = threading.Event()
        server = self

        class Handler(BaseHTTPRequestHandler):
            def _answer(self):
                server.requests.append((self.path, self.headers.get("Authorization")))
                status, body, headers = server.routes.get(self.path, (404, b"", {}))
                self.send_response(status)
                for name, value in headers.items():
                    self.send_header(name, value)
                if body is None:
                    self.send_header("Content-Length", "100")
                    self.end_headers()
                    try:
                        while not server.closing.is_set():
                            self.wfile.write(b"x")
                            self.wfile.flush()
                            time.sleep(0.2)
                    except OSError:
                        pass
                    return
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            do_GET = _answer
            do_POST = _answer

            def log_message(self, *args):
                pass

        class Threaded(ThreadingHTTPServer):
            daemon_threads = True

        self._httpd = Threaded(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self._httpd.server_address[1]}"
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()

    def close(self):
        self.closing.set()
        self._httpd.shutdown()
        self._httpd.server_close()


def models_body(*ids: str) -> bytes:
    return json.dumps({"data": [{"id": i} for i in ids]}).encode("utf-8")


@pytest.fixture()
def fake_servers():
    """A factory of FakeServer; all closed after the test."""
    made: list[FakeServer] = []

    def make(routes: dict) -> FakeServer:
        server = FakeServer(routes)
        made.append(server)
        return server

    yield make
    for server in made:
        server.close()


@pytest.fixture(autouse=True)
def _egress_open():
    """The real rule, not conftest's allow-all (same name: it overrides that fixture)."""


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    # Import the whole chain FIRST, then delete, so the deletions hold when
    # temp_db_client later imports api.main (same dance as tests/test_llm_diagnostic.py).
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


def _get(temp_db_client):
    resp = temp_db_client.get("/api/llm/diagnostic")
    assert resp.status_code == 200
    return resp.json()


# ── the pure matching rules ───────────────────────────────────────────────────

@pytest.mark.parametrize("configured, served, expected", [
    ("Inferact/Qwen3.8-27B-NVF", ["Inferact/Qwen3.8-27B-NVFP4"], "Inferact/Qwen3.8-27B-NVFP4"),   # truncated
    ("Qwen3.8-27B-NVFP4", ["Inferact/Qwen3.8-27B-NVFP4"], "Inferact/Qwen3.8-27B-NVFP4"),           # provider prefix
    ("inferact/qwen3.8-27b-nvfp4", ["Inferact/Qwen3.8-27B-NVFP4"], "Inferact/Qwen3.8-27B-NVFP4"),  # case
    ("Inferact/Qwen3.8-27B-NVFP4x", ["Inferact/Qwen3.8-27B-NVFP4"], "Inferact/Qwen3.8-27B-NVFP4"),  # ratio >= 0.9
    ("Qwen3.8-27B-NVFP4", ["Inferact/Qwen3.8-27B-NVFP4", "Other/Qwen3.8-27B-NVFP4"], None),        # several
    ("wrong-model", ["someone-else"], None),                                                       # unrelated
    ("m", ["m2"], None),                                                                           # too short
    ("", ["m"], None),
])
def test_only_one_plausible_served_id_is_suggested(configured, served, expected):
    from pipeline.llm_diagnostic import _suggest_id

    assert _suggest_id(configured, served) == expected


def test_ollama_names_x_and_x_latest_are_the_same_model():
    from pipeline.llm_diagnostic import _serves

    assert _serves("ollama", "llama3.2", ["llama3.2:latest"]) is True
    assert _serves("ollama", "llama3.2:latest", ["llama3.2"]) is True
    assert _serves("vllm", "llama3.2", ["llama3.2:latest"]) is False


# ── the model probe, against a real local server ──────────────────────────────

def test_a_truncated_vllm_name_gets_one_copyable_suggestion(temp_db_client, monkeypatch, fake_servers):
    server = fake_servers({"/v1/models": (200, models_body("Inferact/Qwen3.8-27B-NVFP4"), JSON_HEADERS)})
    _provider(monkeypatch, "vllm", VLLM_BASE_URL=server.url, VLLM_MODEL="Inferact/Qwen3.8-27B-NVF")

    raw = temp_db_client.get("/api/llm/diagnostic").text
    probe = json.loads(raw)["model_probe"]

    assert probe["status"] == "model_absent"
    assert probe["reachable"] is False
    assert probe["available_models"] == ["Inferact/Qwen3.8-27B-NVFP4"]
    assert probe["suggestion"] == {"variable": "VLLM_MODEL", "value": "Inferact/Qwen3.8-27B-NVFP4"}
    assert "://" not in raw                       # the server's URL is nowhere in the answer


def test_several_candidates_suggest_nothing(temp_db_client, monkeypatch):
    _provider(monkeypatch, "vllm", VLLM_BASE_URL="http://127.0.0.1:9", VLLM_MODEL="Qwen3.8-27B-NVFP4")
    monkeypatch.setattr("pipeline.llm_diagnostic._served_models",
                        lambda base, auth, timeout: ["Inferact/Qwen3.8-27B-NVFP4", "Other/Qwen3.8-27B-NVFP4"])
    probe = _get(temp_db_client)["model_probe"]

    assert probe["status"] == "model_absent"
    assert len(probe["available_models"]) == 2
    assert probe["suggestion"] is None


def test_an_empty_list_is_its_own_status(temp_db_client, monkeypatch, fake_servers):
    server = fake_servers({"/v1/models": (200, models_body(), JSON_HEADERS)})
    _provider(monkeypatch, "vllm", VLLM_BASE_URL=server.url, VLLM_MODEL="m")
    probe = _get(temp_db_client)["model_probe"]

    assert probe["status"] == "empty_list"
    assert probe["available_models"] == []
    assert probe["suggestion"] is None


@pytest.mark.parametrize("code, status", [(401, "access_denied"), (403, "access_denied"), (500, "http_error")])
def test_refused_or_failing_servers_are_told_apart(temp_db_client, monkeypatch, fake_servers, code, status):
    server = fake_servers({"/v1/models": (code, b"", {})})
    _provider(monkeypatch, "vllm", VLLM_BASE_URL=server.url, VLLM_MODEL="m", VLLM_API_KEY=FAKE_KEY)
    raw = temp_db_client.get("/api/llm/diagnostic").text
    probe = json.loads(raw)["model_probe"]

    assert probe["status"] == status
    assert probe["detail"] == f"HTTP {code} on /v1/models"
    assert FAKE_KEY not in raw


def test_an_invalid_json_answer_is_invalid_response(temp_db_client, monkeypatch, fake_servers):
    server = fake_servers({"/v1/models": (200, b"<html>not json</html>", {"Content-Type": "text/html"})})
    _provider(monkeypatch, "vllm", VLLM_BASE_URL=server.url, VLLM_MODEL="m")
    probe = _get(temp_db_client)["model_probe"]

    assert probe["status"] == "invalid_response"
    assert probe["reachable"] is False


def test_a_redirect_is_refused_and_the_key_never_reaches_the_target(temp_db_client, monkeypatch, fake_servers):
    target = fake_servers({"/v1/models": (200, models_body("m"), JSON_HEADERS)})
    redirector = fake_servers({"/v1/models": (302, b"", {"Location": f"{target.url}/v1/models"})})
    _provider(monkeypatch, "vllm", VLLM_BASE_URL=redirector.url, VLLM_MODEL="m", VLLM_API_KEY=FAKE_KEY)
    raw = temp_db_client.get("/api/llm/diagnostic").text
    probe = json.loads(raw)["model_probe"]

    assert probe["status"] == "redirect_refused"
    assert probe["reachable"] is False
    assert target.requests == []                  # the Location was never contacted
    assert FAKE_KEY not in raw


def test_served_ids_are_bounded_and_redacted(temp_db_client, monkeypatch, fake_servers):
    # The credential-looking id comes first, so it is inside the first 50 kept and must be redacted.
    ids = ["token=SECRETVALUE-model", "x" * 201, "http://evil.example/model", "bad\x07id"]
    ids += ["id-%02d" % n for n in range(60)]
    server = fake_servers({"/v1/models": (200, models_body(*ids), JSON_HEADERS)})
    _provider(monkeypatch, "vllm", VLLM_BASE_URL=server.url, VLLM_MODEL="id-00")
    raw = temp_db_client.get("/api/llm/diagnostic").text
    probe = json.loads(raw)["model_probe"]

    assert probe["status"] == "ok"
    assert len(probe["available_models"]) == 50            # at most 50 ids
    assert all(len(m) <= 200 and m.isprintable() and "://" not in m for m in probe["available_models"])
    assert "SECRETVALUE" not in raw
    assert "evil.example" not in raw


def test_a_redacted_id_is_never_suggested(temp_db_client, monkeypatch):
    _provider(monkeypatch, "vllm", VLLM_BASE_URL="http://127.0.0.1:9", VLLM_MODEL="Inferact/Qwen3.8-27B-NVF")
    monkeypatch.setattr("pipeline.llm_diagnostic._served_models",
                        lambda base, auth, timeout: ["token=SECRETVALUE-Inferact/Qwen3.8-27B-NVFP4"])
    raw = temp_db_client.get("/api/llm/diagnostic").text
    probe = json.loads(raw)["model_probe"]

    assert probe["suggestion"] is None
    assert "SECRETVALUE" not in raw


# ── the image probe: its own status, model source and suggestion ──────────────

def test_a_text_only_model_is_incompatible_not_ok(temp_db_client, monkeypatch, fake_servers):
    """The server lists the model and refuses the image with 400: listed is not capable (#1443)."""
    server = fake_servers({
        "/v1/models": (200, models_body("m"), JSON_HEADERS),
        "/v1/chat/completions": (400, b"", {}),
    })
    _provider(monkeypatch, "vllm", VLLM_BASE_URL=server.url, VLLM_MODEL="m", VISION_PROVIDER="vllm")
    body = _get(temp_db_client)

    assert body["model_probe"]["status"] == "ok"
    assert body["vision"]["status"] == "incompatible"
    assert body["vision"]["image_probe"] is False
    assert body["vision"]["probed"] is True
    assert body["vision"]["model_source"] == "VLLM_MODEL"


def test_a_passed_image_request_is_ok(temp_db_client, monkeypatch, fake_servers):
    server = fake_servers({
        "/v1/models": (200, models_body("m"), JSON_HEADERS),
        "/v1/chat/completions": (200, b'{"choices": []}', JSON_HEADERS),
    })
    _provider(monkeypatch, "vllm", VLLM_BASE_URL=server.url, VLLM_MODEL="m", VISION_PROVIDER="vllm")
    vision = _get(temp_db_client)["vision"]

    assert vision["status"] == "ok"
    assert vision["image_probe"] is True
    assert vision["reason"] == ""


def test_a_failing_image_request_is_http_error(temp_db_client, monkeypatch, fake_servers):
    server = fake_servers({
        "/v1/models": (200, models_body("m"), JSON_HEADERS),
        "/v1/chat/completions": (500, b"", {}),
    })
    _provider(monkeypatch, "vllm", VLLM_BASE_URL=server.url, VLLM_MODEL="m", VISION_PROVIDER="vllm")
    vision = _get(temp_db_client)["vision"]

    assert vision["status"] == "http_error"
    assert vision["image_probe"] is False


def test_the_vision_model_is_compared_on_its_own_and_its_source_is_named(temp_db_client, monkeypatch, fake_servers):
    """VISION_MODEL set and wrong, VLLM_MODEL right: the text model answers, the vision one
    is absent, and the suggestion names VISION_MODEL, the variable that holds the name."""
    server = fake_servers({"/v1/models": (200, models_body("Inferact/Qwen3.8-27B-NVFP4"), JSON_HEADERS)})
    _provider(monkeypatch, "vllm", VLLM_BASE_URL=server.url, VLLM_MODEL="Inferact/Qwen3.8-27B-NVFP4",
              VISION_PROVIDER="vllm", VISION_MODEL="Inferact/Qwen3.8-27B-NVF")
    body = _get(temp_db_client)

    assert body["model_probe"]["status"] == "ok"
    assert body["vision"]["status"] == "model_absent"
    assert body["vision"]["model_source"] == "VISION_MODEL"
    assert body["vision"]["available_models"] == ["Inferact/Qwen3.8-27B-NVFP4"]
    assert body["vision"]["suggestion"] == {"variable": "VISION_MODEL", "value": "Inferact/Qwen3.8-27B-NVFP4"}


def test_an_inherited_vision_model_is_suggested_under_its_own_variable(temp_db_client, monkeypatch, fake_servers):
    server = fake_servers({"/v1/models": (200, models_body("Inferact/Qwen3.8-27B-NVFP4"), JSON_HEADERS)})
    _provider(monkeypatch, "vllm", VLLM_BASE_URL=server.url, VLLM_MODEL="Inferact/Qwen3.8-27B-NVF",
              VISION_PROVIDER="vllm")
    vision = _get(temp_db_client)["vision"]

    assert vision["model_source"] == "VLLM_MODEL"
    assert vision["status"] == "model_absent"
    assert vision["suggestion"] == {"variable": "VLLM_MODEL", "value": "Inferact/Qwen3.8-27B-NVFP4"}


def test_a_default_vision_model_is_named_as_such(temp_db_client, monkeypatch):
    _provider(monkeypatch, "ollama", OLLAMA_BASE_URL="http://127.0.0.1:9", VISION_PROVIDER="ollama")
    monkeypatch.setattr("pipeline.llm_diagnostic._served_models", lambda base, auth, timeout: ["llama3.2"])
    vision = _get(temp_db_client)["vision"]

    assert vision["model"] == "qwen3.8"
    assert vision["model_source"] == "default"


# ── what is never suggested ───────────────────────────────────────────────────

@pytest.mark.parametrize("model, served", [
    ("Qwen2.5-VL-7B", ["Qwen2.5-VL-7B", "org/Qwen2.5-VL-7B"]),      # the server lists the name: it is not what is wrong
    ("m-large", ["org/m-large #2"]),                                 # a `.env` line would not hold it
    ("m-large", ["a/m-large"] + [f"x{i}" for i in range(60)] + ["b/m-large"]),   # the second match is past the 50 shown
])
def test_no_correction_is_proposed(model, served):
    from pipeline.llm_diagnostic import _suggestion

    assert _suggestion("VLLM_MODEL", model, served) is None


def test_a_match_past_the_ids_shown_is_still_found(temp_db_client, monkeypatch, fake_servers):
    ids = [f"x{i}" for i in range(60)] + ["org/m-large"]
    server = fake_servers({"/v1/models": (200, models_body(*ids), JSON_HEADERS)})
    _provider(monkeypatch, "vllm", VLLM_BASE_URL=server.url, VLLM_MODEL="m-large", VISION_PROVIDER="none")
    probe = temp_db_client.get("/api/llm/diagnostic").json()["model_probe"]
    assert len(probe["available_models"]) == 50
    assert probe["suggestion"] == {"variable": "VLLM_MODEL", "value": "org/m-large"}
