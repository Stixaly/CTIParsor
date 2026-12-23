"""Issue #1444: the install diagnostic's probes have configurable TOTAL budgets.

LLM_PROBE_TIMEOUT_S (3 s by default) bounds the model probe, VISION_PROBE_TIMEOUT_S
(10 s) the image probe, both within [1, 60]; an invalid value is one warning and the
default.  The bound covers the whole probe: a probe runs on a daemon thread that is
waited for at most its budget, so a server that answers one byte a second ends as
`timeout`.  LLM_TIMEOUT and VISION_TIMEOUT_S are the analysis's own and stay as they
are.  The answer is cached per setting set; `fresh` probes again.

Local sockets only (127.0.0.1); every key below is a fake value.
"""
import json
import threading
import time

import pytest

from pipeline import egress
from tests.test_issue_1443 import JSON_HEADERS, FakeServer, models_body

FAKE_KEY = "ctp-fake-KEY-1444eeee"

_ENV_VARS = (
    "LLM_PROVIDER", "LLM_LOCAL_HOSTS", "STIX_TLP", "VLLM_BASE_URL", "OLLAMA_BASE_URL",
    "VLLM_MODEL", "VISION_PROVIDER", "VISION_MODEL", "VISION_ASSUME_CAPABLE", "PIPELINE_DISABLED_STAGES",
    "ANTHROPIC_API_KEY", "VLLM_API_KEY", "NO_PROXY", "no_proxy", "LLM_TIMEOUT", "VISION_TIMEOUT_S",
    "LLM_PROBE_TIMEOUT_S", "VISION_PROBE_TIMEOUT_S",
    *(v for p in ("HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY") for v in (p, p.lower())),
)


@pytest.fixture(autouse=True)
def _egress_open():
    """The real rule, not conftest's allow-all (same name: it overrides that fixture)."""


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    import api.main  # noqa: F401 — the whole chain first, so the deletions below hold

    for var in _ENV_VARS:
        monkeypatch.delenv(var, raising=False)
    egress._WARNED.clear()
    from pipeline import llm_diagnostic, vlm
    llm_diagnostic.reset_cache()
    vlm.reset_backend_cache()


@pytest.fixture()
def fake_servers():
    made: list[FakeServer] = []

    def make(routes: dict) -> FakeServer:
        server = FakeServer(routes)
        made.append(server)
        return server

    yield make
    for server in made:
        server.close()


def _provider(monkeypatch, name, **env):
    monkeypatch.setattr("pipeline.stage3_llm._PROVIDER", name)
    monkeypatch.setenv("LLM_PROVIDER", name)
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    from pipeline import llm_diagnostic
    llm_diagnostic.reset_cache()


def _diagnose(**kwargs):
    from pipeline import llm_diagnostic

    return llm_diagnostic.diagnostic(**kwargs)


# ── the budgets: defaults, configured values, invalid values ───────────────────

def test_the_defaults_are_3_and_10_seconds():
    from pipeline import llm_diagnostic

    assert llm_diagnostic.model_probe_timeout_s() == 3.0
    assert llm_diagnostic.vision_probe_timeout_s() == 10.0


def test_the_configured_budgets_reach_the_probes_and_the_answer(monkeypatch):
    _provider(monkeypatch, "vllm", VLLM_BASE_URL="http://127.0.0.1:8000", VLLM_MODEL="m", VISION_PROVIDER="vllm",
              LLM_PROBE_TIMEOUT_S="5", VISION_PROBE_TIMEOUT_S="7", LLM_TIMEOUT="120", VISION_TIMEOUT_S="120")
    from pipeline import vlm

    model_timeouts, vision_timeouts = [], []
    monkeypatch.setattr("pipeline.llm_diagnostic._served_models",
                        lambda base, auth, timeout: model_timeouts.append(timeout) or ["m"])
    real_resolve = vlm._resolve_backend

    def spy(timeout_s=None):
        vision_timeouts.append(timeout_s)
        return real_resolve(timeout_s=timeout_s)

    monkeypatch.setattr("pipeline.vlm._resolve_backend", spy)
    answer = _diagnose()

    # The analysis's own timeouts (LLM_TIMEOUT, VISION_TIMEOUT_S) are not the probes' budgets.
    assert model_timeouts == [5.0]
    assert vision_timeouts == [7.0]
    assert answer["model_probe"]["timeout_s"] == 5.0
    assert answer["vision"]["timeout_s"] == 7.0


@pytest.mark.parametrize("raw", ["0.5", "61", "nan", "inf", "abc", "-1"])
def test_an_invalid_budget_is_the_default(monkeypatch, raw):
    from pipeline import llm_diagnostic

    monkeypatch.setenv("LLM_PROBE_TIMEOUT_S", raw)
    monkeypatch.setenv("VISION_PROBE_TIMEOUT_S", raw)
    assert llm_diagnostic.model_probe_timeout_s() == 3.0
    assert llm_diagnostic.vision_probe_timeout_s() == 10.0


# ── the bound is the whole probe ───────────────────────────────────────────────

def test_an_answer_just_inside_the_budget_passes(monkeypatch):
    _provider(monkeypatch, "vllm", VLLM_BASE_URL="http://127.0.0.1:8000", VLLM_MODEL="m", LLM_PROBE_TIMEOUT_S="1")

    def slow_but_in_time(base, auth, timeout):
        time.sleep(0.3)
        return ["m"]

    monkeypatch.setattr("pipeline.llm_diagnostic._served_models", slow_but_in_time)
    probe = _diagnose()["model_probe"]

    assert probe["status"] == "ok"
    assert probe["reachable"] is True


def test_an_answer_just_past_the_budget_is_a_timeout(monkeypatch):
    _provider(monkeypatch, "vllm", VLLM_BASE_URL="http://127.0.0.1:8000", VLLM_MODEL="m", LLM_PROBE_TIMEOUT_S="1")

    def too_slow(base, auth, timeout):
        time.sleep(1.5)
        return ["m"]

    monkeypatch.setattr("pipeline.llm_diagnostic._served_models", too_slow)
    started = time.monotonic()
    probe = _diagnose()["model_probe"]

    assert probe["status"] == "timeout"
    assert probe["reachable"] is False
    assert probe["detail"] == "no answer within 1 s at /v1/models"
    assert time.monotonic() - started < 1.5           # returned at the budget, not when the server answered


def test_a_server_that_trickles_its_model_list_ends_as_timeout(fake_servers, monkeypatch):
    """One byte every 0.2 s never trips a per-read socket timeout: the budget is what stops it."""
    server = fake_servers({"/v1/models": (200, None, JSON_HEADERS)})
    # No image probe here: its own 10 s default would be what is measured.
    _provider(monkeypatch, "vllm", VLLM_BASE_URL=server.url, VLLM_MODEL="m", LLM_PROBE_TIMEOUT_S="1",
              VISION_PROVIDER="none")
    started = time.monotonic()
    probe = _diagnose(fresh=True)["model_probe"]

    assert probe["status"] == "timeout"
    assert time.monotonic() - started < 2.5
    # The thread stops reading too: it does not outlive its budget by the 20 s the body takes.
    for thread in [t for t in threading.enumerate() if t.name == "llm-diagnostic-probe"]:
        thread.join(2)
        assert not thread.is_alive()


def test_probe_threads_that_do_not_end_are_bounded(monkeypatch):
    """Past _MAX_LINGERING threads still running, a probe is a timeout and starts no thread."""
    from pipeline import llm_diagnostic

    release = threading.Event()
    started = []
    monkeypatch.setattr(llm_diagnostic, "_LINGERING", [])
    for _ in range(llm_diagnostic._MAX_LINGERING + 3):
        assert llm_diagnostic._within(0.05, lambda: started.append(1) or release.wait(10)) == (False, None, None)
    assert len(started) == llm_diagnostic._MAX_LINGERING
    release.set()
    for thread in list(llm_diagnostic._LINGERING):
        thread.join(5)
    assert llm_diagnostic._within(5, lambda: "ok") == (True, "ok", None)      # they ended: probes run again


def test_stage_1f_reads_are_not_limited():
    """Only a probe's thread carries a deadline: the analysis's own reads keep none."""
    from pipeline import llm_diagnostic, vlm

    assert llm_diagnostic._within(5, lambda: vlm._READ_LIMIT.deadline)[0] is True
    assert getattr(vlm._READ_LIMIT, "deadline", None) is None


def test_an_image_request_that_trickles_ends_as_a_vision_timeout(fake_servers, monkeypatch):
    server = fake_servers({
        "/v1/models": (200, models_body("m"), JSON_HEADERS),
        "/v1/chat/completions": (200, None, JSON_HEADERS),
    })
    _provider(monkeypatch, "vllm", VLLM_BASE_URL=server.url, VLLM_MODEL="m", VISION_PROVIDER="vllm",
              VISION_PROBE_TIMEOUT_S="1")
    started = time.monotonic()
    vision = _diagnose(fresh=True)["vision"]

    assert vision["status"] == "timeout"
    assert vision["image_probe"] is False
    assert vision["reason"] == "the image probe did not answer within 1 s"
    assert time.monotonic() - started < 2.5


def test_a_disabled_probe_never_starts_a_probe_thread(monkeypatch):
    _provider(monkeypatch, "vllm", VLLM_BASE_URL="http://127.0.0.1:8000", VLLM_MODEL="m",
              VISION_PROVIDER="none")
    calls = []
    monkeypatch.setattr("pipeline.vlm._resolve_backend", lambda timeout_s=None: calls.append(timeout_s))
    vision = _diagnose()["vision"]

    assert vision["status"] == "no_backend"
    assert calls == []


# ── the cache: per setting set, and `fresh` probes again ──────────────────────

def test_the_answer_is_cached_and_fresh_probes_again(monkeypatch):
    _provider(monkeypatch, "vllm", VLLM_BASE_URL="http://127.0.0.1:8000", VLLM_MODEL="m")
    calls = []
    monkeypatch.setattr("pipeline.llm_diagnostic._served_models",
                        lambda base, auth, timeout: calls.append(1) or ["m"])
    _diagnose()
    _diagnose()
    assert len(calls) == 1
    _diagnose(fresh=True)
    assert len(calls) == 2


def test_a_retry_never_reuses_a_timed_out_answer(monkeypatch):
    _provider(monkeypatch, "vllm", VLLM_BASE_URL="http://127.0.0.1:8000", VLLM_MODEL="m", LLM_PROBE_TIMEOUT_S="1")

    def down(base, auth, timeout):
        raise TimeoutError("the server did not answer")

    monkeypatch.setattr("pipeline.llm_diagnostic._served_models", down)
    assert _diagnose()["model_probe"]["status"] == "timeout"

    monkeypatch.setattr("pipeline.llm_diagnostic._served_models", lambda base, auth, timeout: ["m"])
    assert _diagnose()["model_probe"]["status"] == "timeout"             # the cached answer, as before
    assert _diagnose(fresh=True)["model_probe"]["status"] == "ok"        # the retry asks again


def test_a_new_budget_is_a_new_setting_set(monkeypatch):
    _provider(monkeypatch, "vllm", VLLM_BASE_URL="http://127.0.0.1:8000", VLLM_MODEL="m")
    calls = []
    monkeypatch.setattr("pipeline.llm_diagnostic._served_models",
                        lambda base, auth, timeout: calls.append(timeout) or ["m"])
    _diagnose()
    monkeypatch.setenv("LLM_PROBE_TIMEOUT_S", "4")
    _diagnose()
    assert calls == [3.0, 4.0]


def test_a_key_is_still_never_served_under_a_budget(fake_servers, monkeypatch):
    server = fake_servers({"/v1/models": (401, b"", {})})
    _provider(monkeypatch, "vllm", VLLM_BASE_URL=server.url, VLLM_MODEL="m", VLLM_API_KEY=FAKE_KEY,
              LLM_PROBE_TIMEOUT_S="2")
    raw = json.dumps(_diagnose(fresh=True))

    assert FAKE_KEY not in raw
    assert json.loads(raw)["model_probe"]["status"] == "access_denied"
