"""Issue #1442: the install diagnostic is evaluated by the worker that runs the steps.

Compose runs the API and the worker in separate images: the API image has no
`openai` SDK, the worker image has it.  The diagnostic used to be computed in the
API, which then said "missing: the openai package" and did not probe the model.
Now each queue loop of role `worker` computes the diagnostic from its own
environment and probes, publishes it (worker_diagnostics, on its own thread), and
GET /api/llm/diagnostic in role `api` serves the newest answer of a worker that
runs.  Without such a worker, the API judges nothing it cannot judge: it probes
nothing and says why.  Role `all` (the host install) computes locally, as before.

The worker's loop, its refresh request and its purge are exercised on the real
WorkerLoop and the real tables; the HTTP servers are simulated on 127.0.0.1.
"""
import json
import threading

import pytest

from api import queue_loop
from pipeline import egress
from tests.test_issue_1443 import JSON_HEADERS, FakeServer, models_body

#: Not a real credential — a value that must never leave the process.
FAKE_KEY = "ctp-fake-KEY-1442bbbb"

_ENV_VARS = (
    "LLM_PROVIDER", "LLM_LOCAL_HOSTS", "STIX_TLP", "VLLM_BASE_URL", "OLLAMA_BASE_URL",
    "VLLM_MODEL", "VISION_PROVIDER", "VISION_MODEL", "VISION_ASSUME_CAPABLE", "PIPELINE_DISABLED_STAGES",
    "ANTHROPIC_API_KEY", "VLLM_API_KEY", "NO_PROXY", "no_proxy", "CTIPARSOR_ROLE",
    "LLM_PROBE_TIMEOUT_S", "VISION_PROBE_TIMEOUT_S",
    *(v for p in ("HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY") for v in (p, p.lower())),
)
#: What the API serves in role `api` when nothing is probed (the SDK is not judged).
_SDK_ENTRY = "the openai package (pip install openai)"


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


def _sdk(monkeypatch, present: bool):
    """Is the `openai` SDK importable in this process?  (A worker image has it, an API image not.)"""
    monkeypatch.setattr("pipeline.stage3_llm._OPENAI_SDK_AVAILABLE", present)


def _heartbeat(temp_db, worker_id, role="worker"):
    """A queue loop that runs now: a worker_heartbeats row with the database clock."""
    with temp_db.get_conn() as conn:
        conn.execute(
            "INSERT INTO worker_heartbeats (worker_id, role, max_concurrent, app_version, started_at, heartbeat_at) "
            "VALUES (?,?,?,?,?,?)",
            (worker_id, role, 1, "0.2.0", temp_db.now_iso(), temp_db.now_iso()))
        conn.commit()


def _publish(monkeypatch, temp_db, worker_id, *, model="m", sdk=True, served=None, heartbeat=True, **env):
    """The worker `worker_id` computes its diagnostic from `env` (its VLLM_MODEL is `model`,
    and the server lists `served`, `model` by default) and publishes it."""
    from pipeline import llm_diagnostic

    _provider(monkeypatch, "vllm", VLLM_BASE_URL="http://127.0.0.1:9", VLLM_MODEL=model, **env)
    _sdk(monkeypatch, sdk)
    listed = [model] if served is None else list(served)
    monkeypatch.setattr("pipeline.llm_diagnostic._served_models", lambda base, auth, timeout: listed)
    result = llm_diagnostic.diagnostic(fresh=True)
    if heartbeat:
        _heartbeat(temp_db, worker_id)
    assert queue_loop.publish_diagnostic(worker_id, llm_diagnostic.encode_published(result)) is True
    return result


def _set_published(temp_db, worker_id, *, result_json=None, built_at=None):
    with temp_db.get_conn() as conn:
        if result_json is not None:
            conn.execute("UPDATE worker_diagnostics SET result_json = ? WHERE worker_id = ?", (result_json, worker_id))
        if built_at is not None:
            conn.execute("UPDATE worker_diagnostics SET built_at = ? WHERE worker_id = ?", (built_at, worker_id))
        conn.commit()


def _api(temp_db_client, monkeypatch):
    """GET /api/llm/diagnostic as the API process of role `api` sees it."""
    monkeypatch.setenv("CTIPARSOR_ROLE", "api")
    resp = temp_db_client.get("/api/llm/diagnostic")
    assert resp.status_code == 200
    return resp


# ── an API without the SDK serves the worker that has it ──────────────────────

def test_an_api_without_the_sdk_serves_the_worker_that_has_it(temp_db_client, temp_db, monkeypatch, fake_servers):
    server = fake_servers({
        "/v1/models": (200, models_body("m"), JSON_HEADERS),
        "/v1/chat/completions": (200, b'{"choices": []}', JSON_HEADERS),
    })
    _provider(monkeypatch, "vllm", VLLM_BASE_URL=server.url, VLLM_MODEL="m", VISION_PROVIDER="vllm",
              VLLM_API_KEY=FAKE_KEY)
    _sdk(monkeypatch, True)
    from pipeline import llm_diagnostic

    _heartbeat(temp_db, "worker-a")
    result = llm_diagnostic.diagnostic(fresh=True)                  # the worker: SDK present, probes run
    assert queue_loop.publish_diagnostic("worker-a", llm_diagnostic.encode_published(result)) is True

    _sdk(monkeypatch, False)                                         # the API image: no SDK
    raw = _api(temp_db_client, monkeypatch).text
    body = json.loads(raw)

    assert body["stage3"]["would_run"] is True
    assert body["provider_configured"] is True
    assert body["model_probe"]["status"] == "ok"
    assert body["vision"]["status"] == "ok"
    assert body["evaluated_by"] == {"role": "api", "state": "current", "built_at": body["evaluated_by"]["built_at"],
                                    "workers": [{"worker_id": "worker-a",
                                                 "built_at": body["evaluated_by"]["built_at"], "state": "current"}],
                                    "divergent": []}
    assert FAKE_KEY not in raw                       # no key in the answer
    assert "://" not in raw                          # no address either


def test_a_worker_without_the_sdk_says_so_and_the_api_shows_it(temp_db_client, temp_db, monkeypatch):
    _publish(monkeypatch, temp_db, "worker-a", sdk=False)
    _sdk(monkeypatch, True)                          # the API's own SDK is irrelevant: the worker answers
    body = _api(temp_db_client, monkeypatch).json()

    assert body["provider_configured"] is False
    assert _SDK_ENTRY in body["missing"]
    assert body["stage3"]["would_run"] is False
    assert body["evaluated_by"]["state"] == "current"


# ── no worker, a silent worker: nothing is probed, and the answer says why ────

def test_no_worker_running_means_nothing_is_probed(temp_db_client, monkeypatch):
    _provider(monkeypatch, "vllm", VLLM_BASE_URL="http://127.0.0.1:9", VLLM_MODEL="m", VISION_PROVIDER="vllm")
    _sdk(monkeypatch, False)
    calls = []
    monkeypatch.setattr("pipeline.llm_diagnostic._served_models", lambda *a: calls.append(a) or ["m"])
    monkeypatch.setattr("pipeline.vlm._resolve_backend", lambda timeout_s=None, **kw: calls.append(timeout_s))
    body = _api(temp_db_client, monkeypatch).json()

    assert calls == []                               # no probe in the API process
    assert body["evaluated_by"] == {"role": "api", "state": "no_worker", "built_at": None, "workers": [],
                                    "divergent": []}
    assert body["stage3"]["would_run"] is False
    assert body["stage3"]["reasons"][0] == "no worker is running: queued reports wait"
    assert body["model_probe"]["status"] == "not_probed"
    assert body["vision"]["status"] == "not_probed"
    # The SDK is not judged from the API image; the keys alone say vLLM needs nothing.
    assert body["missing"] == []
    assert body["provider_configured"] is True


def test_a_silent_worker_is_pending(temp_db_client, temp_db, monkeypatch):
    _heartbeat(temp_db, "worker-mute")
    body = _api(temp_db_client, monkeypatch).json()

    assert body["evaluated_by"]["state"] == "pending"
    assert body["evaluated_by"]["workers"] == [{"worker_id": "worker-mute", "built_at": None, "state": "pending"}]
    assert body["stage3"]["reasons"][0].startswith("the worker has not published its diagnostic yet")
    assert body["stage3"]["would_run"] is False


def test_a_stale_answer_is_flagged_not_hidden(temp_db_client, temp_db, monkeypatch):
    _publish(monkeypatch, temp_db, "worker-a")
    _set_published(temp_db, "worker-a", built_at="2020-01-01T00:00:00.000000+00:00")
    body = _api(temp_db_client, monkeypatch).json()

    assert body["evaluated_by"]["state"] == "stale"
    assert body["evaluated_by"]["built_at"] == "2020-01-01T00:00:00.000000+00:00"
    assert body["evaluated_by"]["workers"][0]["state"] == "stale"
    assert body["stage3"]["would_run"] is True       # the answer is served; its age is what it says


def test_two_workers_that_disagree_are_named(temp_db_client, temp_db, monkeypatch):
    _publish(monkeypatch, temp_db, "worker-a", model="m")
    _publish(monkeypatch, temp_db, "worker-b", model="other")
    body = _api(temp_db_client, monkeypatch).json()

    assert sorted(w["worker_id"] for w in body["evaluated_by"]["workers"]) == ["worker-a", "worker-b"]
    # The vision model inherits VLLM_MODEL, so it diverges with the text model.
    assert body["evaluated_by"]["divergent"] == ["model", "vision.model"]


def test_a_corrupt_or_foreign_answer_counts_as_not_published(temp_db_client, temp_db, monkeypatch):
    _publish(monkeypatch, temp_db, "worker-a")
    _set_published(temp_db, "worker-a", result_json="{not json")
    _publish(monkeypatch, temp_db, "worker-b")
    _set_published(temp_db, "worker-b", result_json=json.dumps({"schema": 999, "diagnostic": {}}))
    _publish(monkeypatch, temp_db, "worker-c")
    _set_published(temp_db, "worker-c", result_json=json.dumps({"schema": 1, "diagnostic": {"provider": "x"}}))
    resp = _api(temp_db_client, monkeypatch)                       # never a 500

    assert resp.status_code == 200
    assert resp.json()["evaluated_by"]["state"] == "pending"
    assert {w["state"] for w in resp.json()["evaluated_by"]["workers"]} == {"pending"}


def test_the_newest_answer_of_a_running_worker_is_served(temp_db_client, temp_db, monkeypatch):
    _publish(monkeypatch, temp_db, "worker-a", model="old")
    _set_published(temp_db, "worker-a", built_at="2020-01-01T00:00:00.000000+00:00")
    _publish(monkeypatch, temp_db, "worker-b", model="new")
    body = _api(temp_db_client, monkeypatch).json()

    assert body["model"] == "new"                    # the answer of the newer worker, not the stale one
    assert body["evaluated_by"]["built_at"] != "2020-01-01T00:00:00.000000+00:00"
    assert body["evaluated_by"]["state"] == "current"


# ── role all keeps computing locally ──────────────────────────────────────────

def test_role_all_is_unchanged_and_says_it_evaluated_here(temp_db_client, monkeypatch):
    _provider(monkeypatch, "vllm", VLLM_BASE_URL="http://127.0.0.1:9", VLLM_MODEL="m")
    monkeypatch.setattr("pipeline.llm_diagnostic._served_models", lambda base, auth, timeout: ["m"])
    from pipeline import llm_diagnostic

    body = temp_db_client.get("/api/llm/diagnostic").json()
    local = llm_diagnostic.diagnostic()

    assert body["evaluated_by"] == {"role": "all", "state": "current", "built_at": None, "workers": [],
                                    "divergent": []}
    assert {k: v for k, v in body.items() if k != "evaluated_by"} == local


# ── the refresh request ───────────────────────────────────────────────────────

def test_refresh_in_role_api_records_a_request(temp_db_client, temp_db, monkeypatch):
    monkeypatch.setenv("CTIPARSOR_ROLE", "api")
    resp = temp_db_client.post("/api/llm/diagnostic/refresh")

    assert resp.status_code == 202
    with temp_db.get_conn() as conn:
        row = conn.execute("SELECT requested_at FROM diagnostic_requests WHERE id = 1").fetchone()
    assert row is not None
    assert resp.json() == {"requested_at": row["requested_at"]}


def test_refresh_in_role_all_drops_the_local_cache(temp_db_client, monkeypatch):
    _provider(monkeypatch, "vllm", VLLM_BASE_URL="http://127.0.0.1:9", VLLM_MODEL="m")
    monkeypatch.setattr("pipeline.llm_diagnostic._served_models", lambda base, auth, timeout: ["m"])
    from pipeline import llm_diagnostic

    temp_db_client.get("/api/llm/diagnostic")
    assert llm_diagnostic._CACHE != {}
    resp = temp_db_client.post("/api/llm/diagnostic/refresh")

    assert resp.status_code == 202
    assert llm_diagnostic._CACHE == {}


def test_a_refresh_makes_the_worker_publish_again(temp_db, monkeypatch, temp_db_client):
    """Due on the first pass; then not due until the API asks; then once more on the request."""
    from pipeline import llm_diagnostic

    calls = []
    monkeypatch.setattr("pipeline.llm_diagnostic.diagnostic",
                        lambda fresh=False: calls.append(fresh) or {"provider": "x"})
    loop = queue_loop.WorkerLoop(max_concurrent=1, worker_id="w-refresh", role="worker")

    assert loop.diagnose_if_due(now=1000.0) is True
    loop._diag_thread.join(5)
    assert calls == [True]                            # always a fresh computation
    with temp_db.get_conn() as conn:
        row = conn.execute("SELECT result_json FROM worker_diagnostics WHERE worker_id = 'w-refresh'").fetchone()
    assert llm_diagnostic.decode_published(row["result_json"]) == {"provider": "x"}

    assert loop.diagnose_if_due(now=1010.0) is False  # not due: 10 s after, no request
    monkeypatch.setenv("CTIPARSOR_ROLE", "api")
    temp_db_client.post("/api/llm/diagnostic/refresh")
    assert loop.diagnose_if_due(now=1020.0) is True   # the request is newer than the last answer
    loop._diag_thread.join(5)
    assert len(calls) == 2
    assert loop.diagnose_if_due(now=1030.0) is False  # answered: the same request is not asked again


def test_the_request_is_read_at_most_every_two_seconds(monkeypatch):
    reads = []
    monkeypatch.setattr("api.queue_loop.requested_diagnostic_at", lambda: reads.append(1) or None)
    monkeypatch.setattr("pipeline.llm_diagnostic.diagnostic", lambda fresh=False: {"provider": "x"})
    monkeypatch.setattr("api.queue_loop.publish_diagnostic", lambda worker_id, text: True)
    loop = queue_loop.WorkerLoop(max_concurrent=1, worker_id="w-reads", role="worker")

    loop.diagnose_if_due(now=1000.0)
    loop._diag_thread.join(5)
    loop.diagnose_if_due(now=1000.5)
    assert len(reads) == 1
    loop.diagnose_if_due(now=1002.5)
    assert len(reads) == 2


# ── one computation thread at a time, never on the claim or heartbeat path ────

def test_one_computation_at_a_time_on_its_own_thread(monkeypatch):
    release = threading.Event()
    started = []

    def slow(fresh=False):
        started.append(fresh)
        release.wait(5)
        return {"provider": "x"}

    monkeypatch.setattr("pipeline.llm_diagnostic.diagnostic", slow)
    loop = queue_loop.WorkerLoop(max_concurrent=1, worker_id="w-slow", role="worker")

    assert loop.diagnose_if_due(now=1000.0) is True
    assert loop.diagnose_if_due(now=1400.0) is False      # still running: no second thread
    assert loop._diag_thread.is_alive()
    release.set()
    loop._diag_thread.join(5)
    assert loop.diagnose_if_due(now=1800.0) is True        # due again, and the first one is over
    loop._diag_thread.join(5)
    assert started == [True, True]


def test_a_failed_computation_is_logged_and_the_loop_goes_on(monkeypatch, caplog):
    attempts = []

    def broken(fresh=False):
        attempts.append(1)
        raise RuntimeError("the probe exploded")

    monkeypatch.setattr("pipeline.llm_diagnostic.diagnostic", broken)
    loop = queue_loop.WorkerLoop(max_concurrent=1, worker_id="w-broken", role="worker")

    assert loop.diagnose_if_due(now=1000.0) is True
    loop._diag_thread.join(5)
    assert "worker diagnostic" in caplog.text
    assert loop.diagnose_if_due(now=1400.0) is True        # the loop keeps going, the next pass retries
    loop._diag_thread.join(5)
    assert len(attempts) == 2


def test_a_failed_publication_waits_before_the_probes_run_again(monkeypatch):
    """A request is pending and the write fails: one computation per DIAGNOSTIC_RETRY_S, not one per check."""
    calls = []
    monkeypatch.setattr("pipeline.llm_diagnostic.diagnostic", lambda fresh=False: calls.append(1) or {})
    monkeypatch.setattr("api.queue_loop.requested_diagnostic_at", lambda: "2026-12-23T00:00:00+00:00")
    monkeypatch.setattr("api.queue_loop.publish_diagnostic", lambda worker_id, text: False)
    loop = queue_loop.WorkerLoop(max_concurrent=1, worker_id="w-unwritten", role="worker")
    for second in range(0, 61, 3):
        if loop.diagnose_if_due(now=1000.0 + second):
            loop._diag_thread.join(5)
    assert len(calls) == 3                                 # at 0, 30 and 60 s

    monkeypatch.setattr("api.queue_loop.publish_diagnostic", lambda worker_id, text: True)
    assert loop.diagnose_if_due(now=1090.0) is True
    loop._diag_thread.join(5)
    assert loop.diagnose_if_due(now=1130.0) is False       # answered


def test_from_the_worker_loop_to_the_api_with_real_probes(temp_db_client, temp_db, monkeypatch, fake_servers):
    """The whole chain: the loop's own pass stamps, probes a server and publishes; the API serves it."""
    server = fake_servers({"/v1/models": (200, models_body("org/m-large"), JSON_HEADERS)})
    _provider(monkeypatch, "vllm", VLLM_BASE_URL=server.url, VLLM_MODEL="m-large", VISION_PROVIDER="none")
    _sdk(monkeypatch, True)
    assert queue_loop.stamp_worker("w-chain", role="worker", max_concurrent=1, started_at=temp_db.now_iso()) is True
    loop = queue_loop.WorkerLoop(max_concurrent=1, worker_id="w-chain", role="worker")
    assert loop.diagnose_if_due() is True
    loop._diag_thread.join(10)
    asked = len(server.requests)

    _sdk(monkeypatch, False)
    monkeypatch.setenv("VLLM_MODEL", "the-api-has-another-one")
    body = _api(temp_db_client, monkeypatch).json()
    assert (body["model"], body["model_probe"]["status"]) == ("m-large", "model_absent")
    assert body["model_probe"]["suggestion"] == {"variable": "VLLM_MODEL", "value": "org/m-large"}
    assert body["evaluated_by"]["workers"][0]["worker_id"] == "w-chain"
    assert len(server.requests) == asked >= 1              # the API asked the server nothing


def test_the_age_of_an_answer_is_read_on_the_database_clock(temp_db_client, temp_db, monkeypatch):
    """The API machine's clock is an hour ahead: the answer published now is still current."""
    from datetime import datetime, timedelta

    import api.routes.llm as route

    class Ahead(datetime):
        @classmethod
        def now(cls, tz=None):
            return datetime.now(tz) + timedelta(hours=1)

    monkeypatch.setattr(route, "datetime", Ahead)
    _publish(monkeypatch, temp_db, "worker-a")
    assert _api(temp_db_client, monkeypatch).json()["evaluated_by"]["state"] == "current"


def test_the_purge_of_answers_says_nothing_of_the_stamp(temp_db, monkeypatch):
    real = queue_loop.get_conn

    class NoPurge:
        def __init__(self):
            self.conn = real()

        def execute(self, sql, *args):
            if "DELETE FROM worker_diagnostics" in sql:
                raise RuntimeError("locked")
            return self.conn.execute(sql, *args)

    monkeypatch.setattr("api.queue_loop.get_conn", NoPurge)
    assert queue_loop.stamp_worker("w-purge", role="worker", max_concurrent=1, started_at=temp_db.now_iso()) is True


def test_only_the_worker_role_publishes(monkeypatch):
    calls = []
    monkeypatch.setattr("pipeline.llm_diagnostic.diagnostic", lambda fresh=False: calls.append(1) or {})
    loop = queue_loop.WorkerLoop(max_concurrent=1, worker_id="w-all", role="all")

    assert loop.diagnose_if_due(now=1000.0) is False
    assert calls == []


def test_a_stopping_loop_publishes_nothing(temp_db, monkeypatch):
    monkeypatch.setattr("pipeline.llm_diagnostic.diagnostic", lambda fresh=False: {"provider": "x"})
    loop = queue_loop.WorkerLoop(max_concurrent=1, worker_id="w-stop", role="worker")
    loop._stop.set()

    assert loop.diagnose_if_due(now=1000.0) is False
    loop._publish_diagnostic(None)
    with temp_db.get_conn() as conn:
        assert conn.execute("SELECT 1 FROM worker_diagnostics WHERE worker_id = 'w-stop'").fetchone() is None


# ── the rows follow the heartbeats ────────────────────────────────────────────

def test_forgetting_a_loop_removes_its_published_answer(temp_db, monkeypatch):
    _publish(monkeypatch, temp_db, "worker-gone")
    loop = queue_loop.WorkerLoop(max_concurrent=1, worker_id="worker-gone", role="worker")
    loop.forget()

    with temp_db.get_conn() as conn:
        assert conn.execute("SELECT 1 FROM worker_diagnostics WHERE worker_id = 'worker-gone'").fetchone() is None
        assert conn.execute("SELECT 1 FROM worker_heartbeats WHERE worker_id = 'worker-gone'").fetchone() is None


def test_the_next_stamp_purges_an_answer_without_a_heartbeat(temp_db):
    with temp_db.get_conn() as conn:
        conn.execute("INSERT INTO worker_diagnostics (worker_id, result_json, built_at) VALUES ('ghost', '{}', ?)",
                     (temp_db.now_iso(),))
        conn.commit()
    assert queue_loop.stamp_worker("live", role="worker", max_concurrent=1, started_at=temp_db.now_iso()) is True

    with temp_db.get_conn() as conn:
        assert conn.execute("SELECT 1 FROM worker_diagnostics WHERE worker_id = 'ghost'").fetchone() is None
        assert conn.execute("SELECT 1 FROM worker_heartbeats WHERE worker_id = 'live'").fetchone() is not None


def test_a_database_error_is_logged_and_never_raised(monkeypatch, caplog):
    def broken():
        raise RuntimeError("database gone")

    monkeypatch.setattr("api.queue_loop.get_conn", broken)
    assert queue_loop.publish_diagnostic("w", "{}") is False
    assert queue_loop.requested_diagnostic_at() is None
    assert "publish_diagnostic" in caplog.text
    assert "requested_diagnostic_at" in caplog.text
