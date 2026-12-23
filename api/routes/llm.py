"""What the TLP egress policy (ADR-0097) allows, before a report is imported, and the
install-level LLM diagnostic of ADR-0112 (`GET /api/llm/diagnostic`).

`GET /api/llm/egress` reads the environment only: no network, no LLM client.  The
diagnostic is the one that may probe — a local provider only, bounded, and it
never returns a secret (no key, no base URL).  In role `api` it probes nothing: it
serves what a running worker published (#1442), the worker being the process that
runs Stage 3 and Stage 1f, with its SDK and its environment.
"""
import json
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, HTTPException, Query, Request
from pydantic import ValidationError

from api import inference_test, llm_choice
from api.db import get_conn, now_iso
from api.queue_loop import _PG_NOW_ISO, LEASE_TIMEOUT_S, role
from api.rate_limit import limiter
from api.response_models.llm import (
    DiagnosticRefresh,
    EgressPreview,
    InferenceTestBody,
    InferenceTestRequested,
    InferenceTestStatus,
    LlmDiagnostic,
)
from pipeline import egress
from pipeline.egress import EgressDecision

router = APIRouter(prefix="/api/llm", tags=["llm"])

#: A worker's published answer older than this is served as `stale` (#1442).
DIAGNOSTIC_STALE_S = 900
#: The fields a worker's answers are compared on: a divergence among running workers is reported by name.
_COMPARED = ("provider", "model", "provider_configured", "missing", "model_probe.status", "vision.provider",
             "vision.model", "vision.status", "ocr.status", "ocr.installed_languages",
             "egress.tlp", "stage3.would_run")
#: The `evaluated_by` of an answer this process computed itself (role all).
_LOCAL: dict[str, Any] = {"state": "current", "built_at": None, "workers": [], "divergent": []}


def _verdict(decision: EgressDecision) -> dict:
    return {**decision.record(), "reason": decision.reason}


@router.get("/egress", response_model=EgressPreview, response_model_exclude_unset=True,
            responses={400: {"description": "Unknown TLP level."}})
def get_egress(tlp: str | None = Query(None, description="CLEAR, GREEN, AMBER, AMBER+STRICT or RED; "
                                                         "absent = the default marking.")):
    """May a report marked `tlp` go to the text and figure providers a new analysis would use?"""
    from pipeline.orchestrator import text_egress
    from pipeline.stage3_llm import text_choice
    from pipeline.vlm import vision_choice, vision_provider_name

    try:
        level = egress.effective_tlp(tlp)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    with get_conn() as conn:
        choice = llm_choice.active_choice(conn)
        vision = llm_choice.active_vision(conn)
    with text_choice(choice), vision_choice(vision):
        named = vision_provider_name()
        return {
            "tlp": level,
            "text": _verdict(text_egress(level)),
            "figures": _verdict(egress.decide(level, named)) if named else None,
        }


def _field(answer: dict[str, Any], dotted: str) -> Any:
    value: Any = answer
    for part in dotted.split("."):
        value = value.get(part) if isinstance(value, dict) else None
    return value


def _parse_time(text: str) -> datetime | None:
    """An ISO 8601 time of the database clock, timezone-aware; None when it does not parse."""
    try:
        when = datetime.fromisoformat(text)
    except (TypeError, ValueError):
        return None
    return when if when.tzinfo else when.replace(tzinfo=timezone.utc)


def _published(result_json: str | None) -> dict[str, Any] | None:
    """A worker's published answer when it reads and fits the response model; None otherwise,
    which counts the worker as not having published (#1442): never a 500."""
    from pipeline.llm_diagnostic import decode_published

    answer = decode_published(result_json)
    if answer is None:
        return None
    try:
        LlmDiagnostic.model_validate({**answer, "evaluated_by": {"role": "api", **_LOCAL}})
    except ValidationError:
        return None
    return answer


def _unworked(state: str, reason: str, workers: list[dict[str, Any]]) -> dict[str, Any]:
    """The API's own environment, nothing probed: no worker has an answer to serve (#1442)."""
    from pipeline.llm_diagnostic import from_environment
    from pipeline.stage3_llm import text_choice
    from pipeline.vlm import vision_choice

    with get_conn() as conn:
        choice = llm_choice.active_choice(conn)
        vision = llm_choice.active_vision(conn)
    with text_choice(choice), vision_choice(vision):
        answer = from_environment(reason)
    return {**answer, "evaluated_by": {"role": "api", **_LOCAL, "state": state, "workers": workers}}


def _running_workers() -> tuple[list[dict[str, Any]], list[tuple[datetime, str, str, dict[str, Any]]]]:
    """(workers, answers) of the workers that run: a heartbeat younger than LEASE_TIMEOUT_S (database clock).
    `workers` names each one and its state; an answer is (built, state, built_at text, answer), and a worker that
    published none that reads has none."""
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT h.worker_id, d.result_json, d.built_at, "
            f"{_PG_NOW_ISO} AS db_now, "
            "h.heartbeat_at::timestamptz > NOW() - make_interval(secs => ?) AS alive "
            "FROM worker_heartbeats h LEFT JOIN worker_diagnostics d ON d.worker_id = h.worker_id",
            (LEASE_TIMEOUT_S,),
        ).fetchall()
    live = [row for row in rows if row["alive"]]
    workers: list[dict[str, Any]] = []
    answers: list[tuple[datetime, str, str, dict[str, Any]]] = []  # (built, state, built_at text, answer)
    for row in live:
        built = _parse_time(row["built_at"]) if row["built_at"] else None
        now = _parse_time(row["db_now"])           # the clock that wrote built_at, not this machine's
        answer = _published(row["result_json"]) if built is not None else None
        if built is None or now is None or answer is None:
            workers.append({"worker_id": row["worker_id"], "built_at": None, "state": "pending"})
            continue
        state = "stale" if (now - built).total_seconds() > DIAGNOSTIC_STALE_S else "current"
        workers.append({"worker_id": row["worker_id"], "built_at": row["built_at"], "state": state})
        answers.append((built, state, row["built_at"], answer))
    return workers, answers


def worker_ocr_states() -> list[dict[str, Any] | None]:
    """The OCR state of each running worker (#1452): None for one that published none, or is of an earlier version.
    OCR_LANG is checked against all of them, since any of them may take the next analysis."""
    workers, answers = _running_workers()
    return [answer.get("ocr") for _, _, _, answer in answers] + [None] * (len(workers) - len(answers))


def _from_workers() -> dict[str, Any]:
    """Role `api`: the newest answer a running worker published.  It is `stale` past DIAGNOSTIC_STALE_S;
    `pending` when a worker runs and has published nothing."""
    workers, answers = _running_workers()
    if not workers:
        return _unworked("no_worker", "no worker is running: queued reports wait", [])
    if not answers:
        return _unworked("pending", "the worker has not published its diagnostic yet "
                                    "(a worker of an earlier version never does)", workers)

    _, state, built_at, answer = max(answers, key=lambda entry: entry[0])
    divergent = sorted(
        name for name in _COMPARED
        if len({json.dumps(_field(entry[3], name), sort_keys=True) for entry in answers}) > 1)
    return {**answer, "evaluated_by": {"role": "api", "state": state, "built_at": built_at,
                                       "workers": workers, "divergent": divergent}}


@router.get("/diagnostic", response_model=LlmDiagnostic)
def get_diagnostic():
    """The install-level LLM state (ADR-0112): the configured provider and what it
    is missing, whether its model answers (probed on a local server only), whether
    the image probe passes, whether the default marking may leave for the
    providers, and whether Stage 3 would run.  No secret in the answer: no API
    key, no base URL — names, booleans and the names of the missing settings.
    In role `api` the answer is the one a running worker published (`evaluated_by`
    says which, and how fresh); nothing is probed by the API process (#1442)."""
    if role() == "api":
        return _from_workers()
    from pipeline.llm_diagnostic import diagnostic
    from pipeline.stage3_llm import text_choice
    from pipeline.vlm import vision_choice

    with get_conn() as conn:
        choice = llm_choice.active_choice(conn)
        vision = llm_choice.active_vision(conn)
    with text_choice(choice), vision_choice(vision):
        answer = diagnostic()
    return {**answer, "evaluated_by": {"role": role(), **_LOCAL}}


@router.post("/diagnostic/refresh", status_code=202, response_model=DiagnosticRefresh,
             responses={429: {"description": "More than 10 requests a minute from one client."}})
@limiter.limit("10/minute")
def refresh_diagnostic(request: Request):
    """Ask for a fresh diagnostic (#1442).  In role `api` the request is recorded and the
    worker publishes again within a few seconds; in role `all` the local cache is dropped.
    Answers 202 with the time the request was recorded."""
    return {"requested_at": ask_for_diagnostic()}


def ask_for_diagnostic() -> str:
    """Ask for a fresh diagnostic, and return when it was asked: a route, or a save that changed the provider."""
    if role() == "api":
        with get_conn() as conn:
            conn.execute(
                f"INSERT INTO diagnostic_requests (id, requested_at) VALUES (1, {_PG_NOW_ISO}) "
                "ON CONFLICT (id) DO UPDATE SET requested_at = excluded.requested_at")
            row = conn.execute("SELECT requested_at FROM diagnostic_requests WHERE id = 1").fetchone()
        return str(row["requested_at"])
    from pipeline.llm_diagnostic import reset_cache

    reset_cache()
    return now_iso()


@router.post("/inference-test", status_code=202, response_model=InferenceTestRequested,
             responses={409: {"description": "A worker is not running, or a test is already queued or running."},
                        422: {"description": "The provider is not one this deployment allows, or the model name is "
                                             "refused."},
                        429: {"description": "The last test finished less than 30 s ago (Retry-After)."}})
@limiter.limit("5/minute")
def request_inference_test(request: Request, body: InferenceTestBody | None = None):
    """Ask a worker to test the text model and the vision model now (#1445). The test sends its own short prompt
    and its own generated image. Without a body it uses the active settings; with one, the provider and the model
    it names (#1450), which must be a provider the deployment allows: it is the test a change of provider or model
    needs before it is saved.  `vision_provider` and `vision_model` (#1452) name the figures' pair the same way: the
    vision step tests it.  Answers 202; the answer comes from GET /api/llm/inference-test."""
    candidate = vision_candidate = None
    if body is not None:
        model_key = llm_choice.MODEL_KEYS.get(body.provider, "model")
        clean, errors = llm_choice.check({llm_choice.PROVIDER_KEY: body.provider, model_key: body.model}
                                         if body.provider in llm_choice.MODEL_KEYS
                                         else {llm_choice.PROVIDER_KEY: body.provider})
        if errors:
            raise HTTPException(422, "; ".join(f"{key} {why}" for key, why in errors.items()))
        candidate = llm_choice.choice_in(clean)
        vision_candidate = _vision_candidate(body)
    if not inference_test.worker_running():
        raise HTTPException(409, "no worker is running: nothing was started")
    asked = inference_test.request_test(candidate, vision_candidate)
    if asked is not None:
        return asked
    if inference_test.status()["state"] == "done":
        raise HTTPException(429, "the last inference test ended less than 30 s ago",
                            headers={"Retry-After": str(inference_test.cooldown_s())})
    raise HTTPException(409, "an inference test is already in progress")


def _vision_candidate(body: InferenceTestBody) -> llm_choice.Choice | None:
    """The figures' provider and model a test asks for (#1452), None when the body names none.  Only a named vision
    provider is tested: `none` sends nothing and `auto` takes the text's provider, which the text test covers."""
    values = {key: value for key, value in ((llm_choice.VISION_PROVIDER_KEY, body.vision_provider),
                                            (llm_choice.VISION_MODEL_KEY, body.vision_model)) if value is not None}
    if not values:
        return None
    clean, errors = llm_choice.vision_check(values)
    if not errors and clean[llm_choice.VISION_PROVIDER_KEY] in (llm_choice.VISION_NONE, llm_choice.VISION_AUTO):
        errors = {llm_choice.VISION_PROVIDER_KEY: "must name a vision provider to test"}
    if errors:
        raise HTTPException(422, "; ".join(f"{key} {why}" for key, why in errors.items()))
    return llm_choice.Choice(clean[llm_choice.VISION_PROVIDER_KEY], clean[llm_choice.VISION_MODEL_KEY])


@router.get("/inference-test", response_model=InferenceTestStatus)
def get_inference_test():
    """The state of the last inference test and its two answers (#1445). Starts nothing and writes nothing."""
    return inference_test.status()
