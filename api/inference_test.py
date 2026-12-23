"""The on-demand inference test (ADR-0112 amendment, #1445): does the text model and the
vision model answer as an analysis needs, from the worker's own environment?

The API records one request (`inference_tests`, migration v0036).  A queue loop of any role
takes it (`take`) and runs it on its own thread (`run`).  Each step runs in a child process
(spawn, daemon) that calls the real clients, `stage3_llm._call_llm` and
`VisionBackend.read_figure`, and sends its answer back by a pipe: a process, because
`stage3_llm` fixes LLM_TIMEOUT at import and an SDK call cannot be interrupted from another
thread.  The parent kills a child that outlives its budget.  The child sets LLM_TIMEOUT
before it imports `pipeline`, so the test is not bound by the analysis's own timeout.

Nothing reaches a report: no job, no bundle, no ledger.  Nothing stored or served carries a
URL, a key, a prompt or a model answer: a status, a fixed sentence, a code, a duration.
"""
from __future__ import annotations

import io
import json
import multiprocessing as mp
import os
import re
import secrets
import time
import uuid
from datetime import datetime
from typing import Any

from pydantic import ValidationError

from api import llm_choice
from api.admin_settings import _from_stored as from_stored
from api.admin_settings import active_environment, active_revision, validate_settings
from api.db import get_conn
from api.logging_config import get_logger
from api.queue_loop import _PG_NOW_ISO, LEASE_TIMEOUT_S
from api.response_models.llm import InferenceStep
from pipeline.env_flags import env_bounded_int

logger = get_logger(__name__)

#: The request is taken by a worker within this long, else it expires.
PICKUP_S = 60
#: After a finished test, the next request is refused for this long (429).
COOLDOWN_S = 30
#: A taken test that has not finished after 2 x budget + this long is expired.
EXPIRY_SLACK_S = 30
#: The shape of result_json; any other reads as no step at all.
RESULT_SCHEMA = 1
#: The alphabet of the codes, without the characters an OCR confuses (0, O, 1, I, 2, 5, 8, B, G, Q, S, Z).
_ALPHABET = "ACDEFHJKLMNPRTUVWXY34679"
#: The output the text step may use, and the one the image step may use.
_TEXT_MAX_TOKENS = 256
_VISION_MAX_TOKENS = 512

_TEXT_SYSTEM = "You check that a model answers. Reply with the JSON object asked for and nothing else."
_TEXT_SCHEMA = {
    "type": "object",
    "properties": {"code": {"type": "string"}},
    "required": ["code"],
    "additionalProperties": False,
}

_DETAIL = {
    "ok": "the model answered with the expected code",
    "not_configured": "the provider has no client: its key, its SDK or its model is missing",
    "egress_refused": "the TLP policy does not allow this provider for the default marking: nothing was sent",
    "not_allowed": "this worker's LLM_ADMIN_PROVIDERS does not allow the provider: nothing was sent",
    "disabled": "this stage is listed in PIPELINE_DISABLED_STAGES: nothing was sent",
    "timeout": "no answer within the budget",
    "unreachable": "the server could not be reached",
    "access_denied": "the server refused the credentials",
    "model_absent": "the server does not serve the configured model",
    "http_error": "the server answered with an error",
    "incompatible": "the server refuses images or does not announce vision",
    "empty_answer": "the model answered nothing",
    "truncated": "the answer was cut at the output-token limit",
    "invalid_answer": "the answer is not the JSON expected",
    "wrong_answer": "the answer does not contain the code that was sent",
    "failed": "the step ended without an answer",
}

#: The status of an unavailable vision backend, from its probe's failure kind (#1443, #1444).
_PROBE_STATUS = {
    "empty_list": "model_absent", "model_absent": "model_absent", "access_denied": "access_denied",
    "timeout": "timeout", "unreachable": "unreachable", "http_error": "http_error",
    "incompatible": "incompatible", "invalid_response": "invalid_answer",
    "redirect_refused": "failed",
}
#: The status of a failed read, from probe_failure_kind (the read is not probed, its kind is the same).
_FAILURE_STATUS = {
    "access_denied": "access_denied", "http_error": "http_error", "timeout": "timeout",
    "unreachable": "unreachable", "invalid_response": "failed", "redirect_refused": "failed",
}


def budget_s() -> int:
    """The budget of each step, in seconds (INFERENCE_TEST_TIMEOUT_S, 60 by default)."""
    return env_bounded_int("INFERENCE_TEST_TIMEOUT_S", default=60)


def _grace_s() -> float:
    """What the parent waits past a step's budget before it kills the child."""
    return 10.0


def _new_code() -> str:
    """A code of six characters that is in neither the prompt nor any field sent (#1445)."""
    return "".join(secrets.choice(_ALPHABET) for _ in range(6))


def _stage_disabled(stage: str) -> bool:
    return stage in {s.strip() for s in os.getenv("PIPELINE_DISABLED_STAGES", "").split(",") if s.strip()}


def _step(status: str, started: float | None, *, provider: str | None = None, model: str | None = None,
          structured: str = "none", waived: bool | None = None, note: str = "") -> dict[str, Any]:
    """One step's answer.  The detail is the fixed sentence of the status, plus a code or a duration."""
    duration = None if started is None else int((time.monotonic() - started) * 1000)
    detail = _DETAIL[status] + (f" ({note})" if note else "")
    return {"status": status, "provider": provider, "model": model, "duration_ms": duration,
            "detail": detail, "structured": structured, "probe_waived": waived}


def _note(code: int | None) -> str:
    return f"HTTP {code}" if code is not None else ""


def _by_code(code: int, image: bool) -> tuple[str, int]:
    if code in (401, 403):
        return "access_denied", code
    if code == 404:
        return "model_absent", code
    if image and code in (400, 422):
        return "incompatible", code
    return "http_error", code


def _sdk_status(exc: BaseException, image: bool) -> tuple[str, int | None] | None:
    """The status of an error the openai or the anthropic SDK raised; None for any other."""
    from pipeline import stage3_llm

    for sdk in (stage3_llm.anthropic, stage3_llm._openai):
        if sdk is None:
            continue
        # A timeout is a connection error too: the timeout is tested first.
        if isinstance(exc, sdk.APITimeoutError):
            return "timeout", None
        if isinstance(exc, sdk.APIConnectionError):
            return "unreachable", None
        if isinstance(exc, sdk.APIStatusError):
            return _by_code(exc.status_code, image)
    return None


def _failure_status(exc: BaseException, *, image: bool = False) -> tuple[str, int | None]:
    """Why a provider call failed, by the type of the exception (never by its message)."""
    from pipeline import stage3_llm, vlm

    if isinstance(exc, stage3_llm._ProviderNotConfigured):
        return "not_configured", None
    sdk = _sdk_status(exc, image)
    if sdk is not None:
        return sdk
    code = vlm.http_code(exc)
    if code is not None:
        return _by_code(code, image)
    return _FAILURE_STATUS.get(vlm.probe_failure_kind(exc), "failed"), None


def _text_status(answer: str, expected: str, exc: BaseException | None) -> tuple[str, int | None]:
    from pipeline import llm_stats, vlm

    if exc is not None:
        return _failure_status(exc)
    if llm_stats.last_call_at_ceiling():
        return "truncated", None
    if not answer.strip():
        return "empty_answer", None
    try:
        # As lenient as an analysis: a Markdown fence or a note around the object is accepted.
        data = vlm._parse_payload(answer)
    except ValueError:
        return "invalid_answer", None
    if not isinstance(data.get("code"), str):
        return "invalid_answer", None
    return ("ok" if data["code"].strip().upper() == expected else "wrong_answer"), None


def _text_step(send: Any) -> dict[str, Any]:
    """The text step, in the child process: one call to the Stage 3 provider, checked for its code."""
    from pipeline import egress, llm_parse, llm_stats, orchestrator, stage3_llm

    started = time.monotonic()
    provider = stage3_llm._PROVIDER
    model = stage3_llm.provider_model()
    send.send({"names": {"provider": provider, "model": model}})
    if _stage_disabled("3"):
        return _step("disabled", started, provider=provider, model=model)
    try:
        allowed = orchestrator.text_egress(egress.effective_tlp(None)).allowed
    except ValueError:
        allowed = False                       # a refused marking setting: nothing is sent
    if not allowed:
        return _step("egress_refused", started, provider=provider, model=model)
    code = _new_code()
    user = f'Reply with the JSON object {{"code": "..."}} and put this code in the field: {code}'
    llm_stats.reset_last_call()
    answer = stage3_llm._call_llm(_TEXT_SYSTEM, user, max_output_tokens=_TEXT_MAX_TOKENS,
                                  response_schema=_TEXT_SCHEMA)
    status, code_http = _text_status(answer, code, llm_stats.last_call_error())
    # The schema is sent only where the provider takes one and LLM_JSON_SCHEMA allows it.
    sent = (status != "not_configured" and llm_parse.json_constraint_enabled()
            and llm_parse.provider_json_constraint(provider, "inference_test", _TEXT_SCHEMA)[1] != "none")
    return _step(status, started, provider=provider, model=model,
                 structured="json_schema" if sent else "none", note=_note(code_http))


def _figure_png(code: str) -> bytes:
    """A white image with the code in large black letters, made with Pillow and as wide as they need."""
    from PIL import Image, ImageDraw, ImageFont

    font = ImageFont.load_default(size=120)
    image = Image.new("RGB", (int(font.getlength(code)) + 80, 220), "white")
    ImageDraw.Draw(image).text((40, 110), code, fill="black", font=font, anchor="lm")
    buffer = io.BytesIO()
    image.save(buffer, format="PNG")
    return buffer.getvalue()


def _shows(read: Any, code: str) -> bool:
    """Is the code in what the figure read says: its verbatim text, its IOCs or an edge label?"""
    texts = [*read.verbatim_text, *read.iocs, *(edge.label for edge in read.edges)]
    return any(code in re.sub(r"[^A-Z0-9]", "", text.upper()) for text in texts)


def _unavailable_status(instance: Any) -> tuple[str, int | None]:
    """Why the resolved vision backend did not pass its probe (`instance` None: none was built)."""
    if instance is None:
        return "not_configured", None
    kind = getattr(instance, "failure_kind", None)
    if kind is not None:
        return _PROBE_STATUS.get(kind, "failed"), None
    # Anthropic names no kind for a probe that raised, but keeps its exception; without one, its key or SDK is missing.
    exc = getattr(instance, "last_error", None)
    return _failure_status(exc) if exc is not None else ("not_configured", None)


def _vision_failure(backend: Any) -> tuple[str, int | None]:
    """Why a read failed, from the exception the backend kept of it."""
    if getattr(backend, "last_at_ceiling", False):
        return "truncated", None
    exc = backend.last_error
    if exc is None:
        return "invalid_answer", None         # an answer outside the figure contract (figure_kind)
    if isinstance(exc, ValueError):
        return "invalid_answer", None         # the JSON did not parse
    return _failure_status(exc, image=True)


def _vision_step(send: Any, budget: int) -> dict[str, Any]:
    """The vision step, in the child process: one figure read by the resolved backend, checked for its code."""
    from pipeline import egress, vlm

    started = time.monotonic()
    provider = vlm.vision_provider_name()
    send.send({"names": {"provider": provider}})
    waived = vlm._assume_capable()
    if _stage_disabled("1f"):
        return _step("disabled", started, provider=provider, waived=waived)
    if provider is None:
        return _step("not_configured", started, waived=waived)
    try:
        allowed = egress.decide(egress.effective_tlp(None), provider).allowed
    except ValueError:
        allowed = False
    if not allowed:
        return _step("egress_refused", started, provider=provider, waived=waived)
    # The probe is bounded by the budget too: the step is one budget, not a probe plus a read.
    backend = vlm._resolve_backend(timeout_s=budget)[0]
    instance = vlm.last_resolved_backend()
    if instance is not None:
        send.send({"names": {"model": instance.model}})
    if backend is None:
        status, code_http = _unavailable_status(instance)
        return _step(status, started, provider=provider, model=getattr(instance, "model", None),
                     waived=waived, note=_note(code_http))
    code = _new_code()
    read = backend.read_figure(_figure_png(code), vlm.PROMPT, max_tokens=_VISION_MAX_TOKENS)
    # Both vision backends send the FIGURE_SCHEMA with every read that is attempted (json_schema).
    if read.error is not None:
        status, code_http = _vision_failure(backend)
        return _step(status, started, provider=provider, model=backend.model, structured="json_schema",
                     waived=waived, note=_note(code_http))
    status = "ok" if _shows(read, code) else "wrong_answer"
    return _step(status, started, provider=provider, model=backend.model, structured="json_schema", waived=waived)


def _child_entry(step: str, budget: int, send: Any, settings: dict[str, str] | None = None) -> None:
    """The child process of one step.  `settings`, the active revision a new analysis would run under
    (#1447), then its own LLM_TIMEOUT and retry delay are set before `pipeline` is imported
    (stage3_llm reads them then).  It sends its names, then its one answer, and never touches the
    database."""
    os.environ.update(settings or {})
    os.environ.update(llm_choice.vision_env(settings or {}))      # the figures' pair, with its model or none (#1452)
    os.environ["LLM_TIMEOUT"] = str(budget)
    os.environ["LLM_RETRY_MAX_DELAY"] = str(budget)
    started = time.monotonic()
    try:
        result = _text_step(send) if step == "text" else _vision_step(send, budget)
    except Exception as exc:
        # The class name only: a message may carry a URL or a key.
        logger.error("Exception in inference test %s step: %s", step, type(exc).__name__)
        result = _step("failed", started)
    send.send({"step": result})


def _reap(proc: Any, grace_s: float) -> None:
    """Wait `grace_s` for the child, then terminate it, then kill it."""
    proc.join(grace_s)
    if proc.is_alive():
        proc.terminate()
        proc.join(5)
    if proc.is_alive():
        proc.kill()
        proc.join(5)


def _run_step(step: str, budget: int, settings: dict[str, str] | None = None) -> dict[str, Any]:
    """Run one step in its own child process and return its answer.  A child that outlives
    budget + grace is killed and the step is `timeout`; one that dies without an answer is `failed`."""
    ctx = mp.get_context("spawn")
    recv, send = ctx.Pipe(duplex=False)
    started = time.monotonic()
    proc = ctx.Process(target=_child_entry, args=(step, budget, send, settings), daemon=True,
                       name=f"inference-test-{step}")
    proc.start()
    send.close()
    names: dict[str, Any] = {"provider": None, "model": None}
    deadline = started + budget + _grace_s()
    try:
        while True:
            if not recv.poll(max(0.0, deadline - time.monotonic())):
                _reap(proc, 0)
                return _step("timeout", started, note=f"{budget} s", **names)
            message = recv.recv()
            if "names" in message:
                names.update({key: value for key, value in message["names"].items() if value})
                continue
            _reap(proc, 5)
            return message["step"]
    except (EOFError, OSError):
        _reap(proc, 0)
        return _step("failed", started, **names)


def _seconds_since(stamp: str | None, now: str) -> float:
    """Seconds from `stamp` to `now`, both database-clock ISO times; infinite when `stamp` is missing."""
    if not stamp:
        return float("inf")
    return (datetime.fromisoformat(now) - datetime.fromisoformat(stamp)).total_seconds()


def _row() -> Any:
    return get_conn().execute(
        "SELECT request_id, requested_at, worker_id, started_at, finished_at, result_json, "
        "candidate_provider, candidate_model, candidate_vision_provider, candidate_vision_model, "
        f"{_PG_NOW_ISO} AS db_now FROM inference_tests WHERE id = 1").fetchone()


def _state(row: Any, budget: int) -> str:
    if row["finished_at"] is not None:
        return "done"
    if row["worker_id"] is None:
        return "expired" if _seconds_since(row["requested_at"], row["db_now"]) > PICKUP_S else "queued"
    expiry = 2 * budget + EXPIRY_SLACK_S
    return "expired" if _seconds_since(row["started_at"], row["db_now"]) > expiry else "running"


def _step_or_none(raw: Any) -> dict[str, Any] | None:
    try:
        return InferenceStep.model_validate(raw).model_dump()
    except ValidationError:
        return None


def _decode(result_json: str | None) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    """The text and the vision step of a stored answer; None for each that does not read or fit."""
    if not result_json:
        return None, None
    try:
        data = json.loads(result_json)
    except ValueError:
        return None, None
    if not isinstance(data, dict) or data.get("schema") != RESULT_SCHEMA:
        return None, None
    return _step_or_none(data.get("text")), _step_or_none(data.get("vision"))


def worker_running() -> bool:
    """Is a queue loop running now: a worker_heartbeats row younger than LEASE_TIMEOUT_S, as in /api/llm/diagnostic."""
    row = get_conn().execute(
        "SELECT EXISTS (SELECT 1 FROM worker_heartbeats "
        "WHERE heartbeat_at::timestamptz > NOW() - make_interval(secs => ?)) AS alive",
        (LEASE_TIMEOUT_S,)).fetchone()
    return bool(row["alive"])


def request_test(candidate: llm_choice.Choice | None = None,
                 vision_candidate: llm_choice.Choice | None = None) -> dict[str, str] | None:
    """Record one request, atomically: only when no test is queued or running, and the last one
    finished COOLDOWN_S ago or more.  Return {request_id, requested_at}, or None when refused.
    `candidate` is a provider and model to test before they are saved (#1450); None tests the active ones.
    `vision_candidate` is the figures' provider and model (#1452), tested by the vision step only."""
    request_id = uuid.uuid4().hex
    row = get_conn().execute(
        "INSERT INTO inference_tests (id, request_id, requested_at, candidate_provider, candidate_model, "
        "candidate_vision_provider, candidate_vision_model) "
        f"VALUES (1, ?, {_PG_NOW_ISO}, ?, ?, ?, ?) "
        "ON CONFLICT (id) DO UPDATE SET request_id = excluded.request_id, requested_at = excluded.requested_at, "
        "candidate_provider = excluded.candidate_provider, candidate_model = excluded.candidate_model, "
        "candidate_vision_provider = excluded.candidate_vision_provider, "
        "candidate_vision_model = excluded.candidate_vision_model, "
        "worker_id = NULL, started_at = NULL, finished_at = NULL, result_json = NULL "
        "WHERE (inference_tests.finished_at IS NOT NULL "
        "       AND inference_tests.finished_at::timestamptz < NOW() - make_interval(secs => ?)) "
        "   OR (inference_tests.finished_at IS NULL AND inference_tests.worker_id IS NULL "
        "       AND inference_tests.requested_at::timestamptz < NOW() - make_interval(secs => ?)) "
        "   OR (inference_tests.finished_at IS NULL AND inference_tests.worker_id IS NOT NULL "
        "       AND inference_tests.started_at::timestamptz < NOW() - make_interval(secs => ?)) "
        "RETURNING request_id, requested_at",
        (request_id, *(candidate or (None, None)), *(vision_candidate or (None, None)), COOLDOWN_S, PICKUP_S,
         2 * budget_s() + EXPIRY_SLACK_S)).fetchone()
    if row is None:
        return None
    return {"request_id": row["request_id"], "requested_at": row["requested_at"]}


def cooldown_s() -> int:
    """Seconds until a finished test may be requested again, at least 1."""
    row = _row()
    if row is None or row["finished_at"] is None:
        return 1
    return max(1, int(COOLDOWN_S - _seconds_since(row["finished_at"], row["db_now"])) + 1)


def status() -> dict[str, Any]:
    """The state of the test and its answers.  Reads only; a request it finds expired is not rewritten."""
    row = _row()
    if row is None:
        return {"state": "none", "request_id": None, "requested_at": None, "started_at": None,
                "finished_at": None, "worker_id": None, "candidate": None, "vision_candidate": None,
                "text": None, "vision": None}
    text, vision = _decode(row["result_json"])
    return {"state": _state(row, budget_s()), "request_id": row["request_id"],
            "requested_at": row["requested_at"], "started_at": row["started_at"],
            "finished_at": row["finished_at"], "worker_id": row["worker_id"], "candidate": _candidate(row),
            "vision_candidate": _vision_candidate(row), "text": text, "vision": vision}


def _candidate(row: Any) -> dict[str, str] | None:
    """The provider and the model the test was asked for, None when it tests the active ones."""
    if row is None or row["candidate_provider"] is None or row["candidate_model"] is None:
        return None
    return {"provider": row["candidate_provider"], "model": row["candidate_model"]}


def _vision_candidate(row: Any) -> dict[str, str] | None:
    """The figures' provider and model the test was asked for (#1452), None when it asked for none."""
    if row is None or row["candidate_vision_provider"] is None or row["candidate_vision_model"] is None:
        return None
    return {"provider": row["candidate_vision_provider"], "model": row["candidate_vision_model"]}


def take(worker_id: str) -> str | None:
    """Take the queued request for `worker_id`: its request_id, or None.  Never raises."""
    try:
        row = get_conn().execute(
            f"UPDATE inference_tests SET worker_id = ?, started_at = {_PG_NOW_ISO} "
            "WHERE id = 1 AND worker_id IS NULL AND finished_at IS NULL "
            "AND requested_at::timestamptz > NOW() - make_interval(secs => ?) RETURNING request_id",
            (worker_id, PICKUP_S)).fetchone()
    except Exception as exc:
        logger.error("Exception in take (inference test): %s", type(exc).__name__)
        return None
    return row["request_id"] if row else None


def _write(request_id: str, text: dict[str, Any] | None, vision: dict[str, Any] | None, *, finished: bool) -> None:
    """Store the answers so far; `finished` also stamps the end.  Only the request that is current is written."""
    result = json.dumps({"schema": RESULT_SCHEMA, "text": text, "vision": vision})
    stamp = f", finished_at = {_PG_NOW_ISO}" if finished else ""
    get_conn().execute(f"UPDATE inference_tests SET result_json = ?{stamp} WHERE id = 1 AND request_id = ?",
                       (result, request_id))


def run(request_id: str) -> None:
    """The thread of the queue loop that took `request_id`: the text step, then the vision step, each
    in its own child process, the answer written after each one.  Never raises: a failure is logged
    by its class name, and its step ends as `failed`, so the test never stays `running` for it."""
    try:
        budget = budget_s()
        row = _row()
        if row is None or row["request_id"] != request_id:
            return                                      # another request replaced this one
        asked = _candidate(row)
        candidate = llm_choice.Choice(**asked) if asked else None
        asked_vision = _vision_candidate(row)
        vision_candidate = llm_choice.Choice(**asked_vision) if asked_vision else None
        text = _step_safely("text", budget, candidate)
        _write(request_id, text, None, finished=False)
        _write(request_id, text, _step_safely("vision", budget, candidate, vision_candidate), finished=True)
    except Exception as exc:
        logger.error("Exception in inference test: %s", type(exc).__name__)


def _step_safely(step: str, budget: int, candidate: llm_choice.Choice | None = None,
                 vision_candidate: llm_choice.Choice | None = None) -> dict[str, Any]:
    """`_run_step` under the active settings revision, or a `failed` step when that revision is refused
    or the child cannot even be started.  A `candidate` replaces the revision's provider and model; a
    `vision_candidate` replaces the figures' provider and model in the vision step (#1452).  This worker
    checks each against its own LLM_ADMIN_PROVIDERS (#1450): a provider it does not allow is `not_allowed`,
    and nothing is sent."""
    started = time.monotonic()
    try:
        clean: dict[str, str] = {}
        if candidate is not None:
            clean, errors = llm_choice.check({llm_choice.PROVIDER_KEY: candidate.provider,
                                              llm_choice.MODEL_KEYS.get(candidate.provider, ""): candidate.model})
            if errors:
                return _step("not_allowed", started, provider=candidate.provider, model=candidate.model)
        if candidate is None and vision_candidate is None:
            settings = active_environment(get_conn())       # the active settings, refused as a job would be
        else:
            # The figures' choice is left out where it is not read (the text step) or is being replaced (#1452).
            left_out = llm_choice.CHOICE_KEYS if candidate is not None else frozenset()
            if step == "text" or vision_candidate is not None:
                left_out |= llm_choice.VISION_KEYS
            settings = {**_revision_without(left_out), **clean}
        if step == "vision" and vision_candidate is not None:
            vision_clean, vision_errors = llm_choice.vision_check(
                {llm_choice.VISION_PROVIDER_KEY: vision_candidate.provider,
                 llm_choice.VISION_MODEL_KEY: vision_candidate.model})
            if vision_errors:
                return _step("not_allowed", started, provider=vision_candidate.provider,
                             model=vision_candidate.model)
            settings = {**settings, **vision_clean}
        return _run_step(step, budget, settings)
    except Exception as exc:
        logger.error("Exception in inference test %s step: %s", step, type(exc).__name__)
        return _step("failed", started)


def _revision_without(left_out: frozenset[str]) -> dict[str, str]:
    """The active revision's settings but `left_out`: a provider being replaced, which this deployment may no
    longer allow, does not stop the test of the next one."""
    _, stored = active_revision(get_conn())
    return validate_settings({key: from_stored(key, value) for key, value in stored.items()
                              if key not in left_out})
