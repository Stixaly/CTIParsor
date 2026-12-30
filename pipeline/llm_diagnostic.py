"""The install-level LLM diagnostic behind `GET /api/llm/diagnostic` (ADR-0112).

It answers, for the installation as a whole: which text provider is configured
and what is missing, whether its model answers, whether the image probe passes,
and whether the default marking (`STIX_TLP`) may leave the machine at all.

No secret in the result: no API key, no base URL — provider and model names, the
host (the egress record of `GET /api/llm/egress` already exposes it), booleans,
and the NAMES of the missing variables.  Only local providers are probed (a
loopback or private host, per `pipeline.egress.is_local`): a diagnostic route
never opens a connection to a hosted API, and its probes carry metadata only,
never report content.  A probe never follows a redirect either: the opener it
uses has no `HTTPRedirectHandler` (`pipeline.vlm._OPENER`), so a 3xx answer is
reported as a refused redirect and the `Authorization` header it carries is
never recopied to the Location's host (#1195).  Answers are cached for
`_CACHE_TTL_S` seconds, keyed on the settings that produce them, so a page that
polls does not hammer a local server.

Each probe has a TOTAL budget (LLM_PROBE_TIMEOUT_S, VISION_PROBE_TIMEOUT_S, #1444):
it runs on a daemon thread that is waited for at most that long, so a server that
trickles its answer ends as `timeout`.  The worker publishes this same answer from
its own environment (api/queue_loop.py, #1442); the API serves the published one.
"""
from __future__ import annotations

import contextvars
import difflib
import json
import logging
import os
import shutil
import threading
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from typing import Any

from pipeline.env_flags import env_bounded_float
from pipeline.redact import redact
from pipeline.regex_safety import PY_WHITESPACE as _WS
from pipeline.regex_safety import compile_pattern

logger = logging.getLogger(__name__)

#: How long a diagnostic answer is reused before the probes run again.
_CACHE_TTL_S = 60.0
#: Default TOTAL budget of the `/v1/models` reachability probe of a local server
#: (LLM_PROBE_TIMEOUT_S, #1444).
_MODEL_PROBE_TIMEOUT_S = 3.0
#: TOTAL budget of the image-capability probe of a local vision server (shorter
#: than VISION_TIMEOUT_S: a diagnostic route must not hang a page load for 120 s).
#: pipeline.vlm turns it into a monotonic deadline shared by the probe's requests.
#: VISION_PROBE_TIMEOUT_S overrides it (#1444).
_VISION_PROBE_TIMEOUT_S = 10.0
#: The most model ids a probe reports, and the longest one (#1443).
_MAX_SERVED_MODELS = 50
_MAX_MODEL_ID_CHARS = 200
#: The most Tesseract languages the OCR state lists (#1452).  A list at the cap is cut: a name missing from it
#: proves nothing (api/ocr_choice.py).
MAX_OCR_LANGUAGES = 200
#: The schema of the answer a worker publishes (#1442): another one is ignored.
RESULT_SCHEMA = 1

#: Credential-looking fragments redacted from every string the route serves
#: (defense in depth on top of pipeline.vlm's own redaction — ADR-0112).
#: Compiled through `compile_pattern` (ADR-0049), so RE2 runs them in linear
#: time where installed; the classes say `PY_WHITESPACE`, not `\s`, which RE2
#: keeps to ASCII — both engines read the same blanks.
_CREDENTIAL_PATTERNS = (
    compile_pattern(r"(?i)bearer[" + _WS + r"]+[^" + _WS + r"]+"),
    compile_pattern(r"(?i)(api[_-]?key|token|secret|password|passwd|authorization)[\"']?"
                    r"[" + _WS + r"]*[:=][" + _WS + r"]*[\"']?"
                    r"(?:(?:basic|bearer|token|digest|apikey)[" + _WS + r"]+)?"       # the scheme, then the value
                    r"[^" + _WS + r"\"',;}]+"),
    compile_pattern(r"(?i)[a-z0-9._%+-]+:[^/@" + _WS + r"]+@"),
)

#: An error text is cut to this many characters before `_redact`'s patterns
#: run: a served reason needs no more, and the cut bounds their work even when
#: google-re2 is absent and stdlib `re` runs them — the `user:pass@` pattern
#: above is quadratic on input without `@` (#1253).
_REDACT_MAX_CHARS = 2_000

def _redact(text: str) -> str:
    """`text`, cut to `_REDACT_MAX_CHARS`, with anything that looks like a
    credential replaced."""
    text = redact(text, _REDACT_MAX_CHARS)
    for pat in _CREDENTIAL_PATTERNS:
        text = pat.sub("<redacted>", text)
    return text


#: A base URL a probe's reason may name (pipeline.vlm words its "does not serve" reason
#: with the server's address): the answer never carries an address (ADR-0112, #1444).
_URL_PATTERN = compile_pattern(r"https?://[^" + _WS + r"]+")


def _serve(text: str) -> str:
    """What the answer serves for `text`: credentials redacted, then every URL replaced
    (a URL with credentials in it is one `<url>`, never a partial marker)."""
    return _URL_PATTERN.sub("<url>", _redact(text))

#: The settings a diagnostic answer depends on.  API keys enter the cache key
#: by PRESENCE only, never by value.
_ENV_KEY_NAMES = (
    "LLM_PROVIDER", "LLM_ADMIN_PROVIDERS",
    "ANTHROPIC_BASE_URL", "VLLM_BASE_URL", "OLLAMA_BASE_URL", "LMSTUDIO_BASE_URL",
    "VLLM_MODEL", "OLLAMA_MODEL", "LMSTUDIO_MODEL", "ANTHROPIC_MODEL", "GEMINI_MODEL", "MISTRAL_MODEL",
    "VISION_PROVIDER", "VISION_MODEL", "VISION_ASSUME_CAPABLE", "VISION_TIMEOUT_S",
    "LLM_PROBE_TIMEOUT_S", "VISION_PROBE_TIMEOUT_S",
    "OCR_LANG", "OCR_MAX_PAGES",
    "STIX_TLP", "PIPELINE_DISABLED_STAGES", "LLM_LOCAL_HOSTS",
    "NO_PROXY", "no_proxy", "HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY",
)
_ENV_KEY_PRESENCE = ("ANTHROPIC_API_KEY", "GEMINI_API_KEY", "MISTRAL_API_KEY",
                     "VLLM_API_KEY", "OLLAMA_API_KEY", "LMSTUDIO_API_KEY")

#: key -> (timeout, result) with its timestamp.
_CACHE: dict[str, tuple[float, dict[str, Any]]] = {}


def reset_cache() -> None:
    """Drop the cached answers (tests change the environment between calls)."""
    _CACHE.clear()


def model_probe_timeout_s() -> float:
    """The TOTAL budget of the model probe: LLM_PROBE_TIMEOUT_S, read on each call,
    3 s by default, bounded to [1, 60]; a bad value is one warning and the default (#1444)."""
    return env_bounded_float("LLM_PROBE_TIMEOUT_S", default=_MODEL_PROBE_TIMEOUT_S)


def vision_probe_timeout_s() -> float:
    """The TOTAL budget of the image probe: VISION_PROBE_TIMEOUT_S, read on each call,
    10 s by default, bounded to [1, 60] (#1444).  VISION_TIMEOUT_S is the analysis's own."""
    return env_bounded_float("VISION_PROBE_TIMEOUT_S", default=_VISION_PROBE_TIMEOUT_S)


def _env_key() -> str:
    """The cache key of an answer: the settings it reads, as this context's text and figures' choice give them."""
    from pipeline import stage3_llm, vlm

    snapshot: dict[str, Any] = {name: os.environ.get(name) for name in _ENV_KEY_NAMES}
    snapshot.update({name: bool((os.environ.get(name) or "").strip()) for name in _ENV_KEY_PRESENCE})
    snapshot["_TEXT"] = [stage3_llm.text_provider(), stage3_llm.provider_model()]
    snapshot["_VISION"] = [vlm._setting(), vlm._vision_model_name()]
    return json.dumps(snapshot, sort_keys=True)


def _served_models(base_url: str, auth_header: str | None, timeout: float) -> list[str]:
    """The model ids a local server lists at `/v1/models` (vLLM, Ollama and LM
    Studio all serve it).  The URL is never returned nor logged: an operator's
    base URL may carry credentials.  The request goes through `vlm._open`: a
    3xx is refused, never followed — the default redirect handler would recopy
    the Authorization header to the Location's host (#1195).  The body is read
    under the response cap (`vlm._read_capped`, #1234)."""
    from pipeline.vlm import _max_response_bytes, _open, _read_capped, _web_url

    req = urllib.request.Request(_web_url(f"{base_url.rstrip('/')}/v1/models"), method="GET")  # noqa: S310 — http(s) only, _web_url
    if auth_header:
        req.add_header("Authorization", f"Bearer {auth_header}")
    with _open(req, timeout=timeout) as resp:  # noqa: S310 — http(s), _web_url, no redirect followed (#1195)
        data = json.loads(_read_capped(resp, _max_response_bytes()).decode("utf-8"))
    return [str(m["id"]) for m in data.get("data", []) if isinstance(m, dict) and m.get("id")]


#: The most probe threads that may outlive their budget at once.  A response body ends at
#: the deadline (vlm.limit_reads); headers sent a byte at a time do not, so past this
#: number a probe reads as `timeout` without starting another thread.
_MAX_LINGERING = 4
_LINGERING: list[threading.Thread] = []
_LINGERING_LOCK = threading.Lock()


def _within(timeout_s: float, probe: Callable[[], Any]) -> tuple[bool, Any, Exception | None]:
    """Run `probe` on a daemon thread and wait at most `timeout_s` for it: (finished,
    value, error).  The bound covers the probe's WHOLE duration (#1444): a server that
    answers a byte a second does not hold the diagnostic, and its thread stops reading at
    the same deadline."""
    from pipeline.vlm import limit_reads

    box: dict[str, Any] = {}
    deadline = time.monotonic() + timeout_s

    def run() -> None:
        limit_reads(deadline)
        try:
            box["value"] = probe()
        except Exception as exc:  # noqa: BLE001 — every failure is classified by the caller
            box["error"] = exc

    with _LINGERING_LOCK:
        _LINGERING[:] = [t for t in _LINGERING if t.is_alive()]
        if len(_LINGERING) >= _MAX_LINGERING:
            return False, None, None
    # The probe reads the provider and model of the caller's context (stage3_llm.text_choice, #1450).
    context = contextvars.copy_context()
    thread = threading.Thread(target=context.run, args=(run,), name="llm-diagnostic-probe", daemon=True)
    thread.start()
    thread.join(timeout_s)
    if thread.is_alive():
        with _LINGERING_LOCK:
            _LINGERING.append(thread)
        return False, None, None
    return True, box.get("value"), box.get("error")


def _usable_ids(raw: list[Any]) -> list[str]:
    """The served ids the diagnostic may keep (#1443): strings of at most 200
    printable characters that are not a URL."""
    return [i for i in raw if isinstance(i, str) and len(i) <= _MAX_MODEL_ID_CHARS
            and i.isprintable() and "://" not in i]


def _shown(ids: list[str]) -> list[str]:
    """The ids as the answer serves them: the first 50, credential-looking fragments redacted."""
    return [_serve(i) for i in ids[:_MAX_SERVED_MODELS]]


def _serves(provider: str, model: str, served: list[str]) -> bool:
    """Does the server list `model`?  Ollama's `x` and `x:latest` are one name (#1443)."""
    if provider == "ollama":
        return _ollama_name(model) in {_ollama_name(s) for s in served}
    return model in served


def _ollama_name(name: str) -> str:
    return name[: -len(":latest")] if name.endswith(":latest") else name


def _suggest_id(model: str, served: list[str]) -> str | None:
    """The one served id the configured name plausibly meant, or None (#1443).

    A candidate is an id that is the same name ignoring case, has the same part
    after its last `/`, is a prefix or suffix of the configured name's family (the
    name, at least 4 characters, is a prefix or suffix of the id), or is at
    difflib ratio 0.9 or more.  Several candidates: None — never an arbitrary pick.
    None too when the server lists the name itself: the name is not what is wrong."""
    name = model.strip()
    if not name or _ollama_name(name) in {_ollama_name(s) for s in served}:
        return None
    tail = name.rsplit("/", 1)[-1]
    matches = []
    for sid in served:
        if (sid.lower() == name.lower()
                or (tail and sid.rsplit("/", 1)[-1] == tail)
                or (len(name) >= 4 and (sid.startswith(name) or sid.endswith(name)))
                or difflib.SequenceMatcher(None, name, sid).ratio() >= 0.9):
            matches.append(sid)
    return matches[0] if len(matches) == 1 else None


def _suggestion(variable: str, model: str, served: list[str]) -> dict[str, str] | None:
    """A copyable `.env` correction (#1443): the variable and the served id.  Only an id
    that redaction leaves intact, and that a `.env` line holds without quotes, is ever suggested."""
    value = _suggest_id(model, served)
    if value is None or _redact(value) != value or set(value) & set(" #'\"\\$`"):
        return None
    return {"variable": variable, "value": value}


def _probe_answer(probed: bool, reachable: bool | None, detail: str, status: str, timeout_s: float | None = None,
                  available: list[str] | None = None, suggestion: dict[str, str] | None = None) -> dict[str, Any]:
    """The model probe's answer, every field set (#1443, #1444)."""
    return {"probed": probed, "reachable": reachable, "detail": detail, "status": status,
            "timeout_s": timeout_s, "available_models": available or [], "suggestion": suggestion}


def _failure(exc: Exception, timeout_s: float) -> tuple[str, str]:
    """(status, detail) of a failed model probe.  The detail never carries the URL: a
    status code, a timeout, or the exception's class name."""
    from pipeline import vlm

    status = vlm.probe_failure_kind(exc)
    if status == "redirect_refused":
        # The local server answered 3xx: the probe does not follow it, so
        # the Authorization header never reaches the Location's host (#1195).
        return status, (f"unreachable: redirect refused (HTTP {vlm.http_code(exc)}) — "
                        "the probe never follows a Location header")
    if status == "timeout":
        return status, f"no answer within {timeout_s:g} s at /v1/models"
    code = vlm.http_code(exc)
    if code is not None:
        # The error's message embeds the URL: report the code only.
        return status, f"HTTP {code} on /v1/models"
    return status, _serve(f"{type(exc).__name__} on /v1/models")


def _api_key_of(provider: str) -> str:
    return os.environ.get(f"{provider.upper()}_API_KEY", "").strip()


def _model_probe(prov: str, model: str, configured: bool, missing: list[str]) -> dict[str, Any]:
    """Is the configured model reachable?  Probed only when the provider is
    configured and its host is local — a hosted API is never called from here."""
    from pipeline import egress, stage3_llm, vlm  # noqa: F401 — stage3_llm for _PROVIDER in the key

    host = egress.provider_host(prov)
    if not configured:
        detail = "not probed: the provider is not configured"
        if missing:
            detail += f" (missing: {', '.join(missing)})"
        return _probe_answer(False, None, _serve(detail), "not_probed")
    if prov in egress._BASE_URLS and egress.is_local(prov, host):
        var, default = egress._BASE_URLS[prov]
        base = os.environ.get(var, default).strip() or default
        timeout = model_probe_timeout_s()
        finished, served, error = _within(timeout, lambda: _served_models(base, _api_key_of(prov) or None, timeout))
        if not finished:
            return _probe_answer(True, False, f"no answer within {timeout:g} s at /v1/models", "timeout", timeout)
        if error is not None:
            status, detail = _failure(error, timeout)
            return _probe_answer(True, False, detail, status, timeout)
        usable = _usable_ids(served)
        if not usable:
            return _probe_answer(True, False, "the server lists no model at /v1/models", "empty_list", timeout)
        if _serves(prov, model, usable):
            return _probe_answer(True, True, "", "ok", timeout, _shown(usable))
        return _probe_answer(True, False, _serve(f"the server does not list {model} at /v1/models"),
                             "model_absent", timeout, _shown(usable),
                             _suggestion(f"{prov.upper()}_MODEL", model, usable))
    return _probe_answer(False, None, "not probed: hosted provider — the diagnostic opens no connection to it; "
                                      "the first report's stage report answers", "not_probed")


def _vision(**fields: Any) -> dict[str, Any]:
    """One vision answer with every field set; the fields given override the defaults."""
    answer: dict[str, Any] = {"provider": None, "model": None, "model_source": None, "image_probe": None,
                              "probed": False, "waived": False, "status": "not_probed", "reason": "",
                              "timeout_s": None, "available_models": [], "suggestion": None}
    answer.update(fields)
    return answer


def _vision_model(named: str) -> tuple[str, str | None]:
    """The vision model and where it comes from: VISION_MODEL, the vLLM server's own
    VLLM_MODEL, or the provider's default (#1443)."""
    from pipeline import vlm

    own = vlm._vision_model_name()
    if own:
        return own, "VISION_MODEL"
    inherited = vlm._default_model(named)
    if not inherited:
        return "", None
    return inherited, "VLLM_MODEL" if named == "vllm" else "default"


def _local_vision(base: dict[str, Any], model: str, source: str | None) -> dict[str, Any]:
    """The image probe of a local vision server, under its TOTAL budget (#1444).  The
    backend is built and probed on the probe's own thread, so `last_resolved_backend`
    reads this probe's instance even when it found itself unavailable (#1443)."""
    from pipeline import vlm

    timeout = vision_probe_timeout_s()

    def probe() -> tuple[Any, str, Any]:
        backend, reason, _final = vlm._resolve_backend(timeout_s=timeout)
        return backend, reason, vlm.last_resolved_backend()

    finished, value, error = _within(timeout, probe)
    answer = {**base, "probed": True, "timeout_s": timeout}
    if not finished:
        return _vision(**answer, image_probe=False, status="timeout",
                       reason=f"the image probe did not answer within {timeout:g} s")
    if error is not None:
        return _vision(**answer, image_probe=False, status=vlm.probe_failure_kind(error),
                       reason=_serve(f"{type(error).__name__} on the image probe"))
    backend, reason, used = value
    if backend is None and used is None:
        return _vision(**answer, image_probe=False, status="no_backend", reason=_serve(reason))
    # `_resolve_backend` gives back no backend when it found it unavailable: its reason is served as it always was.
    # Listed is not capable: only a passed image request reads as `ok` (#1443).
    instance = backend if backend is not None else used
    if backend is not None and backend.available():
        return _vision(**answer, image_probe=True, status="ok")
    served = _usable_ids(list(getattr(instance, "served_models", None) or []))
    variable = "VLLM_MODEL" if source == "VLLM_MODEL" else "VISION_MODEL"
    text = reason or getattr(instance, "unavailable_reason", "") or "the probe failed"
    return _vision(**answer, image_probe=False, status=getattr(instance, "failure_kind", None) or "unreachable",
                   reason=_serve(text), available_models=_shown(served),
                   suggestion=_suggestion(variable, model, served))


def _vision_status(probe: bool = True) -> dict[str, Any]:
    """Would the image probe pass?  Only a local vision server is probed, and only
    when `probe` is set (the API process probes nothing, #1442); a hosted one is
    answered from its settings alone."""
    from api.llm_choice import vision_withdrawn
    from pipeline import egress, vlm

    # The active revision names a vision provider the deployment no longer allows: a new analysis fails on it (#1452).
    chosen = vlm.chosen_vision()
    if chosen is not None and vision_withdrawn(chosen):
        return _vision(provider=chosen[0], status="withdrawn", reason="the figures' provider is not one this "
                                                                      "deployment allows (LLM_ADMIN_PROVIDERS)")
    named = vlm.vision_provider_name()
    if named is None:
        return _vision(status="no_backend", reason="VISION_PROVIDER names no vision backend: no figure is ever sent")
    model, source = _vision_model(named)
    base: dict[str, Any] = {"provider": named, "model": model or None, "model_source": source}
    if vlm._assume_capable():
        return _vision(**base, image_probe=True, waived=True, status="waived",
                       reason="VISION_ASSUME_CAPABLE waives the image probe")
    if not model:
        hint = "VISION_MODEL (or VLLM_MODEL)" if named == "vllm" else "VISION_MODEL"
        return _vision(**base, image_probe=False, status="no_model", reason=f"{named} has no vision model: set {hint}")
    host = egress.provider_host(named)
    if egress.is_local(named, host):
        if not probe:
            return _vision(**base, reason="the worker's diagnostic runs the image probe")
        return _local_vision(base, model, source)
    key_name = {"anthropic": "ANTHROPIC_API_KEY", "mistral": "MISTRAL_API_KEY"}.get(named)
    if key_name and not os.environ.get(key_name, "").strip():
        return _vision(**base, image_probe=False, reason=f"no {key_name}")
    return _vision(**base, reason="hosted provider: not probed by the diagnostic; Stage 1f's first figure answers")


def _ocr_state(probe: bool) -> dict[str, Any]:
    """The OCR side of the answer (#1452): the engine, the languages OCR_LANG asks for against the ones Tesseract has
    data for, and the page cap.  Languages are listed, never read: no page is OCR'd and nothing is downloaded.  The
    API process has no Tesseract of its own, so `probe` False judges nothing.  The languages are listed afresh on
    each probe: a package installed since the last one is seen without a restart."""
    from pipeline import stage1_ingestion as ocr

    setting = (os.environ.get("OCR_LANG") or "").strip() or ocr.OCR_LANG_DEFAULT
    state: dict[str, Any] = {"language": setting, "used": None, "missing": [], "missing_languages": [],
                             "installed_languages": [], "max_pages": ocr._ocr_max_pages(), "status": "not_probed",
                             "reason": ""}
    if not probe:
        return {**state, "reason": "not probed here: the API process has no OCR engine of its own; "
                                   "the worker's diagnostic judges it"}
    absent = [name for name, present in (("tesseract", shutil.which("tesseract")),
                                         ("pdftoppm", shutil.which("pdftoppm")),
                                         ("pytesseract/pdf2image", ocr._OCR_AVAILABLE)) if not present]
    if absent:
        return {**state, "status": "engine_missing", "missing": absent,
                "reason": f"OCR cannot run: {', '.join(absent)} not found"}
    ocr._installed_cache.pop("installed", None)
    installed = ocr._installed_languages()
    if installed is None:
        return {**state, "status": "languages_unknown",
                "reason": _serve(f"the Tesseract languages cannot be listed: {ocr._installed_cache.get('error', '')}")}
    listed = sorted(installed)[:MAX_OCR_LANGUAGES]
    if setting == ocr.OCR_LANG_AUTO:
        return {**state, "status": "ok", "used": ocr.OCR_LANG_AUTO, "installed_languages": listed}
    wanted = [lang for lang in setting.split("+") if lang]
    usable = [lang for lang in wanted if lang in installed]
    absent_langs = [lang for lang in wanted if lang not in installed]
    if absent_langs:
        # What the code reads: the usable languages, or the setting itself when none is usable (_resolve_ocr_lang).
        return {**state, "status": "language_missing", "used": "+".join(usable) or setting,
                "missing_languages": absent_langs, "installed_languages": listed,
                "reason": f"Tesseract has no data for {', '.join(absent_langs)}"}
    return {**state, "status": "ok", "used": setting, "installed_languages": listed}


def _not_probed_here() -> dict[str, Any]:
    return _probe_answer(
        False, None, "not probed here: the API process does not call the model; the worker's diagnostic does",
        "not_probed")


def _choices(active: str, active_model: str, active_probe: dict[str, Any], probe: bool) -> list[dict[str, Any]]:
    """Each provider an administrator may choose (LLM_ADMIN_PROVIDERS, #1450), as this process sees it: the host
    of the deployment's own address, whether it is local, what it lacks, and the models a local server lists.
    A hosted provider is never called from here."""
    from api.llm_choice import allowed_providers
    from pipeline import egress, stage3_llm

    out = []
    for name in allowed_providers():
        model = active_model if name == active else stage3_llm.provider_model(name)
        missing = stage3_llm.provider_missing(name)
        if not probe:
            missing = [m for m in missing if not m.startswith("the openai package")]
        if name == active:
            answer = active_probe
        elif probe:
            answer = _model_probe(name, model, not missing, missing)
        else:
            answer = _not_probed_here()
        host = egress.provider_host(name)
        out.append({"provider": name, "model": model, "host": host, "local": egress.is_local(name, host),
                    "configured": not missing, "missing": missing, "model_probe": answer})
    return out


def _build(probe: bool = True, reason: str = "") -> dict[str, Any]:
    """The answer from this process's environment.  `probe` False: nothing is called,
    and the SDK is not judged (the API process has none of its own, #1442); `reason`
    then says why no worker's answer is served, and Stage 3 is shown as not running."""
    from pipeline import egress, stage3_llm, vlm
    from pipeline.orchestrator import text_egress

    prov = stage3_llm.text_provider()
    model = stage3_llm.provider_model()
    missing = stage3_llm.provider_missing()
    if probe:
        configured = stage3_llm._provider_ready()
    else:
        # The keys alone: what is still missing after the SDK entry is dropped.
        missing = [m for m in missing if not m.startswith("the openai package")]
        configured = not missing
    # The active settings name a provider the deployment has withdrawn: a new analysis fails on it (#1450).
    from api.llm_choice import ALLOWED_ENV, withdrawn
    if withdrawn(stage3_llm.chosen_text()):
        missing, configured = [*missing, ALLOWED_ENV], False

    # The default marking a report without one carries, and what may leave for it.
    level = egress.effective_tlp(None)
    decision = text_egress(level)
    text = {**decision.record(), "reason": decision.reason}
    named_vision = vlm.vision_provider_name()
    figures = None
    if named_vision is not None:
        fdecision = egress.decide(level, named_vision)
        figures = {**fdecision.record(), "reason": fdecision.reason}

    disabled = "3" in {s.strip() for s in os.getenv("PIPELINE_DISABLED_STAGES", "").split(",") if s.strip()}
    reasons: list[str] = []
    if disabled:
        reasons.append("disabled by PIPELINE_DISABLED_STAGES")
    if not configured:
        why = f"the {prov} provider is not configured"
        if missing:
            why += f" — missing: {', '.join(missing)}"
        reasons.append(why)
    if not decision.allowed:
        # Listed whether or not the provider is configured: on a default AMBER
        # install both hold, and both are what the operator must change.
        reasons.append(_serve(decision.reason))
    would_run = not disabled and configured and decision.allowed
    if reason:
        would_run = False
        reasons.insert(0, reason)

    model_probe = _model_probe(prov, model, configured, missing) if probe else _not_probed_here()
    return {
        "provider": prov,
        "model": model,
        "provider_configured": configured,
        "missing": missing,
        "model_probe": model_probe,
        "choices": _choices(prov, model, model_probe, probe),
        "vision": _vision_status(probe),
        "ocr": _ocr_state(probe),
        "egress": {"tlp": level, "text": text, "figures": figures},
        "stage3": {
            "would_run": would_run,
            "provider_ready": configured,
            "egress_allowed": decision.allowed,
            "reasons": reasons,
        },
        # The one documented place of the qualified configuration (ADR-0100).
        "configuration_doc": "docs/configuration.md#qualified-for-10",
    }


def diagnostic(fresh: bool = False) -> dict[str, Any]:
    """The diagnostic answer, cached for `_CACHE_TTL_S` seconds per setting set.
    `fresh` skips the cache and probes again: a worker always asks so, and a retry
    must not reuse an answer it has seen (#1442, #1444)."""
    key = _env_key()
    now = time.monotonic()
    hit = _CACHE.get(key)
    if not fresh and hit is not None and now - hit[0] < _CACHE_TTL_S:
        return hit[1]
    result = _build()
    # The keys come from the settings, so an answer past its TTL is dropped here, or the cache only grows
    # in a long-lived API process (#1606).
    # Over a copy, and with pop: two threads may answer at once.
    for old, (at, _) in list(_CACHE.items()):
        if now - at >= _CACHE_TTL_S:
            _CACHE.pop(old, None)
    _CACHE[key] = (now, result)
    return result


def from_environment(reason: str) -> dict[str, Any]:
    """The answer of the API process alone, for a state where no worker has published
    (no worker runs, or it has not published yet): nothing is probed (#1442)."""
    return _build(probe=False, reason=reason)


def encode_published(result: dict[str, Any]) -> str:
    """The text a worker publishes for `result`, under the schema number (#1442)."""
    return json.dumps({"schema": RESULT_SCHEMA, "diagnostic": result}, sort_keys=True)


def decode_published(text: str | None) -> dict[str, Any] | None:
    """The answer a worker published, or None when it is unreadable or of another
    schema: the API then counts that worker as not having published (#1442)."""
    if not text:
        return None
    try:
        envelope = json.loads(text)
    except (TypeError, ValueError):
        return None
    if not isinstance(envelope, dict) or envelope.get("schema") != RESULT_SCHEMA:
        return None
    result = envelope.get("diagnostic")
    return result if isinstance(result, dict) else None
