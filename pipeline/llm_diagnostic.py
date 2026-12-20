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
"""
from __future__ import annotations

import json
import logging
import os
import time
import urllib.error
import urllib.request
from typing import Any

from pipeline.regex_safety import PY_WHITESPACE as _WS
from pipeline.regex_safety import compile_pattern

logger = logging.getLogger(__name__)

#: How long a diagnostic answer is reused before the probes run again.
_CACHE_TTL_S = 60.0
#: Bound on the `/v1/models` reachability probe of a local server (one request).
_MODEL_PROBE_TIMEOUT_S = 3.0
#: TOTAL budget of the image-capability probe of a local vision server (shorter
#: than VISION_TIMEOUT_S: a diagnostic route must not hang a page load for 120 s).
#: pipeline.vlm turns it into a monotonic deadline shared by the probe's requests.
_VISION_PROBE_TIMEOUT_S = 10.0

#: Credential-looking fragments redacted from every string the route serves
#: (defense in depth on top of pipeline.vlm's own redaction — ADR-0112).
#: Compiled through `compile_pattern` (ADR-0049), so RE2 runs them in linear
#: time where installed; the classes say `PY_WHITESPACE`, not `\s`, which RE2
#: keeps to ASCII — both engines read the same blanks.
_CREDENTIAL_PATTERNS = (
    compile_pattern(r"(?i)bearer[" + _WS + r"]+[^" + _WS + r"]+"),
    compile_pattern(r"(?i)(api[_-]?key|token|secret|password|passwd|authorization)"
                    r"[" + _WS + r"]*[:=][" + _WS + r"]*[\"']?"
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
    text = text[:_REDACT_MAX_CHARS]
    for pat in _CREDENTIAL_PATTERNS:
        text = pat.sub("<redacted>", text)
    return text

#: The settings a diagnostic answer depends on.  API keys enter the cache key
#: by PRESENCE only, never by value.
_ENV_KEY_NAMES = (
    "LLM_PROVIDER", "ANTHROPIC_BASE_URL", "VLLM_BASE_URL", "OLLAMA_BASE_URL", "LMSTUDIO_BASE_URL",
    "VLLM_MODEL", "OLLAMA_MODEL", "LMSTUDIO_MODEL", "ANTHROPIC_MODEL", "GEMINI_MODEL", "MISTRAL_MODEL",
    "VISION_PROVIDER", "VISION_MODEL", "VISION_ASSUME_CAPABLE", "VISION_TIMEOUT_S",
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


def _env_key() -> str:
    from pipeline import stage3_llm

    snapshot: dict[str, Any] = {name: os.environ.get(name) for name in _ENV_KEY_NAMES}
    snapshot.update({name: bool((os.environ.get(name) or "").strip()) for name in _ENV_KEY_PRESENCE})
    snapshot["_PROVIDER"] = stage3_llm._PROVIDER
    return json.dumps(snapshot, sort_keys=True)


def _served_models(base_url: str, auth_header: str | None, timeout: float) -> list[str]:
    """The model ids a local server lists at `/v1/models` (vLLM, Ollama and LM
    Studio all serve it).  The URL is never returned nor logged: an operator's
    base URL may carry credentials.  The request goes through `vlm._open`: a
    3xx is refused, never followed — the default redirect handler would recopy
    the Authorization header to the Location's host (#1195)."""
    from pipeline.vlm import _open, _web_url

    req = urllib.request.Request(_web_url(f"{base_url.rstrip('/')}/v1/models"), method="GET")  # noqa: S310 — http(s) only, _web_url
    if auth_header:
        req.add_header("Authorization", f"Bearer {auth_header}")
    with _open(req, timeout=timeout) as resp:  # noqa: S310 — http(s), _web_url, no redirect followed (#1195)
        data = json.loads(resp.read().decode("utf-8"))
    return [str(m["id"]) for m in data.get("data", []) if isinstance(m, dict) and m.get("id")]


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
        return {"probed": False, "reachable": None, "detail": _redact(detail)}
    if prov in egress._BASE_URLS and egress.is_local(prov, host):
        var, default = egress._BASE_URLS[prov]
        base = os.environ.get(var, default).strip() or default
        try:
            served = _served_models(base, _api_key_of(prov) or None, _MODEL_PROBE_TIMEOUT_S)
        except vlm.RedirectRefused as exc:
            # The local server answered 3xx: the probe does not follow it, so
            # the Authorization header never reaches the Location's host (#1195).
            return {"probed": True, "reachable": False,
                    "detail": f"unreachable: redirect refused (HTTP {exc.code}) — "
                              "the probe never follows a Location header"}
        except urllib.error.HTTPError as exc:
            # The error's message embeds the URL: report the code only.
            return {"probed": True, "reachable": False, "detail": f"HTTP {exc.code} on /v1/models"}
        except Exception as exc:
            return {"probed": True, "reachable": False,
                    "detail": _redact(f"{type(exc).__name__} on /v1/models")}
        if model in served:
            return {"probed": True, "reachable": True, "detail": ""}
        return {"probed": True, "reachable": False,
                "detail": _redact(f"the server does not list {model} at /v1/models")}
    return {"probed": False, "reachable": None,
            "detail": "not probed: hosted provider — the diagnostic opens no connection to it; "
                      "the first report's stage report answers"}


def _vision_status() -> dict[str, Any]:
    """Would the image probe pass?  Like the model probe: only a local vision
    server is probed; a hosted one is answered from its settings alone."""
    from pipeline import egress, vlm

    named = vlm.vision_provider_name()
    if named is None:
        return {"provider": None, "model": None, "image_probe": None, "probed": False, "waived": False,
                "reason": "VISION_PROVIDER names no vision backend: no figure is ever sent"}
    model = os.environ.get("VISION_MODEL", "").strip() or vlm._default_model(named)
    base: dict[str, Any] = {"provider": named, "model": model or None, "probed": False, "waived": False}
    if vlm._assume_capable():
        return {**base, "image_probe": True, "waived": True,
                "reason": "VISION_ASSUME_CAPABLE waives the image probe"}
    if not model:
        hint = "VISION_MODEL (or VLLM_MODEL)" if named == "vllm" else "VISION_MODEL"
        return {**base, "model": None, "image_probe": False,
                "reason": f"{named} has no vision model: set {hint}"}
    host = egress.provider_host(named)
    if egress.is_local(named, host):
        backend, reason, _final = vlm._resolve_backend(timeout_s=_VISION_PROBE_TIMEOUT_S)
        if backend is None:
            return {**base, "image_probe": False, "probed": True, "reason": _redact(reason)}
        ok = backend.available()
        return {**base, "image_probe": ok, "probed": True,
                "reason": "" if ok else _redact(getattr(backend, "unavailable_reason", "") or "the probe failed")}
    key_name = {"anthropic": "ANTHROPIC_API_KEY", "mistral": "MISTRAL_API_KEY"}.get(named)
    if key_name and not os.environ.get(key_name, "").strip():
        return {**base, "image_probe": False, "reason": f"no {key_name}"}
    return {**base, "image_probe": None,
            "reason": "hosted provider: not probed by the diagnostic; Stage 1f's first figure answers"}


def _build() -> dict[str, Any]:
    from pipeline import egress, stage3_llm, vlm
    from pipeline.orchestrator import text_egress

    prov = stage3_llm._PROVIDER
    model = stage3_llm.provider_model()
    configured = stage3_llm._provider_ready()
    missing = stage3_llm.provider_missing()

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
        reasons.append(_redact(decision.reason))

    return {
        "provider": prov,
        "model": model,
        "provider_configured": configured,
        "missing": missing,
        "model_probe": _model_probe(prov, model, configured, missing),
        "vision": _vision_status(),
        "egress": {"tlp": level, "text": text, "figures": figures},
        "stage3": {
            "would_run": not disabled and configured and decision.allowed,
            "provider_ready": configured,
            "egress_allowed": decision.allowed,
            "reasons": reasons,
        },
        # The one documented place of the qualified configuration (ADR-0100).
        "configuration_doc": "docs/configuration.md#qualified-for-10",
    }


def diagnostic() -> dict[str, Any]:
    """The diagnostic answer, cached for `_CACHE_TTL_S` seconds per setting set."""
    key = _env_key()
    now = time.monotonic()
    hit = _CACHE.get(key)
    if hit is not None and now - hit[0] < _CACHE_TTL_S:
        return hit[1]
    result = _build()
    _CACHE[key] = (now, result)
    return result
