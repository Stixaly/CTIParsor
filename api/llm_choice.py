"""The provider and the model an administrator may choose for the text (#1450, ADR-0152).

The deployment decides which providers may be chosen (LLM_ADMIN_PROVIDERS) and keeps their
keys and their addresses; a settings revision holds only two names, LLM_PROVIDER and that
provider's model variable, always both or neither.  Without them the deployment's own
provider and model apply, as before.

A pair that differs from the active one is saved only after a worker's inference test of that
very pair passed (`activation_problem`).  Going back to the deployment's own pair never needs one:
it is the way out when no worker answers.
"""
from __future__ import annotations

import json
import os
import re
from collections.abc import Mapping
from typing import Any, NamedTuple

from pipeline import egress
from pipeline.llm_providers import PROVIDER_MODEL_ENV

PROVIDER_KEY = "LLM_PROVIDER"
#: provider -> the variable naming its model; and the reverse.
MODEL_KEYS: dict[str, str] = {provider: entry[0] for provider, entry in PROVIDER_MODEL_ENV.items()}
#: The names a settings revision may hold on top of the registry of api/admin_settings.py.
CHOICE_KEYS = frozenset({PROVIDER_KEY, *MODEL_KEYS.values()})

#: The figures' provider and model (Stage 1f, #1452): VISION_PROVIDER, and VISION_MODEL with it when it names one.
VISION_PROVIDER_KEY = "VISION_PROVIDER"
VISION_MODEL_KEY = "VISION_MODEL"
VISION_KEYS = frozenset({VISION_PROVIDER_KEY, VISION_MODEL_KEY})
#: Not a provider: no figure is sent (`none`), or the figures go wherever the text goes (`auto`).
VISION_NONE = "none"
VISION_AUTO = "auto"
#: Every name a revision may hold besides the registry of api/admin_settings.py.
REVISION_KEYS = CHOICE_KEYS | VISION_KEYS

#: The providers an administrator may choose, set in the deployment only.
ALLOWED_ENV = "LLM_ADMIN_PROVIDERS"

#: A successful inference test proves a pair for this long (database clock).
PROOF_S = 900

#: A model name as servers list them: `org/name`, `name:tag`, a path a vLLM server was started with.
_MODEL_NAME = re.compile(r"[A-Za-z0-9/][A-Za-z0-9._:/@+-]{0,199}")


class Choice(NamedTuple):
    """A text provider and its model."""

    provider: str
    model: str


def deployment_choice(environ: Mapping[str, str] | None = None) -> Choice:
    """The pair the environment gives on its own, as pipeline.stage3_llm reads it."""
    env = os.environ if environ is None else environ
    provider = env.get(PROVIDER_KEY, "anthropic").lower()
    entry = PROVIDER_MODEL_ENV.get(provider)
    return Choice(provider, env.get(entry[0], entry[1]) if entry else provider)


def allowed_providers(environ: Mapping[str, str] | None = None) -> list[str]:
    """The providers an administrator may choose, sorted: those LLM_ADMIN_PROVIDERS lists, and the
    deployment's own.  A name the pipeline does not know is ignored."""
    env = os.environ if environ is None else environ
    listed = {name.strip().lower() for name in env.get(ALLOWED_ENV, "").split(",")}
    return sorted((listed | {deployment_choice(env).provider}) & set(MODEL_KEYS))


def model_problem(name: Any) -> str | None:
    """Why `name` cannot be a model name, or None."""
    from pipeline.llm_diagnostic import _redact

    if not isinstance(name, str):
        return "must be text"
    if not _MODEL_NAME.fullmatch(name) or "//" in name or ":/" in name or ".." in name:
        return ("must be a model name as the server lists it: letters, digits and . _ : / @ + - only, "
                "200 characters at most, and not an address")
    if _redact(name) != name:
        return "looks like a credential"
    return None


def check(values: Mapping[Any, Any], environ: Mapping[str, str] | None = None) -> tuple[dict[str, str], dict[str, str]]:
    """(clean, errors) for the choice names `values` holds: an allowed provider with its own model, or nothing."""
    held = {key: values[key] for key in values if key in CHOICE_KEYS}
    if not held:
        return {}, {}
    provider = held.get(PROVIDER_KEY)
    if PROVIDER_KEY not in held:
        return {}, dict.fromkeys(held, f"is set together with {PROVIDER_KEY}")
    if not isinstance(provider, str) or provider not in allowed_providers(environ):
        return {}, {PROVIDER_KEY: f"is not a provider this deployment allows ({ALLOWED_ENV})"}
    model_key = MODEL_KEYS[provider]
    errors = {key: "is not the model of the chosen provider" for key in held if key not in (PROVIDER_KEY, model_key)}
    if model_key not in held:
        errors[model_key] = "the model of the chosen provider is missing"
    elif problem := model_problem(held[model_key]):
        errors[model_key] = problem
    if errors:
        return {}, errors
    return {PROVIDER_KEY: provider, model_key: held[model_key]}, {}


def vision_allowed(environ: Mapping[str, str] | None = None) -> list[str]:
    """The vision providers an administrator may choose, sorted: the allowed providers that have a vision backend."""
    from pipeline.vlm import _VISION_PROVIDERS

    return [name for name in allowed_providers(environ) if name in _VISION_PROVIDERS]


def vision_check(values: Mapping[Any, Any],
                 environ: Mapping[str, str] | None = None) -> tuple[dict[str, str], dict[str, str]]:
    """(clean, errors) for the figure names `values` holds (#1452): `none` alone, `auto` with or without a model, or a
    vision provider this deployment allows with its model, which is then required.  VISION_MODEL alone is refused."""
    held = {key: values[key] for key in VISION_KEYS if key in values}
    if not held:
        return {}, {}
    if VISION_PROVIDER_KEY not in held:
        return {}, {VISION_MODEL_KEY: f"is set together with {VISION_PROVIDER_KEY}"}
    setting = held[VISION_PROVIDER_KEY]
    if not isinstance(setting, str):
        return {}, {VISION_PROVIDER_KEY: "must be text"}
    if setting not in (VISION_NONE, VISION_AUTO) and setting not in vision_allowed(environ):
        return {}, {VISION_PROVIDER_KEY: f"is not a vision provider this deployment allows ({ALLOWED_ENV})"}
    if setting == VISION_NONE:
        if VISION_MODEL_KEY in held:
            return {}, {VISION_MODEL_KEY: "is not set when VISION_PROVIDER is none"}
        return {VISION_PROVIDER_KEY: setting}, {}
    if VISION_MODEL_KEY not in held:
        if setting == VISION_AUTO:
            return {VISION_PROVIDER_KEY: setting}, {}
        return {}, {VISION_MODEL_KEY: "the model of the vision provider is missing"}
    if problem := model_problem(held[VISION_MODEL_KEY]):
        return {}, {VISION_MODEL_KEY: problem}
    return {VISION_PROVIDER_KEY: setting, VISION_MODEL_KEY: held[VISION_MODEL_KEY]}, {}


def vision_choice_in(values: Mapping[str, Any]) -> tuple[str, str] | None:
    """The (VISION_PROVIDER, VISION_MODEL) a checked set holds, the model "" when it holds none; None when the set
    holds no figure name: the deployment's own applies."""
    setting = values.get(VISION_PROVIDER_KEY)
    if not isinstance(setting, str):
        return None
    model = values.get(VISION_MODEL_KEY)
    return setting, model if isinstance(model, str) else ""


def as_vision_values(choice: tuple[str, str]) -> dict[str, str]:
    """The settings that hold the figure choice `choice`: both names, the model "" when it has none."""
    return {VISION_PROVIDER_KEY: choice[0], VISION_MODEL_KEY: choice[1]}


def vision_env(values: Mapping[str, Any]) -> dict[str, str]:
    """The environment the figure names of a checked set give, {} when it holds none.  Both names are set whenever
    the set names the figures: a VISION_MODEL of the deployment never serves the provider a set chose (#1452)."""
    choice = vision_choice_in(values)
    return {} if choice is None else as_vision_values(choice)


def vision_setting(values: Mapping[str, Any], environ: Mapping[str, str] | None = None) -> tuple[str, str]:
    """(VISION_PROVIDER, VISION_MODEL) the figures are read with: the set's when it holds them, else the deployment's
    (`auto` and "" when unset)."""
    env = os.environ if environ is None else environ
    choice = vision_choice_in(values)
    if choice is not None:
        return choice
    return env.get(VISION_PROVIDER_KEY, "").strip().lower() or VISION_AUTO, env.get(VISION_MODEL_KEY, "").strip()


def vision_pair(setting: str, model: str, text_provider: str) -> Choice | None:
    """The provider and the model the figures go to, None when no figure is sent: `none`, or a provider with no
    vision backend.  Under `auto` the provider is the text's.  The model is "" when unset."""
    from pipeline.vlm import _VISION_PROVIDERS

    provider = text_provider if setting == VISION_AUTO else setting
    return Choice(provider, model) if provider in _VISION_PROVIDERS else None


def effective_vision(values: Mapping[str, Any], text_provider: str,
                     environ: Mapping[str, str] | None = None) -> Choice | None:
    """The provider and the model the figures go to with `values` (a set, or {} for the deployment's own)."""
    setting, model = vision_setting(values, environ)
    return vision_pair(setting, model, text_provider)


def choice_in(values: Mapping[str, Any]) -> Choice | None:
    """The pair a checked set of settings holds, or None: the deployment's own applies."""
    provider = values.get(PROVIDER_KEY)
    model = values.get(MODEL_KEYS.get(provider, "")) if isinstance(provider, str) else None
    return Choice(provider, model) if isinstance(provider, str) and isinstance(model, str) else None


def as_values(choice: Choice) -> dict[str, str]:
    """The settings that hold `choice`."""
    return {PROVIDER_KEY: choice.provider, MODEL_KEYS[choice.provider]: choice.model}


def overlay(environ: Mapping[str, str], values: Mapping[str, Any]) -> dict[str, str]:
    """`environ` with the choice `values` holds, text and figures."""
    choice = choice_in(values)
    return {**environ, **(as_values(choice) if choice else {}), **vision_env(values)}


def activation_problem(conn: Any, target: Choice, current: Choice,
                       environ: Mapping[str, str] | None = None) -> str | None:
    """Why `target` may not replace `current` yet, or None.

    It may when it is the current pair or the deployment's own, or when the last inference test asked
    for exactly this pair, its text step answered, and it finished less than PROOF_S ago."""
    if target in (current, deployment_choice(environ)):
        return None
    row = conn.execute(
        "SELECT candidate_provider, candidate_model, result_json, "
        "finished_at IS NOT NULL AND finished_at::timestamptz > NOW() - make_interval(secs => ?) AS recent "
        "FROM inference_tests WHERE id = 1", (PROOF_S,)).fetchone()
    if row is None or (row["candidate_provider"], row["candidate_model"]) != tuple(target) or not row["recent"]:
        return "run the inference test of this provider and model first: a worker has not answered for them"
    try:
        status = json.loads(row["result_json"] or "{}")["text"]["status"]
    except (ValueError, KeyError, TypeError):
        status = "failed"
    if status != "ok":
        return f"the inference test of this provider and model did not pass ({str(status)[:40]})"
    return None


def warnings(target: Choice, current: Choice, environ: Mapping[str, str]) -> list[dict[str, str]]:
    """What a change of pair also changes: where reports go, and the figures that follow the text."""
    if target == current:
        return []
    out: list[dict[str, str]] = []
    host = egress.provider_host(target.provider)
    if not egress.is_local(target.provider, host):
        out.append({"key": PROVIDER_KEY, "message": f"{target.provider} is a remote provider: the text of reports "
                                                    f"marked TLP:CLEAR or TLP:GREEN will be sent to {host or 'it'}"})
    if (environ.get("VISION_PROVIDER", "").strip().lower() or "auto") == "auto" and target.provider != current.provider:
        out.append({"key": PROVIDER_KEY, "message": "VISION_PROVIDER is auto: the figures follow the text provider"})
    elif target.provider == "vllm" and not environ.get("VISION_MODEL", "").strip():
        out.append({"key": "VLLM_MODEL", "message": "VISION_MODEL is not set: vLLM reads the figures with this "
                                                    "model too"})
    return out


def active_choice(conn: Any) -> Choice | None:
    """The pair of the active revision, or None when it holds none.  A pair whose provider the deployment no
    longer allows is returned too: it is what a new analysis is submitted with, and fails on (`withdrawn`)."""
    from api.admin_settings import RevisionUnreadable, active_revision

    try:
        _, values = active_revision(conn)
    except RevisionUnreadable:
        return None
    return choice_in(values)


def withdrawn(choice: tuple[str, str] | None) -> bool:
    """Was `choice` made among providers this deployment no longer allows?"""
    return choice is not None and choice[0] not in allowed_providers()


def frozen_choice(settings_json: str | None) -> tuple[Choice | None, bool]:
    """(pair, refused) of the settings an analysis was submitted with: the pair it ran with, or None for the
    deployment's own; `refused` when the settings name one this deployment no longer allows."""
    try:
        values = json.loads(settings_json) if settings_json else {}
    except ValueError:
        return None, True
    if not isinstance(values, dict):
        return None, True
    clean, errors = check(values)
    return choice_in(clean), bool(errors)


def vision_activation_problem(conn: Any, target: Choice | None, current: Choice | None,
                              deployment: Choice | None) -> str | None:
    """Why the figures may not go to `target` yet, or None (#1452).

    `target` is the pair `effective_vision` gives: none needs no test, nor a pair with no model (`auto` without one).
    A pair that is the active one or the deployment's own needs none either.  Otherwise the last inference test must
    have asked for this very vision pair, and its vision step must have answered `ok` less than PROOF_S ago: a text
    test proves nothing here, and nor does a test whose vision step was skipped.  The step must also say it read the
    image with this pair: a worker of an earlier version ignores the pair asked for and tests the active one."""
    if target is None or not target.model or target in (current, deployment):
        return None
    row = conn.execute(
        "SELECT candidate_vision_provider, candidate_vision_model, result_json, "
        "finished_at IS NOT NULL AND finished_at::timestamptz > NOW() - make_interval(secs => ?) AS recent "
        "FROM inference_tests WHERE id = 1", (PROOF_S,)).fetchone()
    if row is None or (row["candidate_vision_provider"], row["candidate_vision_model"]) != tuple(target) \
            or not row["recent"]:
        return "run the inference test of this vision provider and model first: a worker has not answered for them"
    try:
        step = json.loads(row["result_json"] or "{}")["vision"]
        status, read_with = step["status"], (step.get("provider"), step.get("model"))
    except (ValueError, KeyError, TypeError, AttributeError):
        status, read_with = "failed", (None, None)
    if status != "ok":
        return f"the inference test of this vision provider and model did not pass ({str(status)[:40]})"
    if read_with != tuple(target):
        return ("the inference test read the image with another provider or model: restart every worker on this "
                "version, then run it again")
    return None


def vision_warnings(target: Choice | None, current: Choice | None) -> list[dict[str, str]]:
    """Where the figures of reports go when the pair they go to changes to a remote provider (#1452)."""
    if target is None or target == current:
        return []
    host = egress.provider_host(target.provider)
    if egress.is_local(target.provider, host):
        return []
    return [{"key": VISION_PROVIDER_KEY, "message": f"{target.provider} is a remote provider: the figures of reports "
                                                    f"marked TLP:CLEAR or TLP:GREEN will be sent to {host or 'it'}"}]


def active_vision(conn: Any) -> tuple[str, str] | None:
    """The figure choice of the active revision, or None when it holds none (#1452).  Like active_choice, a choice
    the deployment no longer allows is returned: a new analysis fails on it (`vision_withdrawn`)."""
    from api.admin_settings import RevisionUnreadable, active_revision

    try:
        _, values = active_revision(conn)
    except RevisionUnreadable:
        return None
    return vision_choice_in(values)


def vision_withdrawn(choice: tuple[str, str] | None) -> bool:
    """Was the figure choice made among vision providers this deployment no longer allows?"""
    return choice is not None and choice[0] not in (VISION_NONE, VISION_AUTO) and choice[0] not in vision_allowed()


def frozen_vision_choice(settings_json: str | None) -> tuple[tuple[str, str] | None, bool]:
    """(figure choice, refused) of the settings an analysis was submitted with, as frozen_choice gives the text's."""
    try:
        values = json.loads(settings_json) if settings_json else {}
    except ValueError:
        return None, True
    if not isinstance(values, dict):
        return None, True
    clean, errors = vision_check(values)
    return vision_choice_in(clean), bool(errors)
