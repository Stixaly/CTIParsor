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


def choice_in(values: Mapping[str, Any]) -> Choice | None:
    """The pair a checked set of settings holds, or None: the deployment's own applies."""
    provider = values.get(PROVIDER_KEY)
    model = values.get(MODEL_KEYS.get(provider, "")) if isinstance(provider, str) else None
    return Choice(provider, model) if isinstance(provider, str) and isinstance(model, str) else None


def as_values(choice: Choice) -> dict[str, str]:
    """The settings that hold `choice`."""
    return {PROVIDER_KEY: choice.provider, MODEL_KEYS[choice.provider]: choice.model}


def overlay(environ: Mapping[str, str], values: Mapping[str, Any]) -> dict[str, str]:
    """`environ` with the choice `values` holds."""
    choice = choice_in(values)
    return {**environ, **(as_values(choice) if choice else {})}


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
