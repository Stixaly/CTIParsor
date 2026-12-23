"""The LLM settings an administrator may change, and the revisions of those changes (#1447, ADR-0148).

REGISTRY is the closed list of settings the administration screens may
override.  Each has a type, the range ENV_NUMBER_BOUNDS already gives it (never
copied here), a unit, a group and the providers it has an effect on.  Secrets,
authentication, network, paths and security ceilings are never in it: the
import refuses a name that looks like one, and a name that
contract/config.json does not know.

A revision is the COMPLETE set of overrides at one point in time.  Revisions
are appended to `admin_setting_revisions` and never edited.  With no revision
the deployment's own values apply (the environment, read as before); the
revision `{}` means the same, written down.  A job takes the active revision
when it is submitted (`freeze_for_job`, in the job's own INSERT), and its
worker applies that revision's values to its own environment only
(`apply_job_settings`).  An analysis never sees a later change.
"""
from __future__ import annotations

import json
import math
import os
import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Literal

from api.db import get_conn, now_iso, transaction
from api.logging_config import get_logger
from api.run_config_overrides import _FORBIDDEN_NAME as _RERUN_FORBIDDEN_NAME
from api.run_config_overrides import contract_env_names
from pipeline.env_flags import ENV_NUMBER_BOUNDS, bounded_number

logger = get_logger(__name__)

Kind = Literal["int", "float", "bool"]
Value = int | float | bool | None

#: Words no administrable setting may hold: authentication, the marking, the
#: hosts and the security ceilings, on top of the credential and address words
#: of run_config_overrides.
_EXTRA_FORBIDDEN_NAME = re.compile(
    r"(^|_)(AUTH|AUTHENTICATION|TLP|PAP|HOSTS|SECURITY|EGRESS)($|_)", re.IGNORECASE)

#: The longest reason a revision may carry.
_MAX_REASON_CHARS = 500

#: The advisory lock that serialises writes of revisions (two-int key space).
_WRITE_LOCK_SQL = "SELECT pg_advisory_xact_lock(1447, 1)"

_TRUE_WORDS = frozenset({"1", "true", "yes", "on"})
_FALSE_WORDS = frozenset({"0", "false", "no", "off"})


@dataclass(frozen=True)
class SettingSpec:
    """One administrable setting.

    `default` is what the code reads when the variable is unset (None: the
    setting is not sent at all).  `providers` is None when the setting has an
    effect with every provider, else the names of the providers it has one with.
    `when_refused` is what the code sends when the variable is set to a value it
    refuses, for the settings where that is not `default` (pipeline.stage3_llm.sampling_options).
    """

    key: str
    kind: Kind
    default: Value
    unit: str
    group: str
    providers: frozenset[str] | None
    description: str
    when_refused: Value = None


#: The closed list of administrable settings (ADR-0148).  Each default is the
#: value the code reads when the variable is unset; a test checks it.
REGISTRY: tuple[SettingSpec, ...] = (
    SettingSpec("LLM_TEMPERATURE", "float", None, "", "llm.sampling", None,
                "Sampling temperature. Unset: the provider's own sampling is kept.", when_refused=0.0),
    SettingSpec("LLM_SEED", "int", None, "", "llm.sampling", frozenset({"ollama", "lmstudio", "vllm"}),
                "Sampling seed. Unset: not sent. Sent only to the providers that accept one.", when_refused=0),
    SettingSpec("LLM_TIMEOUT", "int", 120, "s", "llm.limits", None,
                "Timeout of one call to the model, in seconds."),
    SettingSpec("LLM_PARALLELISM", "int", 3, "", "llm.concurrency", None,
                "Number of chunks extracted in parallel."),
    SettingSpec("LLM_MAX_OUTPUT_TOKENS", "int", 8192, "tokens", "llm.budgets", None,
                "Ceiling on the output tokens of one call."),
    SettingSpec("LLM_MAX_PROMPT_LENGTH", "int", 32000, "characters", "llm.budgets", None,
                "Length of the prompt of one chunk call."),
    SettingSpec("LLM_DOC_MAX_PROMPT_LENGTH", "int", 300000, "characters", "llm.budgets", None,
                "Length of the whole-document prompt of the document-level passes."),
    SettingSpec("LLM_MAX_RESPONSE_LENGTH", "int", 48000, "characters", "llm.budgets", None,
                "Length of one model answer kept for parsing."),
    SettingSpec("LLM_JSON_SCHEMA", "bool", True, "", "llm.output", None,
                "Constrain answers to a JSON schema where the provider supports it."),
    SettingSpec("VLLM_ENABLE_THINKING", "bool", False, "", "llm.output", frozenset({"vllm"}),
                "Let a Qwen3-family model served by vLLM reason before it answers."),
)

_BY_KEY: dict[str, SettingSpec] = {spec.key: spec for spec in REGISTRY}


class SettingsRejected(ValueError):
    """The values are not a valid settings set.  `errors` names each refused field and why;
    nothing is written or applied when there is one."""

    def __init__(self, errors: dict[str, str]) -> None:
        self.errors = dict(sorted(errors.items()))
        super().__init__("; ".join(f"{key}: {why}" for key, why in self.errors.items()))


class SettingsConflict(Exception):
    """The active revision is not the one the writer read: another administrator wrote first."""

    def __init__(self, active: int | None, expected: int | None) -> None:
        self.active = active
        self.expected = expected
        super().__init__(f"the active revision is {active}, not the expected {expected}")


def _check_registry() -> None:
    """Refuse at import a registry that breaks its own rules (keys, guard, contract, bounds)."""
    contract = contract_env_names()
    if len(_BY_KEY) != len(REGISTRY):
        raise RuntimeError("an administrable setting is listed twice")
    for spec in REGISTRY:
        if _RERUN_FORBIDDEN_NAME.search(spec.key) or _EXTRA_FORBIDDEN_NAME.search(spec.key):
            raise RuntimeError(f"{spec.key} looks like a credential, address, path, authentication or ceiling")
        if spec.key not in contract:
            raise RuntimeError(f"{spec.key} is not an `env` entry of contract/config.json")
        if spec.kind == "bool":
            if spec.key in ENV_NUMBER_BOUNDS:
                raise RuntimeError(f"{spec.key} is a boolean but has a number range")
        else:
            bound = ENV_NUMBER_BOUNDS.get(spec.key)
            if bound is None:
                raise RuntimeError(f"{spec.key} is numeric but has no ENV_NUMBER_BOUNDS entry")
            if bound.integer != (spec.kind == "int"):
                raise RuntimeError(f"{spec.key}: its kind and its ENV_NUMBER_BOUNDS integer flag disagree")


_check_registry()


def _render(spec: SettingSpec, value: int | float | bool) -> str:
    """The canonical text of a checked value: what a revision stores."""
    if spec.kind == "bool":
        return "true" if value else "false"
    if spec.kind == "int":
        return str(int(value))
    return repr(float(value))


def _from_text(spec: SettingSpec, text: str) -> Value:
    """The value of a canonical text, as read back from a revision."""
    if spec.kind == "bool":
        return text == "true"
    if spec.kind == "int":
        return int(text)
    return float(text)


def _from_stored(key: Any, value: Any) -> Any:
    """A stored value as validate_settings reads it: a boolean's text becomes the bool, anything else is unchanged."""
    spec = _BY_KEY.get(key) if isinstance(key, str) else None
    if spec is not None and spec.kind == "bool" and value in ("true", "false"):
        return value == "true"
    return value


def _from_env(spec: SettingSpec, raw: str) -> Value:
    """The deployment's value for a variable that is set: the value the code reads.  A refused
    text gives the default, or `when_refused` for a setting the code still sends then."""
    if spec.kind == "bool":
        word = raw.strip().lower()
        if word in _TRUE_WORDS:
            return True
        if word in _FALSE_WORDS:
            return False
        return spec.default
    number, problem = bounded_number(spec.key, raw)
    if not problem:
        return number
    return spec.default if spec.when_refused is None else spec.when_refused


def _env_ignored(spec: SettingSpec, raw: str) -> bool:
    """Does the code read its own default although the variable is set, because it refuses the text?"""
    if spec.kind == "bool":
        return raw.strip().lower() not in _TRUE_WORDS | _FALSE_WORDS
    return spec.when_refused is None and bool(bounded_number(spec.key, raw)[1])


def _canonical(spec: SettingSpec, value: Any) -> str:
    """The canonical text of one submitted value; ValueError with the reason when it is refused."""
    if spec.kind == "bool":
        if not isinstance(value, bool):
            raise ValueError("must be true or false")
        return _render(spec, value)
    if isinstance(value, bool):
        raise ValueError("must be a number, not a boolean")
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError("is not finite (nan/inf)")
        text = repr(value)
    elif isinstance(value, int):
        text = str(value)
    elif isinstance(value, str):
        text = value
    else:
        raise ValueError(f"must be a number, not {type(value).__name__}")
    number, problem = bounded_number(spec.key, text)
    if problem or number is None:
        raise ValueError(problem or "is not a number")
    return _render(spec, number)


def _check_fields(values: Mapping[Any, Any]) -> tuple[dict[str, str], dict[str, str]]:
    """(clean, errors): each field checked on its own, nothing raised.  validate_settings and plan use it."""
    if not isinstance(values, Mapping):
        return {}, {"values": "is not a set of settings"}
    errors: dict[str, str] = {}
    clean: dict[str, str] = {}
    for key in sorted(values, key=str):
        spec = _BY_KEY.get(key) if isinstance(key, str) else None
        if spec is None:
            errors[str(key)] = "not an administrable setting"
            continue
        try:
            clean[key] = _canonical(spec, values[key])
        except ValueError as exc:
            errors[key] = str(exc)
    return clean, errors


def validate_settings(values: Mapping[Any, Any]) -> dict[str, str]:
    """The canonical {name: text} of a settings set, or SettingsRejected naming every refused field.

    Every key must be in REGISTRY; a value must have the setting's type and lie in its
    ENV_NUMBER_BOUNDS range (a bool is never a number, nan and inf are never values).
    Strings are read as the environment would read them.  Nothing is partly accepted.
    """
    clean, errors = _check_fields(values)
    if errors:
        raise SettingsRejected(errors)
    return clean


def active_revision(conn: Any) -> tuple[int | None, dict[str, str]]:
    """The active revision's number and its overrides; (None, {}) when there is no revision."""
    row = conn.execute("SELECT revision, values_json FROM admin_setting_revisions "
                       "ORDER BY revision DESC LIMIT 1").fetchone()
    if row is None:
        return None, {}
    return int(row[0]), json.loads(row[1])


def active_environment(conn: Any) -> dict[str, str]:
    """The active revision as the environment a new job's worker would get: {} without a revision,
    SettingsRejected for stored values the registry refuses, as in apply_job_settings."""
    _, stored = active_revision(conn)
    return validate_settings({key: _from_stored(key, value) for key, value in stored.items()})


def store_revision(conn: Any, values: Mapping[Any, Any], *, expected_revision: int | None,
                   author_id: str | None, reason: str = "", if_changed: bool = False) -> int | None:
    """Append a revision holding the COMPLETE set `values` and return its number.

    Validated before anything is written (SettingsRejected, per field).  In one transaction under
    an advisory lock: SettingsConflict when the active revision is not `expected_revision`, so two
    writers that read the same revision cannot both succeed.  `{}` is a valid revision: the
    deployment's values.  With `if_changed` (#1448) a set equal to the active one appends nothing
    and the active number is returned (None without a revision); the test runs under the lock,
    after the expected-revision check.
    """
    clean = validate_settings(values)
    errors: dict[str, str] = {}
    if "\x00" in reason:
        errors["reason"] = "holds a NUL character"
    elif len(reason) > _MAX_REASON_CHARS:
        errors["reason"] = f"longer than {_MAX_REASON_CHARS} characters"
    elif any("\ud800" <= char <= "\udfff" for char in reason):
        errors["reason"] = "holds a lone surrogate, which the database cannot store"
    if errors:
        raise SettingsRejected(errors)
    with transaction(conn):
        conn.execute(_WRITE_LOCK_SQL)
        active, stored = active_revision(conn)
        if active != expected_revision:
            raise SettingsConflict(active, expected_revision)
        if if_changed and clean == stored:
            return active
        row = conn.execute(
            "INSERT INTO admin_setting_revisions (values_json, author_id, reason, created_at) "
            "VALUES (?,?,?,?) RETURNING revision",
            (json.dumps(clean, ensure_ascii=True, sort_keys=True), author_id, reason, now_iso()),
        ).fetchone()
    return int(row[0])


def freeze_for_job(conn: Any) -> tuple[int | None, str | None]:
    """The (revision, values JSON) a job submitted now is stored with; (None, None) without a revision.

    Called inside the INSERT transaction of the job, so the row and its revision agree."""
    revision, values = active_revision(conn)
    if revision is None:
        return None, None
    return revision, json.dumps(values, ensure_ascii=True, sort_keys=True)


#: The revision this process applied to its environment (apply_job_settings), or None.
_APPLIED_REVISION: int | None = None


def applied_revision() -> int | None:
    """The revision this process applied with apply_job_settings, None when it applied none."""
    return _APPLIED_REVISION


def apply_job_settings(job_id: str) -> dict[str, str]:
    """Apply the revision a job was submitted with to THIS process's environment (#1447).

    Reads `jobs.settings_revision` and `jobs.settings_json` of the job, validates the values
    again (SettingsRejected for a row written by anything else: the job fails, it does not run
    with values the registry refuses), then sets them in os.environ.  A job without a revision
    changes nothing.  Called by the isolated worker subprocess before its run starts, and before
    the rerun overrides, which win over it.  Returns what was applied.
    """
    global _APPLIED_REVISION
    with get_conn() as conn:
        row = conn.execute("SELECT settings_revision, settings_json FROM jobs WHERE id=?", (job_id,)).fetchone()
    if row is None or (row[0] is None and row[1] is None):
        _APPLIED_REVISION = None
        return {}
    if row[0] is None or row[1] is None:
        raise SettingsRejected({"jobs.settings_json": "a job's revision and its values are both set or both NULL"})
    try:
        stored = json.loads(row[1])
    except ValueError as exc:
        raise SettingsRejected({"jobs.settings_json": "is not valid JSON"}) from exc
    if not isinstance(stored, dict):
        raise SettingsRejected({"jobs.settings_json": "is not a JSON object"})
    # A boolean is stored as the text "true" or "false": read it back as the bool, then check it like any value.
    stored = {key: _from_stored(key, value) for key, value in stored.items()}
    clean = validate_settings(stored)
    for name, text in clean.items():
        os.environ[name] = text
    _APPLIED_REVISION = int(row[0])
    logger.info(f"[settings] job {job_id}: revision {row[0]} applied to this worker: "
                f"{', '.join(sorted(clean)) or 'none'}")
    return clean


def effective_settings(values: Mapping[str, str], environ: Mapping[str, str] | None = None) -> list[dict[str, Any]]:
    """Each administrable setting with the value a new analysis would use, and where it comes from.

    `source` is "revision" when `values` (a revision's overrides) holds the setting, "deployment"
    when the environment sets it to a value the code accepts, "default" otherwise.
    `deployment_value` is what the environment gives on its own, without the revision.  `applies`
    is "next_analysis": a change never reaches a running job.
    """
    env = os.environ if environ is None else environ
    out: list[dict[str, Any]] = []
    for spec in REGISTRY:
        raw = env.get(spec.key)
        from_env = raw is not None and raw.strip() != "" and not _env_ignored(spec, raw)
        deployment = _from_env(spec, raw) if raw is not None and from_env else spec.default
        if spec.key in values:
            source, value = "revision", _from_text(spec, values[spec.key])
        elif from_env:
            source, value = "deployment", deployment
        else:
            source, value = "default", spec.default
        bound = ENV_NUMBER_BOUNDS.get(spec.key)
        out.append({
            "key": spec.key,
            "value": value,
            "source": source,
            "deployment_value": deployment,
            "default": spec.default,
            "bounds": None if bound is None else {"lo": bound.lo, "hi": bound.hi, "integer": bound.integer},
            "unit": spec.unit,
            "kind": spec.kind,
            "group": spec.group,
            "applies": "next_analysis",
        })
    return out


#: WORKER_JOB_TIMEOUT's default, as api/worker.py reads it (0 is no limit).
_JOB_TIMEOUT_DEFAULT = 1800
#: The budget a reasoning model needs before its answer (VLLM_ENABLE_THINKING shares it).
_THINKING_MIN_TOKENS = 8192
#: A preview names at most this many errors, and repeats an unknown name up to this many characters.
_MAX_PLAN_ERRORS = 50
_MAX_NAME_CHARS = 80


def _worker_job_timeout(env: Mapping[str, str]) -> int:
    """WORKER_JOB_TIMEOUT as api/worker.py reads it: an integer, 1800 when unset or not one."""
    raw = env.get("WORKER_JOB_TIMEOUT", "").strip()
    try:
        return int(raw) if raw else _JOB_TIMEOUT_DEFAULT
    except ValueError:
        return _JOB_TIMEOUT_DEFAULT


def check_combination(values: Mapping[str, str], environ: Mapping[str, str] | None = None) -> dict[str, str]:
    """The fields of `values` (canonical text) that an incompatible combination refuses, with why; {} when none.

    The rules read the EFFECTIVE values (effective_settings, with `environ`).  A rule applies only when one of
    its keys is in `values`: a set without LLM settings always passes, whatever the deployment holds.
    """
    env = os.environ if environ is None else environ
    eff = {item["key"]: item["value"] for item in effective_settings(values, env)}
    job_timeout = _worker_job_timeout(env)
    errors: dict[str, str] = {}

    def refuse(keys: tuple[str, ...], broken: bool, why: str) -> None:
        """Name `why` on each key of a broken rule that `values` holds."""
        if broken:
            for key in keys:
                if key in values:
                    errors[key] = why

    refuse(("LLM_MAX_RESPONSE_LENGTH", "LLM_MAX_OUTPUT_TOKENS"),
           eff["LLM_MAX_RESPONSE_LENGTH"] < 4 * eff["LLM_MAX_OUTPUT_TOKENS"],
           "LLM_MAX_RESPONSE_LENGTH must be at least 4 times LLM_MAX_OUTPUT_TOKENS, "
           "or a valid answer is cut and its block lost")
    refuse(("LLM_TIMEOUT",), job_timeout > 0 and eff["LLM_TIMEOUT"] > job_timeout,
           "must not exceed WORKER_JOB_TIMEOUT: the job would be cancelled first")
    return errors


def _warnings(clean: Mapping[str, str], now: Mapping[str, dict[str, Any]],
              env: Mapping[str, str]) -> list[dict[str, str]]:
    """Settings of the set that the active provider ignores, and reasoning on a budget too small for it."""
    provider = env.get("LLM_PROVIDER", "anthropic").lower()
    out: list[dict[str, str]] = []
    for key in sorted(clean):
        providers = _BY_KEY[key].providers
        if providers is not None and provider not in providers:
            out.append({"key": key, "message": f"has no effect with the {provider} provider"})
    touched = "VLLM_ENABLE_THINKING" in clean or "LLM_MAX_OUTPUT_TOKENS" in clean
    if touched and now["VLLM_ENABLE_THINKING"]["value"] is True \
            and now["LLM_MAX_OUTPUT_TOKENS"]["value"] < _THINKING_MIN_TOKENS:
        out.append({"key": "VLLM_ENABLE_THINKING",
                    "message": f"reasoning shares the LLM_MAX_OUTPUT_TOKENS budget, below {_THINKING_MIN_TOKENS} "
                               "tokens: the answer may get no room"})
    return out


def shown_errors(errors: Mapping[str, str]) -> dict[str, str]:
    """Refused fields as an answer names them: at most 50, each name cut to 80 characters, and a lone
    surrogate, which UTF-8 cannot carry, written as its escape."""
    return {name.encode("utf-8", "backslashreplace").decode("utf-8")[:_MAX_NAME_CHARS]: why
            for name, why in sorted(errors.items())[:_MAX_PLAN_ERRORS]}


def plan(conn: Any, values: Mapping[Any, Any], environ: Mapping[str, str] | None = None) -> dict[str, Any]:
    """What saving `values` would do, written nowhere (#1448).

    {revision, valid, errors, changes, warnings}.  `errors` names each refused field with why (all of them at
    once); with none, the combination errors of check_combination.  `changes` lists each registry setting whose
    value or source differs between the active revision and `values`, old and new, with `applies`.  A refused
    value is never in `errors` or `changes`; an unknown name is cut to 80 characters.  `warnings` are the
    settings with no effect for the active provider, and the reasoning budget warning.
    """
    env = os.environ if environ is None else environ
    revision, active = active_revision(conn)
    clean, refused = _check_fields(values)
    found = refused if refused else check_combination(clean, env)
    errors = shown_errors(found)
    now = {item["key"]: item for item in effective_settings(clean, env)}
    before = {item["key"]: item for item in effective_settings(active, env)}
    changes = [{"key": key, "old_value": before[key]["value"], "old_source": before[key]["source"],
                "new_value": new["value"], "new_source": new["source"], "unit": new["unit"],
                "applies": "next_analysis"}
               for key, new in now.items()
               if key not in refused and (before[key]["value"], before[key]["source"]) != (new["value"], new["source"])]
    return {"revision": revision, "valid": not errors, "errors": errors, "changes": changes,
            "warnings": _warnings(clean, now, env)}


def save(conn: Any, values: Mapping[Any, Any], *, expected_revision: int | None, author_id: str | None,
         reason: str) -> int | None:
    """Append `values` as the next revision, or change nothing when it equals the active one (#1448).

    validate_settings and check_combination first: a refusal writes nothing (SettingsRejected).  The write is
    store_revision's, with `if_changed`.  Logs the revision number and the names of the keys, never a value.
    """
    clean = validate_settings(values)
    combined = check_combination(clean)
    if combined:
        raise SettingsRejected(combined)
    previous, _ = active_revision(conn)
    revision = store_revision(conn, values, expected_revision=expected_revision, author_id=author_id,
                              reason=reason, if_changed=True)
    if revision != previous:
        logger.info(f"[settings] revision {revision} saved: {', '.join(sorted(clean)) or 'no override'}")
    return revision
