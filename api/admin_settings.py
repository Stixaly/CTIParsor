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
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Literal

from api import llm_choice, ocr_choice
from api.db import get_conn, now_iso, transaction
from api.logging_config import get_logger
from api.run_config_overrides import _FORBIDDEN_NAME as _RERUN_FORBIDDEN_NAME
from api.run_config_overrides import contract_env_names
from pipeline.env_flags import ENV_NUMBER_BOUNDS, bounded_number, from_low_end

logger = get_logger(__name__)

Kind = Literal["int", "float", "bool"]
#: What a setting is read for: the text provider's calls, or the figure reads of Stage 1f (#1452).
Reads = Literal["text", "vision"]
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
    `scales_with` is (name, factor) when the code's default is that setting times the factor (#1451):
    `default` is then its value with every setting at its default.
    `reads` is "vision" for a setting of the figure reads (Stage 1f): it has an effect when the vision provider
    (VISION_PROVIDER, under `auto` the text one) is one of `providers`, or any vision provider when those are None.
    """

    key: str
    kind: Kind
    default: Value
    unit: str
    group: str
    providers: frozenset[str] | None
    description: str
    when_refused: Value = None
    scales_with: tuple[str, int] | None = None
    reads: Reads = "text"


#: How many times one call is tried in all (pipeline.stage3_llm._MAX_RETRIES).  Fixed in the code: the screen
#: shows it beside the total time, which can be set.
MAX_ATTEMPTS = 3


#: The closed list of administrable settings (ADR-0148).  Each default is the
#: value the code reads when the variable is unset; a test checks it.
REGISTRY: tuple[SettingSpec, ...] = (
    SettingSpec("LLM_TEMPERATURE", "float", None, "", "llm.sampling", None,
                "Sampling temperature. Unset: the provider's own sampling is kept.", when_refused=0.0),
    SettingSpec("LLM_SEED", "int", None, "", "llm.sampling", frozenset({"ollama", "lmstudio", "vllm"}),
                "Sampling seed. Unset: not sent. Sent only to the providers that accept one.", when_refused=0),
    SettingSpec("VLLM_TOP_P", "float", None, "", "llm.sampling", frozenset({"vllm"}),
                "Nucleus sampling of the text calls, above 0 up to 1. Unset: not sent."),
    SettingSpec("VLLM_TOP_K", "int", None, "", "llm.sampling", frozenset({"vllm"}),
                "Top-k sampling of the text calls, a vLLM extension. Unset: not sent."),
    SettingSpec("LLM_TIMEOUT", "int", 120, "s", "llm.limits", None,
                "Timeout of one call to the model, in seconds."),
    SettingSpec("LLM_RETRY_MAX_DELAY", "int", 360, "s", "llm.limits", None,
                "Total time after which a failed call is not tried again. Unset: 3 times LLM_TIMEOUT.",
                scales_with=("LLM_TIMEOUT", MAX_ATTEMPTS)),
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
    SettingSpec("VLLM_THINKING_BUDGET_TOKENS", "int", None, "tokens", "llm.budgets", frozenset({"vllm"}),
                "Ceiling on the reasoning tokens of one text call. Unset: not sent. Needs VLLM_ENABLE_THINKING, a "
                "value below the output ceiling, and a server started with --reasoning-parser and --reasoning-config."),
    SettingSpec("VISION_TIMEOUT_S", "float", 120, "s", "vision.limits", None,
                "Timeout of one call to the vision model, in seconds. Stage 1f's figure reads only.",
                reads="vision"),
    SettingSpec("VISION_CONCURRENCY", "int", 1, "", "vision.limits", frozenset({"ollama", "vllm"}),
                "Figure reads kept in flight. Read by Ollama and vLLM only; Stage 1f's figure reads only.",
                reads="vision"),
    SettingSpec("FIGURES_MAX_READ", "int", 40, "figures", "vision.limits", None,
                "Figures of one report that are read, the first ones in the document. 0 reads none.",
                reads="vision"),
    SettingSpec("OCR_MAX_PAGES", "int", 500, "pages", "ocr.limits", None,
                "Pages of one scanned PDF that are OCR'd, the first ones. 0 is no limit."),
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


def _check_fields(values: Mapping[Any, Any],
                  environ: Mapping[str, str] | None = None) -> tuple[dict[str, str], dict[str, str]]:
    """(clean, errors): each field checked on its own, nothing raised.  validate_settings and plan use it.
    The provider and its model are checked together (api/llm_choice.py, #1450), and so are the figures' provider and
    model (#1452); OCR_LANG's format is checked here, its languages against the workers only where a set is previewed
    or saved (api/ocr_choice.py, #1452)."""
    if not isinstance(values, Mapping):
        return {}, {"values": "is not a set of settings"}
    clean, errors = llm_choice.check(values, environ)
    vision_clean, vision_errors = llm_choice.vision_check(values, environ)
    clean.update(vision_clean)
    errors.update(vision_errors)
    ocr_clean, ocr_errors = ocr_choice.check(values)
    clean.update(ocr_clean)
    errors.update(ocr_errors)
    for key in sorted(values, key=str):
        if key in llm_choice.REVISION_KEYS or key == ocr_choice.KEY:
            continue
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

    Every key must be in REGISTRY, or be the provider and its model (llm_choice.CHOICE_KEYS).  A value must
    have the setting's type and lie in its ENV_NUMBER_BOUNDS range (a bool is never a number, nan and inf are
    never values).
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
    values = _load(row[1])
    if values is None:
        raise RevisionUnreadable(int(row[0]))
    return int(row[0]), values


#: The widest revision number the table can hold (BIGINT).
MAX_REVISION = 2**63 - 1


class RevisionNotFound(LookupError):
    """No revision has the number asked for (the routes answer 404)."""


class RevisionUnreadable(ValueError):
    """The stored values of a revision are not a JSON object (the routes of the history answer 409).  No route
    writes such a row: only a write made in the database by hand can."""


@dataclass(frozen=True)
class Written:
    """What one write did, as read under the write lock (#1449): the revision it answers (None: no revision),
    the active one it replaced, the overrides before and after, and the reason it stored.  Nothing is
    appended when `changed` is False."""

    revision: int | None
    previous: int | None
    before: dict[str, str]
    after: dict[str, str]
    reason: str

    @property
    def changed(self) -> bool:
        """Whether a revision was appended."""
        return self.revision != self.previous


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
    return _write_revision(conn, values, expected_revision=expected_revision, author_id=author_id,
                           reason=reason, if_changed=if_changed).revision


def _write_revision(conn: Any, values: Mapping[Any, Any], *, expected_revision: int | None,
                    author_id: str | None, reason: str, if_changed: bool) -> Written:
    """store_revision's write, which also answers the previous revision and both sets of overrides (#1449):
    all of it read under the lock, so an audit record names the revision this write really replaced."""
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
            return Written(active, active, stored, clean, reason)
        row = conn.execute(
            "INSERT INTO admin_setting_revisions (values_json, author_id, reason, created_at) "
            "VALUES (?,?,?,?) RETURNING revision",
            (json.dumps(clean, ensure_ascii=True, sort_keys=True), author_id, reason, now_iso()),
        ).fetchone()
    return Written(int(row[0]), active, stored, clean, reason)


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
    # The figures' model is the set's own or none: the deployment's VISION_MODEL never serves another provider (#1452).
    os.environ.update(llm_choice.vision_env(clean))
    _APPLIED_REVISION = int(row[0])
    logger.info(f"[settings] job {job_id}: revision {row[0]} applied to this worker: "
                f"{', '.join(sorted(clean)) or 'none'}")
    return clean


def published_answer() -> dict[str, Any] | None:
    """The diagnostic the provider state and the OCR state are read from (#1448, #1452): the newest one a worker
    published (role api), or the local cache while it is fresh (other roles).  Nothing is probed here."""
    import time

    from api.queue_loop import role
    from pipeline import llm_diagnostic
    from pipeline.stage3_llm import text_choice
    from pipeline.vlm import vision_choice

    if role() == "api":
        from api.routes.llm import _from_workers

        return _from_workers()
    with get_conn() as conn:
        choice = llm_choice.active_choice(conn)
        vision = llm_choice.active_vision(conn)
    with text_choice(choice), vision_choice(vision):
        hit = llm_diagnostic._CACHE.get(llm_diagnostic._env_key())
    if hit is None or time.monotonic() - hit[0] >= llm_diagnostic._CACHE_TTL_S:
        return None
    return hit[1]


def active_provider(environ: Mapping[str, str] | None = None) -> str:
    """The text provider of the deployment, as pipeline.stage3_llm reads it."""
    env = os.environ if environ is None else environ
    return env.get("LLM_PROVIDER", "anthropic").lower()


def current_choice(values: Mapping[str, str], environ: Mapping[str, str] | None = None) -> llm_choice.Choice:
    """The provider and the model a new analysis would use with the overrides `values` (#1450)."""
    return llm_choice.choice_in(values) or llm_choice.deployment_choice(environ)


def _vision_provider(env: Mapping[str, str]) -> str | None:
    """The provider the figures go to, as pipeline.vlm.vision_provider_name reads it: VISION_PROVIDER, or under
    `auto` the text provider; None when it names no vision backend (#1452)."""
    from pipeline.vlm import _VISION_PROVIDERS

    setting = env.get("VISION_PROVIDER", "").strip().lower() or "auto"
    provider = active_provider(env) if setting == "auto" else setting
    return provider if provider in _VISION_PROVIDERS else None


def _has_effect(spec: SettingSpec, env: Mapping[str, str]) -> bool:
    """Whether a provider this deployment calls reads the setting: the text provider, the second one of the
    consensus pass when it is on, and, for the vLLM option every vLLM call carries, a named vision provider.  A
    vision setting counts only the vision provider (`_vision_provider`), and none when nothing is sent."""
    if spec.reads == "vision":
        named = _vision_provider(env)
        return named is not None and (spec.providers is None or named in spec.providers)
    if spec.providers is None:
        return True
    called = {active_provider(env)}
    if env.get("ENABLE_CONSENSUS", "").strip().lower() in _TRUE_WORDS:
        called.add(env.get("CONSENSUS_PROVIDER", "").strip().lower())
    if spec.key == "VLLM_ENABLE_THINKING":          # pipeline.vlm sends it; it sends no seed
        called.add(env.get("VISION_PROVIDER", "").strip().lower())
    return not spec.providers.isdisjoint(called)


def effective_settings(values: Mapping[str, str], environ: Mapping[str, str] | None = None) -> list[dict[str, Any]]:
    """Each administrable setting with the value a new analysis would use, and where it comes from.

    `source` is "revision" when `values` (a revision's overrides) holds the setting, "deployment"
    when the environment sets it to a value the code accepts, "default" otherwise.
    `deployment_value` is what the environment gives on its own, without the revision.  `applies`
    is "next_analysis": a change never reaches a running job.  `has_effect` is False for a setting
    that no provider in use reads; `providers` names the ones that read it (None: all of them).
    """
    env = llm_choice.overlay(os.environ if environ is None else environ, values)
    out: list[dict[str, Any]] = []
    # What each setting gives with the revision, and without it: a scaled default follows its base in both.
    given: dict[str, tuple[Value, Value]] = {}
    for spec in REGISTRY:
        default = deployment_default = spec.default
        if spec.scales_with is not None:
            base, factor = spec.scales_with
            with_revision, without = given[base]
            default, deployment_default = int(with_revision or 0) * factor, int(without or 0) * factor
        raw = env.get(spec.key)
        raw = None if raw is None else from_low_end(spec.key, raw)
        from_env = raw is not None and raw.strip() != "" and not _env_ignored(spec, raw)
        deployment = _from_env(spec, raw) if raw is not None and from_env else deployment_default
        if spec.key in values:
            source, value = "revision", _from_text(spec, values[spec.key])
        elif from_env:
            source, value = "deployment", deployment
        else:
            source, value = "default", default
        given[spec.key] = (value, deployment)
        bound = ENV_NUMBER_BOUNDS.get(spec.key)
        out.append({
            "key": spec.key,
            "value": value,
            "source": source,
            "deployment_value": deployment,
            "default": default,
            "bounds": None if bound is None else {"lo": bound.lo, "hi": bound.hi, "integer": bound.integer},
            "unit": spec.unit,
            "kind": spec.kind,
            "group": spec.group,
            "description": spec.description,
            "providers": None if spec.providers is None else sorted(spec.providers),
            "has_effect": _has_effect(spec, env),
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
    refuse(("LLM_RETRY_MAX_DELAY",), job_timeout > 0 and eff["LLM_RETRY_MAX_DELAY"] > job_timeout,
           "must not exceed WORKER_JOB_TIMEOUT: the job would be cancelled first")
    refuse(("VISION_TIMEOUT_S",), job_timeout > 0 and eff["VISION_TIMEOUT_S"] > job_timeout,
           "must not exceed WORKER_JOB_TIMEOUT: the job would be cancelled first")
    return errors


def _warnings(clean: Mapping[str, str], now: Mapping[str, dict[str, Any]],
              env: Mapping[str, str]) -> list[dict[str, str]]:
    """Settings of the set that the active provider ignores, and reasoning on a budget too small for it."""
    env = llm_choice.overlay(env, clean)
    provider = active_provider(env)
    out: list[dict[str, str]] = []
    for key in sorted(set(clean) - llm_choice.REVISION_KEYS - {ocr_choice.KEY}):
        spec = _BY_KEY[key]
        if not _has_effect(spec, env):
            if spec.reads == "vision":
                named = _vision_provider(env)
                message = ("has no effect: no figure is sent" if named is None
                           else f"has no effect with the {named} vision provider")
            else:
                message = f"has no effect with the {provider} provider"
            out.append({"key": key, "message": message})
    touched = "VLLM_ENABLE_THINKING" in clean or "LLM_MAX_OUTPUT_TOKENS" in clean
    if touched and now["VLLM_ENABLE_THINKING"]["value"] is True \
            and now["LLM_MAX_OUTPUT_TOKENS"]["value"] < _THINKING_MIN_TOKENS:
        out.append({"key": "VLLM_ENABLE_THINKING",
                    "message": f"reasoning shares the LLM_MAX_OUTPUT_TOKENS budget, below {_THINKING_MIN_TOKENS} "
                               "tokens: the answer may get no room"})
    budget = now["VLLM_THINKING_BUDGET_TOKENS"]["value"]
    if budget is not None and _has_effect(_BY_KEY["VLLM_THINKING_BUDGET_TOKENS"], env) \
            and (touched or "VLLM_THINKING_BUDGET_TOKENS" in clean):
        why = ("VLLM_ENABLE_THINKING is off" if now["VLLM_ENABLE_THINKING"]["value"] is not True
               else "it is not below LLM_MAX_OUTPUT_TOKENS" if budget >= now["LLM_MAX_OUTPUT_TOKENS"]["value"] else "")
        if why:
            out.append({"key": "VLLM_THINKING_BUDGET_TOKENS", "message": f"is not sent: {why}"})
    if "LLM_RETRY_MAX_DELAY" in clean or "LLM_TIMEOUT" in clean:
        total, job_timeout = now["LLM_RETRY_MAX_DELAY"]["value"], _worker_job_timeout(env)
        if total <= now["LLM_TIMEOUT"]["value"]:
            out.append({"key": "LLM_RETRY_MAX_DELAY",
                        "message": "is not above LLM_TIMEOUT: a call that times out is not tried again"})
        elif 0 < job_timeout < total:                 # refused by check_combination when the set holds it
            out.append({"key": "LLM_RETRY_MAX_DELAY",
                        "message": f"is {total} s, above WORKER_JOB_TIMEOUT: the job may be cancelled "
                                   "during the retries"})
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
    settings with no effect for the active provider, the reasoning budget warning and the OCR notes (#1452).
    `ocr_lang_change` is the OCR_LANG a new analysis reads before and after, or None.  `vision_choice_change` is the
    figure choice before and after, or None (#1452).
    """
    env = os.environ if environ is None else environ
    revision, active = active_revision(conn)
    clean, refused = _check_fields(values, env)
    ocr_errors, ocr_notes = _ocr_review(clean)
    found = refused if refused else {**check_combination(clean, env), **_activation_errors(conn, clean, active, env),
                                     **ocr_errors}
    errors = shown_errors(found)
    now = {item["key"]: item for item in effective_settings(clean, env)}
    before = {item["key"]: item for item in effective_settings(active, env)}
    changes = [{"key": key, "old_value": before[key]["value"], "old_source": before[key]["source"],
                "new_value": new["value"], "new_source": new["source"], "unit": new["unit"],
                "applies": "next_analysis"}
               for key, new in now.items()
               if key not in refused and (before[key]["value"], before[key]["source"]) != (new["value"], new["source"])]
    warnings = _warnings(clean, now, env) + [{"key": ocr_choice.KEY, "message": note} for note in ocr_notes]
    choice_change = None
    if not llm_choice.CHOICE_KEYS & set(refused):
        choice_change = _choice_change(active, clean, env)
        warnings = llm_choice.warnings(current_choice(clean, env), current_choice(active, env),
                                       llm_choice.overlay(env, clean)) + warnings
    # The figures follow the text under `auto`: a new text provider changes where the figures go too (#1452).
    vision_choice_change = None
    if not llm_choice.VISION_KEYS & set(refused):
        vision_choice_change = _vision_choice_change(active, clean, env)
        warnings = llm_choice.vision_warnings(_figures_pair(clean, env), _figures_pair(active, env)) + warnings
    ocr_lang_change = None if ocr_choice.KEY in refused else ocr_choice.change(active, clean, env)
    return {"revision": revision, "valid": not errors, "errors": errors, "changes": changes,
            "choice_change": choice_change, "vision_choice_change": vision_choice_change, "warnings": warnings,
            "ocr_lang_change": ocr_lang_change}


def _figures_pair(values: Mapping[str, str], environ: Mapping[str, str] | None = None) -> llm_choice.Choice | None:
    """The provider and the model the figures go to with `values` (#1452); None when no figure is sent."""
    return llm_choice.effective_vision(values, current_choice(values, environ).provider, environ)


def vision_view(values: Mapping[str, str], environ: Mapping[str, str] | None = None) -> dict[str, Any]:
    """The figure choice a new analysis would use, its source, the deployment's own, the vision providers the
    deployment allows, and whether the set is refused (#1452).  Never a key, never an address."""
    setting, model = llm_choice.vision_setting(values, environ)
    own, own_model = llm_choice.vision_setting({}, environ)
    return {"provider": setting, "model": model or None,
            "source": "revision" if llm_choice.vision_choice_in(values) else "deployment",
            "deployment_provider": own, "deployment_model": own_model or None,
            "allowed": llm_choice.vision_allowed(environ), "refused": bool(llm_choice.vision_check(values, environ)[1])}


def _vision_side(values: Mapping[str, str], environ: Mapping[str, str] | None = None) -> dict[str, Any]:
    """What a set gives the figures: its setting and model, where they come from, and the provider and the model
    the figures go to (`figures_*`, null when no figure is sent)."""
    setting, model = llm_choice.vision_setting(values, environ)
    figures = _figures_pair(values, environ)
    return {"provider": setting, "model": model or None,
            "source": "revision" if llm_choice.vision_choice_in(values) else "deployment",
            "figures_provider": None if figures is None else figures.provider,
            "figures_model": None if figures is None or not figures.model else figures.model}


def _vision_choice_change(active: Mapping[str, str], clean: Mapping[str, str],
                          environ: Mapping[str, str]) -> dict[str, dict[str, Any]] | None:
    """The figure choice before and after a set, each with its source; None when neither the choice nor the
    provider and the model the figures go to changes (#1452)."""
    old, new = _vision_side(active, environ), _vision_side(clean, environ)
    return None if old == new else {"old": old, "new": new}


def _activation_errors(conn: Any, clean: Mapping[str, str], active: Mapping[str, str],
                       environ: Mapping[str, str] | None = None) -> dict[str, str]:
    """The refusal of a provider and model no worker has answered for (llm_choice.activation_problem), and of the
    figures' pair no vision step has answered for (llm_choice.vision_activation_problem, #1452); {} when the set
    may be saved.  A set that leaves the figures' own setting as it is needs no vision test, even when they follow
    the text to another provider: that is a change of text provider, which only warns (#1450)."""
    problem = llm_choice.activation_problem(conn, current_choice(clean, environ), current_choice(active, environ),
                                            environ)
    found = {llm_choice.PROVIDER_KEY: problem} if problem else {}
    if llm_choice.vision_setting(clean, environ) == llm_choice.vision_setting(active, environ):
        return found
    vision_problem = llm_choice.vision_activation_problem(
        conn, _figures_pair(clean, environ), _figures_pair(active, environ),
        llm_choice.effective_vision({}, llm_choice.deployment_choice(environ).provider, environ))
    return {**found, llm_choice.VISION_PROVIDER_KEY: vision_problem} if vision_problem else found


def _ocr_states() -> list[Any]:
    """The OCR state of every running worker (role api), or of this process while its diagnostic is fresh.  A worker
    that published none, or of an earlier version, gives None."""
    from api.queue_loop import role

    if role() == "api":
        from api.routes.llm import worker_ocr_states

        return worker_ocr_states()
    published = published_answer()
    if published is None or (published.get("evaluated_by") or {}).get("state") in ("no_worker", "pending"):
        return []
    return [published.get("ocr")]


def _ocr_review(clean: Mapping[str, str]) -> tuple[dict[str, str], list[str]]:
    """(errors, notes) of the OCR_LANG of a checked set against the OCR state the workers published (#1452):
    nothing when the set does not hold it.  Read only when it does: a set without it asks no worker."""
    if ocr_choice.KEY not in clean:
        return {}, []
    return ocr_choice.check_workers(clean[ocr_choice.KEY], _ocr_states())


def _choice_change(active: Mapping[str, str], clean: Mapping[str, str],
                   env: Mapping[str, str]) -> dict[str, dict[str, str]] | None:
    """The provider and the model before and after a set, each with its source; None when neither changes."""
    def side(values: Mapping[str, str]) -> dict[str, str]:
        """The pair one set gives, with its source."""
        choice = current_choice(values, env)
        return {"provider": choice.provider, "model": choice.model,
                "source": "revision" if llm_choice.choice_in(values) else "deployment"}

    old, new = side(active), side(clean)
    return None if old == new else {"old": old, "new": new}


def save_checked(conn: Any, values: Mapping[Any, Any], *, expected_revision: int | None, author_id: str | None,
                 reason: str) -> Written:
    """save, which answers what the write did (#1449, see Written).  Nothing is logged for an unchanged set."""
    clean = validate_settings(values)
    ocr_errors, _ = _ocr_review(clean)
    combined = {**check_combination(clean), **_activation_errors(conn, clean, active_revision(conn)[1]), **ocr_errors}
    if combined:
        raise SettingsRejected(combined)
    written = _write_revision(conn, values, expected_revision=expected_revision, author_id=author_id,
                              reason=reason, if_changed=True)
    if written.changed:
        logger.info(f"[settings] revision {written.revision} saved: {', '.join(sorted(clean)) or 'no override'}")
    return written


def save(conn: Any, values: Mapping[Any, Any], *, expected_revision: int | None, author_id: str | None,
         reason: str) -> int | None:
    """Append `values` as the next revision, or change nothing when it equals the active one (#1448).

    validate_settings and check_combination first: a refusal writes nothing (SettingsRejected).  The write is
    store_revision's, with `if_changed`.  Logs the revision number and the names of the keys, never a value.
    """
    return save_checked(conn, values, expected_revision=expected_revision, author_id=author_id, reason=reason).revision


# ---------------------------------------------------------------------------
# The history: the revisions, their comparison, a restore (#1449, ADR-0150)
# ---------------------------------------------------------------------------

def _load(text: str) -> dict[str, Any] | None:
    """The overrides a stored text holds; None when it is not a JSON object."""
    try:
        values = json.loads(text)
    except ValueError:
        return None
    return values if isinstance(values, dict) else None


def _read_value(key: str, text: Any) -> Any:
    """A stored text as the history answers it: the value of a registry setting, the text of any other name."""
    spec = _BY_KEY.get(key)
    if spec is None or not isinstance(text, str):
        return text
    try:
        return _from_text(spec, text)
    except ValueError:
        return text


def stored_values(conn: Any, revision: int) -> dict[str, str] | None:
    """The overrides of one revision, as stored; None when no revision has that number, RevisionUnreadable when
    its values are not a JSON object."""
    if not 0 < revision <= MAX_REVISION:        # PostgreSQL refuses a number wider than its column
        return None
    row = conn.execute("SELECT values_json FROM admin_setting_revisions WHERE revision = ?", (revision,)).fetchone()
    if row is None:
        return None
    values = _load(row[0])
    if values is None:
        raise RevisionUnreadable(revision)
    return values


def diff_values(old: Mapping[str, Any], new: Mapping[str, Any]) -> list[dict[str, Any]]:
    """The names whose override differs between two sets, sorted by name.

    A name a set does not hold is None: the deployment's value.  A registry name gives its value, a number or a
    boolean; any other name gives its stored text, since it has no type any more.
    """
    out: list[dict[str, Any]] = []
    for key in sorted(set(old) | set(new)):
        before, after = old.get(key), new.get(key)
        if before == after:
            continue
        spec = _BY_KEY.get(key)
        out.append({
            "key": key,
            "old_value": None if before is None else _read_value(key, before),
            "new_value": None if after is None else _read_value(key, after),
            "unit": "" if spec is None else spec.unit,
            "administrable": spec is not None or key in llm_choice.REVISION_KEYS or key == ocr_choice.KEY,
        })
    return out


def list_revisions(conn: Any, limit: int, before: int | None) -> dict[str, Any]:
    """One page of the history, the newest revision first: at most `limit`, those below `before` when it is given.

    Each revision names its author (the username, None when it is no account), its reason and its changes
    against the revision before it.  `active` is the newest number and `next_before` the cursor of the next page
    (None on the last).  A row whose values are not a JSON object is listed with no change and logged by its
    number: it does not empty the page.
    """
    active = conn.execute("SELECT max(revision) FROM admin_setting_revisions").fetchone()[0]
    where, params = ("WHERE r.revision < ? ", [before]) if before is not None else ("", [])
    rows = conn.execute(
        "SELECT r.revision, r.values_json, r.created_at, r.reason, u.username, "
        "(SELECT p.values_json FROM admin_setting_revisions p WHERE p.revision < r.revision "
        "ORDER BY p.revision DESC LIMIT 1) "
        "FROM admin_setting_revisions r LEFT JOIN users u ON u.id = r.author_id "
        f"{where}ORDER BY r.revision DESC LIMIT ?", (*params, limit + 1)).fetchall()
    page = rows[:limit]
    revisions = []
    for number, text, created_at, reason, username, previous_text in page:
        values = _load(text)
        previous = {} if previous_text is None else _load(previous_text)
        if values is None:
            logger.error(f"[settings] revision {number}: its values are not readable")
        changes = [] if values is None or previous is None else diff_values(previous, values)
        revisions.append({"revision": int(number), "created_at": created_at, "author": username,
                          "reason": reason, "changes": changes})
    return {"active": None if active is None else int(active), "revisions": revisions,
            "next_before": int(page[-1][0]) if len(rows) > limit else None}


def compare_revisions(conn: Any, from_revision: int, to_revision: int) -> list[dict[str, Any]]:
    """The changes from one revision to another.  Revision 0 is the state before any revision: no override.

    RevisionNotFound when a revision does not exist.
    """
    old: dict[str, str] | None = {} if from_revision == 0 else stored_values(conn, from_revision)
    new = stored_values(conn, to_revision)
    if old is None or new is None:
        raise RevisionNotFound(from_revision if old is None else to_revision)
    return diff_values(old, new)


def _candidate(revision: int, values: Mapping[str, str],
               leave_out: Sequence[str]) -> tuple[dict[str, Any], dict[str, str]]:
    """The overrides of `revision` without `leave_out`, typed as validate_settings reads them, and each name of
    `leave_out` that the revision does not hold.  The provider and its model are left out together (#1450)."""
    unknown = {name: f"is not in revision {revision}" for name in leave_out if name not in values}
    candidate = {key: _from_stored(key, text) for key, text in values.items() if key not in leave_out}
    if llm_choice.CHOICE_KEYS & set(leave_out) & set(values):
        candidate = {key: value for key, value in candidate.items() if key not in llm_choice.CHOICE_KEYS}
    if llm_choice.VISION_KEYS & set(leave_out) & set(values):      # the figures' pair goes together too (#1452)
        candidate = {key: value for key, value in candidate.items() if key not in llm_choice.VISION_KEYS}
    return candidate, unknown


def restore_plan(conn: Any, revision: int, leave_out: Sequence[str],
                 environ: Mapping[str, str] | None = None) -> dict[str, Any]:
    """What restoring `revision` would do, written nowhere (#1449): plan's answer for its overrides without `leave_out`.

    A name of `leave_out` the revision does not hold is an error on that name.  RevisionNotFound when no revision
    has the number.
    """
    values = stored_values(conn, revision)
    if values is None:
        raise RevisionNotFound(revision)
    candidate, unknown = _candidate(revision, values, leave_out)
    answer = plan(conn, candidate, environ)
    errors = shown_errors({**answer["errors"], **unknown})
    return {**answer, "errors": errors, "valid": not errors}


def restore(conn: Any, revision: int, *, leave_out: Sequence[str], expected_revision: int | None,
            author_id: str | None, reason: str) -> Written:
    """Append a revision holding the overrides of `revision` without `leave_out` (#1449, ADR-0150).

    The values come from the database, never from the caller, and are checked against today's registry, bounds
    and combinations: each refused name is named in a SettingsRejected, and nothing is written.  A name the
    registry no longer holds, or a value it now refuses, is refused unless `leave_out` names it: the deployment's
    value then applies.  The stored reason is `Restored from revision <n>`, then `: <reason>` when there is one.
    An identical set appends nothing (`Written.changed` is False).  RevisionNotFound when no revision has the number.
    """
    values = stored_values(conn, revision)
    if values is None:
        raise RevisionNotFound(revision)
    candidate, unknown = _candidate(revision, values, leave_out)
    _, refused = _check_fields(candidate)
    if refused or unknown:
        raise SettingsRejected({**refused, **unknown})
    prefix = f"Restored from revision {revision}"
    room = _MAX_REASON_CHARS - len(prefix) - 2
    if len(reason) > room:
        raise SettingsRejected({"reason": f"longer than {room} characters"})
    text = prefix + (f": {reason}" if reason else "")
    return save_checked(conn, candidate, expected_revision=expected_revision, author_id=author_id, reason=text)


def audit_detail(written: Written) -> dict[str, Any]:
    """What the audit trail records of a write that appended a revision (#1449): the two numbers, the reason (free
    text the administrator wrote) and each name whose override changed, as [old, new]; null: the deployment's value."""
    changes: dict[str, list[Any]] = {}
    for key in sorted(set(written.before) | set(written.after)):
        old, new = written.before.get(key), written.after.get(key)
        if old != new:
            changes[key] = [None if old is None else _read_value(key, old),
                            None if new is None else _read_value(key, new)]
    return {"saved_revision": written.revision, "previous_revision": written.previous, "reason": written.reason,
            "changes": changes}
