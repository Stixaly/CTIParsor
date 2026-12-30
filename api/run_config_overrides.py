"""The allow-list of `run_config_overrides` for a rerun (POST /api/jobs/{id}/rerun, #690).

A rerun may tune the knobs of the pipeline for its own run only.  The request's
`run_config_overrides` is a JSON object of environment-variable names to values;
every name must be in `RERUN_OVERRIDABLE_ENV` below, and every name of that list
must be an `env <NAME>` entry of `contract/config.json` — the allow-list is
checked against the contract at import, so the two cannot drift apart, and a
variable the contract does not know is refused with the others.

What the list never holds, by the `_FORBIDDEN_NAME` guard (also asserted at
import): anything that could name a credential, an address, a path, a file or
a command.  The values are applied the only way they ever are here: as
`os.environ` entries of the isolated worker subprocess (api/worker.py), never
in a shell, never as a path, never as a URL.  Values are JSON scalars only —
and a value for one of the numeric knobs must also be a finite number inside
that knob's range of `pipeline.env_flags.ENV_NUMBER_BOUNDS` (#1246): `"nan"`,
`0` for a chunk size or `1000` for LLM_PARALLELISM is refused with the range
named in the 400, never applied to the worker's environment.
"""
from __future__ import annotations

import functools
import json
import math
import os
import re
from pathlib import Path
from typing import Any

from api.logging_config import get_logger
from pipeline.env_flags import ENV_NUMBER_BOUNDS, number_bound_problem

logger = get_logger(__name__)

_CONTRACT = Path(__file__).resolve().parent.parent / "contract" / "config.json"

#: The environment variables a rerun may override.  Deliberately the analysis
#: knobs only — thresholds, stage switches, chunk sizes — not the provider or
#: model names, not anything about hosts, paths, credentials or commands.
RERUN_OVERRIDABLE_ENV: frozenset[str] = frozenset({
    # LLM sampling and bounds (Stage 3)
    "LLM_TEMPERATURE", "LLM_SEED", "LLM_PARALLELISM", "LLM_MAX_OUTPUT_TOKENS",
    "LLM_TIMEOUT", "LLM_MAX_PROMPT_LENGTH", "LLM_MAX_RESPONSE_LENGTH",
    "VLLM_TOP_P", "VLLM_TOP_K", "VLLM_THINKING_BUDGET_TOKENS",
    # Chunking and checkpointing
    "CHECKPOINT_EVERY", "CHUNK_MAX_CHARS", "CHUNK_OVERLAP",
    # NER stages 2d/2e and their filters
    "GLINER_ENABLED", "GLINER_THRESHOLD", "GLINER_BATCH_SIZE", "GLINER_CHUNK_CHARS", "GLINER_ENTITY_TYPES",
    "CYNER_ENABLED", "CYNER_BATCH_SIZE", "CYNER_CHUNK_CHARS",
    "NER_PRECISION_FILTERS", "SPACY_MAX_TEXT_CHARS",
    # Optional stages and verification gates
    "ENABLE_CONSENSUS", "ENABLE_DOCUMENT_LEVEL_RELATIONS", "ENABLE_STIX_VERIFICATION", "ENABLE_TTP_VERIFICATION",
    "TTP_MODE", "TTP_HIGH_THRESHOLD", "TTP_MEDIUM_THRESHOLD", "TTP_TOP2_MARGIN", "TTP_MAX_CANDIDATES",
    "TTP_KEYWORD_GATE", "TTP_CANDIDATES_PER_PASSAGE", "TTP_CANDIDATES_PER_CHUNK",
    "TTP_SELECT_MIN_QUOTE_WORDS", "TTP_SELECT_MAX_OUTPUT_TOKENS",
    "TTP_PARENT_FALLBACK", "TTP_DEFINITION_CHARS", "TTP_HINT_CHARS",
    "STIX_VERIFY_MIN_RELS", "STIX_VERIFY_BATCH_SIZE", "TTP_VERIFY_MIN",
    # Stage 2 filters, enrichment and figure reads
    "GAZETTEER_POLICY", "BENIGN_IOC_FILTER", "CVE_ENRICHMENT", "OCR_LANG", "FIGURES_MAX_READ",
    # An ablation: which stages the run skips (validated against the stage ids by RunOptions)
    "PIPELINE_DISABLED_STAGES",
})

#: Names no override may ever carry, whatever the allow-list says: a credential,
#: an address, a path, a file or a command is not a run knob.  Matched on whole
#: underscore-separated words, so a count like LLM_MAX_OUTPUT_TOKENS is not
#: mistaken for a token.  Asserted against `RERUN_OVERRIDABLE_ENV` at import and
#: by tests/test_rerun_compare.py.
_FORBIDDEN_NAME = re.compile(
    r"(^|_)(KEY|TOKEN|SECRET|PASSWD|PASSWORD|CREDENTIAL|URL|URI|HOST|PROXY|ADDRESS|ADDR|PORT|BIND|DIR|PATH|FILE|"
    r"CMD|COMMAND|SHELL|EXEC|SCRIPT|DATABASE|DB|BACKUP|CAPTURE|EGRESS|CORS|ROLE|IMAGE|PROVIDER|MODEL)($|_)",
    re.IGNORECASE,
)

if any(_FORBIDDEN_NAME.search(name) for name in RERUN_OVERRIDABLE_ENV):
    raise RuntimeError("an overridable variable looks like a credential, address, path or command")

#: The longest override value accepted, and the control characters refused in
#: one: the value only ever reaches `os.environ` of the worker subprocess.
_MAX_VALUE_CHARS = 256


class OverridesRejected(ValueError):
    """The request's `run_config_overrides` is not a whitelist-clean object.

    `rejected` lists the keys the allow-list refused (unknown, or not an `env`
    entry of the contract); `reason` says what was wrong with the rest.
    """

    def __init__(self, rejected: list[str], reason: str = "") -> None:
        self.rejected = sorted(rejected)
        self.reason = reason
        super().__init__(reason or f"rejected override keys: {', '.join(self.rejected)}")


@functools.cache
def contract_env_names() -> frozenset[str]:
    """Every `env <NAME>` entry of contract/config.json, read once."""
    entries = json.loads(_CONTRACT.read_text(encoding="utf-8"))["entries"]
    return frozenset(key[4:] for key in entries if key.startswith("env "))


def allowed_override_names() -> list[str]:
    """The sorted allow-list, as the API names it in a 400's answer."""
    return sorted(RERUN_OVERRIDABLE_ENV)


def _clean_value(value: Any) -> str:
    """The override's value as the environment string; ValueError when the
    value is not a scalar or holds a control character."""
    if isinstance(value, bool):
        return "1" if value else "0"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError(f"{value!r} is not a finite number")
        return repr(value)
    if isinstance(value, str):
        if len(value) > _MAX_VALUE_CHARS:
            raise ValueError(f"longer than {_MAX_VALUE_CHARS} characters")
        if any(ord(c) < 0x20 or ord(c) == 0x7F for c in value):
            raise ValueError("holds a control character")
        return value
    raise ValueError(f"a {type(value).__name__}, not a scalar (string, number or boolean)")


def _range_problem(name: str, value: str) -> str | None:
    """Why *value* is refused for the numeric knob *name* (#1246), or None.

    The value must be a finite number inside the name's ENV_NUMBER_BOUNDS
    range — a string `"nan"` passes `_clean_value` but is refused here, and so
    is `"1000"` for LLM_PARALLELISM or `"0"` for a chunk size.  The problem
    text names the range, so the 400's `reason` quotes it.  A name without a
    table entry is not a numeric knob; a blank value means "unset"."""
    if name not in ENV_NUMBER_BOUNDS:
        return None
    return number_bound_problem(name, value)


def validate_run_config_overrides(raw: Any) -> dict[str, str]:
    """The overrides of a rerun request, as {env name: string value}.

    Raises OverridesRejected when the body is not a JSON object, when a key is
    not in the allow-list (or the allow-list and the contract disagree on it),
    when a value is not a clean scalar, or when a numeric knob's value is not
    a finite number inside its ENV_NUMBER_BOUNDS range (#1246).  The rejected
    keys are named, so the caller answers 400 with the list instead of a bare
    refusal.
    """
    if not isinstance(raw, dict):
        raise OverridesRejected([], "run_config_overrides must be a JSON object of variable names to values")
    contract = contract_env_names()
    unknown_contract = sorted(n for n in RERUN_OVERRIDABLE_ENV if n not in contract)
    if unknown_contract:
        # The allow-list drifted from the contract: refuse everything rather than
        # apply a variable the contract does not know.
        raise OverridesRejected(unknown_contract, "the allow-list names variables contract/config.json does not")
    rejected: list[str] = []
    reason = ""
    clean: dict[str, str] = {}
    for key, value in raw.items():
        if not isinstance(key, str) or key not in RERUN_OVERRIDABLE_ENV:
            rejected.append(key if isinstance(key, str) else json.dumps(key))
            continue
        try:
            clean[key] = _clean_value(value)
        except ValueError as exc:
            rejected.append(key)
            reason = f"{key}: {exc}"
            continue
        # #1246: a numeric knob's value must also be finite and inside its
        # range — refused here with the range named, never stored, never
        # applied to the worker's environment.
        problem = _range_problem(key, clean[key])
        if problem:
            rejected.append(key)
            reason = f"{key}={clean[key]!r} {problem}"
    if rejected:
        raise OverridesRejected(rejected, reason)
    return clean


def stored_overrides_json(overrides: dict[str, str]) -> str:
    """The `jobs.run_config_overrides_json` value: ASCII JSON, so a NUL or a
    lone surrogate in a value is an escape PostgreSQL accepts."""
    return json.dumps(overrides, ensure_ascii=True, sort_keys=True)


def parse_stored_overrides(raw: str | None) -> dict[str, str]:
    """What the worker reads back from `jobs.run_config_overrides_json`, re-validated:
    a row written by anything else must not reach the environment either.  {} when
    there is nothing, OverridesRejected when the stored value is not clean."""
    if not raw:
        return {}
    parsed = json.loads(raw)
    return validate_run_config_overrides(parsed)


def apply_run_overrides(job_id: str) -> None:
    """Apply the job's `run_config_overrides_json` to this subprocess's environment (#690).

    The overrides were validated against the allow-list when the rerun was
    created; they are validated again here — a row written by anything else must
    not reach the environment either — and they only ever become `os.environ`
    entries of this isolated worker process: never a shell argument, never a
    path, never a URL.  An invalid stored value raises, which fails the job loudly
    rather than running it with a value the allow-list refused.  Applied after the
    job's revision of the administrable settings (api/admin_settings.py, #1447),
    so an override wins over it."""
    from api.db import get_conn

    with get_conn() as conn:
        row = conn.execute("SELECT run_config_overrides_json FROM jobs WHERE id=?", (job_id,)).fetchone()
    if not row or not row["run_config_overrides_json"]:
        return
    overrides = parse_stored_overrides(row["run_config_overrides_json"])
    for name, value in overrides.items():
        os.environ[name] = value
    logger.info(f"[rerun] job {job_id}: run_config_overrides applied to this worker: "
                f"{', '.join(sorted(overrides))}")
