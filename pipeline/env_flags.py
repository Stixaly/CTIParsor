"""Single vocabulary for environment settings: boolean flags, integers, numbers.

Seven call sites each parsed their own flag differently — `== "1"`,
`in ("true","1","yes")`, `not in ("false","0","no")`, `!= "true"` — so
`ENABLE_CONSENSUS=1` left consensus off while `ENABLE_STIX_VERIFICATION=1`
turned verification on, and `api.run_config` recorded a third answer into the
bundle's provenance block.

Numeric settings additionally have a range: `ENV_NUMBER_BOUNDS` below is the
one table of (lo, hi, finitude required) for every numeric run knob (#1246).
The read helpers `env_bounded_int` / `env_bounded_float` apply it where the
value is read — out of range, non-finite ("nan"/"inf") or unparsable means one
warning and the default, never the value applied silently — and the rerun
override validation (api/run_config_overrides.py) applies the same table, so a
rerun asking for `LLM_PARALLELISM=1000` is a 400 naming the allowed range.
"""
from __future__ import annotations

import logging
import math
import os
from collections.abc import Callable
from dataclasses import dataclass
from typing import TypeVar, cast

logger = logging.getLogger(__name__)

_N = TypeVar("_N", int, float)

_TRUTHY: frozenset[str] = frozenset({"1", "true", "yes", "on"})
_FALSY: frozenset[str] = frozenset({"0", "false", "no", "off"})


@dataclass(frozen=True)
class NumberBound:
    """The range a numeric environment setting must stay within (#1246).

    `below_is_lo`: a value of the environment below the range is read as its low end, not as the default.  It is
    for a cap whose negative values already meant what 0 means (#1452): read as the default, a deployment that had
    turned the figures off would send them again.  An administrator's or a rerun's value is refused all the same."""

    lo: float
    hi: float
    integer: bool = False
    below_is_lo: bool = False

    def describe(self) -> str:
        """The range as plain text (`[1, 1000000]`, never scientific notation)."""
        def fmt(x: float) -> str:
            return str(int(x)) if float(x).is_integer() else f"{x:g}"
        return f"[{fmt(self.lo)}, {fmt(self.hi)}]"


#: The one range table of every numeric run knob (#1246).  Where models/config.py
#: declares bounds on its own models (CHUNK_MAX_CHARS 500-20000,
#: LLM_TEMPERATURE 0-2, LLM_TIMEOUT 10-600), the same numbers are kept here, so
#: the pipeline's direct env reads and the rerun validation share one source.
ENV_NUMBER_BOUNDS: dict[str, NumberBound] = {
    "LLM_PARALLELISM": NumberBound(1, 32, integer=True),
    # What one level of priority is worth in the queue (#683), up to a week.
    "QUEUE_PRIORITY_HEAD_START_MIN": NumberBound(1, 10_080, integer=True),
    "LLM_TIMEOUT": NumberBound(10, 600, integer=True),
    # The whole budget of the install diagnostic's model probe and image probe (#1444).
    "LLM_PROBE_TIMEOUT_S": NumberBound(1, 60),
    "VISION_PROBE_TIMEOUT_S": NumberBound(1, 60),
    # The budget of each step of the on-demand inference test (#1445), one step at a time.
    "INFERENCE_TEST_TIMEOUT_S": NumberBound(10, 300, integer=True),
    "LLM_RETRY_MAX_DELAY": NumberBound(1, 3_600, integer=True),
    "LLM_MAX_PROMPT_LENGTH": NumberBound(1_000, 2_000_000, integer=True),
    "LLM_DOC_MAX_PROMPT_LENGTH": NumberBound(1_000, 20_000_000, integer=True),
    "LLM_MAX_RESPONSE_LENGTH": NumberBound(100, 2_000_000, integer=True),
    "LLM_MAX_OUTPUT_TOKENS": NumberBound(1, 1_000_000, integer=True),
    "LLM_TEMPERATURE": NumberBound(0.0, 2.0),
    "LLM_SEED": NumberBound(0, 2**31 - 1, integer=True),
    # Options of the vLLM text calls (#1436).  top_p is above 0: a range has no excluded end, so 0.01 is its low
    # end.  vLLM reads a budget of -1 as unlimited: here that is the variable left unset.
    "VLLM_TOP_P": NumberBound(0.01, 1.0),
    "VLLM_TOP_K": NumberBound(1, 1_000_000, integer=True),
    "VLLM_THINKING_BUDGET_TOKENS": NumberBound(0, 1_000_000, integer=True),
    "CHECKPOINT_EVERY": NumberBound(1, 1_000, integer=True),
    "CHUNK_MAX_CHARS": NumberBound(500, 20_000, integer=True),
    "CHUNK_OVERLAP": NumberBound(0, 5_000, integer=True),
    "CYNER_CHUNK_CHARS": NumberBound(1, 20_000, integer=True),
    "CYNER_BATCH_SIZE": NumberBound(1, 128, integer=True),
    "GLINER_CHUNK_CHARS": NumberBound(1, 20_000, integer=True),
    "GLINER_BATCH_SIZE": NumberBound(1, 128, integer=True),
    "GLINER_THRESHOLD": NumberBound(0.0, 1.0),
    "SPACY_MAX_TEXT_CHARS": NumberBound(1, 100_000_000, integer=True),
    # What of a report's text is kept after ingestion: the offset passes cost memory per character.
    "MAX_REPORT_CHARS": NumberBound(1_000, 50_000_000, integer=True),
    # 0 reads no figure (#940).
    "FIGURES_MAX_READ": NumberBound(0, 100_000, integer=True, below_is_lo=True),
    # The vision budgets of Stage 1f (#1452): one call's timeout, the reads kept in flight.
    "VISION_TIMEOUT_S": NumberBound(1, 3_600),
    "VISION_CONCURRENCY": NumberBound(1, 32, integer=True),
    # Pages OCR'd per scanned PDF; 0 is no limit (#1225).
    "OCR_MAX_PAGES": NumberBound(0, 100_000, integer=True, below_is_lo=True),
    "TTP_HIGH_THRESHOLD": NumberBound(0.0, 1.0),
    "TTP_MEDIUM_THRESHOLD": NumberBound(0.0, 1.0),
    "TTP_TOP2_MARGIN": NumberBound(0.0, 1.0),
    "TTP_MAX_CANDIDATES": NumberBound(1, 100_000, integer=True),
    "TTP_CANDIDATES_PER_PASSAGE": NumberBound(1, 10_000, integer=True),
    "TTP_CANDIDATES_PER_CHUNK": NumberBound(1, 10_000, integer=True),
    "TTP_SELECT_MIN_QUOTE_WORDS": NumberBound(1, 100, integer=True),
    "TTP_SELECT_MAX_OUTPUT_TOKENS": NumberBound(0, 1_000_000, integer=True),  # 0 = unset
    "TTP_DEFINITION_CHARS": NumberBound(0, 100_000, integer=True, below_is_lo=True),  # 0 = the full text (#981)
    "TTP_HINT_CHARS": NumberBound(0, 100_000, integer=True, below_is_lo=True),        # 0 = the ceiling (#935)
    "STIX_VERIFY_MIN_RELS": NumberBound(1, 100_000, integer=True),
    "STIX_VERIFY_BATCH_SIZE": NumberBound(1, 10_000, integer=True),
    "TTP_VERIFY_MIN": NumberBound(1, 100_000, integer=True),
}


def bounded_number(name: str, raw: str) -> tuple[int | float | None, str | None]:
    """Parse *raw* against ENV_NUMBER_BOUNDS[name].

    Returns (value, None) when *raw* is a finite number inside the range —
    "nan" and "inf" parse as floats but are refused here — else (None, why),
    where *why* names the range so a warning or a 400 can quote it.
    """
    bound = ENV_NUMBER_BOUNDS.get(name)
    if bound is None:
        raise KeyError(f"{name} has no ENV_NUMBER_BOUNDS entry (#1246)")
    text = raw.strip()
    try:
        value: int | float = int(text) if bound.integer else float(text)
    except ValueError:
        return None, (f"is not an integer in {bound.describe()}" if bound.integer
                       else f"is not a number in {bound.describe()}")
    if isinstance(value, float) and not math.isfinite(value):
        return None, f"is not finite (nan/inf), allowed range {bound.describe()}"
    if not (bound.lo <= value <= bound.hi):
        return None, f"is outside the allowed range {bound.describe()}"
    return value, None


def number_bound_problem(name: str, raw: str) -> str | None:
    """Why *raw* is refused for the numeric setting *name*, or None when it is
    a finite in-range value (or blank, which means "unset").  No logging: the
    caller decides how to report it.  Names without a table entry are not
    numeric knobs and are never refused here."""
    if name not in ENV_NUMBER_BOUNDS:
        return None
    if not raw.strip():
        return None
    return bounded_number(name, raw)[1]


def env_bool(name: str, *, default: bool = False) -> bool:
    """Read *name* as a boolean, falling back to *default*.

    An unset variable and an unrecognised value both yield *default*.
    """
    raw = os.getenv(name)
    if raw is None:
        return default
    v = raw.strip().lower()
    if v in _TRUTHY:
        return True
    if v in _FALSY:
        return False
    # Unrecognised values fall back to the default rather than being treated as true,
    # so that CYNER_ENABLED=maybe leaves the stage at its default (off).
    return default


def env_int(name: str, *, default: int) -> int:
    """Read *name* as an integer, falling back to *default*.

    Unset or blank yields *default* silently.  A value that is not an integer
    yields *default* with a warning: a typo in .env then degrades one setting
    instead of stopping the process at import with a bare ValueError.
    """
    return _env_number(name, default, int, "an integer")


def env_float(name: str, *, default: float) -> float:
    """Read *name* as a number, falling back to *default* (see env_int)."""
    return _env_number(name, default, float, "a number")


def _env_number(name: str, default: _N, parse: Callable[[str], _N], expected: str) -> _N:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    try:
        value = parse(raw.strip())
        # float() reads "nan" and "inf": a NaN rate would pass every clamp (#886).
        if isinstance(value, float) and not math.isfinite(value):
            raise ValueError(raw)
    except ValueError:
        logger.warning("%s=%r is not %s — using the default %r", name, raw, expected, default)
        return default
    return value


def env_bounded(name: str, default: _N, lo: float, hi: float) -> _N:
    """Read *name* as a number that must be finite and within [lo, hi] (#1246).

    Out of range, non-finite ("nan"/"inf") or unparsable: one warning and the
    *default* — the value is never applied silently.  Unset or blank: the
    default, silently as env_int/env_float do.
    """
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    parse = cast("Callable[[str], _N]", int if isinstance(default, int) and not isinstance(default, bool) else float)
    try:
        value = parse(raw.strip())
        if isinstance(value, float) and not math.isfinite(value):
            raise ValueError(raw)
        if not (lo <= value <= hi):
            raise ValueError(raw)
    except ValueError:
        logger.warning("%s=%r is not a finite number in [%s, %s] — using the default %r",
                       name, raw, f"{lo:g}", f"{hi:g}", default)
        return default
    return value


def from_low_end(name: str, raw: str) -> str:
    """*raw*, or the low end of the range as text when it is an integer below it and the
    setting reads it so (NumberBound.below_is_lo, #1452)."""
    bound = ENV_NUMBER_BOUNDS.get(name)
    if bound is None or not bound.below_is_lo:
        return raw
    try:
        return str(int(bound.lo)) if int(raw.strip()) < bound.lo else raw
    except ValueError:
        return raw


def env_bounded_int(name: str, *, default: int) -> int:
    """env_int bounded by ENV_NUMBER_BOUNDS[name] (#1246): the range table is the
    single source, the call site only names the variable and its default."""
    bound = ENV_NUMBER_BOUNDS[name]
    raw = os.environ.get(name, "")
    if from_low_end(name, raw) != raw:
        return int(bound.lo)
    return env_bounded(name, default, bound.lo, bound.hi)


def env_bounded_float(name: str, *, default: float) -> float:
    """env_float bounded by ENV_NUMBER_BOUNDS[name] (#1246)."""
    bound = ENV_NUMBER_BOUNDS[name]
    return env_bounded(name, default, bound.lo, bound.hi)
