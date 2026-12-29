"""Stage 3: LLM extraction of threat-intelligence entities and relationships.

Each chunk of a report is sent to the configured provider (LLM_PROVIDER: anthropic,
mistral, gemini, ollama, lmstudio or vllm) with a system prompt.  The JSON answer
is parsed into an LLMEnrichmentResult: malware, threat actors, TTPs, relationships
with their dates, and the IoC associations.  The Pydantic models in this module
define the expected shape of an answer.  Text is sanitised before it enters a
prompt (_sanitize_text_for_prompt()), and a failed call is retried with tenacity.
The document-level relationship pass and the provider clients live here too.
"""

import hashlib
import json
import os
import re
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from datetime import datetime
from functools import lru_cache
from typing import TYPE_CHECKING, Any, cast

import anthropic
from dotenv import load_dotenv
from pydantic import BaseModel, ConfigDict, Field, ValidationError
from tenacity import RetryError, retry, retry_if_exception, stop_after_attempt, stop_after_delay, wait_exponential
from tenacity.wait import wait_base

# Initialize logging
from api.logging_config import get_logger
from models.schemas import (
    AssertionPolarity,
    AssertionStatus,
    EntityType,
    EvidenceLabel,
    RawEntity,
    assertion_doubt,
    coerce_assertion,
    epoch_backed_by,
)
from pipeline import attack_data, decisions
from pipeline.coref import CorefNote, chunk_notes_enabled, coref_enabled, coref_setting, rests_on_ambiguous
from pipeline.coref import resolve as resolve_coref
from pipeline.env_flags import env_bool, env_bounded_int, env_int
from pipeline.llm_parse import (
    DATA_RULE,
    SPOTLIGHT_RULE,
    JsonScan,
    ScanExhausted,
    array_root_constrained,
    effective_response_schema,
    fit_report,
    fit_report_kept,
    json_constraint_enabled,
    json_constraint_path,
    model_response_schema,
    parse_numbered_claims,
    provider_json_constraint,
    quoted_name,
    response_schema_ctx,
    strip_reasoning,
)
from pipeline.llm_providers import DEFAULT_ANTHROPIC_MODEL as _DEFAULT_ANTHROPIC_MODEL
from pipeline.llm_providers import PROVIDER_MODEL_ENV as _PROVIDER_MODEL_ENV
from pipeline.partial_reads import PartialRead, partial_read
from pipeline.redact import describe_error, safe_url
from pipeline.stage3f_ttp_select import TtpReview
from pipeline.stix_rel_spec import (
    all_relationship_verbs,
    allowed_verbs_between,
    specific_verbs_between,
    stix_type_for_entity_type,
)
from pipeline.temporal import (
    ROLES as _TIME_ROLES,
)
from pipeline.temporal import (
    Anchor,
    DocumentTime,
    TemporalAssertion,
    check_assertions,
    merge_times,
    status_counts,
)
from pipeline.vllm_options import vllm_extra_body, vllm_text_extra_body, vllm_text_options

if TYPE_CHECKING:
    from pipeline.object_mentions import MentionIndex

logger = get_logger(__name__)

# Stage 3b and 3c are imported lazily inside functions to avoid circular imports

load_dotenv()

# ---------------------------------------------------------------------------
# Retry configuration for LLM calls
# ---------------------------------------------------------------------------
_MAX_RETRIES = 3
_RETRY_WAIT = wait_exponential(multiplier=1, min=2, max=10)
# Total time for one call, retries included (issue #968).  tenacity checks it
# once an attempt has failed, so a fixed bound below LLM_TIMEOUT would forbid
# any retry after a timeout: the default scales with LLM_TIMEOUT (whose own
# default, 120, is read again here because _LLM_TIMEOUT is defined further down).
# Both reads are bounded (#1246): a 0/negative delay or a timeout outside [10, 600]
# warns and falls back to the default instead of being applied silently.
_RETRY_MAX_DELAY = env_bounded_int("LLM_RETRY_MAX_DELAY",
                                  default=_MAX_RETRIES * env_bounded_int("LLM_TIMEOUT", default=120))
_RETRY_STOP = stop_after_attempt(_MAX_RETRIES) | stop_after_delay(_RETRY_MAX_DELAY)
# A Retry-After header is obeyed, but never for longer than this (seconds).
_RETRY_AFTER_CAP = 30

# openai is optional (only the OpenAI-compatible providers need it), so its
# error classes are looked up only when the package is there.  Its timeout and
# connection errors are not subclasses of the builtin ones (issue #968).
try:
    import openai as _openai
except ImportError:
    _openai = None                # type: ignore[assignment]

_RETRY_CONNECTION_ERRORS = (anthropic.APIConnectionError, ConnectionError, TimeoutError) + (
    (_openai.APIConnectionError,) if _openai else ())            # the Timeout errors are subclasses
_RETRY_STATUS_ERRORS = (anthropic.APIStatusError,) + ((_openai.APIStatusError,) if _openai else ())
# Retried status codes: 408, 409, 429 and every 5xx.  Any other 4xx (a bad
# request, a bad key, an unknown model, a payload too large) fails the same way
# on every attempt, so it is not retried.
_RETRY_STATUS_CODES = (408, 409, 429)


def _is_retryable(exc: BaseException) -> bool:
    """True for a dropped or timed-out connection and for the statuses above."""
    if isinstance(exc, _RETRY_CONNECTION_ERRORS):
        return True
    if isinstance(exc, _RETRY_STATUS_ERRORS):
        code = getattr(exc, "status_code", 0)
        return code in _RETRY_STATUS_CODES or code >= 500
    return False


def _retry_after(exc: BaseException | None) -> float | None:
    """The Retry-After header of `exc` in seconds, or None when there is none
    or it is not a number (an HTTP date is not read)."""
    headers = getattr(getattr(exc, "response", None), "headers", None) or {}
    value = headers.get("retry-after")
    if value is None:
        return None
    try:
        seconds = float(value)
    except (TypeError, ValueError):
        return None
    return seconds if seconds >= 0 else None          # nan fails the test too


class _RetryAfterOrBackoff(wait_base):
    """_RETRY_WAIT, unless the server said how long to wait (Retry-After)."""

    def __init__(self, fallback):
        self.fallback = fallback

    def __call__(self, retry_state) -> float:
        seconds = _retry_after(retry_state.outcome.exception())
        if seconds is None:
            return self.fallback(retry_state)
        return min(seconds, _RETRY_AFTER_CAP)


def _count_retry(retry_state) -> None:
    """Counts a new attempt in llm_stats and says why it is made."""
    exc = retry_state.outcome.exception()
    status = getattr(exc, "status_code", None)
    reason = f"HTTP {status}" if status else type(exc).__name__
    llm_stats.bump("provider_retries")
    logger.warning(f"LLM call retry {retry_state.attempt_number + 1}/{_MAX_RETRIES} after {reason}, "
                   f"waiting {retry_state.next_action.sleep:.0f}s")

# ---------------------------------------------------------------------------
# Input/Output length limits for LLM calls
# ---------------------------------------------------------------------------
# Maximum prompt length (characters) to prevent overly large requests.
# Bounded (#1246): a negative or zero LLM_MAX_PROMPT_LENGTH would cut the END of
# the prompt (`text[:max_length]`), so it warns and keeps the default instead.
_MAX_PROMPT_LENGTH = env_bounded_int("LLM_MAX_PROMPT_LENGTH", default=32000)
# Separate, much larger ceiling for the document-level relation pass (ADR-0057)
# — that call reads the WHOLE report, not a ~3000-char chunk, and 32000 chars
# would truncate away most of a typical report before the model even sees the
# entity list at the end of the prompt. 300000 chars (~75-100k tokens with
# headroom for the system prompt, entity list and output) comfortably covers
# every report seen in this corpus (largest so far: ~110k chars) while staying
# well inside Claude's context window. A provider with a much smaller context
# (a local Ollama model, say) should lower this via LLM_DOC_MAX_PROMPT_LENGTH
# rather than rely on the default — this feature was validated against
# Anthropic only.
_DOC_MAX_PROMPT_LENGTH = env_bounded_int("LLM_DOC_MAX_PROMPT_LENGTH", default=300000)

# What the last enrich_document_relations() call read under that ceiling: a
# PartialRead when the ceiling cut the report, None when the whole report fit.
# Per call, so a parallel chunk pass cannot mix runs (#940, ADR-0110).
_doc_read: ContextVar[PartialRead | None] = ContextVar("stage3_doc_read", default=None)


def document_partial_read() -> PartialRead | None:
    """The LLM_DOC_MAX_PROMPT_LENGTH cut of the last document-level pass, or None."""
    return _doc_read.get()


@dataclass(frozen=True)
class DocumentPassOutcome:
    """What became of one document-level pass (#1403): an empty result alone does
    not say whether the model found nothing or was never heard."""
    kind: str
    reason: str = ""
    proposed: int = 0           # relationships read in the answer, before any check
    answer_cut: bool = False    # the answer was stopped at an output limit

    @property
    def made_a_call(self) -> bool:
        """The provider was asked: there was something to ask, and someone to ask."""
        return self.kind not in (DOC_NO_ENTITIES, DOC_PROVIDER_NOT_READY)

    @property
    def answered(self) -> bool:
        """The model's answer was read, whatever it holds."""
        return self.kind in (DOC_RELATIONSHIPS, DOC_NONE_FOUND, DOC_ALL_REMOVED)


# The kinds: no call made...
DOC_NO_ENTITIES = "no_entities"
DOC_PROVIDER_NOT_READY = "provider_not_ready"
# ...a call without a usable answer...
DOC_REQUEST_FAILED = "request_failed"
DOC_EMPTY_ANSWER = "empty_answer"
DOC_UNREADABLE = "unreadable_answer"
# ...and an answer that was read.
DOC_NONE_FOUND = "none_found"
DOC_ALL_REMOVED = "all_removed"
DOC_RELATIONSHIPS = "relationships"

# A "relationships" list that holds something, in an answer from which none was read
# (JSON's own white space).
_SOME_RELATIONSHIP = re.compile(r'"relationships"[ \t\r\n]*:[ \t\r\n]*\[[ \t\r\n]*[^ \t\r\n\]]')

# The same list, given empty and closed.
_NO_RELATIONSHIP = re.compile(r'"relationships"[ \t\r\n]*:[ \t\r\n]*\[[ \t\r\n]*\]')

_doc_outcome: ContextVar[DocumentPassOutcome | None] = ContextVar("stage3_doc_outcome", default=None)


def document_pass_outcome() -> DocumentPassOutcome | None:
    """What became of the last document-level pass; None when none ran to its end."""
    return _doc_outcome.get()


# Maximum response length (characters) to prevent overly large responses.
#
# This cap TRUNCATES the string, so a value below what the token ceiling allows
# turns a complete, valid reply into invalid JSON and loses the whole chunk.
# Measured on GREYVIBE under the ADR-0028 contract: the model returned 23,324
# valid characters and this guard cut them to 16,000.  It must therefore stay
# above `_MAX_OUTPUT_TOKENS` x ~4 characters per token; the two are raised
# together or not at all.
_MAX_RESPONSE_LENGTH = env_bounded_int("LLM_MAX_RESPONSE_LENGTH", default=48000)
# Output token ceiling.  ADR-0028 gave every TTP a verbatim `evidence_text`
# sentence, which roughly doubles the size of a TTP-heavy response: measured on
# GREYVIBE, the reply hit the previous 4096 ceiling at 14,812 characters and was
# cut off mid-object, losing the WHOLE chunk — TTPs, relationships and malware
# families alike, because a truncated JSON body salvages poorly.  Raised in
# proportion to the payload the new contract adds.
_MAX_OUTPUT_TOKENS = env_bounded_int("LLM_MAX_OUTPUT_TOKENS", default=8192)

# Minimum prompt length to ensure meaningful input
_MIN_PROMPT_LENGTH = 100


_CONTROL_CHARS = re.compile(r'[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]')
# Zero-width characters, direction marks, bidi embeddings/overrides/isolates and
# the BOM: invisible to the analyst, able to hide or reorder what the model reads.
_INVISIBLE_CHARS = re.compile('[\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]')
# Strings a chat template turns into control tokens.  vLLM renders the template
# to text and tokenizes it whole, so `<|im_end|>` written in a report becomes the
# real end-of-turn token and `<|im_start|>system` opens a system turn (checked
# on the Qwen3.8 server, 2026-10-03; `<think>` and `<tool_call>` are single
# tokens too).  Ollama and LM Studio template the same way.
_CHAT_MARKUP = re.compile(
    r'<\|[^<>|\s]{1,64}\|>'
    r'|</?(?:think|tool_call|tool_response|start_of_turn|end_of_turn|s)>'
    r'|\[/?INST\]|<</?SYS>>',
    re.IGNORECASE,
)


def _defuse(match: re.Match) -> str:
    """`<|im_start|>` -> `< |im_start|>`: still readable, no longer the token."""
    s = match.group(0)
    return s[0] + " " + s[1:]


def _sanitize_text_for_prompt(text: str, max_length: int = 10000) -> str:
    """
    Prepare the user message for the model without deleting intelligence.

    Removes control and invisible characters and defuses chat-template markup;
    the report itself reaches the model between spotlighting markers
    (`llm_parse.fit_report`), which is the defence against instructions in it.
    Counts what it changed in llm_stats.

    Args:
        text: The raw text to sanitize
        max_length: Maximum length of the sanitized text

    Returns:
        The text as the model should see it
    """
    if not text:
        return ""

    # Truncate to max length first
    text = text[:max_length]

    text = _CONTROL_CHARS.sub('', text)
    text, n = _INVISIBLE_CHARS.subn('', text)
    if n:
        llm_stats.bump("prompt_invisible_chars_removed", n)
    text, n = _CHAT_MARKUP.subn(_defuse, text)
    if n:
        llm_stats.bump("prompt_chat_markup_defused", n)

    # NOTE: backslashes are intentionally NOT escaped.  The previous
    # `text.replace('\\', '\\\\')` corrupted every Windows path in the report
    # (C:\Windows → C:\\Windows) as seen by the model, which also broke Stage 3b's
    # "does this name appear in the source text" check.  The text is placed into a
    # plain message body, not into JSON or a code context, so escaping has no
    # security value here — only corruption.

    # Nothing else is removed (ADR-0074).  HTML tags used to be stripped and
    # four "injection" phrasings replaced by [REDACTED]: that deleted
    # `<iframe src=…>` (an IoC), redacted from "ignore" to "prior" in a line
    # describing execution guardrails (T1480), and let a synonym, another
    # language or an invisible character through.

    # Normalize whitespace while PRESERVING line structure.  The system prompt
    # instructs the model to use Markdown layout (headers, tables, bullet lists)
    # to locate IoC sections, attribution tables, and TTP lists — so newlines
    # must survive.  Collapsing everything to single spaces (the previous
    # behaviour) flattened the document and stripped that structure.
    text = re.sub(r'[^\S\n]+', ' ', text)    # collapse runs of spaces/tabs, keep \n
    text = re.sub(r' *\n *', '\n', text)     # trim spaces hugging line breaks
    text = re.sub(r'\n{3,}', '\n\n', text)   # cap blank-line runs at one
    text = text.strip()

    return text

# ---------------------------------------------------------------------------
# Provider selection — set LLM_PROVIDER in .env
#
#   anthropic  (default) — Claude via Anthropic API
#   gemini               — Google Gemini via OpenAI compatible API
#   mistral              — Mistral AI API  (OpenAI-compatible endpoint)
#   ollama               — Self-hosted or remote Ollama (OpenAI-compatible)
#   lmstudio             — Self-hosted LM Studio (OpenAI-compatible)
#   vllm                 — Self-hosted vLLM (OpenAI-compatible)
#
# Each provider is independently configurable via env vars (see .env.example).
# ---------------------------------------------------------------------------

_PROVIDER = os.environ.get("LLM_PROVIDER", "anthropic").lower()

#: (provider, model) for the text in this context, over the process's own (#1450): a process that
#: serves several analyses (the API, the queue loop) reads the pair of one without touching os.environ.
_TEXT_CHOICE: ContextVar[tuple[str, str] | None] = ContextVar("text_choice", default=None)


@contextmanager
def text_choice(choice: tuple[str, str] | None) -> Iterator[None]:
    """Use `choice` (provider, model) for the text inside this block; None keeps the process's own."""
    token = _TEXT_CHOICE.set(tuple(choice) if choice else None)  # type: ignore[arg-type]
    try:
        yield
    finally:
        _TEXT_CHOICE.reset(token)


def chosen_text() -> tuple[str, str] | None:
    """The (provider, model) of the context, None when the process's own applies."""
    return _TEXT_CHOICE.get()


def text_provider() -> str:
    """The provider of the text here: the context's choice, else LLM_PROVIDER as read at import."""
    chosen = _TEXT_CHOICE.get()
    return chosen[0] if chosen is not None else _PROVIDER



# --- Lazy client initialization ---
_anthropic_client = None
_mistral_client = None
_ollama_client = None
_gemini_client = None
_lmstudio_client = None
_vllm_client = None
_OPENAI_SDK_AVAILABLE = False

try:
    from openai import OpenAI as _OpenAIClient
    _OPENAI_SDK_AVAILABLE = True
except ImportError:
    _OpenAIClient = None          # type: ignore[assignment,misc]


def _get_anthropic_client():
    """Lazily initialize and return Anthropic client."""
    global _anthropic_client
    if _anthropic_client is None:
        _anthropic_key = os.environ.get("ANTHROPIC_API_KEY", "").strip()
        _ANTHROPIC_MODEL = os.environ.get("ANTHROPIC_MODEL", _DEFAULT_ANTHROPIC_MODEL)
        if _anthropic_key:
            _anthropic_client = anthropic.Anthropic(api_key=_anthropic_key)
            return _anthropic_client
        return None
    return _anthropic_client


def _get_mistral_client():
    """Lazily initialize and return Mistral client."""
    global _mistral_client
    if _mistral_client is None:
        _mistral_key = os.environ.get("MISTRAL_API_KEY", "").strip()
        _MISTRAL_MODEL = os.environ.get("MISTRAL_MODEL", "mistral-small-latest")
        if _OPENAI_SDK_AVAILABLE and _mistral_key and _OpenAIClient is not None:
            _mistral_client = _OpenAIClient(api_key=_mistral_key, base_url="https://api.mistral.ai/v1")
            return _mistral_client
        return None
    return _mistral_client


def _get_ollama_client():
    """Lazily initialize and return Ollama client."""
    global _ollama_client
    if _ollama_client is None:
        _ollama_base = os.environ.get("OLLAMA_BASE_URL", "http://localhost:11434").rstrip("/")
        _OLLAMA_MODEL = os.environ.get("OLLAMA_MODEL", "llama3.2")
        # The SDK needs a value even when the server checks none: the placeholder
        # stays unless OLLAMA_API_KEY is set.
        _ollama_key = os.environ.get("OLLAMA_API_KEY", "").strip() or "ollama"
        if _OPENAI_SDK_AVAILABLE and _OpenAIClient is not None:
            _ollama_client = _OpenAIClient(api_key=_ollama_key, base_url=f"{_ollama_base}/v1")
            return _ollama_client
        return None
    return _ollama_client


def _get_gemini_client():
    """Lazily initialize and return Gemini client via OpenAI compat layer."""
    global _gemini_client
    if _gemini_client is None:
        _gemini_key = os.environ.get("GEMINI_API_KEY", "").strip()
        if _OPENAI_SDK_AVAILABLE and _gemini_key and _OpenAIClient is not None:
            _gemini_client = _OpenAIClient(api_key=_gemini_key, base_url="https://generativelanguage.googleapis.com/v1beta/openai/")
            return _gemini_client
        return None
    return _gemini_client


def _get_lmstudio_client():
    """Lazily initialize and return LM Studio client."""
    global _lmstudio_client
    if _lmstudio_client is None:
        _lmstudio_base = os.environ.get("LMSTUDIO_BASE_URL", "http://localhost:1234").rstrip("/")
        # The placeholder stays unless LMSTUDIO_API_KEY is set (see _get_ollama_client).
        _lmstudio_key = os.environ.get("LMSTUDIO_API_KEY", "").strip() or "lmstudio"
        if _OPENAI_SDK_AVAILABLE and _OpenAIClient is not None:
            _lmstudio_client = _OpenAIClient(api_key=_lmstudio_key, base_url=f"{_lmstudio_base}/v1")
            return _lmstudio_client
        return None
    return _lmstudio_client


def _get_vllm_client():
    """Lazily initialize and return vLLM client."""
    global _vllm_client
    if _vllm_client is None:
        _vllm_base = os.environ.get("VLLM_BASE_URL", "http://localhost:8000").rstrip("/")
        # The placeholder stays unless VLLM_API_KEY is set (see _get_ollama_client).
        _vllm_key = os.environ.get("VLLM_API_KEY", "").strip() or "vllm"
        if _OPENAI_SDK_AVAILABLE and _OpenAIClient is not None:
            _vllm_client = _OpenAIClient(api_key=_vllm_key, base_url=f"{_vllm_base}/v1")
            return _vllm_client
        return None
    return _vllm_client


def _get_provider_diagnostics():
    """Run startup diagnostics for provider configuration."""
    # One branch per LLM_PROVIDER. Each branch logs a warning when the provider cannot be
    # used (a missing key or SDK), and an info line with the endpoint and model otherwise.
    # The OpenAI-compatible providers need the `openai` package. Nothing is called here.
    if _PROVIDER == "anthropic":
        _anthropic_key = os.environ.get("ANTHROPIC_API_KEY", "").strip()
        if not _anthropic_key:
            logger.warning("LLM_PROVIDER=anthropic but ANTHROPIC_API_KEY not set — stage 3 will be skipped.")
    elif _PROVIDER == "gemini":
        _gemini_key = os.environ.get("GEMINI_API_KEY", "").strip()
        if not _OPENAI_SDK_AVAILABLE:
            logger.warning("LLM_PROVIDER=gemini requires the 'openai' package: pip install openai")
        elif not _gemini_key:
            logger.warning("LLM_PROVIDER=gemini but GEMINI_API_KEY not set — stage 3 will be skipped.")
        else:
            _GEMINI_MODEL = os.environ.get("GEMINI_MODEL", "gemini-2.5-pro")
            logger.info(f"LLM_PROVIDER=gemini — model: {_GEMINI_MODEL}")
    elif _PROVIDER == "mistral":
        _mistral_key = os.environ.get("MISTRAL_API_KEY", "").strip()
        if not _OPENAI_SDK_AVAILABLE:
            logger.warning("LLM_PROVIDER=mistral requires the 'openai' package: pip install openai")
        elif not _mistral_key:
            logger.warning("LLM_PROVIDER=mistral but MISTRAL_API_KEY not set — stage 3 will be skipped.")
        else:
            _MISTRAL_MODEL = os.environ.get("MISTRAL_MODEL", "mistral-small-latest")
            logger.info(f"LLM_PROVIDER=mistral — model: {_MISTRAL_MODEL}")
    elif _PROVIDER == "ollama":
        if not _OPENAI_SDK_AVAILABLE:
            logger.warning("LLM_PROVIDER=ollama requires the 'openai' package: pip install openai")
        else:
            _ollama_base = os.environ.get("OLLAMA_BASE_URL", "http://localhost:11434").rstrip("/")
            _OLLAMA_MODEL = os.environ.get("OLLAMA_MODEL", "llama3.2")
            logger.info(f"LLM_PROVIDER=ollama — endpoint: {safe_url(_ollama_base)} — model: {_OLLAMA_MODEL}")
    elif _PROVIDER == "lmstudio":
        if not _OPENAI_SDK_AVAILABLE:
            logger.warning("LLM_PROVIDER=lmstudio requires the 'openai' package: pip install openai")
        else:
            _lmstudio_base = os.environ.get("LMSTUDIO_BASE_URL", "http://localhost:1234").rstrip("/")
            _LMSTUDIO_MODEL = os.environ.get("LMSTUDIO_MODEL", "lmstudio-model")
            logger.info(f"LLM_PROVIDER=lmstudio — endpoint: {safe_url(_lmstudio_base)} — model: {_LMSTUDIO_MODEL}")
    elif _PROVIDER == "vllm":
        if not _OPENAI_SDK_AVAILABLE:
            logger.warning("LLM_PROVIDER=vllm requires the 'openai' package: pip install openai")
        else:
            _vllm_base = os.environ.get("VLLM_BASE_URL", "http://localhost:8000").rstrip("/")
            _VLLM_MODEL = os.environ.get("VLLM_MODEL", "vllm-model")
            _thinking = vllm_extra_body()["chat_template_kwargs"]["enable_thinking"]
            logger.info(f"LLM_PROVIDER=vllm — endpoint: {safe_url(_vllm_base)} — model: {_VLLM_MODEL} "
                        f"— thinking: {'on' if _thinking else 'off'}")
    else:
        logger.warning(
            f"Unknown LLM_PROVIDER='{_PROVIDER}'. Valid values: "
            "anthropic | gemini | mistral | ollama | lmstudio | vllm"
        )


# Run diagnostics at module load time (keeps existing behavior)
# Only run if not in production mode (to avoid log pollution)
if os.environ.get("ENV", "development") == "development":
    _get_provider_diagnostics()


# Terms too generic to be a malware family name — the LLM often returns these
_GENERIC_MALWARE_TERMS = {
    "infostealer", "malware", "payload", "backdoor", "trojan", "ransomware",
    "spyware", "adware", "worm", "virus", "rat", "dropper", "loader", "stager",
    "implant", "stealer", "keylogger", "rootkit", "bootkit", "exploit",
    "shellcode", "script", "binary", "executable",
}

# Terms that are NOT threat actors — the LLM sometimes returns victim companies,
# package registries, tech platforms, or generic nouns when processing supply-chain
# reports.  Names in this set are silently dropped from the threat_actors list.
_GENERIC_ACTOR_TERMS = frozenset({
    # Package registries & package managers
    "npm", "pypi", "pip", "crates.io", "nuget", "maven", "rubygems", "packagist",
    # Development platforms
    "github", "gitlab", "bitbucket", "sourceforge", "codeberg",
    # Cloud & CDN providers
    "aws", "azure", "gcp", "cloudflare", "fastly", "akamai",
    "amazon", "microsoft", "google", "google cloud", "oracle",
    # Generic technology abbreviations
    "api", "sdk", "ide", "cli", "rest", "rpc", "grpc", "graphql",
    "oauth", "jwt", "ldap", "saml", "sso", "mfa", "2fa",
    "ioc", "ttp", "cve", "cpe", "stix", "taxii", "c2",
    # Programming languages & runtimes
    "python", "javascript", "typescript", "java", "golang", "go", "rust",
    "node", "nodejs", "node.js", "deno", "bun", "php",
    # Frameworks & common libraries
    "react", "vue", "angular", "svelte", "django", "flask", "fastapi",
    "spring", "express", "rails",
    # Infrastructure
    "docker", "kubernetes", "k8s", "terraform", "ansible",
    "linux", "windows", "macos", "ubuntu", "debian",
    # Generic noun-phrases that slip through
    "package", "library", "framework", "module", "plugin", "extension",
    "repository", "registry", "open source", "open-source",
    "victim", "target", "organization", "company", "vendor",
    "researcher", "analyst", "developer", "maintainer", "contributor",
    "security", "threat", "attack", "campaign", "supply chain",
    "user", "team", "group", "community",
})


# --- Output schemas ---

class TTPExtracted(BaseModel):
    technique_name: str
    mitre_id: str | None = None
    # A summary the model writes.  Useful, but NOT evidence — measured over 280
    # stored TTPs, only 36.8% of these can be found in the report, while 79.4%
    # of the verbatim quotes asked for below can.  The two fields do two jobs;
    # reading `description` as evidence was the ADR-0028 defect.
    description: str = ""
    evidence_text: str | None = None   # verbatim quote from source text
    # How well the source supports this technique.  Defaults to "reported" so
    # older data / models that omit the field validate without error.
    evidence_label: EvidenceLabel = EvidenceLabel.REPORTED


class RelationshipExtracted(BaseModel):
    source_value: str
    relationship_type: str
    target_value: str
    confidence: float = 0.8
    evidence_text: str | None = None   # verbatim quote from source text
    # How well the source supports this claim.  Defaults to "reported" so older
    # data / models that omit the field validate without error.
    evidence_label: EvidenceLabel = EvidenceLabel.REPORTED
    # Every date the source attaches to this relationship, as the source states
    # it (ADR-0063): the quote, the role, the unpadded value, the status the
    # pipeline computed.  Stage 4 decides which of them may fill the SRO's
    # start_time / stop_time (`pipeline.temporal.export_plan`).
    times: list[TemporalAssertion] = Field(default_factory=list)
    # The status of the claim as the text states it (ADR-0119): polarity,
    # modality, epoch, source — kept apart from evidence_label, which grades
    # source solidity only.  Defaults to the explicit neutral status so an
    # answer that omits it still validates.
    assertion: AssertionStatus = Field(default_factory=AssertionStatus)
    # Issue #951 — the coreference chain the supporting quote relies on: when
    # evidence_text says "the group" and a document-level pass resolved that
    # anaphor to a named entity, the chain is kept here so the proof shows why
    # the anaphor was read as that entity.  Filled by the code AFTER the LLM
    # answered (the model never emits it: the wire schemas strip the field),
    # so a model cannot invent a chain.
    coref_chain: list[CorefNote] = Field(default_factory=list)


class RelationshipReview(RelationshipExtracted):
    """A claim Stage 3d could not decide (ADR-0082): its call failed, its answer
    was unreadable or silent on it, or the quote it gave is not in the text.
    Kept out of the bundle, stored pending with `reason`; ships if an analyst
    accepts it."""
    reason: str


class EntityTypeCheck(BaseModel):
    """A named entity Stage 3t kept (#949), and the sentence of the report that establishes its type.
    `claimed_type` is the type it was claimed with, `entity_type` the one it ships under."""
    name: str
    claimed_type: str
    entity_type: str
    source: str = "llm"
    quote: str


class EntityTypeReview(BaseModel):
    """A named-entity candidate Stage 3t could not type with a citation
    (issue #949, ADR-0082): its call failed, its answer was unreadable or
    silent on it, or the quote it gave is not in the report or does not name
    the entity.  Kept out of the bundle, stored pending with `reason` and the
    quote it gave (for the analyst to judge); ships if an analyst accepts it.

    `entity_type` is the type the candidate was claimed with (the list it came
    from); `source` the extractor that claimed it.  `verified_type`, when the
    verifier established another type with a valid citation, is the type the
    candidate ships under — a retype, recorded in the MappingLedger.
    """
    name: str
    entity_type: str
    source: str = "llm"
    reason: str = ""
    quote: str | None = None
    verified_type: str | None = None


class IoCAssociation(BaseModel):
    """Links a specific IoC value (hash, domain, IP, URL) to a named malware family."""
    ioc_value: str
    malware_name: str | None = None
    relationship_type: str = "indicates"
    # #1144: the words of the report that link the two, filled by Stage 3i after the answer
    # (`_ASSOCIATION_EVIDENCE`): "sentence", "row" or "title", the text, its line in the report.
    evidence_basis: str | None = None
    evidence_text: str | None = None
    evidence_line: int | None = None


class NamedEntityQuote(BaseModel):
    """#966 — the verbatim citation of one named entity of the LLM's lists.

    `name` is the entity exactly as the list carries it; `evidence_text` the
    sentence of the report copied character for character that names it (None
    when the model could not cite one — the entity then keeps an empty mention
    list, "no proof", instead of an invented position)."""
    name: str
    evidence_text: str | None = None


class CampaignExtracted(BaseModel):
    """One campaign / operation the report names (#977).

    `name` is the campaign's name as written in the text; `naming_phrase` the
    sentence that names it, copied character for character (the same evidence
    contract as `entity_quotes`, #966).  A report can describe several
    operations: the answer carries one entry per distinct campaign, and the
    inter-chunk merge groups them by normalised name."""
    name: str
    naming_phrase: str | None = None


class LLMEnrichmentResult(BaseModel):
    threat_actors: list[str] = []
    malware_families: list[str] = []
    tools: list[str] = []
    # #966 — one entry per name of the three lists above (and the campaign):
    # the verbatim sentence that names it, so every LLM entity is localized in
    # the report like a regex/gazetteer one.  Optional: an older or cached
    # answer without the field validates as an empty list.
    entity_quotes: list[NamedEntityQuote] = []
    ttps: list[TTPExtracted] = []
    relationships: list[RelationshipExtracted] = []
    ioc_associations: list[IoCAssociation] = []
    targeted_sectors: list[str] = []
    targeted_countries: list[str] = []
    # #977 — every campaign the report names, each with the sentence that names
    # it.  `campaign_name` stays as the primary (first) campaign: every consumer
    # written before the list keeps working, and the two fields are kept in sync
    # by `_sync_campaign_fields` / `_merge_results`.
    campaigns: list[CampaignExtracted] = []
    campaign_name: str | None = None
    course_of_action: list[str] = []   # recommended mitigations / remediation steps
    # ADR-0072 select mode: candidates Stage 3f could not decide (its call
    # failed, or the quote did not validate).  Kept out of the bundle, stored
    # pending for an analyst (ADR-0082).
    ttp_review: list[TtpReview] = []
    # ADR-0082: relationships Stage 3d could not decide.  Same treatment.
    rel_review: list[RelationshipReview] = []
    # Issue #949: named-entity candidates Stage 3t could not type with a
    # citation in the report.  Same treatment: out of the lists below, stored
    # pending with the reason; ships if an analyst accepts it.
    entity_review: list[EntityTypeReview] = []
    # The ones it kept, each with its citation.
    entity_checks: list[EntityTypeCheck] = []


# --- Per-call JSON response schemas (issue #955) ------------------------------
#
# One schema per LLM call, built once from the pydantic models above plus the
# closed lists (verbs from pipeline.stix_rel_spec, date roles/precisions from
# pipeline.temporal).  Sent to the provider through the parameter its
# documentation names (llm_parse.provider_json_constraint); a provider without
# one keeps the parse-and-repair path.  A constrained answer cut at the
# output-token ceiling is still invalid JSON (vLLM's docs and issue reports),
# so the repair and cut-detection guards further down stay in place.

def _apply_relationship_closed_lists(rel_items: dict) -> None:
    """The closed lists on one `relationships` item of an answer schema."""
    rel_items["properties"]["relationship_type"] = {
        "type": "string", "enum": sorted(all_relationship_verbs())}
    # A date assertion carries only what the model may write: the prompt's
    # role / time_text / value plus the first/last precision.  The computed
    # fields of TemporalAssertion (status, precision, doc_offset, ...) stay
    # out of the schema — the code computes them.
    rel_items["properties"]["times"]["items"] = {
        "type": "object",
        "properties": {
            "role": {"type": "string", "enum": list(_TIME_ROLES)},
            "time_text": {"type": "string"},
            "value": {"type": "string"},
            "first": {"type": "boolean"},
            "first_last": {"type": "string", "enum": ["first", "last"]},
        },
        "required": ["role", "time_text"],
        "additionalProperties": False,
    }


def _strip_coref_from_rel_schema(rel_items: dict) -> None:
    """#951: `coref_chain` is filled by the code after the answer, never by the
    model, so it leaves the wire schema (a provider told to fill it could
    hallucinate a chain)."""
    props = rel_items.get("properties")
    if isinstance(props, dict):
        props.pop("coref_chain", None)
    required = rel_items.get("required")
    if isinstance(required, list) and "coref_chain" in required:
        required.remove("coref_chain")


#: Internal review-queue fields (#1274): Stage 3d/3f/3t fill them AFTER the
#: answer, never the model — they leave the wire schemas (like `coref_chain`,
#: #951) and are ignored when an answer carries them anyway.
_REVIEW_FIELDS = ("ttp_review", "rel_review", "entity_review", "entity_checks")


def _strip_review_fields(schema: dict) -> None:
    """#1274: pop the internal `*_review` fields from a wire schema (properties
    and required), so the model is never asked for them and a constrained
    provider cannot be talked into emitting them."""
    props = schema.get("properties")
    if isinstance(props, dict):
        for field_name in _REVIEW_FIELDS:
            props.pop(field_name, None)
    required = schema.get("required")
    if isinstance(required, list):
        schema["required"] = [r for r in required if r not in _REVIEW_FIELDS]


#: What Stage 3i writes on an association (#1144): never asked of the model, ignored in an answer.
_ASSOCIATION_EVIDENCE = ("evidence_basis", "evidence_text", "evidence_line")


def _strip_association_evidence(schema: dict) -> None:
    """The associations' evidence leaves the wire schema: the code finds it in the report."""
    items = schema["properties"]["ioc_associations"]["items"]
    for name in _ASSOCIATION_EVIDENCE:
        items["properties"].pop(name, None)
    if isinstance(items.get("required"), list):
        items["required"] = [r for r in items["required"] if r not in _ASSOCIATION_EVIDENCE]


@lru_cache(maxsize=1)
def extraction_response_schema() -> dict:
    """The chunk-extraction answer: LLMEnrichmentResult, with the closed lists."""
    schema = model_response_schema(LLMEnrichmentResult, name="extraction")
    rel_items = schema["properties"]["relationships"]["items"]
    _apply_relationship_closed_lists(rel_items)
    _strip_coref_from_rel_schema(rel_items)
    # #1274: the internal review-queue fields are filled by the code after the
    # answer — they leave the wire schema too.
    _strip_review_fields(schema)
    _strip_association_evidence(schema)
    return schema


@lru_cache(maxsize=1)
def doc_relations_response_schema() -> dict:
    """The document-level pass answer: relationships only — the pass strips
    every other field anyway (see enrich_document_relations)."""
    schema = model_response_schema(LLMEnrichmentResult, name="doc_relations")
    rel = schema["properties"]["relationships"]
    _apply_relationship_closed_lists(rel["items"])
    _strip_coref_from_rel_schema(rel["items"])
    schema["properties"] = {"relationships": rel}
    schema["required"] = ["relationships"]
    return schema


@lru_cache(maxsize=1)
def extraction_response_schema_no_rels() -> dict:
    """Issue #964, two-pass mode: the chunk-extraction answer WITHOUT
    `relationships` / `rel_review` — step C (the per-pair closed question
    below) decides them, so the free-form lists leave the wire schema too and
    the model cannot emit them (additionalProperties stays False)."""
    schema = model_response_schema(LLMEnrichmentResult, name="extraction_no_rels")
    schema["properties"].pop("relationships", None)
    required = schema.get("required")
    if isinstance(required, list):
        schema["required"] = [r for r in required if r != "relationships"]
    # #1274: rel_review leaves with relationships; ttp_review / entity_review
    # are internal review-queue fields, not answer fields.
    _strip_review_fields(schema)
    _strip_association_evidence(schema)
    return schema


# --- Prompts ---

# ADR-0063 — the model NAMES and PLACES a date; the code reads, resolves and
# judges it (pipeline/temporal.py).  Shared by the chunk and the document-level
# prompts so the two passes return the same shape.
_TIMES_RULE = """- Dates of a relationship go in its "times" list, one item per date the
  text attaches to THAT relationship:
    role      = "start"      it began then ("since March 2023", "began in 2021")
                "end"        it ended then ("until June 2023", "stopped in 2024")
                "within"     it happened at some point in that period, bounds
                             unstated ("used in 2021", "active in 2021",
                             "in mid-2025")
                "throughout" it held over the whole period ("active throughout 2022")
                "observed"   the source observed or detected it then ("observed in
                             March 2023"); add "first": true for "first seen/observed"
    time_text = the date expression COPIED CHARACTER FOR CHARACTER from the
                text, with its preposition ("since March 2023", "between January
                and April 2026", "last month"). Never reformat it, never compute it.
    value     = optional — your reading as YYYY, YYYY-MM or YYYY-MM-DD. Omit it
                for a relative expression ("last month", "three weeks ago"): do
                not calculate dates, the pipeline does.
  "active in 2021" is "within", not a start and an end. "no activity observed
  since March" is NOT a start. A date that belongs to something else in the
  sentence (the publication, a CVE number, another relationship) is not this
  relationship's. Omit "times" when the text gives no date for the
  relationship — never invent one because a relationship exists.
"""

# ADR-0119 (#954) — the assertion STATUS of a relationship, kept apart from
# evidence_label (which grades source solidity only).  Shared by the chunk and
# the document-level prompts so the two passes return the same shape.  A
# denying sentence is support for the NEGATION: the relationship still goes in
# the list, with polarity "denied" and the denying sentence as evidence_text —
# it is never silently dropped.
_ASSERTION_RULE = """- Every relationship also carries an "assertion" object — the STATUS of the
  claim, as the text states it (not how well it is sourced; that is
  evidence_label):
    polarity  = "affirmed" (default) the text states the relationship
                "denied"   the text denies it: "no evidence that X used Y",
                           "X did not use Y", "we found no indication of ...".
                           Emit the relationship ANYWAY, with polarity "denied"
                           and the denying sentence as evidence_text.
    modality  = "certain" (default) stated as fact
                "probable"     "likely", "probably", "appears to"
                "hypothetical" "may", "might", "could", "possibly"
                modality_word = the exact word of the text that carries the
                modality (e.g. "may"); it MUST appear in evidence_text.
    epoch     = "current" (default) or "past".  "past" ONLY when the text
                says the relationship was over before the activity it reports:
                an earlier campaign, a former member, a tool since replaced
                ("previously used X", "in 2019, ..."; the date itself still
                goes in "times").  A verb in the past tense ("the group used
                X"), or the date of the activity itself, is "current".
    source    = "report" (default) the report itself says it
                "named_third_party" — "Vendor Z attributes Y to X",
                "according to Mandiant, ..."; source_name = the named party.
  Omit "assertion" only when nothing in the text qualifies it; the pipeline
  then records the explicit default (affirmed/certain/current/report).
"""

# Issue #964 — the two-pass variant of the extraction prompt keeps step A
# (entities, TTPs, campaign, IoCs) and drops only the free-form relationships:
# step C below decides them pair by pair.  The bullet lines are named so the
# variant is derived by replacement, never by retyping the prompt.
_SYS_JOB_RELS = "  1. Discover RELATIONSHIPS between the already-detected entities.\n"
_SYS_JOB_NO_RELS = ("  1. Relationships are decided by a separate pass — do NOT return any "
                    "\"relationships\" here.\n")

_SYSTEM_PROMPT = """You are a Cyber Threat Intelligence (CTI) expert.
You analyze security report excerpts and extract structured threat intelligence.
The input text may be Markdown-formatted (headers, tables, bullet lists) —
use that structure to identify IoC sections, attribution tables, and TTP lists.

IMPORTANT — automatic passes have already run before you:
  1. Regular expressions extracted IoCs (IPs, hashes, domains, CVEs, URLs).
  2. A list of MITRE ATT&CK names was matched against the text for malware
     families, tools and threat groups.
  3. A named-entity model proposed malware family and threat-actor names.
  4. A sentence-embedding model proposed ATT&CK techniques whose descriptions
     resemble passages of the text.
  What they found is listed in the prompt as "Already detected entities/TTPs".

Your job is therefore focused on what deterministic models cannot do:
  1. Discover RELATIONSHIPS between the already-detected entities.
  2. Find NOVEL entities NOT in the gazetteer (new/unnamed malware, zero-day APT groups).
  3. Identify MITRE ATT&CK TTPs NOT already found by semantic matching — focus on
     TTPs that require contextual understanding (multi-sentence reasoning, implicit
     references, novel phrasing not covered by embedding similarity).
  4. Extract campaign-level intelligence: every campaign/operation name, targeted
     sectors/countries, remediation.
  5. Link IoCs to specific malware families (ioc_associations).

Rules:
- Never invent a value. If unsure, omit it.
- Do NOT invent URLs, dates, IDs, or hostnames. If a value is not in the text, omit it.
- For every relationship, attach an evidence_label describing how well the source
  text supports it (do NOT upgrade the label — when support is weak, use a weaker one):
    observed = directly shown in telemetry/sample/log/screenshot/source artifact
    reported = the source states it (assertion-level)
    assessed = the source's analytical judgment
    inferred = your conclusion combining multiple facts across sentences
    gap      = you believe it is implied but cannot find explicit support in the text
- When you cannot find explicit support for a relationship, still emit it with
  evidence_label "gap" and evidence_text "" — never fabricate a supporting quote.
  A missing answer expressed as "gap" is correct and useful; a fabricated answer is a failure.
""" + _TIMES_RULE + _ASSERTION_RULE + """- EVERY TTP carries the SAME two fields, under the SAME rules:
    description   = your summary, in your own words. Keep writing it.
    evidence_text = a sentence COPIED CHARACTER FOR CHARACTER from the text
                    above. Not a paraphrase, not a merge of two sentences, not
                    a tidied version. Copy and paste one sentence.
                    If no single sentence supports the technique, set it to ""
                    and set evidence_label to "gap".
    evidence_label = the same five-grade scale, chosen the same way, never upgraded.
  A TTP whose evidence_text cannot be found in the text is treated as unsupported,
  so rewriting the sentence costs the technique its grade. Copying costs nothing.
- MITRE ATT&CK IDs follow the format T1234 or T1234.001.
- Valid STIX 2.1 relationship types (use ONLY these):
  uses, attributed-to, targets, indicates, mitigates, remediates,
  delivers, drops, downloads, exploits, originates-from, compromises,
  communicates-with, beacons-to, exfiltrates-to, controls, has, hosts,
  owns, authored-by, impersonates, based-on, consists-of, analysis-of,
  static-analysis-of, dynamic-analysis-of, characterizes, investigates,
  located-at, resolves-to, belongs-to, variant-of,
  duplicate-of, derived-from, related-to.
- Return ONLY valid JSON, no surrounding text.
- DO NOT re-list entities already present in "Already detected entities" in the
  threat_actors, malware_families, or tools fields — only add genuinely new ones.
- Use the EXACT name as it appears in the text for novel entities.
- For EVERY name you put in threat_actors / malware_families / tools / campaigns,
  add one entity_quotes entry: {"name": <the exact name>, "evidence_text": <the
  sentence of the text above that names it, COPIED CHARACTER FOR CHARACTER>}.
  Not a paraphrase — copy one sentence.  If no sentence names it, set
  evidence_text to "" — never fabricate a quote (#966).
- A report can describe SEVERAL campaigns or operations: put one entry in
  "campaigns" per distinct campaign/operation the text names — do not merge them
  into one name, and do not invent one when the text names none.
- Do NOT use generic terms like "infostealer", "malware", "payload", "stealer"
  as malware names — only specific named families (e.g. LummaC2, RedLine).
- In ioc_associations, only reference IoC values from the "Already detected" list.

CRITICAL — Threat actor definition:
  A threat actor is ONLY a malicious individual or group PERFORMING the attack
  (e.g. APT29, Lazarus Group, FIN7, UNC2452, a named hacker alias).
  DO NOT include victim organisations, package registries, cloud providers,
  programming languages, frameworks, or generic technology terms.
  If you cannot identify a clearly named attacker, return an empty list."""

_USER_PROMPT_TEMPLATE = """CTI report excerpt:

---
{text}
---

Coreference notes (resolved over the report before this excerpt — when a
sentence below says "the group", "the actor", "it", it refers to the named
entity listed here; use the NAME as source_value/target_value, not the anaphor):
{coref_notes}

Document-level context (key entities from the FULL report — use this to correctly
link IoCs in indicator/appendix sections to the malware or actor they belong to):
{doc_context}

Already detected entities (IoCs — from regex):
{detected_ioc_entities}

Already detected named entities (from MITRE gazetteer — DO NOT re-extract these):
{detected_gazetteer_entities}

Already detected TTPs (from semantic matching — DO NOT re-extract these as TTPs):
{detected_semantic_ttps}

Extract the following as strict JSON.
For threat_actors / malware_families / tools: ONLY include entities NOT already
listed in the gazetteer section above.
For ttps: ONLY include techniques NOT already listed in the semantic TTPs section above.
{{
  "threat_actors": ["novel APT groups or attackers NOT already in the gazetteer list above"],
  "malware_families": ["novel named malware families NOT already in the gazetteer list above"],
  "tools": ["offensive tools NOT already in the gazetteer list above"],
  "entity_quotes": [
    {{
      "name": "exact entity name as written in the text, one entry per name above",
      "evidence_text": "VERBATIM sentence from the text above naming it (empty string if none)"
    }}
  ],
  "ttps": [
    {{
      "technique_name": "MITRE technique name",
      "mitre_id": "T1234.001 or null",
      "description": "brief description of how this technique was used",
      "evidence_text": "VERBATIM sentence copied from the text (empty string if none)",
      "evidence_label": "observed|reported|assessed|inferred|gap"
    }}
  ],
  "relationships": [
    {{
      "source_value": "exact source entity name (from any detected list)",
      "relationship_type": "uses|attributed-to|targets|delivers|drops|exploits|communicates-with|
beacons-to|exfiltrates-to|compromises|hosts|owns|indicates|mitigates|
remediates|originates-from|authored-by|impersonates|variant-of|
related-to|...",
      "target_value": "exact target entity name (from any detected list)",
      "confidence": 0.0-1.0,
      "evidence_text": "verbatim sentence from the text supporting this relationship",
      "evidence_label": "observed|reported|assessed|inferred|gap",
      "assertion": {{
        "polarity": "affirmed|denied",
        "modality": "certain|probable|hypothetical",
        "modality_word": "the exact word carrying the modality, present in evidence_text",
        "epoch": "current|past",
        "source": "report|named_third_party",
        "source_name": "the named party when source is named_third_party"
      }},
      "times": [
        {{"role": "start|end|within|throughout|observed",
          "time_text": "the date expression copied verbatim from the text",
          "value": "YYYY, YYYY-MM or YYYY-MM-DD — optional, omit for relative expressions"}}
      ]
    }}
  ],
  "ioc_associations": [
    {{
      "ioc_value": "exact IoC value from the IoC detected list above",
      "malware_name": "specific named malware family this IoC belongs to",
      "relationship_type": "indicates or delivers"
    }}
  ],
  "targeted_sectors": ["targeted sectors (e.g. financial, government, healthcare)"],
  "targeted_countries": ["targeted countries (e.g. Ukraine, United States)"],
  "campaigns": [
    {{
      "name": "campaign/operation name exactly as written in the text, ONE entry per distinct campaign",
      "naming_phrase": "VERBATIM sentence from the text above that names this campaign (empty string if none)"
    }}
  ],
  "course_of_action": ["concrete remediation step 1", "concrete remediation step 2"]
}}"""


# Issue #964 — the two-pass variants of the extraction prompts, derived from
# the literals above by replacement so the two can never drift apart.
_SYSTEM_PROMPT_TWO_PASS = _SYSTEM_PROMPT.replace(_SYS_JOB_RELS, _SYS_JOB_NO_RELS)


def _without_relationships_example(template: str) -> str:
    """The user template minus the `"relationships"` block of its JSON example —
    byte-exact: everything before `  "relationships": [` and from the `  ],`
    that closes it on."""
    start = template.index('  "relationships": [')
    end = template.index('  ],\n  "ioc_associations": [')
    return template[:start] + template[end + len('  ],\n'):]


_USER_PROMPT_NO_RELS_TEMPLATE = _without_relationships_example(_USER_PROMPT_TEMPLATE)


# --- Document-level relation extraction (ADR-0057) ------------------------
#
# enrich_chunk() above is precise but structurally blind to a relationship
# whose two facts are stated far apart in the document: a chunk call only
# ever sees ~3000 characters, so "malware X is a variant of malware Y" in
# paragraph 2 and "Y is attributed to actor Z" in paragraph 40 can never be
# connected by any single chunk call, no matter how good the model is.
# Measured on this project's own corpus (2026-09-20): a single full-document
# LLM read found roughly 3x the relationships the chunked pipeline did on the
# same reports, and completion (ADR-0013/0055's long_distance engine) already
# recovers much of that gap cheaply for reports that already have SOME base
# relationships — but does nothing for a report Stage 3 extracted zero
# relationships from in the first place, since it only bridges existing
# components.
#
# This prompt deliberately asks for RELATIONSHIPS ONLY. It does NOT ask the
# model to (re)discover entities, TTPs, campaign names, sectors, or IoC
# associations — a full-document entity read was measured to be WORSE than
# the existing chunked+NER pipeline for those (~25% recall of what the mix
# pipeline finds), so re-running that here would add lower-quality duplicate
# proposals rather than value. Entity discovery keeps working exactly as it
# already does; only the relation-finding gets a wider window.
_DOC_RELATIONS_SYSTEM_PROMPT = """You are a Cyber Threat Intelligence (CTI) expert.
You are given an ENTIRE CTI report — not an excerpt — specifically so you can
connect facts that are stated far apart in the document: one paragraph may
name a malware family, and a much later paragraph may attribute that malware
to an actor. A reader who only saw one paragraph at a time would miss this
connection; you have the whole report, so you should not.

Your ONLY job is to find relationships between the entities in the list below.
The list already contains EVERY kind of entity this report has — malware,
threat actors, tools, TTPs, campaigns, sectors, countries, IPs, domains,
hashes, files, CVEs, and everything else — found by an earlier, separate
process. You are NOT asked to find more entities of any kind, only the
relationships BETWEEN the ones already listed. This means every entity in
the list, regardless of its type, is a valid relationship endpoint — do not
skip an entity just because it looks like a TTP, an indicator, or a sector
rather than a named actor or malware family; a relationship like
"malware uses TTP" or "malware communicates-with domain" is exactly the kind
of fact this pass exists to find.

Rules (identical to the standard extraction contract):
- Never invent a value. Only use source_value/target_value strings that
  appear verbatim in the entity list below — never a name, IP, domain, or
  any other value that is not in that list.
- For every relationship, attach an evidence_label describing how well the
  source text supports it (do NOT upgrade the label — when support is weak,
  use a weaker one):
    observed = directly shown in telemetry/sample/log/screenshot/source artifact
    reported = the source states it (assertion-level)
    assessed = the source's analytical judgment
    inferred = your conclusion combining multiple facts across sentences —
               this is expected to be common here, since connecting distant
               facts is exactly what this pass is for
    gap      = you believe it is implied but cannot find explicit support
- evidence_text must be a sentence (or, for an inferred relationship
  combining two facts, the two supporting sentences) COPIED CHARACTER FOR
  CHARACTER from the text. Not a paraphrase. If you cannot find supporting
  text, use evidence_label "gap" and evidence_text "" — never fabricate a quote.
""" + _TIMES_RULE + _ASSERTION_RULE + """- Valid STIX 2.1 relationship types (use ONLY these):
  uses, attributed-to, targets, indicates, mitigates, remediates,
  delivers, drops, downloads, exploits, originates-from, compromises,
  communicates-with, beacons-to, exfiltrates-to, controls, has, hosts,
  owns, authored-by, impersonates, based-on, consists-of, analysis-of,
  static-analysis-of, dynamic-analysis-of, characterizes, investigates,
  located-at, resolves-to, belongs-to, variant-of,
  duplicate-of, derived-from, related-to.
- Return ONLY valid JSON, no surrounding text."""

_DOC_RELATIONS_USER_PROMPT_TEMPLATE = """Full CTI report text:

---
{text}
---

Coreference notes (resolved over this whole report before extraction — when a
sentence below says "the group", "the actor", "it", it refers to the named
entity listed here; use the NAME as source_value/target_value, not the anaphor):
{coref_notes}

Known entities in this report — use ONLY these exact values as source_value
or target_value (do not invent a name not in this list):
{entity_list}

Return ONLY this JSON shape:
{{
  "relationships": [
    {{
      "source_value": "exact entity name from the list above",
      "relationship_type": "one of the verbs listed in the rules",
      "target_value": "exact entity name from the list above",
      "confidence": 0.0-1.0,
      "evidence_text": "verbatim sentence(s) from the text supporting this relationship",
      "evidence_label": "observed|reported|assessed|inferred|gap",
      "assertion": {{
        "polarity": "affirmed|denied",
        "modality": "certain|probable|hypothetical",
        "modality_word": "the exact word carrying the modality, present in evidence_text",
        "epoch": "current|past",
        "source": "report|named_third_party",
        "source_name": "the named party when source is named_third_party"
      }},
      "times": [
        {{"role": "start|end|within|throughout|observed",
          "time_text": "the date expression copied verbatim from the text",
          "value": "YYYY, YYYY-MM or YYYY-MM-DD — optional, omit for relative expressions"}}
      ]
    }}
  ]
}}"""


# --- LLM call implementations ---

# Per-request timeout in seconds.  Prevents the pipeline from hanging forever
# if the LLM server stops responding.  Override with LLM_TIMEOUT= in .env.
# Ollama users on slower hardware may need to raise this (e.g. LLM_TIMEOUT=300).
# Bounded to [10, 600] (#1246): 0 used to mean immediate retry delays and a huge
# value could hold a worker past WORKER_JOB_TIMEOUT — now warning + default.
_LLM_TIMEOUT = env_bounded_int("LLM_TIMEOUT", default=120)


class _ProviderNotConfigured(Exception):
    """The provider's client is absent (no key, no SDK): no request was made.
    Raised by the *_impl functions and caught by their wrappers, which record
    it as a failed request, not as an empty answer (#998).  Not retried."""

    def __init__(self, label: str):
        super().__init__(f"no client: {label} is not configured")


class ProviderReplyWithoutChoices(Exception):
    """The provider replied without any answer (an empty `choices`, as a content filter does).
    Recorded as a failed request, not as a model that found nothing (#1601).  Not retried."""


class _ProviderAnswer(str):
    """A provider's answer text, and whether the provider stopped it at the
    output-token ceiling (finish_reason "length", Anthropic "max_tokens")
    instead of letting it end.  The callers parse the text either way; the
    flag is for llm_stats, so a cut is known rather than guessed from an
    unclosed answer (ADR-0072, amendment of 2026-10-20)."""
    at_ceiling: bool = False


def _provider_answer(text: str, at_ceiling: bool, label: str, max_tokens: int) -> str:
    """`text` as a _ProviderAnswer, the cut logged.  An empty text may be cut
    too: a model that reasons first can spend the whole budget before it
    answers (pipeline/vllm_options.py)."""
    out = _ProviderAnswer(text)
    out.at_ceiling = at_ceiling
    if at_ceiling:
        logger.warning(f"{label} answer stopped at the output-token ceiling ({max_tokens} tokens)")
    return out


@retry(
    retry=retry_if_exception(_is_retryable),
    stop=_RETRY_STOP,
    wait=_RetryAfterOrBackoff(_RETRY_WAIT),
    before_sleep=_count_retry,
    reraise=True
)
def _call_anthropic_impl(system: str, user: str, max_tokens: int | None = None) -> str:
    """Internal implementation of Anthropic call with retry.  `max_tokens`
    lowers LLM_MAX_OUTPUT_TOKENS for this call.

    The JSON-schema constraint of the current call (issue #955) is read from
    llm_parse.response_schema_ctx and sent in `output_config.format` — the
    Messages API's structured-output parameter, GA (see
    llm_parse.provider_json_constraint)."""
    client = _get_anthropic_client()
    if not client:
        raise _ProviderNotConfigured("Anthropic")
    max_tokens = max_tokens or _MAX_OUTPUT_TOKENS
    t0 = time.monotonic()
    try:
        _ANTHROPIC_MODEL = provider_model("anthropic")
        _schema = effective_response_schema()
        _constraint, _path = (provider_json_constraint("anthropic", str(_schema.get("title", "response")), _schema)
                              if _schema is not None else ({}, "none"))
        # Passed only when there is one: the SDK serializes an explicit None
        # (`"output_config": null` on the wire), and a call without a schema
        # must stay byte-identical to the pre-#955 request.
        _req: dict = {}
        if _constraint.get("output_config") is not None:
            _req["output_config"] = _constraint["output_config"]
        # The system prompt is a module constant, identical on every chunk, so it
        # is the one part of the request worth caching.  No beta header: prompt
        # caching is GA — `anthropic-beta: prompt-caching-2024-07-31` is a 2024
        # artefact.  Whether the cache actually fires is worth checking against
        # `usage.cache_read_input_tokens`; the minimum cacheable prefix is
        # model-dependent (512-4096 tokens) and _SYSTEM_PROMPT sits at ~1170.
        response = client.messages.create(
            model=_ANTHROPIC_MODEL,
            max_tokens=max_tokens,
            system=[
                {
                    "type": "text",
                    "text": system,
                    "cache_control": {"type": "ephemeral"},
                }
            ],
            messages=[{"role": "user", "content": user}],
            timeout=_LLM_TIMEOUT,
            **_req,
            **sampling_options(seed_ok=False),
        )
        elapsed = time.monotonic() - t0
        _usage = getattr(response, "usage", None)
        tokens_out = getattr(_usage, "output_tokens", "?")
        logger.debug(f"Anthropic responded in {elapsed:.1f}s ({tokens_out} output tokens)")
        # Jetons consommés, pour le coût des passes de vérification (#949).
        _it = getattr(_usage, "input_tokens", None)
        _ot = getattr(_usage, "output_tokens", None)
        if isinstance(_it, int) and not isinstance(_it, bool):
            llm_stats.bump("provider_prompt_tokens", _it)
        if isinstance(_ot, int) and not isinstance(_ot, bool):
            llm_stats.bump("provider_completion_tokens", _ot)
        at_ceiling = getattr(response, "stop_reason", None) == "max_tokens"
        if not response.content:
            logger.error("Anthropic returned an empty content list (possible content filter)")
            return _provider_answer("", at_ceiling, "Anthropic", max_tokens)
        text = "".join(b.text for b in response.content if b.type == "text")
        if not text:
            logger.error("Anthropic returned no text block (only thinking?)")
            return _provider_answer("", at_ceiling, "Anthropic", max_tokens)
        return _provider_answer(text.strip(), at_ceiling, "Anthropic", max_tokens)
    except anthropic.APITimeoutError:
        logger.error(f"Anthropic timed out after {_LLM_TIMEOUT}s — raise LLM_TIMEOUT in .env if your model is slow")
        raise
    except anthropic.AuthenticationError:
        logger.error("Invalid Anthropic API key — check ANTHROPIC_API_KEY in .env")
        raise
    except anthropic.APIConnectionError:
        logger.error("Cannot reach Anthropic API — check network")
        raise
    except Exception as e:
        logger.error(f"Anthropic ({time.monotonic()-t0:.1f}s): {describe_error(e)}")
        raise


# Every provider call ends in one of the two wrappers below, which log a
# failure and return "" so one bad chunk never fails a report.  The price was
# that a run where EVERY call failed (a wrong model name: 404 on each request)
# looked like a run where the model found nothing.  pipeline/llm_stats counts
# them so the orchestrator can tell the two apart (ADR-0060).
from pipeline import llm_stats  # noqa: E402

_record_call = llm_stats.record_call


def _call_anthropic(system: str, user: str, max_tokens: int | None = None) -> str:
    """Call Anthropic with retry logic."""
    try:
        out = _call_anthropic_impl(system, user, max_tokens)
        _record_call(at_ceiling=getattr(out, "at_ceiling", False))
        return str(out)
    except _ProviderNotConfigured as e:
        logger.error(str(e))
        _record_call(str(e))
        return ""
    except RetryError as e:
        logger.error(f"Anthropic failed after {_MAX_RETRIES} retries: {describe_error(e)}")
        _record_call(f"Anthropic failed after {_MAX_RETRIES} retries: {describe_error(e)}")
        return ""
    except Exception as e:
        logger.error(f"Anthropic call failed: {describe_error(e)}")
        _record_call(f"Anthropic: {describe_error(e)}")
        return ""


@retry(
    retry=retry_if_exception(_is_retryable),
    stop=_RETRY_STOP,
    wait=_RetryAfterOrBackoff(_RETRY_WAIT),
    before_sleep=_count_retry,
    reraise=True
)
def _call_openai_compatible_impl(client_param, model: str, system: str, user: str, label: str,
                                 extra_body: dict | None = None, sampling: dict | None = None,
                                 max_tokens: int | None = None) -> str:
    """Internal implementation of OpenAI-compatible call with retry.

    `extra_body` carries server-specific fields the OpenAI SDK has no parameter
    for — vLLM's `chat_template_kwargs` (see pipeline.vllm_options).
    `max_tokens` lowers LLM_MAX_OUTPUT_TOKENS for this call.

    The JSON-schema constraint of the current call (issue #955) is read from
    llm_parse.response_schema_ctx and sent as `response_format` — the standard
    `json_schema` form, see llm_parse.provider_json_constraint.
    """
    if not client_param:
        raise _ProviderNotConfigured(label)
    max_tokens = max_tokens or _MAX_OUTPUT_TOKENS
    t0 = time.monotonic()
    try:
        _schema = effective_response_schema()
        _prov = _LABEL_PROVIDER.get(label.lower(), label.lower())
        _constraint, _path = (provider_json_constraint(_prov, str(_schema.get("title", "response")), _schema)
                              if _schema is not None else ({}, "none"))
        # Passed only when there is one: the SDK serializes an explicit None
        # (`"response_format": null` on the wire), and a call without a schema
        # must stay byte-identical to the pre-#955 request.
        _req: dict = {}
        if _constraint.get("response_format") is not None:
            _req["response_format"] = _constraint["response_format"]
        response = client_param.chat.completions.create(
            model=model,
            max_tokens=max_tokens,
            messages=[
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
            timeout=_LLM_TIMEOUT,
            extra_body=extra_body,
            **_req,
            **(sampling or {}),
        )
        elapsed = time.monotonic() - t0
        usage  = getattr(response, "usage", None)
        tokens = getattr(usage, "completion_tokens", "?") if usage else "?"
        logger.debug(f"{label} responded in {elapsed:.1f}s ({tokens} output tokens)")
        # Jetons consommés, pour le coût des passes de vérification (#949):
        # comptés quand le provider les renvoie, jamais inventés.
        _pt = getattr(usage, "prompt_tokens", None) if usage else None
        _ct = getattr(usage, "completion_tokens", None) if usage else None
        if isinstance(_pt, int) and not isinstance(_pt, bool):
            llm_stats.bump("provider_prompt_tokens", _pt)
        if isinstance(_ct, int) and not isinstance(_ct, bool):
            llm_stats.bump("provider_completion_tokens", _ct)
        if not response.choices:
            raise ProviderReplyWithoutChoices("empty choices list (possible content filter)")
        at_ceiling = getattr(response.choices[0], "finish_reason", None) == "length"
        content = response.choices[0].message.content
        if content is None:
            logger.error(f"{label} returned null message content")
            return _provider_answer("", at_ceiling, label, max_tokens)
        # A reasoning block is not part of the answer: its braces would be read as
        # JSON ahead of the real one (llm_parse.strip_reasoning).
        stripped = content.strip()
        answer = strip_reasoning(stripped)
        if len(answer) < len(stripped):
            logger.debug(f"{label} reasoning block removed ({len(stripped) - len(answer)} characters)")
        return _provider_answer(answer, at_ceiling, label, max_tokens)
    except Exception as e:
        elapsed = time.monotonic() - t0
        if "timeout" in str(e).lower() or "timed out" in str(e).lower():
            logger.error(f"{label} timed out after {_LLM_TIMEOUT}s — raise LLM_TIMEOUT in .env if your model is slow")
        else:
            logger.error(f"{label} ({elapsed:.1f}s): {describe_error(e)}")
        raise


def _call_openai_compatible(client_param, model: str, system: str, user: str, label: str,
                            extra_body: dict | None = None, sampling: dict | None = None,
                            max_tokens: int | None = None) -> str:
    """Shared call logic for OpenAI-compatible endpoints (Mistral, Ollama) with retry."""
    try:
        out = _call_openai_compatible_impl(client_param, model, system, user, label, extra_body,
                                           sampling, max_tokens)
        _record_call(at_ceiling=getattr(out, "at_ceiling", False))
        return str(out)
    except _ProviderNotConfigured as e:
        logger.error(str(e))
        _record_call(str(e))
        return ""
    except RetryError as e:
        logger.error(f"{label} failed after {_MAX_RETRIES} retries: {describe_error(e)}")
        _record_call(f"{label} failed after {_MAX_RETRIES} retries: {describe_error(e)}")
        return ""
    except Exception as e:
        logger.error(f"{label} call failed: {describe_error(e)}")
        _record_call(f"{label}: {describe_error(e)}")
        return ""


# INVARIANT (ADR-0097): every path to _call_llm sends report text to a provider,
# and each is gated by the TLP egress decision (pipeline/egress.py) taken before
# it: Stage 3 and what follows it in the orchestrator, and Stage 4c in
# build_bundle.  A new caller must be gated the same way and added to the list in
# tests/test_egress.py::test_every_reference_to_call_llm_is_a_known_gated_path.
def _call_llm(system: str, user: str, provider: str | None = None,
              max_prompt_length: int | None = None, max_output_tokens: int | None = None,
              response_schema: dict | None = None) -> str:
    """Dispatches to an LLM provider with retry logic.

    `provider` overrides the global LLM_PROVIDER for this call only — used by the
    Stage 3e consensus pass to run the same prompt through a second model.
    `max_prompt_length` overrides the LLM_MAX_PROMPT_LENGTH cut for this call —
    the document-level pass reads a whole report, not a chunk.
    `max_output_tokens` overrides the LLM_MAX_OUTPUT_TOKENS ceiling for this
    call — the Stage 3f selection call stops at its own, lower one.
    `response_schema` is the JSON schema of this call's answer (issue #955).
    It is published in llm_parse.response_schema_ctx for the duration of the
    dispatch — the call sites (and the 3d/3f `llm_fn` closures) use that
    channel, so the provider wrappers' signatures stay unchanged — and the
    implementations send it through the provider's structured-output parameter
    where it has one (llm_parse.provider_json_constraint).  None takes the
    schema already in the context var.  LLM_JSON_SCHEMA=false drops it:
    every call keeps the pre-#955 path.
    """
    # Sanitize ONLY the user message — it embeds untrusted report text, so it is
    # the prompt-injection vector.  The system prompt is developer-controlled;
    # running it through the sanitizer would needlessly escape its content and
    # corrupt the Markdown layout the model relies on.
    #
    # The cut keeps the head of the prompt, so a caller whose prompt may be
    # longer must shorten its own text first (see llm_parse.fit_text): cut
    # here, the instructions after the text are what goes.  The document-level
    # pass used to reach this line with its 300 000-char budget and lose its
    # entity list and answer format to the 32 000 default.
    sanitized_user = _sanitize_text_for_prompt(user, max_length=max_prompt_length or _MAX_PROMPT_LENGTH)

    prov = (provider or text_provider()).lower()
    # The seed is a standard parameter on these servers only; Mistral names it
    # differently and Gemini's compatibility layer does not document it.
    sampling = sampling_options(seed_ok=prov in ("vllm", "ollama", "lmstudio"))
    if response_schema is not None:
        token = response_schema_ctx.set(response_schema if json_constraint_enabled() else None)
        try:
            return _dispatch_llm(prov, system, sanitized_user, sampling, max_output_tokens)
        finally:
            response_schema_ctx.reset(token)
    return _dispatch_llm(prov, system, sanitized_user, sampling, max_output_tokens)


def _dispatch_llm(prov: str, system: str, sanitized_user: str, sampling: dict,
                  max_output_tokens: int | None) -> str:
    """The provider dispatch of _call_llm, with the signatures it always had."""
    if prov == "anthropic":
        return _call_anthropic(system, sanitized_user, max_tokens=max_output_tokens)
    elif prov == "gemini":
        client = _get_gemini_client()
        return _call_openai_compatible(client, provider_model(prov), system, sanitized_user, "Gemini",
                                       sampling=sampling, max_tokens=max_output_tokens)
    elif prov == "mistral":
        client = _get_mistral_client()
        return _call_openai_compatible(client, provider_model(prov), system, sanitized_user, "Mistral",
                                       sampling=sampling, max_tokens=max_output_tokens)
    elif prov == "ollama":
        client = _get_ollama_client()
        return _call_openai_compatible(client, provider_model(prov), system, sanitized_user, "Ollama",
                                       sampling=sampling, max_tokens=max_output_tokens)
    elif prov == "lmstudio":
        client = _get_lmstudio_client()
        return _call_openai_compatible(client, provider_model(prov), system, sanitized_user, "LMStudio",
                                       sampling=sampling, max_tokens=max_output_tokens)
    elif prov == "vllm":
        client = _get_vllm_client()
        return _call_openai_compatible(client, provider_model(prov), system, sanitized_user, "vLLM",
                                       extra_body=vllm_text_extra_body(max_output_tokens or _MAX_OUTPUT_TOKENS),
                                       sampling=sampling,
                                       max_tokens=max_output_tokens)
    return ""


def sampling_options(seed_ok: bool = True) -> dict:
    """LLM_TEMPERATURE and LLM_SEED, when set; {} otherwise.

    Unset (the default) keeps the provider's own sampling — for vLLM the
    model's generation_config (Qwen: temperature 0.7), for Anthropic 1.0 — so
    two runs of one report can differ.  An evaluation that compares two
    configurations needs them fixed, or has to measure that spread.
    """
    from pipeline.env_flags import env_bounded_float, env_bounded_int

    opts: dict = {}
    if os.getenv("LLM_TEMPERATURE", "").strip():
        # bounded to [0, 2] (#1246): a temperature the provider refuses at every
        # call warns and keeps the default instead of being applied
        opts["temperature"] = env_bounded_float("LLM_TEMPERATURE", default=0.0)
    if seed_ok and os.getenv("LLM_SEED", "").strip():
        opts["seed"] = env_bounded_int("LLM_SEED", default=0)
    return opts



#: The display name of each provider, for `provider_label`.
_PROVIDER_LABEL = {
    "anthropic": "Anthropic", "gemini": "Gemini", "mistral": "Mistral",
    "ollama": "Ollama", "lmstudio": "LMStudio", "vllm": "vLLM",
}

#: ... and back, so a call implementation labelled "vLLM" can name its
#: provider for llm_parse.provider_json_constraint (issue #955).
_LABEL_PROVIDER = {label.lower(): prov for prov, label in _PROVIDER_LABEL.items()}


def provider_model(provider: str | None = None) -> str:
    """The model the given (or global) provider would use: its name only, never a key or a URL."""
    prov = (provider or text_provider()).lower()
    chosen = _TEXT_CHOICE.get()
    if chosen is not None and chosen[0] == prov:
        return chosen[1]
    entry = _PROVIDER_MODEL_ENV.get(prov)
    if entry is None:
        return prov
    var, default = entry
    return os.environ.get(var, default)


def provider_label(provider: str | None = None) -> str:
    """'Provider/model' for the given (or global) provider — what a run used."""
    prov = (provider or text_provider()).lower()
    label = _PROVIDER_LABEL.get(prov)
    if label is None:
        return prov
    return f"{label}/{provider_model(prov)}"


def provider_missing(provider: str | None = None) -> list[str]:
    """The NAMES of what the given (or global) provider still lacks: an env var
    name, or the SDK package.  Values never leave the process — a diagnostic may
    show these, never the key itself (ADR-0112)."""
    prov = (provider or text_provider()).lower()
    missing: list[str] = []
    if prov == "anthropic":
        if not os.environ.get("ANTHROPIC_API_KEY", "").strip():
            missing.append("ANTHROPIC_API_KEY")
    elif prov == "gemini":
        if not _OPENAI_SDK_AVAILABLE:
            missing.append("the openai package (pip install openai)")
        if not os.environ.get("GEMINI_API_KEY", "").strip():
            missing.append("GEMINI_API_KEY")
    elif prov == "mistral":
        if not _OPENAI_SDK_AVAILABLE:
            missing.append("the openai package (pip install openai)")
        if not os.environ.get("MISTRAL_API_KEY", "").strip():
            missing.append("MISTRAL_API_KEY")
    elif prov in ("ollama", "lmstudio", "vllm"):
        if not _OPENAI_SDK_AVAILABLE:
            missing.append("the openai package (pip install openai)")
    return missing


def prompt_fingerprint() -> str:
    """Short hash of the Stage 3 extraction prompts — changes whenever their wording does."""
    import hashlib
    digest = hashlib.sha256("\x00".join((_SYSTEM_PROMPT, _USER_PROMPT_TEMPLATE, SPOTLIGHT_RULE, DATA_RULE))
                            .encode("utf-8"))
    return digest.hexdigest()[:16]


def all_prompts_fingerprint() -> str:
    """Hash of every Stage 3 prompt: extraction, document-level relations, the
    3d / 3f verification prompts, and the #951 coreference pass (llm mode) —
    a rewording of any of them must change the fingerprint."""
    import hashlib

    from pipeline import coref as _coref
    from pipeline import stage3d_verify, stage3f_ttp_select, stage3f_ttp_verify
    parts = [_SYSTEM_PROMPT, _USER_PROMPT_TEMPLATE,
             _SYSTEM_PROMPT_TWO_PASS, _USER_PROMPT_NO_RELS_TEMPLATE,
             _PAIR_SYSTEM, _PAIR_USER_TEMPLATE,
             _DOC_RELATIONS_SYSTEM_PROMPT, _DOC_RELATIONS_USER_PROMPT_TEMPLATE,
             stage3d_verify._VERIFY_SYSTEM, stage3d_verify._VERIFY_USER_TEMPLATE,
             stage3f_ttp_verify._VERIFY_SYSTEM, stage3f_ttp_verify._VERIFY_USER_TEMPLATE,
             stage3f_ttp_select._SELECT_SYSTEM, stage3f_ttp_select._SELECT_USER_TEMPLATE,
             _TYPE_VERIFY_SYSTEM, _TYPE_VERIFY_USER_TEMPLATE,
             SPOTLIGHT_RULE, DATA_RULE,
             _coref._COREF_SYSTEM, _coref._COREF_USER_TEMPLATE, stage3d_verify._REFERENCES_NOTE]
    return hashlib.sha256("\x00".join(parts).encode("utf-8")).hexdigest()[:16]


def stage3_settings(*, consensus: bool, verify_rels: bool, verify_ttps: bool,
                    ttp_mode: str = "verify", verify_types: bool | None = None,
                    rel_mode: str = "free") -> dict:
    """Every setting that changes what Stage 3 returns for a given input — the
    Stage 3 checkpoint must not resume across a change in any of them."""
    from pipeline import stage3d_verify as _stage3d
    from pipeline.stage3e_consensus import consensus_provider, disagree_review_enabled
    from pipeline.stage3f_ttp_select import (
        definition_chars,
        hint_chars,
        parent_fallback,
        selection_max_output_tokens,
    )
    from pipeline.ttp_retrieval import retrieval_settings

    second = consensus_provider() if consensus else ""
    # #1436: what is sent with the vLLM text calls.  No call has a higher ceiling than LLM_MAX_OUTPUT_TOKENS,
    # so an option absent here is sent by none.
    vllm_fields: dict = {}
    if text_provider() == "vllm":
        vllm_fields = vllm_text_extra_body(_MAX_OUTPUT_TOKENS)
    elif second == "vllm":
        vllm_fields = {field: o["value"] for field, o in vllm_text_options(_MAX_OUTPUT_TOKENS).items()
                       if o["state"] == "sent"}
    return {
        "ttp_mode": ttp_mode,
        "ttp_select": ({**retrieval_settings(),
                        "min_quote_words": env_bounded_int("TTP_SELECT_MIN_QUOTE_WORDS", default=3),
                        "skipped_chunks": os.getenv("TTP_SELECT_SKIPPED_CHUNKS", ""),
                        "max_output_tokens": selection_max_output_tokens(),
                        # #935/#981: the prompt's clip lengths and the parent
                        # fallback change what 3f returns for the same input —
                        # a checkpoint must not resume across a change of any
                        # of them.
                        "definition_chars": definition_chars(),
                        "hint_chars": hint_chars(),
                        "parent_fallback": parent_fallback()}
                       if ttp_mode == "select" else {}),
        "model": provider_label(),
        "consensus_model": provider_label(second) if second else "",
        "prompts": all_prompts_fingerprint(),
        "sampling": sampling_options(),
        "vllm": vllm_fields,
        # Issue #955: whether the per-call JSON schemas are sent, and through
        # which request field each provider takes them — the path the run
        # actually used, recorded here so a checkpoint never resumes across
        # a change of it.
        "json_schema": {
            "enabled": json_constraint_enabled(),
            "path": json_constraint_path(text_provider()),
            "consensus_path": json_constraint_path(second) if second else "",
            # verify_3d and type_3t answer an array: listed only where the
            # provider is sent a constraint for it (llm_parse).
            "calls": ([c for c in ("extraction", "doc_relations", "verify_3d", "select_3f", "type_3t")
                       if c not in ("verify_3d", "type_3t") or array_root_constrained(text_provider())]
                      + (["extraction_no_rels", "pair_verdict"] if rel_mode == "two_pass" else [])),
        },
        # Issue #964: the two-pass relation mode changes what Stage 3 returns
        # for the same input (relationships come from the per-pair questions),
        # so it belongs to the checkpoint fingerprint.
        "rel_mode": rel_mode,
        "two_pass": ({"pair_cap": _pair_cap(), "group_size": _pair_group_size()}
                     if rel_mode == "two_pass" else {}),
        "verify_relationships": verify_rels,
        "verify_ttps": verify_ttps,
        # Issue #1269: the 3f verification threshold was missing here, so a
        # Stage 3 checkpoint could resume across a change of TTP_VERIFY_MIN.
        # (stage3f_ttp_verify reads the same env var at import; the default is
        # the same 1.)
        "verify_ttp_min": env_bounded_int("TTP_VERIFY_MIN", default=1),
        # #962: the 3d form variants and the consensus disagreement policy
        # change what Stage 3 returns for the same input — a checkpoint must
        # not resume across a change of any of them.
        "verify_form": {
            "cite_first": env_bool("STIX_VERIFY_CITE_FIRST", default=False),
            "blind": env_bool("STIX_VERIFY_BLIND", default=False),
            "multiclass": env_bool("STIX_VERIFY_MULTICLASS", default=False),
            "paragraph_first": env_bool("STIX_VERIFY_PARAGRAPH_FIRST", default=False),
            "batch_size": env_bounded_int("STIX_VERIFY_BATCH_SIZE", default=40),
            # Issue #1269: these two flags were missing from the fingerprint,
            # and stage3d read them at import time while this dict read the env
            # dynamically — the reads are now the same call-time reads the
            # execution uses (stage3d_verify.min_rels / hold_non_statement_enabled).
            "hold_non_statement": _stage3d.hold_non_statement_enabled(),
            "min_rels": _stage3d.min_rels(),
            "consensus_disagree_review": disagree_review_enabled(),
        },
        # #949: Stage 3t changes the named lists, so its switch belongs to the
        # fingerprint (None reads the environment).
        "verify_entity_types": (entity_type_verification_enabled()
                                if verify_types is None else verify_types),
        # #951: the coreference switches change the prompt content (the notes
        # section) and the chains kept in the output — a checkpoint must not
        # resume across a toggle.
        "coref_resolution": coref_setting(),
        "coref_chunk_notes": chunk_notes_enabled(),
        "max_output_tokens": _MAX_OUTPUT_TOKENS,
        "max_prompt_length": _MAX_PROMPT_LENGTH,
        # 3f reads the technique descriptions of the selected ATT&CK release.
        "attack_release": attack_data.current().version,
    }


def _provider_ready(provider: str | None = None) -> bool:
    """Returns False if the given (or global) provider cannot make API calls."""
    prov = (provider or text_provider()).lower()
    if prov == "anthropic":
        _anthropic_key = os.environ.get("ANTHROPIC_API_KEY", "").strip()
        return bool(_anthropic_key)
    if prov == "gemini":
        _gemini_key = os.environ.get("GEMINI_API_KEY", "").strip()
        return _OPENAI_SDK_AVAILABLE and bool(_gemini_key)
    if prov == "mistral":
        _mistral_key = os.environ.get("MISTRAL_API_KEY", "").strip()
        return _OPENAI_SDK_AVAILABLE and bool(_mistral_key)
    if prov in ("ollama", "lmstudio", "vllm"):
        return _OPENAI_SDK_AVAILABLE
    return False


# --- LLM output normalisation ---

_TIME_LIST_KEYS = ("times", "dates", "temporal", "time", "time_assertions", "temporal_assertions")
_TIME_TEXT_KEYS = ("time_text", "text", "quote", "expression", "time_expression", "date_text",
                   "evidence")
_TIME_VALUE_KEYS = ("value", "iso", "normalized", "normalised", "date", "iso_date")
_TIME_ROLE_ALIASES = {
    "begin": "start", "began": "start", "since": "start", "first_activity": "start",
    "stop": "end", "ended": "end", "until": "end", "last_activity": "end",
    "during": "within", "in": "within", "active": "within", "date": "within",
    "over": "throughout", "covering": "throughout",
    "seen": "observed", "observation": "observed", "detected": "observed",
    "first_seen": "observed", "last_seen": "observed",
}
# The keys an older prompt (or a model's habit) uses for a bare date.  A value
# with no quote cannot be located, so it becomes an assertion with no
# time_text: kept for the analyst, never verified, never exported.
_LEGACY_TIME_KEYS = (
    ("start", ("start_time", "start_date", "begin_time", "begin_date", "date_start", "from_date")),
    ("end", ("stop_time", "end_time", "end_date", "stop_date", "date_end", "to_date", "until")),
)


def _normalize_times(r: dict) -> list[dict]:
    """The model's dates for one relationship, as TemporalAssertion fields.

    Its reading goes to `model_value`, never to `value`: `value` is what the
    code reads from the quote (pipeline/temporal.check_assertions).
    """
    raw: list = next((r.pop(k) for k in _TIME_LIST_KEYS if isinstance(r.get(k), list)), [])
    items: list[dict] = []
    for item in raw:
        if isinstance(item, str) and item.strip():
            item = {"role": "within", "time_text": item}
        if not isinstance(item, dict):
            continue
        role = str(item.get("role") or item.get("type") or item.get("kind") or "").lower().strip()
        role = _TIME_ROLE_ALIASES.get(role, role)
        if role not in _TIME_ROLES:
            continue
        text = next((item[k] for k in _TIME_TEXT_KEYS if isinstance(item.get(k), str)), "")
        value = next((item[k] for k in _TIME_VALUE_KEYS if isinstance(item.get(k), str)), None)
        if not text.strip() and not (value or "").strip():
            continue
        first = item.get("first") is True or str(item.get("first_last", "")).lower() == "first"
        last = item.get("last") is True or str(item.get("first_last", "")).lower() == "last"
        items.append({
            "role": role, "time_text": text.strip(),
            "model_value": value.strip() if value and value.strip() else None,
            "first_last": "first" if first else "last" if last else None,
        })
    for role, keys in _LEGACY_TIME_KEYS:
        for k in keys:
            v = r.pop(k, None)
            if isinstance(v, str) and v.strip() and not any(
                    i["role"] == role and i["model_value"] == v.strip() for i in items):
                items.append({"role": role, "time_text": "", "model_value": v.strip(),
                              "first_last": None})
    return items


def check_relationship_times(result: "LLMEnrichmentResult", text: str,
                             document: DocumentTime | None) -> "LLMEnrichmentResult":
    """ADR-0063 §3 — locate, read and judge every relationship date of one
    result against the text it came from (a chunk, or the whole document for
    the ADR-0057 pass).  Counts each status in llm_stats."""
    if not any(rel.times for rel in result.relationships):
        return result
    checked: list[RelationshipExtracted] = []
    for rel in result.relationships:
        if not rel.times:
            checked.append(rel)
            continue
        times = check_assertions(rel.times, text, document=document,
                                 evidence_text=rel.evidence_text, rel_label=rel.evidence_label)
        for status, n in status_counts(times).items():
            llm_stats.bump(f"temporal_{status}", n)
        checked.append(rel.model_copy(update={"times": times}))
    return result.model_copy(update={"relationships": checked})



# Spellings a model writes instead of a STIX verb; only the unambiguous ones.
# Any other unknown verb still reaches Stage 4, which ships it as related-to
# and records `unknown_verb` in the ledger.  The user template itself said
# `originated-from` until 2026-10.
_VERB_SPELLINGS = {"originated-from": "originates-from"}


def _normalize_verb(verb: str) -> str:
    """'Attributed_To ' -> 'attributed-to'; 'originated-from' -> 'originates-from'."""
    v = re.sub(r"[\s_]+", "-", verb.strip().lower())
    return _VERB_SPELLINGS.get(v, v)


def _normalize_llm_json(data: dict) -> dict:
    """
    Coerce common LLM schema-deviation patterns into the field names and types
    that LLMEnrichmentResult expects.

    Claude sometimes returns more descriptive objects than the strict schema:

      threat_actors / malware_families / tools
        Expected: list[str]
        Seen:     list[{"name": "X", "category": "...", "aliases": []}]
        Fix:      extract the "name" (or "value"/"label") key as a bare string.

      ttps[*]
        Expected: {"technique_name": "...", "mitre_id": "T1234"}
        Seen:     {"name": "...", "id": "T1234"}   OR  {"technique": "...", "id": ...}
        Fix:      rename "name"→"technique_name" and "id"→"mitre_id".

      relationships[*]
        Expected: {"source_value": "X", "relationship_type": "uses", "target_value": "Y"}
        Seen:     {"source": "X", "relationship": "uses", "target": "Y"}
                  OR {"source": "X", "type": "uses", "target": "Y"}
        Fix:      rename "source"→"source_value", "relationship"/"type"→"relationship_type",
                  "target"→"target_value".

    Entries that are still malformed after normalisation are silently dropped
    (Pydantic will catch them and the caller logs the ValidationError).
    """
    out = dict(data)

    # ── #966 — named-entity citations (entity_quotes) ─────────────────────────
    # Read BEFORE the string-list loop below flattens the name lists: a model
    # that answers with objects ({"name": "X", "evidence_text": "…"}) gets its
    # citation captured here as well as its name extracted there.
    raw_quotes = out.get("entity_quotes")
    if raw_quotes is None:
        for alias in ("entity_evidence", "named_entity_quotes", "quotes", "citations"):
            if isinstance(out.get(alias), list):
                raw_quotes = out[alias]
                break
    norm_quotes: list[dict] = []
    quote_items: list = list(raw_quotes) if isinstance(raw_quotes, list) else []
    for field in ("threat_actors", "malware_families", "tools"):
        raw = out.get(field)
        if isinstance(raw, list):
            quote_items.extend(item for item in raw if isinstance(item, dict))
    seen_quote_names: set[str] = set()
    for item in quote_items:
        name: str | None
        ev: Any = None
        if isinstance(item, str):
            name = item.strip()
        elif isinstance(item, dict):
            name = item.get("name") or item.get("value") or item.get("entity") or item.get("label")
            if not isinstance(name, str):
                continue
            name = name.strip()
            ev = item.get("evidence_text")
            if ev is None:
                for k in ("evidence", "quote", "evidence_quote", "supporting_text",
                          "source_text", "excerpt"):
                    if isinstance(item.get(k), str):
                        ev = item[k]
                        break
        else:
            continue
        if not name or name.lower() in seen_quote_names:
            continue
        seen_quote_names.add(name.lower())
        entry = {"name": name}
        if isinstance(ev, str) and ev.strip():
            entry["evidence_text"] = ev.strip()
        norm_quotes.append(entry)
    out["entity_quotes"] = norm_quotes

    # ── String-list fields — extract name from dicts ──────────────────────────
    for field in ("threat_actors", "malware_families", "tools",
                  "targeted_sectors", "targeted_countries", "course_of_action"):
        raw = out.get(field)
        if not isinstance(raw, list):
            continue
        fixed: list[str] = []
        for item in raw:
            if isinstance(item, str):
                if item.strip():
                    fixed.append(item.strip())
            elif isinstance(item, dict):
                # Try common name-carrying keys in priority order
                for key in ("name", "value", "label", "actor", "family", "title"):
                    v = item.get(key)
                    if isinstance(v, str) and v.strip():
                        fixed.append(v.strip())
                        break
        out[field] = fixed

    # ── Campaigns — one entry per operation, {name, naming_phrase}; bare
    #    strings and dicts with other key names are coerced (#977) ──────────────
    raw_campaigns = out.get("campaigns")
    norm_campaigns: list[dict] = []
    if isinstance(raw_campaigns, list):
        for item in raw_campaigns:
            if isinstance(item, str):
                if item.strip():
                    norm_campaigns.append({"name": item.strip()})
            elif isinstance(item, dict):
                name = None
                for key in ("name", "value", "label", "campaign", "title"):
                    v = item.get(key)
                    if isinstance(v, str) and v.strip():
                        name = v.strip()
                        break
                if not name:
                    continue
                camp_entry: dict[str, Any] = {"name": name}
                phrase = item.get("naming_phrase")
                if phrase is None:
                    for k in ("phrase", "naming_sentence", "evidence_text", "quote"):
                        if isinstance(item.get(k), str) and item[k].strip():
                            phrase = item[k].strip()
                            break
                if isinstance(phrase, str) and phrase.strip():
                    camp_entry["naming_phrase"] = phrase.strip()
                norm_campaigns.append(camp_entry)
    out["campaigns"] = norm_campaigns
    # A legacy answer carrying only `campaign_name` seeds the list.
    cn = out.get("campaign_name")
    if isinstance(cn, str) and cn.strip() \
            and not any(c["name"].lower() == cn.strip().lower() for c in norm_campaigns):
        norm_campaigns.insert(0, {"name": cn.strip()})

    # ── TTPs — rename "name"→"technique_name", "id"→"mitre_id" ───────────────
    raw_ttps = out.get("ttps")
    if isinstance(raw_ttps, list):
        norm_ttps: list[dict] = []
        for item in raw_ttps:
            if not isinstance(item, dict):
                continue
            t = dict(item)
            # #772 — a null on a field with a non-null default is an absence:
            # Pydantic rejects None there and the whole TTP was dropped.
            for k in ("description", "evidence_label"):
                if k in t and t[k] is None:
                    del t[k]
            if "technique_name" not in t:
                for k in ("name", "technique", "label", "title"):
                    if isinstance(t.get(k), str) and t[k].strip():
                        t["technique_name"] = t.pop(k)
                        break
            if "mitre_id" not in t:
                for k in ("id", "mitre", "attack_id", "technique_id", "mitre_technique_id"):
                    if isinstance(t.get(k), str) and t[k].strip():
                        t["mitre_id"] = t.pop(k)
                        break
            # #772 — an id alone is kept: stage3c resolves the canonical name from it.
            if not isinstance(t.get("technique_name"), str) and isinstance(t.get("mitre_id"), str) \
                    and t["mitre_id"].strip():
                t["technique_name"] = ""
            # ADR-0028 — accept the aliases models reach for instead of
            # `evidence_text`, the same way relationship keys are normalised
            # below.  Without this the quote is silently dropped and the
            # technique looks unsupported.
            if "evidence_text" not in t:
                for k in ("evidence", "quote", "evidence_quote", "supporting_text",
                          "source_text", "excerpt"):
                    if isinstance(t.get(k), str):
                        t["evidence_text"] = t.pop(k)
                        break
            if "evidence_label" not in t:
                for k in ("label", "evidence_grade", "support", "confidence_label"):
                    if isinstance(t.get(k), str) and t[k].strip():
                        t["evidence_label"] = t.pop(k)
                        break
            # As for relationships below: a malformed label must not discard the technique.
            if "evidence_label" in t:
                _lbl = str(t["evidence_label"]).lower().strip()
                t["evidence_label"] = _lbl if _lbl in {
                    "observed", "reported", "assessed", "inferred", "gap"
                } else "reported"
            if "technique_name" in t:
                norm_ttps.append(t)
        out["ttps"] = norm_ttps

    # ── Relationships — rename source/target/relationship keys ────────────────
    raw_rels = out.get("relationships")
    if isinstance(raw_rels, list):
        norm_rels: list[dict] = []
        for item in raw_rels:
            if not isinstance(item, dict):
                continue
            r = dict(item)
            # #772 — a null confidence (or other defaulted field) is an absence,
            # not a value: Pydantic rejects it and the relationship was dropped.
            for k in ("confidence", "relationship_type", "evidence_label", "assertion"):
                if k in r and r[k] is None:
                    del r[k]
            if "source_value" not in r:
                for k in ("source", "from", "subject", "source_entity", "actor"):
                    if isinstance(r.get(k), str) and r[k].strip():
                        r["source_value"] = r.pop(k)
                        break
            if "target_value" not in r:
                for k in ("target", "to", "object", "target_entity", "victim"):
                    if isinstance(r.get(k), str) and r[k].strip():
                        r["target_value"] = r.pop(k)
                        break
            if "relationship_type" not in r:
                for k in ("relationship", "type", "rel_type", "relation", "rel"):
                    if isinstance(r.get(k), str) and r[k].strip():
                        r["relationship_type"] = r.pop(k)
                        break
            if isinstance(r.get("relationship_type"), str):
                r["relationship_type"] = _normalize_verb(r["relationship_type"])
            # Coerce evidence_label to a known value; unknown/missing → "reported"
            # so a malformed label never discards an otherwise-valid relationship.
            _lbl = str(r.get("evidence_label", "")).lower().strip()
            r["evidence_label"] = _lbl if _lbl in {
                "observed", "reported", "assessed", "inferred", "gap"
            } else "reported"
            # Dates (ADR-0063): the model's `times` list, shaped for
            # TemporalAssertion.  Nothing is parsed or judged here — the check
            # needs the chunk, and runs in enrich_chunk.
            r["times"] = _normalize_times(r)
            # ADR-0119 (#954): the assertion status, whitelisted field by
            # field — a malformed status must not discard the relationship.
            if "assertion" in r:
                r["assertion"] = epoch_backed_by(
                    coerce_assertion(r["assertion"]), str(r.get("evidence_text") or "")).model_dump(mode="json")
            # Only keep entries that have all three required fields
            if all(r.get(f) for f in ("source_value", "relationship_type", "target_value")):
                norm_rels.append(r)
        out["relationships"] = norm_rels

    return out


# --- Truncated-response recovery ---

# All list-valued fields in LLMEnrichmentResult — used to salvage partial
# results when the LLM response is cut off mid-array (hit max_tokens).
_LIST_FIELDS = (
    "threat_actors", "malware_families", "tools", "ttps",
    "relationships", "ioc_associations", "targeted_sectors",
    "targeted_countries", "course_of_action", "campaigns",
)


def _unclosed_stack(text: str) -> tuple[list[str], bool]:
    """
    Walk text tracking string state, returning the stack of still-open
    '{'/'[' (in open order) and whether the text ends inside a string.
    """
    stack: list[str] = []
    in_string = False
    escaped = False
    for ch in text:
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_string:
            escaped = True
            continue
        if ch == '"':
            in_string = not in_string
            continue
        if in_string:
            continue
        if ch in "{[":
            stack.append(ch)
        elif ch in "}]":
            if stack:
                stack.pop()
    return stack, in_string


def _try_complete_truncated_json(text: str) -> str | None:
    """
    Best-effort repair of a response cut off mid-object (hit max_tokens):
    drop the dangling fragment at the cut point and close whatever
    structures are still open, in the correct nesting order.
    Returns None if the text has no unclosed structures (nothing to repair).
    """
    stack, in_string = _unclosed_stack(text)
    if not stack and not in_string:
        return None

    completed = text
    if in_string:
        completed += '"'

    # Drop a dangling key/value fragment left at the cut point, e.g.
    # `..., "evidence_text": "the attacker us` or `..., "confidence": 0.`
    completed = re.sub(r',\s*"[^"]*"\s*:\s*"[^"]*$', "", completed)
    completed = re.sub(r',\s*"[^"]*"\s*:\s*[^,{\[\]}]*$', "", completed)
    completed = re.sub(r',\s*"[^"]*$', "", completed)
    completed = re.sub(r',\s*\{[^{}]*$', "", completed)
    completed = re.sub(r',\s*$', "", completed)

    # Recompute after trimming — dropping a partial nested object/key can
    # change which brackets are still open.
    stack, _ = _unclosed_stack(completed)
    for opener in reversed(stack):
        completed += "]" if opener == "[" else "}"
    return completed


def _extract_complete_array_items(text: str, array_start: int) -> list[str]:
    """
    Return the raw source slice of each fully-closed top-level item (object
    or string) inside a JSON array starting at array_start, stopping at the
    first incomplete item or the array's closing bracket.
    """
    items: list[str] = []
    depth = 0
    item_start = -1
    in_string = False
    escaped = False
    for i in range(array_start, len(text)):
        ch = text[i]
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_string:
            escaped = True
            continue
        if ch == '"':
            if in_string:
                in_string = False
                if depth == 0 and item_start != -1:
                    items.append(text[item_start:i + 1])
                    item_start = -1
            else:
                in_string = True
                if depth == 0 and item_start == -1:
                    item_start = i
            continue
        if in_string:
            continue
        if ch in "{[":
            if depth == 0 and item_start == -1:
                item_start = i
            depth += 1
        elif ch in "}]":
            depth -= 1
            if depth == 0 and item_start != -1:
                items.append(text[item_start:i + 1])
                item_start = -1
            elif depth < 0:
                break  # closing bracket of the outer array itself
    return items


def _try_extract_complete_items(text: str) -> dict | None:
    """
    Last-resort salvage: pull whatever complete list items can be found for
    each known LLMEnrichmentResult field, even when the response is
    truncated mid-item.
    """
    result: dict = {}
    for field in _LIST_FIELDS:
        m = re.search(rf'"{field}"\s*:\s*\[', text)
        if not m:
            continue
        items = []
        for raw in _extract_complete_array_items(text, m.end()):
            try:
                items.append(json.loads(raw))
            except (json.JSONDecodeError, RecursionError):   # too deep: skip (#617)
                continue
        if items:
            result[field] = items
    return result or None


def _drop_invalid_entries(data: dict, error: ValidationError) -> int:
    """
    Remove from `data` what `error` points at: one list item (`("ttps", 2, ...)`)
    or a top-level field of the wrong type (`"threat_actors": "APT29"`), which
    then takes its default.  Returns how many entries were removed.
    """
    items: set[tuple[int | str, int]] = set()
    fields: set[int | str] = set()
    for err in error.errors():
        loc = err["loc"]
        if len(loc) >= 2 and isinstance(loc[1], int) and isinstance(data.get(loc[0]), list):
            items.add((loc[0], loc[1]))
        elif len(loc) == 1:
            fields.add(loc[0])
    removed = 0
    # Highest index first, so removing one item does not shift the next.
    for field, index in sorted(items, reverse=True):
        del data[field][index]
        removed += 1
    for field in fields:
        if field in data:
            del data[field]
            removed += 1
    return removed


# --- Public API ---

# Issue #1242 — the top-level keys an answer object must carry to be read as
# the LLMEnrichmentResult: its fields plus the aliases _normalize_llm_json
# maps onto entity_quotes.  Every field has a default, so an object with none
# of these keys (an example or a note in the prose before the real answer)
# would otherwise validate as an empty result and count as a read answer.
_RESULT_KEYS = frozenset(LLMEnrichmentResult.model_fields) | {
    "entity_evidence", "named_entity_quotes", "quotes", "citations",
}


def _result_key_score(obj: dict) -> tuple[int, int]:
    """(known keys holding content, known keys) of an answer candidate.

    Ranks the complete objects found in a response (#1242): the one carrying
    the most known, non-empty fields is the real answer; on a tie the later
    one wins, since the answer comes after any prologue.
    """
    known = _RESULT_KEYS.intersection(obj)
    filled = sum(1 for k in known if obj[k] not in (None, "", [], {}))
    return filled, len(known)


def _sync_campaign_fields(result: LLMEnrichmentResult) -> LLMEnrichmentResult:
    """#977 — `campaigns` and `campaign_name` say the same thing: the list holds
    every campaign the answer named (a legacy `campaign_name` alone seeds it), and
    the legacy slot holds the first entry of the list."""
    campaigns = list(result.campaigns)
    name = (result.campaign_name or "").strip()
    if name and not any(c.name.strip().lower() == name.lower() for c in campaigns):
        campaigns.insert(0, CampaignExtracted(name=name))
    if campaigns != list(result.campaigns) or (campaigns and not name):
        update: dict[str, Any] = {"campaigns": campaigns}
        if campaigns and not name:
            update["campaign_name"] = campaigns[0].name
        return result.model_copy(update=update)
    return result


def _parse_llm_response(raw_text: str) -> LLMEnrichmentResult | None:
    """
    Turn a raw LLM text response into an LLMEnrichmentResult, or None if
    nothing usable could be recovered.

    Factored out of enrich_chunk so enrich_document_relations (ADR-0057) can
    reuse the exact same truncation-repair and normalise-then-validate path
    instead of a second, drifting copy of it.
    """
    # Use raw_decode() to find the syntactically valid JSON objects in the
    # LLM output, ignoring any surrounding prose or markdown fences.
    scan = JsonScan(raw_text)
    parsed_json: dict | None = None
    first = raw_text.find("{")
    best: tuple[tuple[int, int], dict] | None = None
    i = 0
    while i < len(raw_text):
        if raw_text[i] != "{":
            i += 1
            continue
        try:
            obj, end = scan.decode(i)
        except json.JSONDecodeError:
            i += 1
            continue
        except ScanExhausted:
            # Too deep, or too costly, to read: stop scanning, as for a
            # truncated answer, instead of retrying at each later "{" (#617).
            break
        if not isinstance(obj, dict):
            i = end
            continue
        # An object nested in an outer one that never closes is one
        # TTP or relationship of a truncated answer, not the answer:
        # taking it returned an empty result for the whole chunk.
        # Repair or salvage the outer object below instead.
        if i > first and _unclosed_stack(raw_text[first:i])[0]:
            break
        if obj:
            # Issue #1242: only an object carrying at least one key of
            # LLMEnrichmentResult can be the answer — any other non-empty
            # object placed before it (an example, a schema reminder) would
            # otherwise be taken for an empty result.  When several objects
            # qualify, keep the strongest one (most known fields with
            # content, the later one on a tie) instead of the first.
            score = _result_key_score(obj)
            if score[1] and (best is None or score >= best[0]):
                best = (score, obj)
        i = end
    if best is not None:
        parsed_json = best[1]

    # Response was likely cut off by max_tokens — try to repair the dangling
    # structure before giving up entirely.  From the first "{": a ```json
    # fence or a sentence before it would otherwise defeat the repair.
    if parsed_json is None and first >= 0:
        completed = _try_complete_truncated_json(raw_text[first:])
        if completed is not None:
            try:
                repaired = json.loads(completed)
            except (json.JSONDecodeError, RecursionError):   # too deep: unparsable (#617)
                repaired = None
            # Issue #1242: the repaired object must carry a known key too —
            # closing a dangling `{"note": "x` must not become an empty result.
            if isinstance(repaired, dict) and _RESULT_KEYS.intersection(repaired):
                parsed_json = repaired
                logger.warning("LLM response was truncated — recovered by closing dangling structures")

    # Still nothing — salvage whatever complete array items survived the cut.
    if parsed_json is None:
        parsed_json = _try_extract_complete_items(raw_text)
        if parsed_json is not None:
            logger.warning("LLM response was truncated — salvaged partial results from complete array items")

    if parsed_json is None:
        digest = hashlib.sha256(raw_text.encode("utf-8", "replace")).hexdigest()[:12]
        logger.warning(f"LLM returned no valid JSON ({len(raw_text)} characters, sha256 {digest})")
        return None

    # Normalise field names/types before Pydantic validation.
    # Claude sometimes returns richer objects than the schema expects —
    # e.g. {"name": "GREYVIBE", "aliases": []} where a plain string is required,
    # or {"id": "T1587.003", "name": "..."} where "mitre_id"/"technique_name" are
    # expected.  Discarding the whole result on a field-name mismatch would lose
    # all real intelligence from the chunk.  Normalise instead, then validate.
    normalized_json = _normalize_llm_json(parsed_json)
    # #1274: the internal review-queue fields left the wire schema; an answer
    # that still carries them has them ignored here, not accepted (the Stage
    # 3d/3f/3t code fills them itself, after the answer).
    if isinstance(normalized_json, dict):
        for field_name in _REVIEW_FIELDS:
            normalized_json.pop(field_name, None)
        for item in normalized_json.get("ioc_associations") or []:
            if isinstance(item, dict):
                for field_name in _ASSOCIATION_EVIDENCE:
                    item.pop(field_name, None)
    dropped = 0
    for _ in range(5):
        try:
            result = LLMEnrichmentResult.model_validate(normalized_json)
        except ValidationError as e:
            error = e
            removed = _drop_invalid_entries(normalized_json, e)
            if not removed:
                break
            dropped += removed
        else:
            if dropped:
                logger.warning(f"LLM response: dropped {dropped} item(s) that failed schema validation")
            return _sync_campaign_fields(result)
    logger.warning(f"JSON schema validation failed after normalization: {error}")
    return None


def corroborated_ttp_ids(semantic_ttp_entities) -> set[str]:
    """MITRE IDs a semantic match corroborates strongly enough to waive Stage 3f.

    Only a **high-confidence** match (cosine ≥ the model's high cut-point) may
    exempt an LLM technique from quote-verification.  Without this floor every
    *medium* match (≥ 0.48 — precisely the nearest-but-wrong tier ADR-0011
    Phase A added the margin gate to suppress) whitelists its LLM twin, so the
    weakest signal in the pipeline silently grants the strongest claim a free
    pass.  Measured on a real report: 13 of 16 corroborators sat below the 0.62
    cut-point, waving through techniques with no textual support at all
    (e.g. T0873 "Project File Infection" at 0.52, in a report with no ICS
    content whatsoever).
    """
    try:
        from pipeline.stage2c_ttp_semantic import high_confidence_threshold
        floor = high_confidence_threshold()
    except Exception as exc:
        logger.warning(f"[Stage 3] Stage 2c's high-confidence threshold unavailable, "
                       f"corroboration floor set to 0.62: {type(exc).__name__}: {exc}")
        floor = 0.62
    return {
        e.mitre_id.upper()
        for e in (semantic_ttp_entities or [])
        if getattr(e, "mitre_id", None)
        and float(getattr(e, "confidence", 0.0) or 0.0) >= floor
    }


def _sample_iocs_by_type(candidates: list, cap: int) -> list:
    """Pick at most `cap` IoCs, spread across their types (issue #970).

    Candidates are grouped by `entity_type.value`, keeping the order they had
    in the text inside each group.  Types are taken in the order they first
    appear, one element from each in turn, until `cap` is reached.  A list
    that already fits is returned unchanged.  Deterministic for a given input.
    """
    if len(candidates) <= cap:
        return list(candidates)
    groups: dict[str, list] = {}
    for e in candidates:
        groups.setdefault(e.entity_type.value, []).append(e)
    queues = list(groups.values())
    picked: list = []
    rank = 0
    while len(picked) < cap:
        for queue in queues:
            if rank < len(queue) and len(picked) < cap:
                picked.append(queue[rank])
        rank += 1
    return picked


# Whether this thread's last `enrich_chunk` got an answer it could read.  An
# empty result means "no relationship" only then: a provider that is not
# configured, a failed request or an unparseable answer give one too, and
# Stage 3e read those as the second model disagreeing with everything (#323).
_answer = threading.local()


def last_chunk_answered() -> bool:
    """Did this thread's most recent `enrich_chunk` parse a model answer?"""
    return bool(getattr(_answer, "parsed", False))


def _resolve_chunk_coref(text: str, *entity_lists: list[RawEntity] | None):
    """#951 — the chunk pass resolves anaphors with the LOCAL rules only, so
    turning coreference on never adds an LLM call per chunk; the
    document-level pass (enrich_document_relations) runs the configured engine
    over the whole report.  None when COREF_RESOLUTION=off or
    COREF_CHUNK_NOTES=0 (the ablation that isolates the document-level chains)."""
    from pipeline.coref import chunk_notes_enabled
    if not coref_enabled() or not chunk_notes_enabled():
        return None
    ents: list[RawEntity] = []
    for lst in entity_lists:
        ents.extend(lst or [])
    return resolve_coref(text, ents, engine="local")


def _quote_span(quote: str, text: str) -> tuple[int, int] | None:
    """#1268 — locate `quote` in the document `text` and return its
    (start, end) char offsets, or None.  Locating must never fail the attach:
    an unlocatable quote (or no document) gives None, and `attach` then falls
    back to the surface-only match."""
    if not quote or not text:
        return None
    try:
        from pipeline.evidence_span import locate
        span = locate(quote, text)
    except Exception as exc:
        logger.warning("[coref] locating a quote failed, matched by its words instead: %s", exc)
        return None
    if span is None:
        return None
    return (span.start, span.end)


def _attach_coref(result: "LLMEnrichmentResult", coref_res, text: str = "") -> "LLMEnrichmentResult":
    """#951 — keep the chain in the proof: every relationship (kept or held for
    review) whose supporting quote carries an anaphor gets the resolved notes
    attached (an ambiguous anaphor is attached too, marked via="ambiguous" —
    never resolved).

    #1268: when the document `text` is given, each quote is located in it and
    only the notes whose document offsets fall inside that span are attached —
    an identical anaphor in another paragraph no longer leaks into the quote.

    A relationship that rests on an ambiguous anaphor is held for review
    (ADR-0082): the text does not say which of the possible names it means."""
    if coref_res is None or not (result.relationships or result.rel_review):
        return result
    from pipeline import llm_stats
    attached = ambiguous = 0

    def _with_chains(items):
        nonlocal attached, ambiguous
        out: list = []
        for rel in items:
            quote = rel.evidence_text or ""
            notes = coref_res.attach(quote, span=_quote_span(quote, text))
            if not notes:
                out.append(rel)
                continue
            attached += sum(1 for n in notes if n.via != "ambiguous")
            ambiguous += sum(1 for n in notes if n.via == "ambiguous")
            out.append(rel.model_copy(update={"coref_chain": notes}))
        return out

    rels: list = []
    review = _with_chains(result.rel_review)
    for rel in _with_chains(result.relationships):
        if rests_on_ambiguous(rel) and _quote_span(rel.evidence_text or "", text) is not None:
            review.append(RelationshipReview(**rel.model_dump(), reason=decisions.AMBIGUOUS_REFERENCE_REASON))
            llm_stats.bump("coref_ambiguous_held")
        else:
            rels.append(rel)
    if attached:
        llm_stats.bump("coref_attached", attached)
    if ambiguous:
        llm_stats.bump("coref_ambiguous", ambiguous)
    return result.model_copy(update={"relationships": rels, "rel_review": review})


def _fit_prompt_lists(template: str, text: str, max_chars: int, fields: dict[str, str]) -> dict[str, str]:
    """`fields` with the longest ones shortened, so that the prompt keeps its chunk.

    fit_report cuts the chunk only.  Lists that fill the prompt by themselves left no chunk, and
    _call_llm then cut the end of the prompt: the answer format (#1593).  They are shortened by whole
    lines, longest first, and only when the chunk (up to half of the prompt) would not fit."""
    fixed = len(fit_report(template, "", None, **dict.fromkeys(fields, ""))[0])
    room = max_chars - fixed - min(len(text), max_chars // 2)
    fitted = dict(fields)
    if sum(map(len, fitted.values())) <= room:
        return fitted
    # The largest length every field can have: the shorter ones keep theirs.
    share, left = max(room, 0), len(fitted)
    for size in sorted(map(len, fitted.values())):
        if size * left > share:
            break
        share, left = share - size, left - 1
    limit = share // max(left, 1)
    for name, value in fitted.items():
        lines = value.split("\n")
        note = "  ... and {} more lines (omitted to keep prompt size manageable)"
        used = len(note.format(len(lines)))
        if len(value) <= max(limit, used):      # a shorter section is not worth a note
            continue
        kept, head = 0, ""
        while kept < len(lines) and used + len(lines[kept]) + 1 <= limit:
            used += len(lines[kept]) + 1
            head += lines[kept] + "\n"
            kept += 1
        if kept == 0 and limit > used + 1:      # one line longer than its share: its start
            head = lines[0][:limit - used - 1] + "\n"
        logger.warning(f"[Stage 3] {name}: {len(lines) - kept} of {len(lines)} lines not sent, the prompt is full")
        fitted[name] = head + note.format(len(lines) - kept)
    return fitted


def enrich_chunk(
    text: str,
    detected_entities: list[RawEntity],
    gazetteer_entities: list[RawEntity] | None = None,
    semantic_ttp_entities: list[RawEntity] | None = None,
    cyner_entities: list[RawEntity] | None = None,
    doc_context: str | None = None,
    ner_allow_list: set[str] | None = None,
    provider: str | None = None,
    reference_date: datetime | None = None,
    verify_rels: bool | None = None,
    verify_ttps_on: bool | None = None,
    document_time: DocumentTime | None = None,
    ttp_mode: str = "verify",
    ttp_candidates: list | None = None,
    rel_mode: str = "free",
) -> LLMEnrichmentResult:
    """
    Enrich a text chunk with LLM intelligence.

    `verify_rels` / `verify_ttps_on` switch Stages 3d / 3f for this call;
    None follows ENABLE_STIX_VERIFICATION / ENABLE_TTP_VERIFICATION.
    `ttp_mode="select"` makes 3f choose among `ttp_candidates` (this chunk's
    retrieved techniques) and the LLM's own proposals instead of verifying the
    latter (ADR-0072).
    `rel_mode="two_pass"` (issue #964) removes relationships from this call
    (step A: entities/TTPs/campaign/IoCs only) and produces them afterwards
    from the per-pair closed questions (steps B and C), still verified by
    Stage 3d like any other claim.  "free" (default) is the current
    architecture: the same call also extracts relationships.

    Args:
        text:                   The raw CTI text chunk.
        detected_entities:      Entities from Stage 2 regex (IoCs).
        gazetteer_entities:     Entities from Stage 2b MITRE gazetteer.
        semantic_ttp_entities:  TTPs found by Stage 2c semantic matching.
        cyner_entities:         Entities found by Stage 2d CyNER model.
        doc_context:            Document-level entity summary (ADR-004 P2-B).
                                Passed to every chunk so the LLM can link IoC
                                appendix entries back to the correct malware/actor.
        document_time:          The document anchor and folded text the
                                relationship dates are checked against
                                (ADR-0063, pipeline.temporal).  The model no
                                longer sees a reference date: it copies a
                                relative expression, the code resolves it.
        reference_date:         Deprecated — a file metadata timestamp, used
                                only when `document_time` is not given, as a
                                weak anchor (it never resolves "last month").
    """
    _answer.parsed = False
    if document_time is None and reference_date is not None:
        document_time = DocumentTime(anchor=Anchor(
            value=reference_date.date().isoformat(), source="file_metadata"))
    if not _provider_ready(provider):
        return LLMEnrichmentResult()

    # IoC summary — regex-extracted technical indicators.
    # Cap at 30 entries so IoC-appendix chunks don't inflate the prompt by
    # hundreds of lines.  Take the entries in turns across types (one per type
    # in each round) so every type gets a place; add a count suffix when
    # entries are omitted so the LLM knows more IoCs exist.
    _ioc_candidates = [
        e for e in detected_entities
        if e.entity_type.value not in ("malware", "threat_actor", "tool", "campaign")
    ]
    _IOC_CAP = 30
    if len(_ioc_candidates) > _IOC_CAP:
        _omitted = len(_ioc_candidates) - _IOC_CAP
        _shown   = _sample_iocs_by_type(_ioc_candidates, _IOC_CAP)
        llm_stats.bump("ioc_omitted", _omitted)
        ioc_summary = "\n".join(f"- [{e.entity_type.value}] {e.value}" for e in _shown)
        ioc_summary += f"\n  ... and {_omitted} more IoCs (omitted to keep prompt size manageable)"
    else:
        ioc_summary = "\n".join(
            f"- [{e.entity_type.value}] {e.value}" for e in _ioc_candidates
        ) or "None"

    # Named-entity summary — gazetteer + CyNER (both tell LLM "don't re-extract")
    gaz_list = list(gazetteer_entities or [])
    cyn_list = list(cyner_entities or [])
    # Merge CyNER into gaz list, de-dup by (value.lower, type)
    gaz_keys = {(e.value.lower(), e.entity_type) for e in gaz_list}
    for ce in cyn_list:
        key = (ce.value.lower(), ce.entity_type)
        if key not in gaz_keys:
            gaz_list.append(ce)
            gaz_keys.add(key)

    gaz_summary = "\n".join(
        f"- [{e.entity_type.value}] {e.value}"
        + (f" ({e.mitre_id})" if e.mitre_id else "")
        + (f" [CyNER conf={e.confidence:.2f}]" if e.source == "cyner" else "")
        for e in gaz_list
    ) or "None"

    # Semantic TTP summary — already-detected ATT&CK techniques
    sem_list = semantic_ttp_entities or []
    sem_summary = "\n".join(
        f"- [{e.entity_type.value}] {e.value} ({e.mitre_id}) — conf={e.confidence:.2f}"
        for e in sem_list
        if e.mitre_id
    ) or "None"

    # Document context (P2-B): helps LLM link IoC appendix entries to malware/actor
    ctx_summary = doc_context.strip() if doc_context else "None"

    # Issue #951 — coreference notes go into the prompt, so a sentence that
    # only says "the group" still yields a relationship on the named entity.
    coref_res = _resolve_chunk_coref(text, detected_entities, gazetteer_entities,
                                     cyner_entities, semantic_ttp_entities)
    coref_notes = coref_res.render() if coref_res is not None else "None."

    # Issue #964: two-pass mode runs step A only — the relationships leave this
    # call's prompt and wire schema, step C below decides them per pair.
    two_pass = rel_mode == "two_pass"
    if rel_mode not in ("free", "two_pass"):
        raise ValueError(f"rel_mode must be 'free' or 'two_pass', not {rel_mode!r}")
    system_prompt = _SYSTEM_PROMPT_TWO_PASS if two_pass else _SYSTEM_PROMPT
    user_template = _USER_PROMPT_NO_RELS_TEMPLATE if two_pass else _USER_PROMPT_TEMPLATE
    answer_schema = extraction_response_schema_no_rels() if two_pass else extraction_response_schema()

    # Past the ceiling the lists give way first, then the CHUNK is cut, never the answer format after it.
    fields = _fit_prompt_lists(user_template, text, _MAX_PROMPT_LENGTH, {
        "doc_context": ctx_summary,
        "detected_ioc_entities": ioc_summary,
        "detected_gazetteer_entities": gaz_summary,
        "detected_semantic_ttps": sem_summary,
        "coref_notes": coref_notes,
    })
    prompt, spotlight = fit_report(user_template, text, _MAX_PROMPT_LENGTH, **fields)

    # Validate prompt length
    if text not in prompt:
        logger.warning(f"Prompt too long (> {_MAX_PROMPT_LENGTH} chars) — the chunk's end is not sent")
    elif len(prompt) < _MIN_PROMPT_LENGTH:
        logger.warning(f"Prompt too short ({len(prompt)} chars < {_MIN_PROMPT_LENGTH} min) — skipping chunk")
        return LLMEnrichmentResult()

    logger.debug(f"Calling {provider_label()} ({len(prompt)} prompt chars)")

    llm_stats.reset_last_call()
    # Issue #955: the extraction schema travels in the context var, so the
    # _call_llm / llm_fn call signature is unchanged (tests inject fakes).
    token = response_schema_ctx.set(answer_schema)
    try:
        raw_text = _call_llm(f"{system_prompt}\n\n{spotlight}", prompt, provider=provider)
    finally:
        response_schema_ctx.reset(token)
    if not raw_text:
        # Three different things return "": a failed request, an answer with no
        # content, a blocked prompt.  Counted apart (ADR-0060), still skipped.
        if llm_stats.last_call_failed():
            llm_stats.bump("extraction_provider_failed")
        else:
            llm_stats.bump("extraction_empty")
            logger.warning("LLM returned empty response — skipping chunk")
        return LLMEnrichmentResult()

    # Validate response length
    if len(raw_text) > _MAX_RESPONSE_LENGTH:
        logger.warning(f"Response too long ({len(raw_text)} chars > {_MAX_RESPONSE_LENGTH} max) — truncating")
        raw_text = raw_text[:_MAX_RESPONSE_LENGTH]

    result = _parse_llm_response(raw_text)
    if result is None:
        llm_stats.bump("extraction_invalid")
        return LLMEnrichmentResult()
    llm_stats.bump("extraction_ok")
    _answer.parsed = True

    # Stage 3b — remove hallucinated entity names not present in the source text.
    # Pass doc_context and ner_allow_list so the filter can short-circuit the
    # O(n) fuzzy scan for names that high-precision NER already confirmed as real.
    from pipeline.stage3b_validate import validate_llm_result
    # #966: the mention spans the extractors already recorded for the known
    # entities — a name with a span validates exactly, the fuzzy pass stays
    # the fallback for the rest.
    _mention_spans = {
        e.value.lower(): [(m.start, m.end) for m in e.mentions
                          if m.mapped and m.start is not None and m.end is not None]
        for e in (*detected_entities, *(gazetteer_entities or []),
                  *(semantic_ttp_entities or []), *(cyner_entities or []))
        if e.mentions
    }
    result = validate_llm_result(
        result, text,
        doc_context=doc_context or "",
        ner_allow_list=ner_allow_list,
        mention_spans=_mention_spans,
    )

    # ADR-0063 — the relationship dates, checked against this chunk BEFORE
    # Stage 3d, which may replace evidence_text (the check uses it to pick the
    # right occurrence) but never touches `times`.
    result = check_relationship_times(result, text, document_time)

    # One gated call path for this chunk's LLM calls (the closure's name is
    # the one registered in tests/test_egress.py::_GATED_CALL_LLM): the pair
    # questions (#964) and the Stage 3d verification below both go through it.
    def _verify_call(s, u):
        return _call_llm(s, u, provider=provider)

    # Issue #964 — two-pass mode: relationships come from the per-pair closed
    # questions (steps B and C below), appended BEFORE Stage 3d so the
    # verifier judges them exactly like the free-form ones.
    if two_pass:
        result = _two_pass_chunk_relations(
            result, text, detected_entities, gazetteer_entities,
            cyner_entities, semantic_ttp_entities, _verify_call)

    # Stage 3d — self-verification of relationship claims (ADR-004 P3-A)
    # Sends a second LLM call to find the supporting sentence for each relationship.
    # Relationships without textual support are removed (reduces hallucination ~27%→8%).
    # Runs unless ENABLE_STIX_VERIFICATION=false in .env (default: true).
    if result.relationships:
        from pipeline.stage3d_verify import verify_enabled, verify_relationships
        if verify_enabled() if verify_rels is None else verify_rels:
            # verify_relationships() returns `object` to avoid a circular
            # import with LLMEnrichmentResult (defined in this module); it's
            # always an LLMEnrichmentResult at runtime.  The call goes through
            # the same gated closure as the pair questions above, bound to the
            # same provider override, so verification runs on the model that
            # produced the claims.
            result = cast(LLMEnrichmentResult,
                          verify_relationships(text, result, _verify_call, enabled=True,
                                               max_prompt_chars=_MAX_PROMPT_LENGTH, coref=coref_res))

    # Issue #951 — keep the chain in the proof of every relationship whose
    # supporting quote carries an anaphor (resolved or ambiguous).
    # #1268 — the document text is passed so each quote is located and only
    # the notes inside its span are attached.
    result = _attach_coref(result, coref_res, text)

    # Stage 3f, select mode (ADR-0072) — the chunk's candidates (retrieved +
    # the LLM's proposals) go through one selection call; only what the code
    # validates becomes a technique.  With 3f off, the LLM's techniques pass
    # unchecked and the retrieved candidates are dropped.
    if ttp_mode == "select":
        from pipeline.stage3f_ttp_verify import verify_enabled as ttp_verify_enabled
        if not (ttp_verify_enabled() if verify_ttps_on is None else verify_ttps_on):
            return result
        sel = select_chunk_ttps(text, ttp_candidates or [], result.ttps, provider=provider)
        return result.model_copy(update={"ttps": sel.ttps, "ttp_review": sel.ttp_review})

    # Stage 3f — self-verification of TTP claims (ADR precision §3)
    # Mirrors Stage 3d for techniques: each LLM-extracted TTP must be supported by
    # a sentence describing its use, or it is dropped.  TTPs already corroborated
    # by a high-confidence semantic match are trusted and skipped.
    # Runs unless ENABLE_TTP_VERIFICATION=false in .env (default: true).
    if result.ttps:
        from pipeline.stage3f_ttp_verify import verify_enabled as ttp_verify_enabled
        from pipeline.stage3f_ttp_verify import verify_ttps
        if ttp_verify_enabled() if verify_ttps_on is None else verify_ttps_on:
            corroborated_ids = corroborated_ttp_ids(semantic_ttp_entities)

            def _ttp_verify_call(s, u):
                return _call_llm(s, u, provider=provider)
            result = cast(
                LLMEnrichmentResult,
                verify_ttps(text, result, _ttp_verify_call, corroborated_ids, enabled=True,
                            max_prompt_chars=_MAX_PROMPT_LENGTH),
            )

    return result


def select_chunk_ttps(text: str, retrieved: list, llm_ttps: list | None = None,
                      provider: str | None = None) -> LLMEnrichmentResult:
    """Stage 3f, select mode, on one chunk: the retrieved candidates and the
    LLM's proposals (`llm_ttps`, possibly none) through one selection call.
    Returns only techniques and review items (ADR-0072).

    Also called with no proposals for a chunk Stage 3 skipped (no IoC, no
    known name) that retrieval still found behaviour in."""
    from pipeline.stage3f_ttp_select import (
        chunk_candidates,
        llm_proposals_as_candidates,
        select_ttps,
        selection_max_output_tokens,
    )

    proposals, labels, no_id = llm_proposals_as_candidates(llm_ttps or [])
    if no_id:
        llm_stats.bump("ttp_selection_proposals_without_id", no_id)
    cands = chunk_candidates(retrieved, proposals)
    if not cands:
        return LLMEnrichmentResult()
    ceiling = selection_max_output_tokens(provider)

    def _select_call(s, u):
        return _call_llm(s, u, provider=provider, max_output_tokens=ceiling)
    sel = select_ttps(text, cands, _select_call, llm_labels=labels, max_prompt_chars=_MAX_PROMPT_LENGTH)
    return LLMEnrichmentResult(ttps=sel.selected, ttp_review=sel.review)


def document_level_relations_enabled() -> bool:
    """True when the Stage 3 document-level relation pass (ADR-0057) should
    run. On by default (ADR-0057 shipped it opt-in until measured; the
    maintainer turned it on, 2026-11-08); ENABLE_DOCUMENT_LEVEL_RELATIONS=false
    turns it off."""
    from pipeline.env_flags import env_bool
    return env_bool("ENABLE_DOCUMENT_LEVEL_RELATIONS", default=True)


# ---------------------------------------------------------------------------
# Stage 3t — entity TYPE verification with a citation (issue #949)
# ---------------------------------------------------------------------------
# The closed list the verifier must pick from, plus TYPE_NONE ("aucun") when
# the report establishes none of them for the name.  Anything else in an
# answer is held, never guessed.
ENTITY_TYPE_CHOICES: tuple[str, ...] = ("malware", "tool", "threat_actor", "campaign")
TYPE_NONE = "aucun"

_TYPE_VERIFY_ENABLED = None   # read lazily: the default is decided by ADR-0121
_TYPE_VERIFY_BATCH = env_int("ENTITY_TYPE_VERIFY_BATCH_SIZE", default=40)
_TYPE_VERIFY_MIN = env_int("ENTITY_TYPE_VERIFY_MIN_ENTITIES", default=1)


def entity_type_verification_enabled() -> bool:
    """True when the Stage 3t type-verification pass (issue #949) should run.
    ENABLE_ENTITY_TYPE_VERIFICATION=true turns it on; the default is the one
    ADR-0121 fixed from the published measurement (docs/eval/) — off until the
    measurement says the pass earns its LLM calls."""
    from pipeline.env_flags import env_bool
    global _TYPE_VERIFY_ENABLED
    if _TYPE_VERIFY_ENABLED is None:
        _TYPE_VERIFY_ENABLED = env_bool("ENABLE_ENTITY_TYPE_VERIFICATION", default=False)
    return _TYPE_VERIFY_ENABLED


_TYPE_VERIFY_SYSTEM = """\
You are a strict CTI fact-checker.

For each numbered named entity, decide its TYPE from the provided text, and
quote the EXACT sentence of the text that establishes it.

Rules:
- "type" is one of the closed list only: "malware", "tool", "threat_actor",
  "campaign" — or "aucun" when no sentence establishes any of them for this
  name.  Anything else is not an answer.
- "quote" is the exact sentence from the text that says what the entity IS
  ("X is a Russia-based threat actor", "Y is a remote access trojan", "Z is a
  tool used to ...").  It MUST contain the entity's name as a whole word.
- The sentence may state a DIFFERENT type than the one claimed: return the type
  the sentence establishes, not the claimed one.
- If no sentence in the text establishes a type for the name, return
  "type": "aucun" and "quote": null.
- Return ONLY valid JSON, no surrounding text or markdown fences.
"""

# The JSON example below is literal output text: its braces are escaped ({{ }})
# so `str.format` (pipeline.llm_parse.fit_text_kept) does not read them as fields.
_TYPE_VERIFY_USER_TEMPLATE = """\
Text excerpt:
---
{text}
---

Decide the type of each named entity below against the text above.
For each, return its type from the closed list and the exact sentence that
establishes it (the sentence must contain the entity's name).

Entities:
{entities}

Return a JSON array — one object per entity, with its NUMBER in "n" (no other
keys, never the name in place of the number):
[
  {{"n": 1, "type": "threat_actor", "quote": "exact sentence from text containing the name"}},
  {{"n": 2, "type": "aucun", "quote": null}},
  ...
]"""


class _TypeVerifyItem(BaseModel):
    """One item of a 3t answer, as _parse_type_answers reads it — the shape the
    provider is constrained to (issue #955): the number, the closed type, the
    quote."""
    model_config = ConfigDict(extra="forbid")
    n: int
    type: str
    quote: str | None = None


@lru_cache(maxsize=1)
def type_verify_response_schema() -> dict:
    """The 3t answer: an array of numbered items whose `type` is the closed
    list (ENTITY_TYPE_CHOICES plus TYPE_NONE)."""
    schema = model_response_schema(_TypeVerifyItem, name="entity_type_verification",
                                   root_array=True)
    schema["items"]["properties"]["type"] = {
        "type": "string", "enum": [*ENTITY_TYPE_CHOICES, TYPE_NONE]}
    return schema


def _entity_type_call(system: str, user: str) -> str:
    """Stage 3t's LLM call (issue #949).  This is a new path to _call_llm: it is
    registered in tests/test_egress.py::_GATED_CALL_LLM and runs only inside
    Stage 3, after the orchestrator's TLP egress decision (ADR-0097).

    The prompt is document-level — the whole report plus the entity list and
    answer format appended after it (the orchestrator fits it to
    _DOC_MAX_PROMPT_LENGTH, orchestrator.py) — so it is cut at
    _DOC_MAX_PROMPT_LENGTH like every other document pass (#1266), not at the
    32 000-char _MAX_PROMPT_LENGTH default that would slice off the entity
    list and answer format."""
    token = response_schema_ctx.set(type_verify_response_schema())
    try:
        return _call_llm(system, user, max_prompt_length=_DOC_MAX_PROMPT_LENGTH)
    finally:
        response_schema_ctx.reset(token)


def enrich_document_relations(
    full_text: str,
    known_entities: list[RawEntity],
    provider: str | None = None,
    document_time: DocumentTime | None = None,
    verify_rels: bool | None = None,
) -> LLMEnrichmentResult:
    """
    Stage 3 document-level relation pass (ADR-0057) — on by default; switched
    off by ENABLE_DOCUMENT_LEVEL_RELATIONS=false (see document_level_relations_enabled()).

    `verify_rels` switches Stage 3d for this call, as in enrich_chunk; None
    follows ENABLE_STIX_VERIFICATION.

    Sends the WHOLE report (not a chunk) plus the full known-entity list and
    asks for relationships only. Intended to be appended to the list of
    per-chunk LLMEnrichmentResults passed to _merge_results() — its output is
    just another LLMEnrichmentResult with every field but `relationships`
    left at its default, so it needs no dedicated merge logic: the existing
    (source, verb, target) dedup in _merge_results, including its
    better-evidence-wins tie-break, applies to it exactly as it does to any
    chunk's result.

    Returns LLMEnrichmentResult() (empty) when the provider is not ready, no
    entities are known yet, or the call/parse fails — a caller can always
    append the result unconditionally without checking first.
    document_pass_outcome() then says which of these it was (#1403).
    """
    # #940: reset first, so an early return below never leaves a previous call's
    # cut readable by document_partial_read() (a long-lived worker runs many jobs).
    _doc_read.set(None)
    _doc_outcome.set(None)
    if not _provider_ready(provider):
        _doc_outcome.set(DocumentPassOutcome(DOC_PROVIDER_NOT_READY, "LLM provider not ready"))
        return LLMEnrichmentResult()
    if not known_entities:
        _doc_outcome.set(DocumentPassOutcome(DOC_NO_ENTITIES, "no entity to relate"))
        return LLMEnrichmentResult()

    entity_list = "\n".join(
        f"- [{e.entity_type.value}] {e.value}" for e in known_entities
    )

    # Issue #951 — resolve the report's anaphors at DOCUMENT level before the
    # extraction pass sees it.  The configured engine runs here: "llm" costs
    # exactly one extra call per document (positions verified by the code),
    # "local" none.
    coref_res = None
    if coref_enabled():
        engine = coref_setting()
        if engine == "llm":
            llm_stats.bump("coref_llm_calls", 1)
            coref_res = resolve_coref(
                full_text, known_entities, engine="llm",
                llm_fn=lambda s, u: _call_llm(s, u, provider=provider,
                                              max_prompt_length=_DOC_MAX_PROMPT_LENGTH),
                max_prompt_chars=_DOC_MAX_PROMPT_LENGTH,
            )
        else:
            coref_res = resolve_coref(full_text, known_entities, engine="local")
        if coref_res.dropped:
            logger.info(f"[coref] {len(coref_res.notes)} anaphors resolved, "
                        f"{len(coref_res.ambiguous)} ambiguous, {coref_res.dropped} dropped "
                        f"(position not verified)")
    coref_notes = coref_res.render() if coref_res is not None else "None."

    # Past the ceiling the REPORT is cut, never the entity list and answer
    # format that follow it: without them the model has nothing to answer.
    # #940: when the ceiling cuts, the stage report says how much of the report
    # the model was sent (document_partial_read()).
    prompt, spotlight, kept = fit_report_kept(_DOC_RELATIONS_USER_PROMPT_TEMPLATE, full_text,
                                              _DOC_MAX_PROMPT_LENGTH, entity_list=entity_list,
                                              coref_notes=coref_notes)
    _doc_read.set(partial_read(
        "llm_doc_max_prompt_length", "document-level relations (3doc)", "characters",
        read=kept, total=len(full_text), limit=_DOC_MAX_PROMPT_LENGTH,
        env="LLM_DOC_MAX_PROMPT_LENGTH"))
    if full_text not in prompt:
        logger.warning(
            f"[Stage 3 doc-relations] Report too long for LLM_DOC_MAX_PROMPT_LENGTH="
            f"{_DOC_MAX_PROMPT_LENGTH} — its end is not sent ({kept:,} of {len(full_text):,} "
            f"characters). Raise the limit if this report should fit whole."
        )

    logger.info(f"[Stage 3 doc-relations] Calling LLM ({len(prompt)} prompt chars, "
                f"{len(known_entities)} known entities)")

    llm_stats.reset_last_call()
    token = response_schema_ctx.set(doc_relations_response_schema())
    try:
        raw_text = _call_llm(f"{_DOC_RELATIONS_SYSTEM_PROMPT}\n\n{spotlight}", prompt,
                             provider=provider, max_prompt_length=_DOC_MAX_PROMPT_LENGTH)
    finally:
        response_schema_ctx.reset(token)
    # Read now: Stage 3d below makes calls of its own.
    answer_cut = llm_stats.last_call_at_ceiling() or len(raw_text) > _MAX_RESPONSE_LENGTH
    if not raw_text:
        logger.warning("[Stage 3 doc-relations] LLM returned empty response")
        if llm_stats.last_call_failed():
            error = llm_stats.last_call_error()
            _doc_outcome.set(DocumentPassOutcome(
                DOC_REQUEST_FAILED,
                "provider request failed" + (f" ({type(error).__name__})" if error is not None else "")))
        else:
            # A reasoning model can spend its whole output budget before it answers.
            _doc_outcome.set(DocumentPassOutcome(
                DOC_EMPTY_ANSWER, "the model reached the output limit before it answered" if answer_cut
                else "the model gave an empty answer", answer_cut=answer_cut))
        return LLMEnrichmentResult()

    if len(raw_text) > _MAX_RESPONSE_LENGTH:
        logger.warning(f"[Stage 3 doc-relations] Response too long ({len(raw_text)} "
                        f"chars > {_MAX_RESPONSE_LENGTH} max) — truncating")
        raw_text = raw_text[:_MAX_RESPONSE_LENGTH]

    result = _parse_llm_response(raw_text)
    # Cut before its first complete relationship, an answer is repaired into an
    # empty list: that is not a model that found nothing.
    if result is None or (answer_cut and not result.relationships and not _NO_RELATIONSHIP.search(raw_text)):
        _doc_outcome.set(DocumentPassOutcome(
            DOC_UNREADABLE, "the model's answer was cut at the output limit before a complete relationship"
            if answer_cut else "the model's answer could not be read", answer_cut=answer_cut))
        return LLMEnrichmentResult()
    proposed = len(result.relationships)

    # Defense in depth: the prompt says "relationships only", but nothing
    # forces the model to comply. Strip anything else it returned rather than
    # trust the instruction — this pass must never become a second, lower-
    # quality source of entities/TTPs/campaign data.
    result = LLMEnrichmentResult(relationships=result.relationships)

    # Stage 3b — remove hallucinated relationship endpoints not present in
    # the source text. `full_text` IS the whole document here (not a 3000-
    # char slice), so this check is at its most meaningful: no tier-2
    # doc_context fallback is needed the way chunk-level extraction needs it.
    from pipeline.stage3b_validate import validate_llm_result
    result = validate_llm_result(
        result, full_text,
        ner_allow_list={e.value.lower() for e in known_entities},
        # #966: span-exact validation for the names the extractors localized.
        mention_spans={e.value.lower(): [(m.start, m.end) for m in e.mentions
                                          if m.mapped and m.start is not None and m.end is not None]
                       for e in known_entities if e.mentions},
    )

    # ADR-0063 — dates checked against the whole document, the text this
    # pass quoted from.
    result = check_relationship_times(result, full_text, document_time)

    # Stage 3d — self-verification of relationship claims (ADR-004 P3-A),
    # against the full document text so a claim connecting two distant
    # sentences can still be verified.
    if result.relationships:
        from pipeline.stage3d_verify import verify_enabled, verify_relationships
        if verify_enabled() if verify_rels is None else verify_rels:
            def _verify_call(s, u):
                return _call_llm(s, u, provider=provider, max_prompt_length=_DOC_MAX_PROMPT_LENGTH)
            result = cast(LLMEnrichmentResult,
                          verify_relationships(full_text, result, _verify_call, enabled=True,
                                               max_prompt_chars=_DOC_MAX_PROMPT_LENGTH,
                                               document=True, coref=coref_res))

    # Issue #951 — keep the chain in the proof of every relationship whose
    # supporting quote carries an anaphor (resolved or ambiguous).
    # #1268 — the full document text is passed so each quote is located and
    # only the notes inside its span are attached.
    result = _attach_coref(result, coref_res, full_text)

    if result.relationships:
        outcome = DocumentPassOutcome(
            DOC_RELATIONSHIPS, "the model's answer was cut at the output limit: only its complete "
            "relationships were read" if answer_cut else "", proposed, answer_cut)
    elif proposed or _SOME_RELATIONSHIP.search(raw_text):
        outcome = DocumentPassOutcome(
            DOC_ALL_REMOVED, "the checks kept none of the relationships the model proposed",
            proposed, answer_cut)
    else:
        outcome = DocumentPassOutcome(DOC_NONE_FOUND, "the model found no relationship", answer_cut=answer_cut)
    _doc_outcome.set(outcome)
    return result


# ---------------------------------------------------------------------------
# Issue #964 — relationship extraction in two passes (ADR-0140 evaluates it)
# ---------------------------------------------------------------------------
# Step A is enrich_chunk above (unchanged): entities, TTPs, campaign, IoCs —
# with rel_mode="two_pass" the free-form `relationships` leave that call.
#
# Step B, `candidate_relationship_pairs()`: the pairs of entities that are
# co-present in the same sentence or paragraph of the chunk, filtered by what
# STIX 2.1 permits between their types (stix_rel_spec), capped per chunk —
# the number of pairs IS the added call cost.
#
# Step C, `classify_relationship_pairs()`: one closed question per pair (in
# small groups): which verb among the ones allowed for THAT pair — an
# enumeration per pair of types, schema-constrained like every other call
# (#955) — or "aucun", with the verbatim citation.  "aucun" is a normal,
# expected answer.  The verdicts come back as ordinary RelationshipExtracted
# in the same LLMEnrichmentResult, and Stage 3d verifies them afterwards like
# any other claim.  The document-level pass (3doc) is untouched: it stays for
# the long-distance relations no chunk pair can see.

PAIR_NONE = TYPE_NONE            # "aucun" — reuse the 3t closed-list marker
DIRECTION_FORWARD = "forward"
DIRECTION_BACKWARD = "backward"
# §3.7 verbs that hold in both directions, so "direction" is meaningless for them.
_SYMMETRIC_VERBS = frozenset({"related-to", "duplicate-of", "derived-from"})


def two_pass_relations_enabled() -> bool:
    """True when chunk relationships come from the two-pass questions (steps
    B/C) instead of the free-form extraction call.  Off by default: ADR-0140
    decides adoption from the published measurement; TWO_PASS_RELATIONS=true
    turns it on."""
    from pipeline.env_flags import env_bool
    return env_bool("TWO_PASS_RELATIONS", default=False)


def _pair_cap() -> int:
    """Ceiling on candidate pairs per chunk — the cost bound (with the group
    size, it bounds the added LLM calls per chunk).  A value that is not an
    integer falls back to the default (env_int); a negative cap means NO
    candidate pairs at all — it is clamped to 0 by the caller, never left to
    act as a negative slice."""
    return env_int("TWO_PASS_PAIR_CAP", default=24)


def _pair_group_size() -> int:
    """Pairs per classification call (step C asks in small groups, not one
    call per pair, to keep the per-call overhead down)."""
    return env_int("TWO_PASS_GROUP_SIZE", default=8)


_PAIR_CONTEXT_CAP = env_int("TWO_PASS_CONTEXT_CAP", default=1500)


@dataclass
class PairCandidate:
    """One step-B pair, in text order (the earlier mention is the source)."""
    source_value: str
    source_type: str            # EntityType value, e.g. "threat_actor"
    target_value: str
    target_type: str
    verbs: tuple[str, ...]      # union of both directions + related-to, for the prompt
    proximity: str             # "sentence" | "paragraph"
    context: str               # the shared passage, capped
    position: int              # offset of the first mention, for a stable order


def _paragraph_bounds(text: str) -> list[tuple[int, int]]:
    """(start, end) of each paragraph — the blocks blank lines separate."""
    bounds: list[tuple[int, int]] = []
    start = 0
    for m in re.finditer(r"\n\s*\n", text):
        bounds.append((start, m.start()))
        start = m.end()
    bounds.append((start, len(text)))
    return bounds


def _bounds_index(bounds: list[tuple[int, int]], pos: int) -> int | None:
    """Index of the bound containing `pos`, or None."""
    for i, (a, b) in enumerate(bounds):
        if a <= pos < b:
            return i
    return None


def _mention_spans_in_text(text: str, e: RawEntity) -> list[tuple[int, int]]:
    """#1267 — the mention spans of `e` that are positions in `text` (one chunk).

    The orchestrator fills `e.mentions` with DOCUMENT-level offsets
    (`locate_mentions` on the full report) and then passes the same RawEntity
    objects to every chunk's enrich_chunk, so a span can point outside the
    chunk (pair silently lost) or at unrelated text inside it (false pair).
    A mention is kept only when it is in bounds AND `text[start:end]` is the
    entity as written: the value, its `written` spelling, any defanged variant
    of either (the same needle patterns the MentionIndex scans with), or the
    cited evidence quote (#966 quote fallback).  Spans in another coordinate
    space are dropped; when none survive, the caller re-locates the value in
    the chunk itself.
    """
    from pipeline.object_mentions import _needle_pattern
    from pipeline.regex_safety import compile_pattern

    spans: list[tuple[int, int]] = []
    if not e.mentions:
        return spans
    n = len(text)
    needles = []
    seen: set[str] = set()
    for spelling in (e.value, e.written or ""):
        spelling = spelling.strip()
        if spelling and spelling.lower() not in seen:
            seen.add(spelling.lower())
            needles.append(compile_pattern(_needle_pattern(spelling), re.IGNORECASE))
    quote = " ".join((e.evidence_text or "").split()).casefold()
    for m in e.mentions:
        if not m.mapped or m.start is None or m.end is None:
            continue
        s, t = m.start, m.end
        if not (0 <= s <= t <= n):
            continue
        surface = text[s:t]
        ok = False
        for pat in needles:
            match = pat.match(surface)
            if match is not None and match.end() == len(surface):
                ok = True
                break
        if not ok and quote and " ".join(surface.split()).casefold() == quote:
            ok = True   # a #966 quote-located mention: the span is the citation
        if ok:
            spans.append((s, t))
    return spans


def candidate_relationship_pairs(
    text: str,
    entities: list[RawEntity],
    *,
    cap: int | None = None,
    index: "MentionIndex | None" = None,
) -> list[PairCandidate]:
    """Step B: the candidate relationship pairs of one chunk.

    Two entities are candidates when they are co-present in the same sentence
    (preferred) or at least the same paragraph, AND STIX 2.1 lists at least one
    *specific* verb between their types in some direction
    (`specific_verbs_between`) — a pair with only the universal `related-to`
    is not worth a question.  The result is ordered sentence-pairs first, then
    by position in the text, and capped at `cap` (TWO_PASS_PAIR_CAP) — the cap
    is what bounds the number of step-C questions, i.e. the added call cost.
    """
    from pipeline.evidence_span import sentence_bounds
    from pipeline.object_mentions import MentionIndex

    # A cap is a ceiling: <= 0 means no pairs at all.  max(0, ...) keeps a
    # negative value from becoming a negative slice (candidates[:-3]), which
    # would silently keep pairs instead of refusing them.
    limit = max(0, _pair_cap() if cap is None else cap)
    uniq: dict[tuple[str, str], RawEntity] = {}
    for e in entities:
        key = (e.value.strip().lower(), e.entity_type.value)
        if key[0] and key not in uniq:
            uniq[key] = e
    ents = list(uniq.values())
    if len(ents) < 2 or not text.strip():
        return []

    sents = sentence_bounds(text)
    paras = _paragraph_bounds(text)
    if index is None or index.text != text:
        index = MentionIndex(text)
    occ: dict[tuple[str, str], list[tuple[int, int]]] = {}
    for e in ents:
        key = (e.value.strip().lower(), e.entity_type.value)
        # #1267: mentions may carry document-level offsets while `text` is one
        # chunk — keep only the spans that validate against `text`, and when
        # none do, re-locate the value in the chunk itself.
        spans = _mention_spans_in_text(text, e)
        if not spans:
            try:
                spans = [(s[0], s[1]) for s in index.spans(
                    e.value, entity_type=e.entity_type.value, written=e.written)]
            except Exception as exc:   # locating must never fail the chunk
                logger.warning("[two-pass] mention scan failed for %r: %s", e.value, exc)
                spans = []
        occ[key] = spans

    candidates: list[PairCandidate] = []
    for i, a in enumerate(ents):
        for b in ents[i + 1:]:
            ka = (a.value.strip().lower(), a.entity_type.value)
            kb = (b.value.strip().lower(), b.entity_type.value)
            spans_a, spans_b = occ.get(ka, []), occ.get(kb, [])
            if not spans_a or not spans_b:
                continue
            sent_a = {i for i in (_bounds_index(sents, s) for s, _ in spans_a) if i is not None}
            sent_b = {i for i in (_bounds_index(sents, s) for s, _ in spans_b) if i is not None}
            shared_sent = sent_a & sent_b
            para_a = {i for i in (_bounds_index(paras, s) for s, _ in spans_a) if i is not None}
            para_b = {i for i in (_bounds_index(paras, s) for s, _ in spans_b) if i is not None}
            shared_para = para_a & para_b
            if shared_sent:
                proximity = "sentence"
                si = min(shared_sent)
                lo, hi = sents[si]
                context = text[lo:hi]
            elif shared_para:
                proximity = "paragraph"
                pi = min(shared_para)
                lo, hi = paras[pi]
                context = text[lo:hi]
            else:
                continue
            sa = stix_type_for_entity_type(a.entity_type.value)
            sb = stix_type_for_entity_type(b.entity_type.value)
            if not sa or not sb:
                continue
            fwd = specific_verbs_between(sa, sb)
            bwd = specific_verbs_between(sb, sa)
            if not fwd and not bwd:
                continue    # STIX permits nothing specific between these types
            verbs = fwd | bwd | {"related-to"}
            if sa == sb:
                verbs |= {"duplicate-of", "derived-from"}
            first_a, first_b = min(s for s, _ in spans_a), min(s for s, _ in spans_b)
            if first_a <= first_b:
                src, tgt = a, b
            else:
                src, tgt = b, a
            candidates.append(PairCandidate(
                source_value=src.value, source_type=src.entity_type.value,
                target_value=tgt.value, target_type=tgt.entity_type.value,
                verbs=tuple(sorted(verbs)), proximity=proximity,
                context=context[:_PAIR_CONTEXT_CAP], position=min(first_a, first_b)))
    # Sentence co-presence first (the sharper signal), then text order; the cap
    # is applied in this order, so a crowded chunk keeps its sharpest pairs.
    candidates.sort(key=lambda c: (0 if c.proximity == "sentence" else 1, c.position))
    if len(candidates) > limit:      # #940: the relations of the pairs left out are never asked for
        llm_stats.bump("pair_chunks_capped", 1)
        llm_stats.bump("pair_over_cap", len(candidates) - limit)
    return candidates[:limit]


_PAIR_SYSTEM = """You are a strict CTI fact-checker.
You are given NUMBERED PAIRS of entities that appear in the same passage of a
CTI report excerpt. For each pair, decide whether the text states a
relationship between the two entities, and which one.

Rules:
- "verb" must be one of the verbs listed for THAT pair, or "aucun" when the
  text states no relationship between the two entities.  "aucun" is a normal,
  expected answer — most pairs have none.
- "direction" is "forward" when the relationship goes from the FIRST entity to
  the SECOND as listed, "backward" when it goes from the second to the first.
  The symmetric verbs ("related-to", "duplicate-of", "derived-from") are always
  "forward".
- "quote" is the exact sentence of the text that states the relationship,
  COPIED CHARACTER FOR CHARACTER — not a paraphrase, not a merge of sentences.
  For "aucun", quote is null.
- Never invent a verb or a quote. When the passage does not state a
  relationship between the two entities, answer "aucun".
- "evidence_label" grades how well the text supports the relationship:
    observed = directly shown in telemetry/sample/log/screenshot
    reported = the source states it
    assessed = the source's analytical judgment
    inferred = your conclusion combining several facts of the passage
    gap      = implied but not explicitly stated
  Never upgrade the label.
- Return ONLY a valid JSON array, one object per pair, with its number in "n".
"""

_PAIR_USER_TEMPLATE = """CTI report excerpt:

---
{text}
---

Candidate pairs — both entities of each pair appear in the same passage above:
{pairs}

For each number, decide the relationship the text states between the two
entities (one of that pair's allowed verbs, or "aucun"), its direction, and
the exact sentence that states it:
[
  {{"n": 1, "verb": "uses", "direction": "forward",
    "quote": "exact sentence from the text", "evidence_label": "reported"}},
  {{"n": 2, "verb": "aucun", "direction": "forward", "quote": null, "evidence_label": "reported"}}
]"""


def pair_verdict_response_schema(pairs: list[PairCandidate]) -> dict:
    """The step-C answer: an array of numbered verdicts whose `verb` enum is
    THAT pair's allowed verbs (per direction) plus "aucun" — the #955 closed
    list, as an enumeration per pair of types.  One anyOf branch per
    (pair, direction) keeps the schema closed without a conditional."""
    branches: list[dict] = []
    for i, p in enumerate(pairs, 1):
        s = stix_type_for_entity_type(p.source_type) or ""
        t = stix_type_for_entity_type(p.target_type) or ""
        for direction, (a, b) in ((DIRECTION_FORWARD, (s, t)), (DIRECTION_BACKWARD, (t, s))):
            verbs = sorted(allowed_verbs_between(a, b) | {PAIR_NONE})
            branches.append({
                "type": "object",
                "properties": {
                    "n": {"const": i},
                    "verb": {"type": "string", "enum": verbs},
                    "direction": {"const": direction},
                    "quote": {"type": ["string", "null"]},
                    "evidence_label": {"type": "string",
                                       "enum": [e.value for e in EvidenceLabel]},
                },
                "required": ["n", "verb", "direction"],
                "additionalProperties": False,
            })
    return {"type": "array", "title": "pair_verdicts", "items": {"anyOf": branches}}


def classify_relationship_pairs(
    text: str,
    pairs: list[PairCandidate],
    llm_fn: Callable[[str, str], str],
    *,
    group_size: int | None = None,
    max_prompt_chars: int | None = None,
) -> list[RelationshipExtracted]:
    """Step C: ask the closed question for each candidate pair, in groups of
    `group_size` pairs per call (TWO_PASS_GROUP_SIZE by default), and return the
    verdicts as ordinary RelationshipExtracted — same structure as the
    free-form extraction, so Stage 3d and the merge treat them identically.

    A pair answered "aucun" yields nothing.  A verdict outside the schema's
    enumeration — a verb not allowed in the chosen direction, a direction or
    an evidence_label the enum does not list — is dropped and counted, never
    repaired.  So is a verdict whose quote cannot be located in the text
    (`stated_in`, the same word-level check Stage 3d uses on verifier quotes):
    a hallucinated citation produces nothing.
    """
    from pipeline import llm_stats
    from pipeline.evidence_span import stated_in, words

    if not pairs:
        return []
    gs = max(1, _pair_group_size() if group_size is None else group_size)
    max_chars = _MAX_PROMPT_LENGTH if max_prompt_chars is None else max_prompt_chars
    text_words = words(text)
    rels: list[RelationshipExtracted] = []
    for g0 in range(0, len(pairs), gs):
        group = pairs[g0:g0 + gs]
        lines = []
        for n, p in enumerate(group, 1):
            verbs = ", ".join([*p.verbs, PAIR_NONE])
            lines.append(f'{n}. "{quoted_name(p.source_value)}" [{p.source_type}] / '
                         f'"{quoted_name(p.target_value)}" [{p.target_type}] — allowed verbs: {verbs}')
        # Past the ceiling the TEXT is cut, never the pair list and answer
        # format after it: without them the questions cannot be answered.
        prompt, spotlight = fit_report(_PAIR_USER_TEMPLATE, text, max_chars,
                                       pairs="\n".join(lines))
        llm_stats.bump("pair_calls", 1)
        llm_stats.bump("pair_pairs", len(group))
        token = response_schema_ctx.set(pair_verdict_response_schema(group))
        try:
            raw = llm_fn(f"{_PAIR_SYSTEM}\n\n{spotlight}", prompt)
        finally:
            response_schema_ctx.reset(token)
        if not raw:
            llm_stats.bump("pair_call_failed" if llm_stats.last_call_failed() else "pair_call_empty")
            continue
        answers = parse_numbered_claims(raw, len(group))
        if answers is None:
            llm_stats.bump("pair_call_unparsed", 1)
            continue
        llm_stats.bump("pair_call_ok", 1)
        for n, item in answers.items():
            if not 1 <= n <= len(group):
                continue
            p = group[n - 1]
            verb = str(item.get("verb", "")).strip().lower()
            if not verb or verb == PAIR_NONE:
                continue
            direction = str(item.get("direction", DIRECTION_FORWARD)).strip().lower()
            if direction not in (DIRECTION_FORWARD, DIRECTION_BACKWARD):
                # hors énumération: dropped, never repaired to "forward"
                llm_stats.bump("pair_verdict_not_allowed", 1)
                continue
            if direction == DIRECTION_BACKWARD and verb not in _SYMMETRIC_VERBS:
                src, src_t, tgt, tgt_t = p.target_value, p.target_type, p.source_value, p.source_type
            else:
                src, src_t, tgt, tgt_t = p.source_value, p.source_type, p.target_value, p.target_type
            s_stix = stix_type_for_entity_type(src_t)
            t_stix = stix_type_for_entity_type(tgt_t)
            if not s_stix or not t_stix or verb not in allowed_verbs_between(s_stix, t_stix):
                llm_stats.bump("pair_verdict_not_allowed", 1)
                continue
            quote = item.get("quote")
            quote = quote.strip() if isinstance(quote, str) and quote.strip() else None
            if quote is not None and not stated_in(quote, text_words):
                # a citation the text does not contain is a hallucinated quote:
                # the verdict produces nothing, it is not kept with the fake one
                llm_stats.bump("pair_verdict_quote_not_in_text", 1)
                continue
            label_raw = item.get("evidence_label")
            label = EvidenceLabel.REPORTED
            if label_raw is not None:
                try:
                    label = EvidenceLabel(str(label_raw).strip().lower())
                except ValueError:
                    # hors énumération: dropped, never repaired to REPORTED
                    llm_stats.bump("pair_verdict_not_allowed", 1)
                    continue
            rels.append(RelationshipExtracted(
                source_value=src, relationship_type=verb, target_value=tgt,
                confidence=0.8, evidence_text=quote, evidence_label=label))
    llm_stats.bump("pair_relations", len(rels))
    return rels


def _two_pass_chunk_relations(
    result: "LLMEnrichmentResult",
    text: str,
    detected_entities: list[RawEntity],
    gazetteer_entities: list[RawEntity] | None,
    cyner_entities: list[RawEntity] | None,
    semantic_ttp_entities: list[RawEntity] | None,
    llm_fn: Callable[[str, str], str],
) -> "LLMEnrichmentResult":
    """Steps B+C of one chunk (issue #964), called by enrich_chunk in
    rel_mode="two_pass" after validation and BEFORE Stage 3d, so the pair
    claims are verified like any other.  The pair universe is every entity of
    the chunk — regex IoCs, gazetteer, CyNER, semantic TTPs — plus the novel
    named entities this very call just extracted (located through their
    #966 citation when the name itself is not in the chunk)."""
    from pipeline import llm_stats
    from pipeline.object_mentions import MentionIndex, entity_mentions

    index = MentionIndex(text)
    ents = (list(detected_entities or []) + list(gazetteer_entities or [])
            + list(cyner_entities or []) + list(semantic_ttp_entities or []))
    known = {(e.value.lower(), e.entity_type) for e in ents}
    quotes = {q.name.lower(): (q.evidence_text or "").strip()
              for q in result.entity_quotes if q.name}
    novel = ([(n, EntityType.THREAT_ACTOR) for n in result.threat_actors]
             + [(n, EntityType.MALWARE) for n in result.malware_families]
             + [(n, EntityType.TOOL) for n in result.tools]
             + ([(result.campaign_name, EntityType.CAMPAIGN)] if result.campaign_name else []))
    for name, etype in novel:
        if not name or (name.lower(), etype) in known:
            continue
        quote = quotes.get(name.lower()) or None
        e = RawEntity(value=name, entity_type=etype, source="llm", evidence_text=quote)
        e.mentions = entity_mentions(text, name, entity_type=etype.value, quote=quote, index=index)
        ents.append(e)
        known.add((name.lower(), etype))

    pairs = candidate_relationship_pairs(text, ents, index=index)
    llm_stats.bump("pair_candidates", len(pairs))
    if not pairs:
        return result

    rels = classify_relationship_pairs(text, pairs, llm_fn)
    if not rels:
        return result
    return result.model_copy(update={"relationships": [*result.relationships, *rels]})


def _dedup_names(names: list[str], blacklist: set[str] | None = None) -> list[str]:
    """
    Case-insensitive deduplication — keeps the first occurrence of each name.
    Optionally filters names that appear in blacklist.
    """
    seen: dict[str, str] = {}
    for name in names:
        name = name.strip()
        if not name:
            continue
        key = name.lower()
        if blacklist and key in blacklist:
            continue
        if key not in seen:
            seen[key] = name
    return list(seen.values())


def _evidence_rank(obj: object) -> tuple[int, int]:
    """How well-evidenced an extracted item is, for merge tie-breaking.

    `(has_quote, quote_length)`.  Length is the tie-break because a merge
    between two quoted duplicates should keep the one carrying more of the
    sentence: measured, a one-word quote ("downloaded") was replacing a full
    clause purely because its chunk came later.
    """
    evidence = getattr(obj, "evidence_text", None)
    if not isinstance(evidence, str) or not evidence.strip():
        return (0, 0)
    return (1, len(evidence.strip()))


def _prefer(incumbent, candidate):
    """Pick the better of two duplicates, keeping the incumbent on a tie.

    Duplicates are the SAME claim seen in two chunks, so the merge is free to
    keep whichever carries more support.  Plain last-write-wins made the result
    depend on chunk order, and silently dropped an evidence quote whenever a
    later chunk restated the technique without one — which is precisely what
    ADR-0028 exists to prevent.

    Keeping the incumbent on a tie is what makes the merge deterministic: the
    first chunk that made a claim owns it unless a later one is strictly better.
    """
    if incumbent is None:
        return candidate

    cand_rank = _evidence_rank(candidate)
    inc_rank = _evidence_rank(incumbent)

    if cand_rank > inc_rank:
        return candidate
    if inc_rank > cand_rank:
        return incumbent

    cand_conf = getattr(candidate, "confidence", None)
    inc_conf = getattr(incumbent, "confidence", None)

    if (
        isinstance(cand_conf, (int, float))
        and not isinstance(cand_conf, bool)
        and isinstance(inc_conf, (int, float))
        and not isinstance(inc_conf, bool)
        and cand_conf > inc_conf
    ):
        return candidate

    return incumbent


def _claim_key(rel: RelationshipExtracted) -> tuple[str, str, str, bool, int]:
    """What makes two relationships copies of one claim: the triple, whether it is denied, and its doubt."""
    return (rel.source_value.lower(), rel.relationship_type, rel.target_value.lower(),
            rel.assertion.polarity == AssertionPolarity.DENIED,
            assertion_doubt(rel.assertion.modality, rel.assertion.source))


def _merge_results(
    results: list[LLMEnrichmentResult],
    gazetteer_entities: list[RawEntity] | None = None,
    semantic_ttp_entities: list[RawEntity] | None = None,
    cyner_entities: list[RawEntity] | None = None,
) -> LLMEnrichmentResult:
    """
    Merge results from all chunks, deduplicating by semantic key.

    If gazetteer_entities is provided, any LLM-extracted malware/actor/tool name
    that the gazetteer already found is silently dropped — the gazetteer version
    (with correct MITRE ID and canonical name) takes precedence.

    If cyner_entities is provided, any LLM-extracted entity that CyNER already
    found is silently dropped — CyNER has higher precision for named entities.

    If semantic_ttp_entities is provided, they are seeded into the TTP list
    before LLM TTPs are merged (semantic matches have higher precision).
    """
    # Build a set of lower-cased names already covered by gazetteer + CyNER
    gaz_covered: set[str] = set()
    if gazetteer_entities:
        for ge in gazetteer_entities:
            gaz_covered.add(ge.value.lower())
    if cyner_entities:
        for ce in cyner_entities:
            gaz_covered.add(ce.value.lower())

    # Dedup TTPs: prefer the entry with a mitre_id.
    # Using `mitre_id or name` as the key means the same technique appearing in
    # two chunks — once with a mitre_id and once without — gets two different keys
    # and produces duplicate AttackPattern SDOs.  Instead, normalise: index by
    # mitre_id when available; for id-less entries only insert if the name isn't
    # already covered by an id-bearing entry.
    ttp_map: dict[str, TTPExtracted] = {}
    for r in results:
        for t in r.ttps:
            if t.mitre_id:
                # Always prefer the id-keyed entry
                # Better-evidenced wins, not last-seen.
                ttp_map[t.mitre_id] = _prefer(ttp_map.get(t.mitre_id), t)
                # Also remove any earlier name-only entry for this technique
                ttp_map.pop(t.technique_name.lower(), None)
            else:
                name_key = t.technique_name.lower()
                # Only insert if no id-bearing entry covers this name
                already_covered = any(
                    v.technique_name.lower() == name_key
                    for v in ttp_map.values()
                    if v.mitre_id
                )
                # Better-evidenced wins here too (#773): a later chunk's quote
                # must not be lost to an earlier id-less duplicate.
                if not already_covered:
                    ttp_map[name_key] = _prefer(ttp_map.get(name_key), t)

    # A statement and a denial of one relationship are two claims, not two copies
    # of one (ADR-0156), and so are "X uses Y" and "X may use Y": each is merged
    # with its own kind only, so neither takes the quote or the dates of the other.
    rel_map: dict[tuple, RelationshipExtracted] = {}
    for r in results:
        for rel in r.relationships:
            key = _claim_key(rel)
            # Better-evidenced wins, not last-seen — for the claim.  Its dates
            # are the union of every copy's (ADR-0063 §6): "in 2021" in one
            # chunk and "in 2024" in another are two assertions, and the same
            # occurrence read through two overlapping chunks is one.
            incumbent = rel_map.get(key)
            chosen = _prefer(incumbent, rel)
            if incumbent is not None:
                # #951: a duplicate seen in another chunk may carry the
                # coreference chain the winner lacks — the proof is kept, not lost.
                other = incumbent if chosen is rel else rel
                if other.coref_chain and not chosen.coref_chain:
                    chosen = chosen.model_copy(update={"coref_chain": list(other.coref_chain)})
                if incumbent.times or rel.times:
                    chosen = chosen.model_copy(update={"times": merge_times(incumbent.times, rel.times)})
            rel_map[key] = chosen

    ioc_map: dict[tuple, IoCAssociation] = {}
    for r in results:
        for assoc in r.ioc_associations:
            if not assoc.ioc_value or not assoc.malware_name:
                continue
            # Distinct variable name from `key` above — mypy infers a
            # variable's type from its first assignment (a 3-tuple there),
            # so reusing it for this 2-tuple would be a type error.
            ioc_key = (assoc.ioc_value.lower(), assoc.malware_name.lower())
            # No evidence or confidence on this model — last-seen is harmless here.
            ioc_map[ioc_key] = assoc

    # Undecided candidates (ADR-0072), once per id, and only while no chunk
    # selected that technique.
    review_map: dict[str, TtpReview] = {}
    for r in results:
        for rv in r.ttp_review:
            review_map.setdefault(rv.attack_id.upper() or rv.name.lower(), rv)   # some have no id
    # Undecided relationships (ADR-0082), the same way: once per claim, and
    # only while no chunk (nor the document pass) verified it, with as much certainty.
    rel_review_map: dict[tuple, RelationshipReview] = {}
    for r in results:
        for held in r.rel_review:
            key = _claim_key(held)
            incumbent = rel_review_map.get(key)
            if incumbent is None:
                rel_review_map[key] = held
            elif held.coref_chain and not incumbent.coref_chain:
                # #951: a duplicate seen in another chunk may carry the
                # coreference chain the kept one lacks.
                rel_review_map[key] = incumbent.model_copy(
                    update={"coref_chain": list(held.coref_chain)})

    # One relationship ships per triple: a statement before a denial, then the
    # one with the least doubt.  The others wait for an analyst with what they
    # quote.  Which one has the longer quote, or comes first, does not matter
    # (ADR-0156).  A denial nothing contradicts ships (ADR-0119).
    surest: dict[tuple, int] = {}                                    # (triple, denied) -> its least doubt
    for *claim, doubt in rel_map:
        surest[tuple(claim)] = min(doubt, surest.get(tuple(claim), doubt))
    undecided_map = rel_review_map
    rel_review_map = {
        key: held for key, held in undecided_map.items()
        # Held here by an earlier merge of the same document: verified, and still not the surest.
        if held.reason == decisions.WEAKER_ASSERTION_REASON or surest.get(key[:-1], key[-1] + 1) > key[-1]}
    for key in list(rel_map):
        *triple, denied, doubt = key
        if denied and (*triple, False) in surest:
            reason, stat = decisions.OPPOSITE_ASSERTION_REASON, "rel_opposite_assertion_held"
        elif doubt > surest[(*triple, denied)]:
            reason, stat = decisions.WEAKER_ASSERTION_REASON, "rel_weaker_assertion_held"
        else:
            continue
        claim_held = rel_map.pop(key)
        undecided = undecided_map.get(key)
        if undecided is not None and not claim_held.coref_chain:     # #951: the chain is kept, as above
            claim_held = claim_held.model_copy(update={"coref_chain": list(undecided.coref_chain)})
        rel_review_map[key] = RelationshipReview(**claim_held.model_dump(), reason=reason)
        llm_stats.bump(stat)

    all_actors = [a for r in results for a in r.threat_actors]
    all_malware = [m for r in results for m in r.malware_families]
    all_tools = [t for r in results for t in r.tools]
    all_sectors = [s for r in results for s in r.targeted_sectors]
    all_countries = [c for r in results for c in r.targeted_countries]
    all_coas = [c for r in results for c in r.course_of_action]

    # Stage 3c — verify/correct LLM MITRE IDs and merge with semantic TTPs
    from pipeline.stage3c_mitre import normalize_ttps
    normalized_ttps = normalize_ttps(
        list(ttp_map.values()),
        semantic_entities=semantic_ttp_entities,
    )

    selected_ids = {(t.mitre_id or "").upper() for t in normalized_ttps}
    selected_names = {t.technique_name.lower() for t in normalized_ttps}
    selected_without_id = {t.technique_name.lower() for t in normalized_ttps if not t.mitre_id}

    # Campaigns (#977): grouped by NORMALISED name across chunks — no vote, a
    # report describing two operations keeps both.  One entry per distinct name,
    # first-seen spelling, first non-empty naming phrase; the legacy
    # `campaign_name` slot keeps the most frequent name (first-seen on ties), which
    # is the old behaviour for a single campaign.
    merged_campaigns: dict[str, CampaignExtracted] = {}
    campaign_order: list[str] = []
    campaign_counts: dict[str, int] = {}
    for r in results:
        items = list(r.campaigns)
        cn = (r.campaign_name or "").strip()
        if cn and cn.lower() not in {c.name.strip().lower() for c in items}:
            items.append(CampaignExtracted(name=cn))
        seen_in_chunk: set[str] = set()
        for c in items:
            camp_key = c.name.strip().lower()
            if not camp_key or camp_key in seen_in_chunk:
                continue
            seen_in_chunk.add(camp_key)
            campaign_counts[camp_key] = campaign_counts.get(camp_key, 0) + 1
            if camp_key not in merged_campaigns:
                merged_campaigns[camp_key] = c
                campaign_order.append(camp_key)
            elif not merged_campaigns[camp_key].naming_phrase and c.naming_phrase:
                merged_campaigns[camp_key] = merged_campaigns[camp_key].model_copy(
                    update={"naming_phrase": c.naming_phrase})
    campaigns = [merged_campaigns[k] for k in campaign_order]
    if campaigns:
        best = max(campaign_order, key=lambda k: (campaign_counts[k], -campaign_order.index(k)))
        campaign_name: str | None = merged_campaigns[best].name
    else:
        campaign_name = None

    # Merge gazetteer blacklist + generic term blocklist to suppress known/generic names
    # `_GENERIC_ACTOR_TERMS` is a frozenset; `frozenset | set` yields a
    # frozenset, but `_dedup_names` declares `blacklist: set[str] | None` —
    # coerce to `set` so the union matches the expected type.
    actor_blacklist  = set(_GENERIC_ACTOR_TERMS) | gaz_covered
    malware_blacklist = set(_GENERIC_MALWARE_TERMS) | gaz_covered
    tool_blacklist   = gaz_covered

    # #1237/#966 — reunite the entity_quotes of every chunk, deduplicated by
    # name.lower(), keeping the better-evidenced copy (the same _prefer rule
    # as for TTPs, #773).  Without this the merged result carried no citation
    # at all and Stage 4 localized an LLM-only entity by its name alone.
    quote_map: dict[str, NamedEntityQuote] = {}
    for r in results:
        for q in r.entity_quotes:
            if not q.name:
                continue
            name_key = q.name.lower()
            quote_map[name_key] = _prefer(quote_map.get(name_key), q)

    return LLMEnrichmentResult(
        threat_actors=_dedup_names(all_actors, blacklist=actor_blacklist),
        malware_families=_dedup_names(all_malware, blacklist=malware_blacklist),
        tools=_dedup_names(all_tools, blacklist=tool_blacklist),
        entity_quotes=list(quote_map.values()),
        ttps=normalized_ttps,
        relationships=list(rel_map.values()),
        ioc_associations=list(ioc_map.values()),
        targeted_sectors=_dedup_names(all_sectors),
        targeted_countries=_dedup_names(all_countries),
        campaigns=campaigns,
        campaign_name=campaign_name,
        course_of_action=_dedup_names(all_coas),
        # Where one side has no id, the name says that they are the same technique.
        ttp_review=[rv for rv in review_map.values()
                    if (rv.attack_id.upper() not in selected_ids and rv.name.lower() not in selected_without_id
                        if rv.attack_id else rv.name.lower() not in selected_names)],
        rel_review=list(rel_review_map.values()),
    )
