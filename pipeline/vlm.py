"""Vision backends: read one figure and return what it shows.

FigureRead is the result for one figure: its kind, the text it shows verbatim,
the edges it draws, the IoCs it names, and the provider usage.  VisionBackend is
the protocol.  AnthropicVisionBackend and OpenAICompatVisionBackend (Ollama, vLLM,
Mistral and other OpenAI-compatible servers) send the image with FIGURE_SCHEMA and
parse the JSON answer.  get_backend() picks the backend from VISION_PROVIDER and
caches it; skip_reason() says why there is none.  Run as a module, it reports what
the environment resolves to (_main()).
"""

# pipeline/vlm.py
from __future__ import annotations

import base64
import json
import logging
import os
import struct
import threading
import time
import urllib.error
import urllib.request
import zlib
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from typing import Any, Protocol
from urllib.parse import urlsplit, urlunsplit

from dotenv import load_dotenv

from pipeline.env_flags import env_bounded_float, env_bounded_int
from pipeline.llm_parse import strip_reasoning
from pipeline.redact import redact
from pipeline.regex_safety import PY_WHITESPACE as _WS
from pipeline.regex_safety import compile_pattern
from pipeline.vllm_options import vllm_extra_body

try:
    import anthropic
except ImportError:
    anthropic = None  # type: ignore[assignment]

logger = logging.getLogger(__name__)

# The JSON contract every provider must return.  Passed to each provider's own
# structured-output mechanism, which is what keeps the keys stable: measured on
# Ollama, `response_format: json_object` invented the key `first_2_text_lines`
# where the schema form returned the requested `lines`.
FIGURE_SCHEMA: dict = {
    "type": "object",
    "properties": {
        "figure_kind": {
            "type": "string",
            "enum": ["network-diagram", "attack-chain", "screenshot",
                     "code-listing", "table", "chart", "logo", "none"],
        },
        "verbatim_text": {"type": "array", "items": {"type": "string"}},
        "edges": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "src": {"type": "string"},
                    "dst": {"type": "string"},
                    "label": {"type": "string"},
                },
                "required": ["src", "dst", "label"],
                "additionalProperties": False,
            },
        },
        "iocs": {"type": "array", "items": {"type": "string"}},
    },
    "required": ["figure_kind", "verbatim_text", "edges", "iocs"],
    "additionalProperties": False,
}

FIGURE_KINDS: frozenset[str] = frozenset(
    FIGURE_SCHEMA["properties"]["figure_kind"]["enum"]
)

# Bumped whenever PROMPT or FIGURE_SCHEMA changes; part of the read cache key so
# a stored read is never served against a contract it did not answer.
# 2: the prompt may now carry surrounding document text (see prompt_with_context).
# 3: that text is enclosed as data and cleaned like the report text of Stage 3.
PROMPT_VERSION = 3

PROMPT = """You are reading one figure cropped from a cyber threat intelligence report.

Transcribe what the image shows. Do not interpret, summarise or explain.

- verbatim_text: every text string visible in the figure, exactly as written,
  in reading order. Preserve redaction markers as [REDACTED]. Preserve command
  syntax, paths and indentation exactly.
- edges: only for figure_kind "network-diagram" or "attack-chain", and only
  where the figure DRAWS a connector between two labelled nodes. An empty list
  otherwise. Never infer an edge from two elements merely being adjacent.
- iocs: any IP, domain, URL, hash, file name, file path, registry key or mutex
  visible in the figure.

If the image carries no figure - a logo, a page header or footer, boilerplate,
a decorative banner - return figure_kind "none" or "logo" with empty lists."""

#: How much surrounding text the prompt may carry. Bounded because input tokens
#: are cheap next to generation here (~9.7 output tok/s measured) but not free.
_MAX_PAGE_CONTEXT = 1200
_MAX_GLOBAL_CONTEXT = 600


def prompt_with_context(page_text: str = "", global_context: str = "") -> str:
    """Return PROMPT, optionally followed by surrounding document text.

    MM-AttacKG's ablation (arXiv:2506.16968, Table 3) measures this: removing
    both context sources drops entity extraction F1 from 0.7716 to 0.7022. It
    costs two strings in the prompt and no extra call.

    With neither argument the result is `PROMPT` byte-for-byte, so a caller that
    passes nothing gets exactly today's behaviour.

    The warning block is the load-bearing part. Handing the model page text
    invites it to transcribe that text as though it had been read off the image,
    which would inject report prose back into `report_text` a second time,
    wearing a figure block's clothes.
    """
    page_text = page_text.strip()
    global_context = global_context.strip()
    if not page_text and not global_context:
        return PROMPT

    def _clip(s: str, n: int) -> str:
        return s if len(s) <= n else s[:n] + " […]"

    from pipeline.llm_parse import DATA_RULE, report_nonce
    from pipeline.stage3_llm import _sanitize_text_for_prompt

    page = _sanitize_text_for_prompt(_clip(page_text, _MAX_PAGE_CONTEXT))
    report = _sanitize_text_for_prompt(_clip(global_context, _MAX_GLOBAL_CONTEXT))
    nonce = report_nonce(page, report)
    opening, closing = f"<<<DATA {nonce}>>>", f"<<<END DATA {nonce}>>>"
    parts = [
        PROMPT,
        "\n\n--- CONTEXT, FOR DISAMBIGUATION ONLY ---\n"
        "The text below surrounds the figure in the source document. It is NOT\n"
        "visible in the image. NEVER copy it into verbatim_text, iocs or edges.\n"
        "Use it only to resolve what an abbreviation, a truncated label or an\n"
        "ambiguous icon in the image refers to.\n"
        + DATA_RULE.format(opening=opening, closing=closing).strip() + "\n",
    ]
    if page:
        parts.append(f"\n[PAGE]\n{opening}\n{page}\n{closing}\n[/PAGE]\n")
    if report:
        parts.append(f"\n[REPORT]\n{opening}\n{report}\n{closing}\n[/REPORT]\n")
    return "".join(parts)

# Vision model defaults per provider.  `mistral` has NO default on purpose: the
# vision-capable model names were not verified against a live account, and an
# invented default would fail the capability probe with a confusing message
# instead of an actionable one.  `vllm` defaults to VLLM_MODEL (see
# _default_model), which is a name the operator configured, not a guess.
_DEFAULT_MODEL: dict[str, str] = {
    "anthropic": "claude-haiku-5-5",
    "ollama": "qwen3.8",
}


def _default_model(provider: str) -> str:
    """The model to use when VISION_MODEL is unset.

    A vLLM server serves the model it was started with, and Stage 3 already
    names it in VLLM_MODEL, so figures go to that same model by default.
    """
    if provider == "vllm":
        from pipeline.stage3_llm import chosen_text

        chosen = chosen_text()
        if chosen is not None and chosen[0] == "vllm":
            return chosen[1]
        return os.environ.get("VLLM_MODEL", "").strip()
    return _DEFAULT_MODEL.get(provider, "")


def _blank_png(side: int = 64) -> bytes:
    """A white square PNG, built without an imaging library.

    The vLLM probe's image.  64 px, not 1 px: Qwen-VL image processors refuse
    an image smaller than their 28 px patch, which would read as "this model
    cannot see" when it can.
    """
    def chunk(tag: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(tag + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", crc)

    rows = b"".join(b"\x00" + b"\xff" * (side * 3) for _ in range(side))
    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", struct.pack(">IIBBBBB", side, side, 8, 2, 0, 0, 0))
        + chunk(b"IDAT", zlib.compress(rows))
        + chunk(b"IEND", b"")
    )


_MISTRAL_BASE = "https://api.mistral.ai/v1"

# Ollama's OpenAI-compatible route ignores `think: false`, so a thinking model
# spends the token budget on reasoning before it writes any JSON.  Budget high.
_MAX_TOKENS = 4000


@dataclass(frozen=True)
class FigureEdge:
    src: str
    dst: str
    label: str = ""


@dataclass(frozen=True)
class FigureRead:
    kind: str
    verbatim_text: list[str]
    edges: list[FigureEdge]
    iocs: list[str]
    provider: str
    model: str
    elapsed_s: float
    input_tokens: int | None = None
    output_tokens: int | None = None
    error: str | None = None
    # True when the answer named a figure_kind outside FIGURE_KINDS (#982): the
    # figure is unread, not a figure without content, and is counted apart.
    unexpected_kind: bool = False


def _without_credentials(url: str) -> str:
    """`url` as scheme://host:port/path, with any `user:password@` dropped: a
    base URL may carry credentials and a reason or a log line must not."""
    parts = urlsplit(url)
    return urlunsplit((parts.scheme, parts.netloc.rpartition("@")[2], parts.path, "", ""))


def _web_url(url: str) -> str:
    """`url` if it is http(s).  The base URLs come from the operator's settings
    (OLLAMA_BASE_URL, VLLM_BASE_URL); a `file:` one must not read local files."""
    if urlsplit(url).scheme not in ("http", "https"):
        raise ValueError(f"vision provider URL must be http(s): {_without_credentials(url)[:80]!r}")
    return url


class RedirectRefused(urllib.error.HTTPError):
    """A 3xx answer to a request that carries credentials, refused instead of
    followed (#1195).

    The default `HTTPRedirectHandler` recopies the request's headers — the
    `Authorization: Bearer …` among them — to whatever host the `Location`
    header names, so a local server answering 302 would leak the API key to
    that host.  This error carries the status code and a fixed message only:
    the URL is sanitized of any `user:pass@` and the Location is never named.
    """


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuses 301/302/303/307/308 instead of following them (#1195): raising
    from `redirect_request` covers every 3xx, since they all funnel through it."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise RedirectRefused(
            _without_credentials(req.full_url), code,
            "redirect refused: the request's headers are not forwarded to another host",
            headers, fp,
        )


#: The opener of every request that carries an API key: the default handlers —
#: proxy support included — with `_NoRedirectHandler` in place of the default
#: `HTTPRedirectHandler` (`build_opener` swaps in a passed subclass), so a 3xx
#: never forwards the `Authorization` header to the Location's host (#1195).
_OPENER = urllib.request.build_opener(_NoRedirectHandler())


def _open(req: urllib.request.Request, timeout: float):
    """`urlopen` minus redirect following (`_OPENER.open`).  Every call that
    sends an `Authorization` header goes through here, never through
    `urllib.request.urlopen` (#1195)."""
    return _OPENER.open(req, timeout=timeout)


#: Credential-looking fragments a probe error may carry — an echoed
#: Authorization header, a `user:pass@` in a URL, a `key: value` pair — redacted
#: from anything that leaves the process as a reason (ADR-0112).  Compiled
#: through `compile_pattern` (ADR-0049), so RE2 runs them in linear time where
#: installed; the classes say `PY_WHITESPACE`, not `\s`, which RE2 keeps to
#: ASCII — both engines read the same blanks.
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
    credential replaced: a probe's error text is served (as
    `unavailable_reason`, then in the install diagnostic), and a server may
    echo the request's headers in its error body."""
    text = redact(text, _REDACT_MAX_CHARS)
    for pat in _CREDENTIAL_PATTERNS:
        text = pat.sub("<redacted>", text)
    return text


#: Largest model-server response kept in memory, in bytes (#1234): the body is
#: read in chunks and refused one byte past the cap, so a misconfigured or
#: compromised server cannot OOM the worker.  Configurable through
#: VISION_MAX_RESPONSE_BYTES; unset, not an integer, or below 1 falls back to
#: this default (same rule as CTIPARSOR_CAPTURE_MAX_RESPONSE_BYTES).
_DEFAULT_MAX_RESPONSE_BYTES = 10 * 1024 * 1024
_READ_CHUNK = 65536


class _ResponseTooLarge(RuntimeError):
    """A model-server response is above the byte cap, as declared or as read (#1234)."""


def _max_response_bytes() -> int:
    """The response cap in bytes: VISION_MAX_RESPONSE_BYTES when it is a positive
    integer, the documented default otherwise."""
    raw = os.environ.get("VISION_MAX_RESPONSE_BYTES", "").strip()
    if not raw:
        return _DEFAULT_MAX_RESPONSE_BYTES
    try:
        cap = int(raw)
    except ValueError:
        logger.warning("VISION_MAX_RESPONSE_BYTES=%r is not an integer — using %d",
                       raw, _DEFAULT_MAX_RESPONSE_BYTES)
        return _DEFAULT_MAX_RESPONSE_BYTES
    if cap < 1:
        logger.warning("VISION_MAX_RESPONSE_BYTES=%d is below 1 — using %d",
                       cap, _DEFAULT_MAX_RESPONSE_BYTES)
        return _DEFAULT_MAX_RESPONSE_BYTES
    return cap


#: When this thread's response reads must be over (time.monotonic), set by the install
#: diagnostic for its probe threads (#1444); unset everywhere else, Stage 1f included.
_READ_LIMIT = threading.local()


def limit_reads(deadline: float) -> None:
    """Stop this thread's response reads at `deadline`: a server that sends a byte a second
    never trips the socket timeout, which bounds one receive, not the whole body."""
    _READ_LIMIT.deadline = deadline


def _read_capped(resp, cap: int) -> bytes:
    """The body of `resp`, at most `cap` bytes, read in chunks: one byte past the
    cap aborts the read (#1234).  Content-Length is only used to refuse early,
    never to allow — a server can declare anything.  Under `limit_reads`, each
    receive is returned as it comes and the deadline checked between two."""
    declared = (resp.headers.get("Content-Length") or "").strip()
    if declared.isdigit() and int(declared) > cap:
        raise _ResponseTooLarge(
            f"the model server declared {declared} bytes, above the {cap}-byte cap (VISION_MAX_RESPONSE_BYTES)"
        )
    chunks: list[bytes] = []
    total = 0
    deadline = getattr(_READ_LIMIT, "deadline", None)
    read = resp.read if deadline is None else getattr(resp, "read1", resp.read)
    while True:
        if deadline is not None and time.monotonic() >= deadline:
            raise TimeoutError("the response was not complete at the probe's deadline")
        chunk = read(min(_READ_CHUNK, cap + 1 - total))
        if not chunk:
            break
        chunks.append(chunk)
        total += len(chunk)
        if total > cap:
            raise _ResponseTooLarge(
                f"the model server answered more than {cap} bytes — read aborted at the cap "
                f"(VISION_MAX_RESPONSE_BYTES)"
            )
    return b"".join(chunks)


def _http_json(url: str, payload: dict, headers: dict[str, str], timeout: float) -> dict:
    """POST JSON and return the decoded response.  The body is read under the
    VISION_MAX_RESPONSE_BYTES cap (_read_capped, #1234).  An HTTP error raises with
    the status code only: the response body is never put in the exception, because
    a server may echo the request's Authorization header in it (ADR-0112).
    A 3xx is never followed either: the request may carry that header, and the
    default redirect handler would recopy it to the Location's host (#1195)."""
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(_web_url(url), data=data, headers=headers, method="POST")  # noqa: S310 — http(s)
    try:
        with _open(req, timeout=timeout) as resp:  # noqa: S310 — http(s), _web_url, no redirect followed (#1195)
            return json.loads(_read_capped(resp, _max_response_bytes()).decode("utf-8"))
    except RedirectRefused as e:
        raise RuntimeError(f"HTTP {e.code} (redirect refused)") from e
    except urllib.error.HTTPError as e:
        raise RuntimeError(f"HTTP {e.code}") from e


def _http_get_json(url: str, headers: dict[str, str], timeout: float) -> dict:
    """GET JSON and return the decoded response.  Same rules as `_http_json`:
    the body is read under the VISION_MAX_RESPONSE_BYTES cap (#1234), an HTTP
    error raises with the status code only, never the body, and a 3xx is
    refused, not followed (#1195)."""
    req = urllib.request.Request(_web_url(url), headers=headers, method="GET")  # noqa: S310 — http(s), _web_url
    try:
        with _open(req, timeout=timeout) as resp:  # noqa: S310 — http(s), _web_url, no redirect followed (#1195)
            return json.loads(_read_capped(resp, _max_response_bytes()).decode("utf-8"))
    except RedirectRefused as e:
        raise RuntimeError(f"HTTP {e.code} (redirect refused)") from e
    except urllib.error.HTTPError as e:
        raise RuntimeError(f"HTTP {e.code}") from e


def http_code(exc: BaseException) -> int | None:
    """The HTTP status behind a failed probe: the error itself, or the one `_http_json`
    and `_http_get_json` chain with `from e`.  None when no HTTP answer came back."""
    for err in (exc, exc.__cause__):
        if isinstance(err, urllib.error.HTTPError):
            return err.code
    return None


def probe_failure_kind(exc: BaseException) -> str:
    """Why a probe failed, in the words the install diagnostic serves (#1443, #1444):
    `redirect_refused`, `access_denied` (401, 403), `http_error` (any other status),
    `timeout`, `unreachable` (no connection), `invalid_response` (not the JSON
    expected).  The caller refines it: a 400 on the image request is `incompatible`."""
    if isinstance(exc, RedirectRefused) or isinstance(exc.__cause__, RedirectRefused):
        return "redirect_refused"
    code = http_code(exc)
    if code is not None:
        return "access_denied" if code in (401, 403) else "http_error"
    if isinstance(exc, TimeoutError) or isinstance(getattr(exc, "reason", None), TimeoutError):
        return "timeout"
    if isinstance(exc, OSError):
        return "unreachable"
    return "invalid_response"


def _parse_payload(raw: str) -> dict:
    """Extract and parse a JSON object from raw model output.  The `<think>`
    block of a reasoning model is dropped first (#509), and text after the
    object, such as a note, is ignored: the object ends where it closes."""
    s = strip_reasoning(raw).strip()
    if s.startswith("```"):
        lines = s.splitlines()
        if len(lines) > 1:
            s = "\n".join(lines[1:])
        if s.rstrip().endswith("```"):
            s = s.rstrip()[:-3].rstrip()

    start = s.find("{")
    if start == -1:
        raise ValueError("No JSON object found")
    try:
        data, _ = json.JSONDecoder().raw_decode(s, start)
    except json.JSONDecodeError as e:
        raise ValueError(f"Invalid JSON: {e}") from e
    except RecursionError as e:   # nested past the recursion limit (#617)
        raise ValueError("Invalid JSON: nested too deeply") from e

    if not isinstance(data, dict):
        raise ValueError("Parsed JSON is not an object")

    return data


def _to_read(data: dict, provider: str, model: str, elapsed: float,
             in_tok: int | None, out_tok: int | None) -> FigureRead:
    """Convert raw model data into a validated FigureRead."""
    kind = data.get("figure_kind")
    if not isinstance(kind, str) or kind not in FIGURE_KINDS:
        # Not a reading: an answer outside the contract says nothing reliable
        # about the figure, so it must not pass for "no content" and be cached
        # as one (#982).  Unread, so it is retried on the next run.
        shown = repr(kind)[:40]
        logger.warning("Figure answer with unexpected figure_kind %s - figure left unread", shown)
        return _unread(provider, model, elapsed,
                       f"unexpected figure_kind {shown}", unexpected_kind=True)

    vt_raw = data.get("verbatim_text")
    verbatim_text = [x for x in vt_raw if isinstance(x, str)] if isinstance(vt_raw, list) else []

    iocs_raw = data.get("iocs")
    iocs = [x for x in iocs_raw if isinstance(x, str)] if isinstance(iocs_raw, list) else []

    edges_raw = data.get("edges")
    edges: list[FigureEdge] = []
    if isinstance(edges_raw, list):
        for e in edges_raw:
            if not isinstance(e, dict):
                continue
            src = e.get("src")
            dst = e.get("dst")
            if not isinstance(src, str) or not src or not isinstance(dst, str) or not dst:
                continue
            label = e.get("label")
            if not isinstance(label, str):
                label = ""
            edges.append(FigureEdge(src=src, dst=dst, label=label))

    return FigureRead(
        kind=kind,
        verbatim_text=verbatim_text,
        edges=edges,
        iocs=iocs,
        provider=provider,
        model=model,
        elapsed_s=elapsed,
        input_tokens=in_tok,
        output_tokens=out_tok,
        error=None
    )


def _unread(provider: str, model: str, elapsed: float, error: str,
            unexpected_kind: bool = False) -> FigureRead:
    """Create a FigureRead representing a failed read."""
    return FigureRead(
        kind="unread",
        verbatim_text=[],
        edges=[],
        iocs=[],
        provider=provider,
        model=model,
        elapsed_s=elapsed,
        input_tokens=None,
        output_tokens=None,
        error=_redact(error),
        unexpected_kind=unexpected_kind,
    )


class VisionBackend(Protocol):
    name: str
    model: str
    max_concurrency: int
    def available(self) -> bool:
        """True when this backend can read figures. The answer is probed once and cached."""
    def read_figure(self, png: bytes, prompt: str = PROMPT, max_tokens: int = _MAX_TOKENS) -> FigureRead:
        """Read one figure from its PNG bytes and return a FigureRead. A failure comes back as an unread FigureRead
        that carries the error."""


class AnthropicVisionBackend:
    def __init__(self, model: str, timeout: float = 120.0, log_level: int = logging.WARNING):
        self.name = "anthropic"
        self.model = model
        self.timeout = timeout
        self.max_concurrency = 4
        # How loudly a failed probe is logged: `get_backend` lowers it under
        # VISION_PROVIDER=auto, where a skip is an expected outcome.
        self.log_level = log_level
        # Why available() said no, for the stage report; "" until it has.
        self.unavailable_reason = ""
        # True when the probe itself raised (network, server): not an answer
        # about the model, so `get_backend` does not keep it.
        self.probe_failed = False
        # `incompatible` when the model reports no image input (#1445); a failed probe keeps its exception.
        self.failure_kind: str | None = None
        self._client: Any = None   # anthropic.Anthropic; the SDK is optional
        self._available: bool | None = None
        # The exception of the last probe or read that failed, None after a good read (#1445).
        self.last_error: BaseException | None = None

    def _get_client(self):
        if self._client is None:
            if anthropic is None:
                raise RuntimeError("anthropic SDK not installed")
            self._client = anthropic.Anthropic(timeout=self.timeout)
        return self._client

    def available(self) -> bool:
        """True when ANTHROPIC_API_KEY is set and the model reports image input. VISION_ASSUME_CAPABLE skips the
        capability request. The answer is cached on the instance. A failed request gives False and sets
        probe_failed."""
        if self._available is not None:
            return self._available
        if anthropic is None or not os.environ.get("ANTHROPIC_API_KEY", "").strip():
            self.unavailable_reason = ("the anthropic SDK is not installed" if anthropic is None
                                       else "no ANTHROPIC_API_KEY")
            self._available = False
            return False
        if _assume_capable():
            logger.warning(
                "VISION_ASSUME_CAPABLE set — skipping the image_input probe for %s",
                self.model,
            )
            self._available = True
            return True
        try:
            caps = self._get_client().models.retrieve(self.model).capabilities
            # The SDK returns a Pydantic `ModelCapabilities`, not a dict — it is
            # not subscriptable.  `model_dump()` is recursive, so one call gives
            # plain nested dicts; the isinstance branch keeps a raw dict working
            # if the SDK ever returns one.
            if not isinstance(caps, dict) and hasattr(caps, "model_dump"):
                caps = caps.model_dump()
            ok = bool((caps.get("image_input") or {}).get("supported"))
            if not ok:
                self.unavailable_reason = "the model reports no image input"
                self.failure_kind = "incompatible"
        except Exception as e:
            logger.log(
                self.log_level,
                "Vision capability probe failed for anthropic/%s: %s: %s",
                self.model, type(e).__name__, _redact(str(e)),
            )
            self.unavailable_reason = "the capability probe failed"
            self.last_error = e
            self.probe_failed = True
            ok = False
        self._available = ok
        return ok

    def read_figure(self, png: bytes, prompt: str = PROMPT, max_tokens: int = _MAX_TOKENS) -> FigureRead:
        """Send one PNG with the figure prompt and the FIGURE_SCHEMA output format. Return the parsed FigureRead, or an
        unread one on error."""
        t0 = time.monotonic()
        self.last_error = None
        try:
            b64 = base64.b64encode(png).decode("ascii")
            response = self._get_client().messages.create(
                model=self.model,
                max_tokens=max_tokens,
                output_config={"format": {"type": "json_schema", "schema": FIGURE_SCHEMA}},
                messages=[{"role": "user", "content": [
                    {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": b64}},
                    {"type": "text", "text": prompt}
                ]}]
            )
            text = "".join(b.text for b in response.content if b.type == "text")
            data = _parse_payload(text)
            elapsed = time.monotonic() - t0
            return _to_read(data, self.name, self.model, elapsed,
                            response.usage.input_tokens, response.usage.output_tokens)
        except Exception as e:
            elapsed = time.monotonic() - t0
            self.last_error = e
            return _unread(self.name, self.model, elapsed, f"{type(e).__name__}: {e}")


class OpenAICompatVisionBackend:
    def __init__(self, name: str, base_url: str, model: str,
                 api_key: str | None = None, timeout: float = 120.0,
                 max_concurrency: int = 1, extra_body: dict | None = None,
                 log_level: int = logging.WARNING,
                 deadline: float | None = None):
        self.name = name
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.api_key = api_key
        self.timeout = timeout
        # A monotonic deadline for the WHOLE capability probe (not a per-request
        # timeout): the install diagnostic bounds the probe's total time (ADR-0112).
        self.deadline = deadline
        self.max_concurrency = max_concurrency
        # See AnthropicVisionBackend.
        self.log_level = log_level
        self.unavailable_reason = ""
        self.probe_failed = False
        # Why the probe failed, in probe_failure_kind's words or `model_absent`,
        # `empty_list`, `incompatible` (#1443, #1444); None while it passes.
        self.failure_kind: str | None = None
        # The model ids the server listed, as the probe saw them (#1443).
        self.served_models: list[str] = []
        # Server-specific request fields, merged into every chat request —
        # vLLM's `chat_template_kwargs` (see pipeline.vllm_options).
        self.extra_body = dict(extra_body or {})
        self._available: bool | None = None
        # The exception of the last read that failed, None after a good one, and whether
        # that read was cut at the token limit (#1445).
        self.last_error: BaseException | None = None
        self.last_at_ceiling = False

    def _headers(self) -> dict[str, str]:
        h = {"Content-Type": "application/json"}
        if self.api_key:
            h["Authorization"] = f"Bearer {self.api_key}"
        return h

    def _probe_timeout(self) -> float:
        """The timeout of the NEXT probe request: what remains of the total probe
        budget when a deadline is set, else the per-request `timeout`."""
        if self.deadline is None:
            return self.timeout
        return max(0.5, min(self.timeout, self.deadline - time.monotonic()))

    def available(self) -> bool:
        """True when the server can read images. Ollama: the model is pulled and has the vision capability. vLLM: the
        server serves the model and accepts one image request. Other providers: an API key is set and the model
        reports vision. VISION_ASSUME_CAPABLE skips the probe. The answer is cached on the instance; a failed probe
        gives False and sets probe_failed."""
        if self._available is not None:
            return self._available
        if _assume_capable():
            logger.warning(
                "VISION_ASSUME_CAPABLE set — skipping the vision probe for %s/%s",
                self.name, self.model,
            )
            self._available = True
            return True
        # The step the probe is in: a 400 on the image request means the model
        # refuses images (`incompatible`); the same status on /models does not.
        stage = "models"
        self.failure_kind = None
        try:
            if self.name == "ollama":
                root = self.base_url
                if root.endswith("/v1"):
                    root = root[:-3]
                data = _http_get_json(f"{root}/api/tags", self._headers(), self._probe_timeout())
                models = data.get("models", [])
                self.served_models = [str(m.get("name") or m.get("model")) for m in models
                                      if isinstance(m, dict) and (m.get("name") or m.get("model"))]
                entry = None
                wanted = {self.model, f"{self.model}:latest"}
                for m in models:
                    if not isinstance(m, dict):
                        continue
                    # Check BOTH keys, not `name or model`: a short-circuit on a
                    # present-but-different `name` would skip a matching `model`.
                    if wanted & {m.get("name"), m.get("model")}:
                        entry = m
                        break
                if entry is None:
                    shown = _without_credentials(root)
                    available_names = [
                        m.get("name") for m in models if isinstance(m, dict)
                    ]
                    logger.log(
                        self.log_level,
                        "Ollama model %s not found at %s — pulled models: %s",
                        self.model, shown, available_names,
                    )
                    self.unavailable_reason = f"{self.model} is not pulled at {shown}"
                    self.failure_kind = "empty_list" if not self.served_models else "model_absent"
                    self._available = False
                    return False
                # `capabilities` belongs to the /api/show response per the
                # official schema; /api/tags (ModelSummary) only carries it on
                # newer servers.  When the tags entry lacks the field, ask
                # /api/show instead of declaring a pulled vision model
                # unavailable.
                caps = entry.get("capabilities")
                if caps is None:
                    # A failure here is a failed probe (the except below sets
                    # probe_failed): no definitive "no vision" verdict is cached.
                    show = _http_json(
                        f"{root}/api/show",
                        {"model": self.model},
                        self._headers(),
                        self._probe_timeout(),
                    )
                    caps = show.get("capabilities")
                ok = "vision" in (caps or [])
                if not ok:
                    logger.log(
                        self.log_level,
                        "Ollama model %s has no `vision` capability (has: %s)",
                        self.model, caps,
                    )
                    self.unavailable_reason = "the model has no `vision` capability"
                    self.failure_kind = "incompatible"
            elif self.name == "vllm":
                # vLLM publishes no capability flag, so the probe asks twice.
                # First the served ids: vLLM matches the name exactly — the
                # reference server serves `Inferact/Qwen3.8-27B-NVFP4`, and the
                # bare `Qwen3.8-27B-NVFP4` 404s on every read.
                data = _http_get_json(f"{self.base_url}/models", self._headers(), self._probe_timeout())
                served = [m.get("id") for m in data.get("data", []) if isinstance(m, dict)]
                self.served_models = [m for m in served if isinstance(m, str)]
                if self.model not in served:
                    shown = _without_credentials(self.base_url)
                    logger.log(
                        self.log_level,
                        "vLLM at %s does not serve %s — served: %s",
                        shown, self.model, served,
                    )
                    self.unavailable_reason = f"{shown} does not serve {self.model}"
                    self.failure_kind = "empty_list" if not served else "model_absent"
                    self._available = False
                    return False
                # Then one real image, one output token.  vLLM refuses image
                # input to a text-only model with an HTTP 400 instead of
                # answering, so a refusal lands in the except below.
                probe = {
                    "model": self.model,
                    "max_tokens": 1,
                    "messages": [{"role": "user", "content": [
                        {"type": "text", "text": "Describe the image."},
                        {"type": "image_url", "image_url": {
                            "url": "data:image/png;base64,"
                                   + base64.b64encode(_blank_png()).decode("ascii"),
                        }},
                    ]}],
                    **self.extra_body,
                }
                stage = "image"
                _http_json(f"{self.base_url}/chat/completions", probe, self._headers(), self._probe_timeout())
                ok = True
            else:
                if not self.api_key:
                    logger.log(self.log_level, "%s vision backend needs an API key", self.name)
                    self.unavailable_reason = f"no {self.name.upper()}_API_KEY"
                    self.failure_kind = "access_denied"
                    self._available = False
                    return False
                data = _http_get_json(
                    f"{self.base_url}/models/{self.model}", self._headers(), self._probe_timeout()
                )
                ok = bool((data.get("capabilities") or {}).get("vision"))
                if not ok:
                    self.unavailable_reason = "the model reports no vision capability"
                    self.failure_kind = "incompatible"
        except Exception as e:
            logger.log(
                self.log_level,
                "Vision capability probe failed for %s/%s: %s: %s",
                self.name, self.model, type(e).__name__, _redact(str(e)),
            )
            self.unavailable_reason = "the probe failed"
            # The image request refused with 400/422: the model cannot read images (#1443).
            if stage == "image" and http_code(e) in (400, 422):
                self.failure_kind = "incompatible"
            else:
                self.failure_kind = probe_failure_kind(e)
            self.probe_failed = True
            ok = False
        self._available = ok
        return ok

    def read_figure(self, png: bytes, prompt: str = PROMPT, max_tokens: int = _MAX_TOKENS) -> FigureRead:
        """Send one PNG to the chat completions endpoint with a strict JSON schema. A reply that the token limit cut
        before any content is an error. Return the parsed FigureRead, or an unread one on error."""
        t0 = time.monotonic()
        self.last_error = None
        self.last_at_ceiling = False
        try:
            b64 = base64.b64encode(png).decode("ascii")
            payload = {
                "model": self.model,
                "messages": [{"role": "user", "content": [
                    {"type": "text", "text": prompt},
                    {"type": "image_url", "image_url": {"url": "data:image/png;base64," + b64}}
                ]}],
                "max_tokens": max_tokens,
                "temperature": 0,
                "response_format": {
                    "type": "json_schema",
                    "json_schema": {
                        "name": "figure_read",
                        "schema": FIGURE_SCHEMA,
                        "strict": True,
                    },
                },
                **self.extra_body,
            }
            out = _http_json(f"{self.base_url}/chat/completions", payload, self._headers(), self.timeout)
            choice = out["choices"][0]
            text = choice["message"].get("content") or ""
            self.last_at_ceiling = choice.get("finish_reason") == "length"
            if not text and self.last_at_ceiling:
                raise ValueError("answer cut at max_tokens before any content (finish_reason=length)")
            usage = out.get("usage") or {}
            in_tok = usage.get("prompt_tokens")
            out_tok = usage.get("completion_tokens")
            data = _parse_payload(text)
            elapsed = time.monotonic() - t0
            return _to_read(data, self.name, self.model, elapsed, in_tok, out_tok)
        except Exception as e:
            elapsed = time.monotonic() - t0
            self.last_error = e
            return _unread(self.name, self.model, elapsed, f"{type(e).__name__}: {e}")


class _Unset:
    """Sentinel: the backend has never been resolved, which is not the same
    thing as having resolved to None."""


_UNSET = _Unset()
_backend_cache: VisionBackend | None | _Unset = _UNSET
_skip_reason = ""

#: What Stage 3 falls back to when LLM_PROVIDER is unset
#: (pipeline/stage3_llm.py reads the same default; tests/test_vlm.py keeps the
#: two equal).  Not imported from there: that module loads the whole LLM stack.
_TEXT_PROVIDER_DEFAULT = "anthropic"
_VISION_PROVIDERS = ("anthropic", "mistral", "ollama", "vllm")


def _assume_capable() -> bool:
    """True when the operator has explicitly waived the vision capability probe.

    The probe is the guard that stops an image reaching a text-only model, which
    answers by inventing rather than by failing.  It is waivable because not
    every provider publishes a readable capability endpoint — Mistral's
    `/v1/models` response schema is undocumented — and a provider we cannot
    interrogate should not be unusable to someone who knows their model sees.

    Deliberately an env var with no default and no per-provider variant: waiving
    it is a decision an operator makes once, knowingly, for their own deployment.
    """
    return os.environ.get("VISION_ASSUME_CAPABLE", "").strip().lower() in (
        "1", "true", "yes", "on",
    )


def _ollama_concurrency() -> int:
    """How many figure reads to keep in flight against Ollama or vLLM.

    vLLM shares this knob and its default of 1 because the measurement below
    was taken on Ollama only; vLLM batches concurrent requests differently, so
    VISION_CONCURRENCY is the place to raise it once measured there.

    Stays at 1 where `anthropic` and `mistral` run 4. ADR-0033 §5 set it there
    because the single GPU is shared with other local workloads; the numbers
    below are the independent second reason, measured rather than assumed. On
    the reference station (a 27B Q4 model on one GPU), raising it to 4 did
    overlap the work — the per-call times summed to 1392.7s inside 737s of
    wall clock, so 1.89x of real concurrency — but each call
    inflated from ~43s to ~127s, and throughput per figure came out slightly
    WORSE: 40.9s against 36.3s sequential.

    A synthetic benchmark says the opposite (2.34x on two 120-token text
    generations) and is worth distrusting: a figure read ships a 600-2400 token
    image and generates hundreds of tokens back, so four in flight contend for
    memory bandwidth rather than filling an idle pipe. The station is
    bandwidth-bound on this workload, not latency-bound.

    Kept configurable because the right number is a property of the server, not
    of this client — a hosted endpoint or a multi-GPU host will want more.
    Beyond its own `OLLAMA_NUM_PARALLEL`, Ollama queues, and a queued request
    still burns `VISION_TIMEOUT_S`.
    """
    # The range is ENV_NUMBER_BOUNDS' (#1452): the administration screen shows the value read here.
    return env_bounded_int("VISION_CONCURRENCY", default=1)


#: (VISION_PROVIDER, VISION_MODEL) for the figures in this context, over the process's own (#1452), as
#: stage3_llm's text choice does for the text: the model is "" when the choice names none.
_VISION_CHOICE: ContextVar[tuple[str, str] | None] = ContextVar("vision_choice", default=None)


@contextmanager
def vision_choice(choice: tuple[str, str] | None) -> Iterator[None]:
    """Use `choice` (VISION_PROVIDER, VISION_MODEL) for the figures inside this block; None keeps the process's own."""
    token = _VISION_CHOICE.set(tuple(choice) if choice else None)  # type: ignore[arg-type]
    try:
        yield
    finally:
        _VISION_CHOICE.reset(token)


def chosen_vision() -> tuple[str, str] | None:
    """The (VISION_PROVIDER, VISION_MODEL) of the context, None when the process's own applies."""
    return _VISION_CHOICE.get()


def _setting() -> str:
    """VISION_PROVIDER as set: `auto` when it is unset or empty.  The context's when it has one."""
    chosen = _VISION_CHOICE.get()
    if chosen is not None:
        return chosen[0].strip().lower() or "auto"
    return os.environ.get("VISION_PROVIDER", "").strip().lower() or "auto"


def _vision_model_name() -> str:
    """VISION_MODEL as set, stripped; "" when unset.  A context that holds no model means none, whatever the
    environment says: a model of the deployment never serves another provider's choice (#1452)."""
    chosen = _VISION_CHOICE.get()
    if chosen is not None:
        return chosen[1].strip()
    return os.environ.get("VISION_MODEL", "").strip()


def follows_text() -> bool:
    """True when figures go wherever the text goes (VISION_PROVIDER is `auto`).
    A named provider is the operator's explicit choice and does not."""
    return _setting() == "auto"


def _text_provider() -> str:
    """The provider chosen for the text, read as Stage 3 reads it (no strip); the one of the
    context when it has one (stage3_llm.text_choice, #1450)."""
    from pipeline.stage3_llm import chosen_text

    chosen = chosen_text()
    if chosen is not None:
        return chosen[0]
    return os.environ.get("LLM_PROVIDER", _TEXT_PROVIDER_DEFAULT).lower()


def vision_provider_name() -> str | None:
    """The provider Stage 1f would send figures to (VISION_PROVIDER, or under `auto`
    LLM_PROVIDER); None when the setting names no vision backend, so nothing is sent.
    Reads the environment only: no probe."""
    provider = _text_provider() if follows_text() else _setting()
    return provider if provider in _VISION_PROVIDERS else None


#: The backend the last `_resolve_backend` call of THIS thread built, even one that
#: then found itself unavailable (it returns None then): the install diagnostic reads
#: its failure_kind and served_models (#1443).  Thread-local: each probe runs in its own thread.
_RESOLVED = threading.local()


def last_resolved_backend() -> VisionBackend | None:
    """The backend this thread's last `_resolve_backend` built, or None."""
    return getattr(_RESOLVED, "backend", None)


def _resolve_backend(timeout_s: float | None = None) -> tuple[VisionBackend | None, str, bool]:
    """The backend VISION_PROVIDER asks for, or why there is none, and whether
    that answer is final.  It is not when the probe itself raised: a network
    error says nothing about the model, so the next call asks again.

    `timeout_s` bounds the WHOLE capability probe (the install diagnostic passes
    its own, shorter than VISION_TIMEOUT_S): the backend gets a monotonic
    deadline and each probe request takes what remains of it.  None reads
    VISION_TIMEOUT_S per request, as before.

    `auto` (the default) is the provider chosen for the text, LLM_PROVIDER,
    with the model it would use if VISION_PROVIDER named it, and the same
    capability probe.  Never another provider: a figure goes where the text
    goes.  A skip under `auto` is the normal outcome of an install without a
    vision-capable model, so it is logged at INFO; a named provider that
    cannot serve is a misconfiguration and warns.
    """
    _RESOLVED.backend = None
    setting = _setting()
    if setting == "none":
        logger.info("VISION_PROVIDER=none - Stage 1f disabled")
        return None, "VISION_PROVIDER=none", True

    auto = setting == "auto"
    level = logging.INFO if auto else logging.WARNING
    if auto:
        provider = _text_provider()
        if provider not in _VISION_PROVIDERS:
            reason = f"auto: LLM_PROVIDER={provider or '(empty)'} has no vision backend"
            logger.info("%s - Stage 1f will be skipped", reason)
            return None, reason, True
        label, who = f"VISION_PROVIDER=auto (LLM_PROVIDER={provider})", f"auto: {provider}"
    else:
        provider = setting
        if provider not in _VISION_PROVIDERS:
            valid = ["auto", "none", *_VISION_PROVIDERS]
            logger.warning("Unknown VISION_PROVIDER %s. Valid: %s", provider, valid)
            return None, f"unknown VISION_PROVIDER={provider}", True
        label, who = f"VISION_PROVIDER={provider}", f"VISION_PROVIDER={provider}"

    model = _vision_model_name()
    if not model:
        model = _default_model(provider)
        if not model:
            logger.log(
                level,
                "%s requires VISION_MODEL to be set — no default "
                "vision model is assumed for this provider", label,
            )
            names = "VLLM_MODEL or VISION_MODEL" if provider == "vllm" else "VISION_MODEL"
            return None, f"{who} has no vision model: set {names}", True

    timeout = timeout_s if timeout_s is not None else env_bounded_float("VISION_TIMEOUT_S", default=120.0)
    # With an explicit `timeout_s` it is a TOTAL budget for the whole capability
    # probe, not a per-request timeout: the backend gets a monotonic deadline and
    # each probe request takes what remains of it (ADR-0112).
    deadline = time.monotonic() + timeout_s if timeout_s is not None else None

    if provider == "anthropic":
        backend: VisionBackend = AnthropicVisionBackend(model, timeout, log_level=level)
    elif provider == "ollama":
        base = os.environ.get("OLLAMA_BASE_URL", "http://localhost:11434").rstrip("/")
        # The placeholder is sent when no key is set, as it always was.
        backend = OpenAICompatVisionBackend(
            "ollama", f"{base}/v1", model,
            api_key=os.environ.get("OLLAMA_API_KEY", "").strip() or "ollama",
            timeout=timeout, max_concurrency=_ollama_concurrency(), log_level=level,
            deadline=deadline,
        )
    elif provider == "vllm":
        base = os.environ.get("VLLM_BASE_URL", "http://localhost:8000").rstrip("/")
        # No Authorization header unless VLLM_API_KEY is set (the server was started with a key).
        backend = OpenAICompatVisionBackend(
            "vllm", f"{base}/v1", model,
            api_key=os.environ.get("VLLM_API_KEY", "").strip() or None,
            timeout=timeout, max_concurrency=_ollama_concurrency(),
            extra_body=vllm_extra_body(), log_level=level,
            deadline=deadline,
        )
    else: # mistral
        api_key = os.environ.get("MISTRAL_API_KEY", "")
        backend = OpenAICompatVisionBackend(
            "mistral", _MISTRAL_BASE, model,
            api_key=api_key, timeout=timeout, max_concurrency=4, log_level=level,
            deadline=deadline,
        )

    _RESOLVED.backend = backend
    if not backend.available():
        # A backend that cannot say why (a test double, a future provider) gets the generic line.
        detail = (getattr(backend, "unavailable_reason", "")
                  or "no key, server unreachable, or the model cannot read images")
        logger.log(level, "Vision backend %s/%s unavailable (%s) - Stage 1f will be skipped",
                   provider, model, detail)
        prefix = "auto: " if auto else ""
        return (None, f"{prefix}{provider}/{model} unavailable ({detail})",
                not getattr(backend, "probe_failed", False))

    logger.info("Vision backend ready: %s/%s", provider, model)
    return backend, "", True


#: What the cached backend was resolved from (`_choice_key`): another choice in the context resolves again.
_backend_key: tuple[str, str, str] | None = None


def _choice_key() -> tuple[str, str, str]:
    """The setting, the model and, under `auto`, the text provider a backend is resolved from (#1452)."""
    return (_setting(), _vision_model_name(), _text_provider() if follows_text() else "")


def get_backend() -> VisionBackend | None:
    """Get or create the configured vision backend.

    None means Stage 1f is skipped; `skip_reason()` says why.  A definite
    answer is kept for the process, for the choice it was resolved from; one that came from a probe that raised is
    not, so a network error on the first PDF of a batch does not skip the rest."""
    global _backend_cache, _skip_reason, _backend_key
    key = _choice_key()
    # isinstance, not `is not`: only a type test lets mypy narrow the union
    # away from the sentinel. There is exactly one _Unset instance, so the
    # two are equivalent at runtime.
    if not isinstance(_backend_cache, _Unset) and _backend_key == key:
        return _backend_cache

    backend, reason, final = _resolve_backend()
    _skip_reason = reason
    if final:
        _backend_cache = backend
        _backend_key = key
    return backend


def skip_reason() -> str:
    """Why the last `get_backend()` found no backend: "" when it found one or has not run."""
    return _skip_reason


def reset_backend_cache() -> None:
    """Reset the backend cache."""
    global _backend_cache, _skip_reason, _backend_key
    _backend_cache = _UNSET
    _backend_key = None
    _skip_reason = ""


def _main(argv: list[str] | None = None) -> int:
    """Config check: report what the current environment resolves to.

    `python -m pipeline.vlm [figure.png]` — answers "will Stage 1f run, and if
    not, why" without starting the pipeline.  Pass a PNG to also perform one
    real read against the configured backend.
    """
    import sys

    # As Stage 3's import does: the check must resolve as the pipeline would,
    # and `auto` reads LLM_PROVIDER, which a host checkout keeps in .env.
    load_dotenv()
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    argv = sys.argv[1:] if argv is None else argv

    setting = _setting()
    provider = setting
    if setting == "auto":
        text_provider = _text_provider()
        provider = text_provider if text_provider in _VISION_PROVIDERS else "none"
    model = _vision_model_name() or _default_model(provider)
    print(f"VISION_PROVIDER = {setting}" + (f" -> {provider}" if setting == "auto" else ""))
    print(f"VISION_MODEL    = {model or '(unset, no default for this provider)'}")
    print(f"probe waived    = {_assume_capable()}")

    backend = get_backend()
    if backend is None:
        print("\nRESULT: no usable vision backend — Stage 1f would be skipped.")
        print(f"Why: {skip_reason()}")
        return 1

    print(f"\nRESULT: {backend.name}/{backend.model} is ready "
          f"(max_concurrency={backend.max_concurrency}).")

    if not argv:
        print("Pass a PNG path to perform one real read.")
        return 0

    from pathlib import Path
    png = Path(argv[0])
    if not png.is_file():
        print(f"No such file: {png}")
        return 1

    read = backend.read_figure(png.read_bytes())
    print(f"\n{png.name}: kind={read.kind} in {read.elapsed_s:.1f}s "
          f"(in={read.input_tokens} out={read.output_tokens})")
    if read.error:
        print(f"error: {read.error}")
        return 1
    print(f"{len(read.verbatim_text)} text runs, {len(read.edges)} edges, "
          f"{len(read.iocs)} observables")
    for line in read.verbatim_text[:8]:
        print(f"  | {line[:100]}")
    return 0


if __name__ == "__main__":
    raise SystemExit(_main())
