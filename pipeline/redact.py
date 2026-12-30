"""Credentials taken out of a message before it is logged, stored or served.

A provider may echo the request's headers in its error body, and a git or HTTP
error quotes the address it failed on.  Starts from `pipeline.vlm._redact`
(ADR-0112).  Compiled through `compile_pattern` (ADR-0049): linear with RE2.
"""
from __future__ import annotations

import os
import re
from urllib.parse import urlsplit, urlunsplit

from pipeline.regex_safety import PY_WHITESPACE as _WS
from pipeline.regex_safety import compile_pattern

#: A text is cut to this many characters first: it bounds the work of the patterns when
#: google-re2 is absent.
MAX_CHARS = 2_000

_PATTERNS = (
    # the userinfo and every query value of a URL
    (compile_pattern(r"://[^/@\"'" + _WS + r"]+@"), "://<redacted>@"),
    (compile_pattern(r"([?&][^=&?\"'" + _WS + r"]+=)[^&<\"'" + _WS + r"][^&\"'" + _WS + r"]*"), r"\1<redacted>"),
    # a short word after "bearer" is prose ("missing bearer token"), not a token
    (compile_pattern(r"(?i)bearer[" + _WS + r"]+[^" + _WS + r"]{8,}"), "<redacted>"),
    # `key: value` and `"key": "value"`; a value that is already `<redacted>` is left
    (compile_pattern(r"(?i)(api[_-]?key|token|secret|password|passwd|authorization)[\"']?"
                     r"[" + _WS + r"]*[:=][" + _WS + r"]*[\"']?"
                     r"(?:(?:basic|bearer|token|digest|apikey)[" + _WS + r"]+)?"       # the scheme, then the value
                     r"[^<\"',;}&" + _WS + r"][^\"',;}&" + _WS + r"]*"), "<redacted>"),
    (compile_pattern(r"(?i)[a-z0-9._%+-]+:[^/@<" + _WS + r"]+@"), "<redacted>"),
    (compile_pattern(r"\bsk-[A-Za-z0-9_*-]{8,}", re.ASCII), "<redacted>"),
)

#: The same shapes at the end of a text that was cut there: too short for the patterns above, or
#: without the `@` that shows a `user:password`.
_CUT_END_PATTERNS = (
    (compile_pattern(r"(?i)bearer[" + _WS + r"]+[^" + _WS + r"]*$"), "<redacted>"),
    (compile_pattern(r"\bsk-[A-Za-z0-9_*-]*$", re.ASCII), "<redacted>"),
    (compile_pattern(r"://[^/@\"'" + _WS + r"]+$"), "://<redacted>"),
    (compile_pattern(r"(?i)[a-z0-9._%+-]+:[^/@<" + _WS + r"]+$"), "<redacted>"),
)

#: The environment variables whose value is a secret, by the end of their name.
_SECRET_SUFFIXES = ("_API_KEY", "_TOKEN", "_SECRET", "_PASSWORD")
_MIN_SECRET_CHARS = 8          # a shorter value is a placeholder, and would blank ordinary words


def cut(text: str, limit: int) -> str:
    """`text`, cut to `limit`, without the start of a credential that the cut leaves at its end:
    a last word like `host:8000` goes too, and `<redacted>` may be longer than what it replaces."""
    if len(text) <= limit:
        return text
    text = text[:limit]
    for pattern, replacement in _CUT_END_PATTERNS:
        text = pattern.sub(replacement, text)
    return text


def redact(text: str, limit: int = MAX_CHARS) -> str:
    """`text`, cut to `limit`, without the secrets of the environment and anything that
    looks like a credential."""
    # Before the cut, so that it cannot leave the first half of a key.
    for name, value in os.environ.items():
        if name.endswith(_SECRET_SUFFIXES) and len(value) >= _MIN_SECRET_CHARS:
            text = text.replace(value, "<redacted>")
    text = cut(text, limit)
    for pattern, replacement in _PATTERNS:
        text = pattern.sub(replacement, text)
    return text


def describe_error(exc: BaseException) -> str:
    """An exception as a log or an answer may give it: its type, the HTTP status when it
    carries one, and its text redacted."""
    text = redact(str(exc))
    status = getattr(exc, "status_code", None)
    code = f" (HTTP {status})" if isinstance(status, int) and str(status) not in text else ""
    return f"{type(exc).__name__}{code}: {text}"


def safe_url(url: str) -> str:
    """An address as a log or a message may name it: no user name, password, query or fragment."""
    try:
        parts = urlsplit(url.strip())
    except ValueError:
        return "<url>"
    return redact(urlunsplit((parts.scheme, parts.netloc.rpartition("@")[2], parts.path, "", "")))
