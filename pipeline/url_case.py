"""The case of a URL's path, when a value is looked for in the report (#1421).

Values are located case-insensitively.  That is right for a scheme and a host, not for what follows them:
https://h/A and https://h/a are two resources (#289), and the sentence about one is no evidence for the other.
"""
from __future__ import annotations

import re
from urllib.parse import urlsplit

_DOT = re.compile(r"[\[({](?:dot|\.)[\])}]", re.IGNORECASE)
_AT = re.compile(r"[\[({](?:at|@)[\])}]", re.IGNORECASE)
_PERCENT = re.compile(r"%[0-9a-f]{2}", re.IGNORECASE)
_BRACKETS = str.maketrans("", "", "[](){}")


def _plain(text: str) -> str:
    """`text` without its defanging marks, the case kept but for the digits of a percent-encoding: %2f and %2F
    are one character (RFC 3986, section 6.2.2.1)."""
    text = _AT.sub("@", _DOT.sub(".", text)).translate(_BRACKETS)
    return _PERCENT.sub(lambda match: match.group().upper(), text)


def cased_tail(value: str) -> str:
    """The path, query and fragment of a URL, as written; "" for anything else (a domain, a hash, a host and path
    without a scheme) and for a URL that stops at its host."""
    try:
        parts = urlsplit(value)
    except ValueError:
        return ""
    if not parts.scheme or not parts.netloc:
        return ""
    head = value.find(parts.netloc, value.find("://") + 3)
    return value[head + len(parts.netloc):] if head != -1 else ""


def fold(value: str) -> str:
    """`value` lower-cased, except the path, query and fragment of a URL."""
    tail = cased_tail(value)
    return value[:len(value) - len(tail)].lower() + tail


def writes_tail(written: str, tail: str) -> bool:
    """Does `written`, a place that matches a URL whatever the case, end with that URL's `tail` as written?
    Always true without a tail."""
    return not tail or _plain(written).endswith(_plain(tail))
