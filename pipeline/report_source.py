"""The source of a report: its publisher, its address and the reliability the analyst gives it (#978).

The Report of a bundle says three things about the document it comes from.  A URL capture knows the address
the page was read from, and the publisher when the page declares it (`og:site_name`).  The analyst can set
any of the three on the review page, and choose a reliability on OpenCTI's A to F scale.  Nothing is guessed
from a domain name or a title: a value nobody stated is not written.

Pure functions, no database: the API (api/routes/jobs.py) stores what `make` returns as
`jobs.source_info_json`, and Stage 4 reads it back through `loads`.
"""
from __future__ import annotations

import json
import unicodedata
from collections.abc import Callable
from typing import TypedDict
from urllib.parse import urlsplit, urlunsplit

from api.logging_config import get_logger

logger = get_logger(__name__)

PUBLISHER_MAX = 200
URL_MAX = 2048

# The labels of OpenCTI's reliability vocabulary (reliability_ov), spelled as OpenCTI stores them.
RELIABILITY: dict[str, str] = {
    "A": "A - Completely reliable",
    "B": "B - Usually reliable",
    "C": "C - Fairly reliable",
    "D": "D - Not usually reliable",
    "E": "E - Unreliable",
    "F": "F - Reliability cannot be judged",
}

# Who set the values: a capture of the page, or the analyst.
ORIGINS = ("page", "analyst")


class SourceInfo(TypedDict):
    """What `jobs.source_info_json` holds.  Each field is None when it is not known."""

    publisher: str | None
    url: str | None
    reliability: str | None
    origin: str | None


def clean_publisher(value: str | None) -> str | None:
    """The publisher as stored: stripped, None when empty.  Refused when longer than PUBLISHER_MAX characters, or
    when it holds a control character (a line break too)."""
    if value is None or not value.strip():
        return None
    text = value.strip()
    if len(text) > PUBLISHER_MAX:
        raise ValueError(f"publisher: at most {PUBLISHER_MAX} characters")
    if any(unicodedata.category(c) in ("Cc", "Cs") for c in text):
        raise ValueError("publisher: one line, without control characters")
    return text


def clean_url(value: str | None) -> str | None:
    """The address as stored: stripped, None when empty.  It must be http or https, name a host, carry no user
    name or password, and be at most URL_MAX characters."""
    if value is None or not value.strip():
        return None
    text = value.strip()
    if len(text) > URL_MAX:
        raise ValueError(f"url: at most {URL_MAX} characters")
    if any(unicodedata.category(c) in ("Cc", "Cs") for c in text):
        raise ValueError("url: without control characters")
    parts = urlsplit(text)
    if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
        raise ValueError("url: an http or https address with a host")
    if "@" in parts.netloc:
        raise ValueError("url: without a user name or a password")
    return text


def scrub_url(url: str) -> str:
    """The address a capture stores: the page's final address without its user name, password and fragment.
    The query is kept."""
    parts = urlsplit(url)
    return urlunsplit((parts.scheme, parts.netloc.rpartition("@")[2], parts.path, parts.query, ""))


def clean_reliability(value: str | None) -> str | None:
    """A letter from A to F, as stored; None when empty.  Anything else is refused."""
    if value is None or not value.strip():
        return None
    text = value.strip()
    if text not in RELIABILITY:
        raise ValueError("reliability: A, B, C, D, E or F")
    return text


def make(publisher: str | None, url: str | None, reliability: str | None, origin: str | None) -> SourceInfo | None:
    """The source as it is stored: each value cleaned, None when all of them are empty.  Raises ValueError for a
    value that is refused, and for an origin outside ORIGINS."""
    if origin is not None and origin not in ORIGINS:
        raise ValueError(f"origin: one of {', '.join(ORIGINS)}")
    info: SourceInfo = {
        "publisher": clean_publisher(publisher),
        "url": clean_url(url),
        "reliability": clean_reliability(reliability),
        "origin": origin,
    }
    if info["publisher"] is None and info["url"] is None and info["reliability"] is None:
        return None
    return info


def dumps(info: SourceInfo) -> str:
    """The text stored in `jobs.source_info_json`."""
    return json.dumps(info)


def _stored_field(stored: dict, key: str, check: Callable[[str | None], str | None]) -> str | None:
    """One field of a stored source, checked again: None when it is not a string or no longer passes `check`."""
    value = stored.get(key)
    try:
        return check(value if isinstance(value, str) else None)
    except ValueError as exc:
        logger.warning(f"A stored source field is ignored: {exc}")
        return None


def loads(raw: str | None) -> SourceInfo | None:
    """The source a job stores, or None when none is stored.

    Tolerant: a value that cannot be read is logged and read as none, and so is a field that no longer passes
    the checks above, so a bad stored value never stops a bundle from being built."""
    if not raw:
        return None
    try:
        stored = json.loads(raw)
    except ValueError:
        logger.warning("The source of a report cannot be read: its stored value is not JSON")
        return None
    if not isinstance(stored, dict):
        logger.warning("The source of a report cannot be read: its stored value is not an object")
        return None
    info: SourceInfo = {
        "publisher": _stored_field(stored, "publisher", clean_publisher),
        "url": _stored_field(stored, "url", clean_url),
        "reliability": _stored_field(stored, "reliability", clean_reliability),
        "origin": stored.get("origin") if stored.get("origin") in ORIGINS else None,
    }
    if info["publisher"] is None and info["url"] is None and info["reliability"] is None:
        return None
    return info


def external_reference(info: SourceInfo | None) -> dict | None:
    """The external reference the Report carries for its source, or None when nothing is known.

    The publisher names the reference when there is one, with the address when there is one too.  Without a
    publisher, the address alone is named after the page it was read from (captured) or the analyst's address."""
    if info is None:
        return None
    if info["publisher"] is not None:
        ref = {"source_name": info["publisher"], "description": "Publisher of the source report"}
        if info["url"] is not None:
            ref["url"] = info["url"]
        return ref
    if info["url"] is not None:
        if info["origin"] == "analyst":
            return {"source_name": "source_page", "url": info["url"],
                    "description": "Address of the source report"}
        return {"source_name": "source_page", "url": info["url"],
                "description": "Page the report was captured from"}
    return None


def reliability_label(info: SourceInfo | None) -> str | None:
    """OpenCTI's label of the reliability the analyst chose, or None when none was chosen."""
    if info is None or info["reliability"] is None:
        return None
    return RELIABILITY[info["reliability"]]


def from_capture(final_url: str, site_name: str | None) -> SourceInfo | None:
    """What a URL capture knows about its source (origin "page"): the address the page was read from, without
    its user name, password and fragment, and the publisher when the page declared one as og:site_name.  Nothing
    else is guessed.  A site name that cannot be stored is dropped and logged; the address is kept."""
    try:
        publisher = clean_publisher(site_name)
    except ValueError as exc:
        logger.warning(f"The page's og:site_name is ignored: {exc}")
        publisher = None
    try:
        url = clean_url(scrub_url(final_url))
    except ValueError as exc:
        logger.warning(f"The captured address is not stored as a source: {exc}")
        url = None
    return make(publisher, url, None, "page")
