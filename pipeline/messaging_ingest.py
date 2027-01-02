"""Standalone stdlib-only ingestion helpers for messaging exports (#1024).

Supports RFC 5322 email messages (``.eml``), Slack channel JSON exports, and
Microsoft Teams JSON or HTML exports without adding external dependencies or
changing Stage 1 ``SUPPORTED_EXTENSIONS``.  Binary attachments are never written
to disk or executed; they are quarantined in memory with SHA-256 digests,
sanitized filenames, and strict count, size, and nesting-depth caps. A
``multipart/*`` attachment is digested in its re-serialized form, with a warning.

Authors, senders, and recipients are stored strictly as :class:`ProvenanceNote`
metadata and are never mixed into extracted entity text.  Source timestamps are
normalized to UTC ISO-8601 strings in ``x_source_published`` to support ADR-0063
date anchoring.

OLE2 ``.msg`` files are explicitly rejected with a ``ValueError`` directing
callers to an optional external parser because stdlib parsing is out of scope
for this MVP.
"""
from __future__ import annotations

import email
import email.message
import email.policy
import email.utils
import hashlib
import html.parser
import json
import os
import posixpath
import re
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

DEFAULT_MAX_ATTACHMENTS = 20
DEFAULT_MAX_NESTING_DEPTH = 2
DEFAULT_MAX_TOTAL_BYTES = 10 * 1024 * 1024
DEFAULT_MAX_SINGLE_ATTACHMENT_BYTES = 5 * 1024 * 1024

_OLE2_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
_MAX_FILENAME_LENGTH = 120
_MAX_EXT_LENGTH = 20
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]+")
_DRIVE_PREFIX_RE = re.compile(r"^[A-Za-z]:")
_MULTISPACE_RE = re.compile(r"[ \t\f\v]+")
_HEADER_LINE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9-]*:\s*")
_EMAIL_HEADER_NAMES = frozenset(
    {
        "from",
        "to",
        "cc",
        "bcc",
        "subject",
        "date",
        "message-id",
        "mime-version",
        "content-type",
        "received",
        "return-path",
        "reply-to",
        "delivered-to",
    }
)
_BLOCK_TAGS = frozenset(
    {
        "address",
        "article",
        "aside",
        "blockquote",
        "dd",
        "div",
        "dl",
        "dt",
        "fieldset",
        "figcaption",
        "figure",
        "footer",
        "form",
        "h1",
        "h2",
        "h3",
        "h4",
        "h5",
        "h6",
        "header",
        "hr",
        "li",
        "main",
        "nav",
        "ol",
        "p",
        "pre",
        "section",
        "table",
        "tr",
        "ul",
    }
)
_SKIP_TAGS = frozenset({"script", "style", "noscript", "head", "title"})
# HTML void elements have no end tag, so they never open a nesting level (#1876).
_VOID_TAGS = frozenset(
    {
        "area",
        "base",
        "br",
        "col",
        "embed",
        "hr",
        "img",
        "input",
        "link",
        "meta",
        "param",
        "source",
        "track",
        "wbr",
    }
)
_SUPPORTED_FORMATS = frozenset({"eml", "slack_json", "teams_json", "teams_html"})
_MSG_UNSUPPORTED_MESSAGE = (
    "MSG format requires optional external parser and is not supported in the stdlib MVP. "
    "Convert the message to .eml before ingestion."
)


@dataclass(frozen=True)
class IngestLimits:
    """Bounds enforced while quarantining messaging attachments.

    Parameters
    ----------
    max_attachments:
        Maximum number of attachments or attachment references accepted per message tree.
    max_nesting_depth:
        Maximum recursion depth for nested ``message/rfc822`` or ``.eml`` attachments.
        The outer message is depth 0; ``max_nesting_depth=2`` allows depth 1 and 2
        and rejects depth 3.
    max_total_bytes:
        Maximum cumulative byte budget for admitted attachments across a message tree.
    max_single_attachment_bytes:
        Maximum size in bytes allowed for any single attachment.
    """

    max_attachments: int = DEFAULT_MAX_ATTACHMENTS
    max_nesting_depth: int = DEFAULT_MAX_NESTING_DEPTH
    max_total_bytes: int = DEFAULT_MAX_TOTAL_BYTES
    max_single_attachment_bytes: int = DEFAULT_MAX_SINGLE_ATTACHMENT_BYTES

    def __post_init__(self) -> None:
        """Validate that all limit fields are within safe integer ranges."""
        for name in ("max_attachments", "max_total_bytes", "max_single_attachment_bytes"):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
                raise ValueError(f"{name} must be a positive integer, got {value!r}")
        if (
            isinstance(self.max_nesting_depth, bool)
            or not isinstance(self.max_nesting_depth, int)
            or self.max_nesting_depth < 0
        ):
            raise ValueError(
                f"max_nesting_depth must be a non-negative integer, got {self.max_nesting_depth!r}"
            )

    def to_dict(self) -> dict[str, int]:
        """Serialize the ingestion limits to a JSON-friendly dictionary."""
        return {
            "max_attachments": self.max_attachments,
            "max_nesting_depth": self.max_nesting_depth,
            "max_total_bytes": self.max_total_bytes,
            "max_single_attachment_bytes": self.max_single_attachment_bytes,
        }


@dataclass(frozen=True)
class ProvenanceNote:
    """Author or participant attribution stored separately from extracted text."""

    kind: str
    author: str
    role: str
    timestamp_iso: str | None = None

    def to_dict(self) -> dict[str, str | None]:
        """Serialize the provenance note to a JSON-friendly dictionary."""
        return {
            "kind": self.kind,
            "author": self.author,
            "role": self.role,
            "timestamp_iso": self.timestamp_iso,
        }


@dataclass(frozen=True)
class QuarantinedAttachment:
    """In-memory quarantine record for an attachment or external file reference."""

    filename: str
    content_type: str
    size_bytes: int
    sha256: str
    nesting_depth: int
    status: str
    reason: str
    nested_message: MessagingIngestResult | None = None

    def __post_init__(self) -> None:
        """Reject unsafe filenames containing path separators, NULs, or drive prefixes."""
        if (
            not self.filename
            or self.filename in {".", ".."}
            or "\x00" in self.filename
            or "/" in self.filename
            or "\\" in self.filename
            or _DRIVE_PREFIX_RE.match(self.filename)
            or ".." in self.filename
        ):
            raise ValueError(f"Unsafe attachment filename rejected: {self.filename!r}")
        if self.size_bytes < 0:
            raise ValueError(f"size_bytes must be non-negative, got {self.size_bytes!r}")
        if self.nesting_depth < 0:
            raise ValueError(f"nesting_depth must be non-negative, got {self.nesting_depth!r}")

    def to_dict(self) -> dict[str, Any]:
        """Serialize the quarantine record and any nested parse result."""
        return {
            "filename": self.filename,
            "content_type": self.content_type,
            "size_bytes": self.size_bytes,
            "sha256": self.sha256,
            "nesting_depth": self.nesting_depth,
            "status": self.status,
            "reason": self.reason,
            "nested_message": self.nested_message.to_dict() if self.nested_message is not None else None,
        }


@dataclass(frozen=True)
class MessagingIngestResult:
    """Structured output returned by messaging export parsers."""

    format_name: str
    x_source_published: str | None
    title: str
    text: str
    provenance: tuple[ProvenanceNote, ...] = ()
    attachments: tuple[QuarantinedAttachment, ...] = ()
    warnings: tuple[str, ...] = ()
    total_attachment_bytes: int = 0

    def to_dict(self) -> dict[str, Any]:
        """Serialize the ingestion result to a JSON-friendly dictionary."""
        return {
            "format_name": self.format_name,
            "x_source_published": self.x_source_published,
            "title": self.title,
            "text": self.text,
            "provenance": [note.to_dict() for note in self.provenance],
            "attachments": [att.to_dict() for att in self.attachments],
            "warnings": list(self.warnings),
            "total_attachment_bytes": self.total_attachment_bytes,
        }


class _BudgetState:
    """Mutable attachment count and byte tracker shared across recursive EML parses."""

    def __init__(self) -> None:
        self.count = 0
        self.total_bytes = 0


class _SafeHTMLTextParser(html.parser.HTMLParser):
    """Stdlib HTML parser that strips active/non-content tags and normalizes newlines."""

    def __init__(self, *, skip_author_nodes: bool = False) -> None:
        super().__init__(convert_charrefs=True)
        self._skip_stack: list[str] = []
        # Open tags inside the author node; the first item is the author element itself (#1876).
        self._author_stack: list[str] = []
        self._author_open: Counter[str] = Counter()
        self._skip_author_nodes = skip_author_nodes
        self._in_title = False
        self._title_parts: list[str] = []
        self._out: list[str] = []
        self.meta_published: str | None = None
        self.meta_authors: list[str] = []
        self.node_authors: list[str] = []
        self.timestamps: list[str] = []
        self._current_author_parts: list[str] = []

    @property
    def title(self) -> str:
        """Return the extracted HTML ``<title>`` text if present."""
        return _clean_inline_whitespace("".join(self._title_parts))

    @property
    def unclosed_author(self) -> bool:
        """Return True when the document ended while an author node was still open (#1876)."""
        return bool(self._author_stack)

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        lower = tag.lower()
        attr_map = {k.lower(): (v or "") for k, v in attrs}

        if lower == "meta":
            meta_key = (attr_map.get("property") or attr_map.get("name") or "").strip().lower()
            content = attr_map.get("content", "").strip()
            if content:
                if meta_key in {"article:published_time", "date", "dc.date", "dcterms.created", "published"}:
                    if self.meta_published is None:
                        self.meta_published = content
                elif meta_key in {"author", "dc.creator"}:
                    self.meta_authors.append(content)
            return

        if lower == "time":
            dt_val = attr_map.get("datetime", "").strip()
            if dt_val:
                self.timestamps.append(dt_val)

        if lower == "title" and not any(t in {"script", "style", "noscript"} for t in self._skip_stack):
            self._in_title = True

        if lower in _SKIP_TAGS:
            self._skip_stack.append(lower)
            return

        if self._skip_stack:
            return

        if self._skip_author_nodes:
            data_tid = attr_map.get("data-tid", "").lower()
            if self._author_stack:
                # Inside an author node only open tags with an end tag are pushed; voids are not (#1876).
                if lower in _VOID_TAGS:
                    if lower == "br":
                        self._current_author_parts.append(" ")
                    if attr_map.get("data-author"):
                        self.node_authors.append(attr_map["data-author"].strip())
                else:
                    self._author_stack.append(lower)
                    self._author_open[lower] += 1
                return
            if data_tid in {"message-author-name", "thread-author-name"} or attr_map.get("data-author"):
                if attr_map.get("data-author"):
                    self.node_authors.append(attr_map["data-author"].strip())
                if lower not in _VOID_TAGS:
                    self._author_stack = [lower]
                    self._author_open = Counter({lower: 1})
                    self._current_author_parts = []
                    return

        if lower == "br" or lower in _BLOCK_TAGS:
            self._out.append("\n")

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        lower = tag.lower()
        if lower == "meta":
            self.handle_starttag(tag, attrs)
            return
        if self._skip_stack:
            return
        if self._author_stack:
            # A self-closed tag has no end tag to wait for; only a line break leaves a trace (#1876).
            if lower == "br":
                self._current_author_parts.append(" ")
            return
        if lower == "br" or lower in _BLOCK_TAGS:
            self._out.append("\n")

    def handle_endtag(self, tag: str) -> None:
        lower = tag.lower()
        if lower == "title":
            self._in_title = False
        if self._skip_stack:
            if lower in self._skip_stack:
                while self._skip_stack:
                    popped = self._skip_stack.pop()
                    if popped == lower:
                        break
            return
        if self._author_stack:
            # A stray end tag (not open in the author node) is ignored (#1876).
            if self._author_open[lower] > 0:
                while self._author_stack:
                    popped = self._author_stack.pop()
                    self._author_open[popped] -= 1
                    if popped == lower:
                        break
                if not self._author_stack:
                    author = _clean_inline_whitespace("".join(self._current_author_parts))
                    if author:
                        self.node_authors.append(author)
                    self._current_author_parts = []
            return
        if lower in _BLOCK_TAGS:
            self._out.append("\n")

    def handle_data(self, data: str) -> None:
        if self._in_title:
            self._title_parts.append(data)
        if self._skip_stack:
            return
        if self._author_stack:
            self._current_author_parts.append(data)
            return
        self._out.append(data)

    def get_text(self) -> str:
        """Return normalized plain text extracted from the parsed HTML."""
        raw = "".join(self._out)
        lines: list[str] = []
        blank_run = 0
        for line in raw.replace("\r\n", "\n").replace("\r", "\n").split("\n"):
            cleaned = _clean_inline_whitespace(line)
            if not cleaned:
                blank_run += 1
                if blank_run == 1 and lines:
                    lines.append("")
                continue
            blank_run = 0
            lines.append(cleaned)
        while lines and not lines[-1]:
            lines.pop()
        return "\n".join(lines)


def _clean_inline_whitespace(text: str) -> str:
    """Collapse horizontal whitespace while leaving newlines to callers."""
    return _MULTISPACE_RE.sub(" ", text).strip()


def _normalize_timestamp_iso(raw_value: Any) -> str | None:
    """Convert epoch, RFC 2822, or ISO-8601 timestamps to UTC ``YYYY-MM-DDTHH:MM:SSZ``."""
    if raw_value is None or isinstance(raw_value, bool):
        return None
    if isinstance(raw_value, (int, float)):
        try:
            dt = datetime.fromtimestamp(float(raw_value), tz=timezone.utc)
        except (OSError, OverflowError, ValueError):
            return None
        return dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    if not isinstance(raw_value, str):
        return None
    value = raw_value.strip()
    if not value:
        return None
    # Slack epoch timestamp strings look like "1704877200.000100"
    if re.fullmatch(r"\d+(?:\.\d+)?", value):
        try:
            dt = datetime.fromtimestamp(float(value), tz=timezone.utc)
        except (OSError, OverflowError, ValueError):
            return None
        return dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    # ISO-8601 first
    iso_candidate = value[:-1] + "+00:00" if value.endswith(("Z", "z")) else value
    try:
        dt = datetime.fromisoformat(iso_candidate)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        else:
            dt = dt.astimezone(timezone.utc)
        return dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        pass
    # RFC 2822 email Date header
    try:
        dt = email.utils.parsedate_to_datetime(value)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        else:
            dt = dt.astimezone(timezone.utc)
        return dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    except (TypeError, ValueError, IndexError):
        return None


def _decode_bytes_utf8(data: bytes, warnings: list[str], label: str) -> str:
    """Decode UTF-8 bytes with replacement fallback and record a warning if lossy."""
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        warnings.append(f"Non-UTF-8 bytes encountered in {label}; decoded with replacement characters.")
        return data.decode("utf-8", errors="replace")


def sanitize_attachment_filename(raw_name: str | None) -> str:
    """Return a safe single-segment filename without traversal, NULs, or drive letters.

    Strips POSIX and Windows directory components, Windows drive prefixes, NUL
    and ASCII control characters, leading dots/spaces, colons, and ``..``
    sequences.  Bounds length to 120 characters and falls back to
    ``"attachment.bin"`` when nothing safe remains.
    """
    if not raw_name:
        return "attachment.bin"
    cleaned = _CONTROL_CHARS_RE.sub("", str(raw_name))
    # Replace both separators uniformly and drop directory components.
    normalized = cleaned.replace("\\", "/")
    parts = [segment for segment in normalized.split("/") if segment]
    candidate = parts[-1] if parts else ""
    # Strip Windows drive prefixes (e.g. "C:file.txt" or "C:").
    candidate = _DRIVE_PREFIX_RE.sub("", candidate)
    # Remove NTFS alternate data stream separators and any remaining path markers.
    candidate = candidate.replace(":", "_")
    while ".." in candidate:
        candidate = candidate.replace("..", ".")
    candidate = posixpath.basename(candidate)
    candidate = candidate.lstrip(". ").rstrip(" .")
    if not candidate or candidate in {".", ".."}:
        return "attachment.bin"
    if len(candidate) > _MAX_FILENAME_LENGTH:
        stem, ext = os.path.splitext(candidate)
        if ext and len(ext) <= _MAX_EXT_LENGTH:
            candidate = f"{stem[: _MAX_FILENAME_LENGTH - len(ext)].rstrip(' .')}{ext}"
        else:
            candidate = candidate[:_MAX_FILENAME_LENGTH].rstrip(" .")
        if not candidate:
            return "attachment.bin"
    return candidate


def html_to_plain_text(html_body: str) -> str:
    """Convert HTML content to clean plain text using the stdlib HTML parser.

    Strips ``<script>``, ``<style>``, ``<noscript>``, ``<head>``, and
    ``<title>`` contents and converts ``<br>`` and block-level tags to newlines.
    """
    parser = _SafeHTMLTextParser(skip_author_nodes=False)
    parser.feed(html_body)
    parser.close()
    return parser.get_text()


def _looks_like_slack_message(item: Any) -> bool:
    if not isinstance(item, dict):
        return False
    if "ts" not in item:
        return False
    slack_keys = {"user", "thread_ts", "files", "client_msg_id", "subtype", "user_profile", "blocks"}
    return item.get("type") == "message" or bool(slack_keys & item.keys())


def _looks_like_teams_message(item: Any) -> bool:
    if not isinstance(item, dict):
        return False
    if "createdDateTime" in item or "messageType" in item:
        return True
    body = item.get("body")
    if isinstance(body, dict) and "content" in body and "contentType" in body:
        return True
    sender = item.get("from")
    if isinstance(sender, dict) and ("user" in sender or "application" in sender):
        return True
    return False


def _looks_like_eml_headers(text: str) -> bool:
    header_count = 0
    matched_known = False
    for line in text.splitlines()[:25]:
        if not line.strip():
            break
        if line[0] in {" ", "\t"} and header_count > 0:
            continue
        match = _HEADER_LINE_RE.match(line)
        if not match:
            return False
        name = line.split(":", 1)[0].strip().lower()
        header_count += 1
        if name in _EMAIL_HEADER_NAMES:
            matched_known = True
    return matched_known and header_count >= 2


def detect_messaging_format(data: bytes, filename: str | None = None) -> str:
    """Detect the messaging export format from raw bytes and an optional filename.

    Returns one of ``"eml"``, ``"slack_json"``, ``"teams_json"``,
    ``"teams_html"``, ``"msg_unsupported"``, or ``"unknown"``.
    """
    lower_name = (filename or "").strip().lower()
    if data.startswith(_OLE2_MAGIC) or lower_name.endswith(".msg"):
        return "msg_unsupported"

    stripped_bytes = data.lstrip()
    if stripped_bytes.startswith(b"\xef\xbb\xbf"):
        stripped_bytes = stripped_bytes[3:].lstrip()

    sample_text = stripped_bytes[:65536].decode("utf-8", errors="ignore")
    lower_sample = sample_text.lower()

    if stripped_bytes.startswith((b"[", b"{")):
        try:
            payload = json.loads(stripped_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            payload = None
        if isinstance(payload, list):
            if any(_looks_like_teams_message(item) for item in payload):
                return "teams_json"
            if any(_looks_like_slack_message(item) for item in payload):
                return "slack_json"
        elif isinstance(payload, dict):
            for key in ("value", "messages"):
                items = payload.get(key)
                if isinstance(items, list):
                    if any(_looks_like_teams_message(item) for item in items):
                        return "teams_json"
                    if any(_looks_like_slack_message(item) for item in items):
                        return "slack_json"
            if any(k in payload for k in ("conversationId", "chatId")):
                return "teams_json"

    html_prefixes = ("<!doctype html", "<html", "<head", "<body", "<div", "<section", "<meta", "<table")
    if lower_sample.startswith(html_prefixes):
        teams_markers = ("teams", "data-tid=", "message-author-name", "message-body", "microsoft teams")
        if "teams" in lower_name or lower_name.endswith((".html", ".htm")) or any(
            m in lower_sample for m in teams_markers
        ):
            return "teams_html"

    if lower_name.endswith(".eml") or _looks_like_eml_headers(sample_text):
        return "eml"

    return "unknown"


def _extract_email_body_text(part: email.message.Message, warnings: list[str]) -> str:
    """Decode a ``text/plain`` or ``text/html`` MIME part into clean plain text."""
    payload = part.get_payload(decode=True)
    if not isinstance(payload, (bytes, bytearray)):
        raw_content = part.get_payload()
        text = raw_content if isinstance(raw_content, str) else ""
    else:
        charset = part.get_content_charset() or "utf-8"
        try:
            text = bytes(payload).decode(charset, errors="replace")
        except LookupError:
            warnings.append(f"Unknown email charset {charset!r}; decoded as UTF-8 with replacement.")
            text = bytes(payload).decode("utf-8", errors="replace")
    if part.get_content_type().lower() == "text/html":
        return html_to_plain_text(text)
    return text.replace("\r\n", "\n").replace("\r", "\n").strip()


def _extract_rfc822_payload_bytes(part: email.message.Message) -> bytes:
    """Serialize a ``message/rfc822`` MIME part back to raw RFC 5322 bytes."""
    payload = part.get_payload()
    if isinstance(payload, list) and payload:
        first = payload[0]
        if isinstance(first, email.message.Message):
            return first.as_bytes()
    decoded = part.get_payload(decode=True)
    if isinstance(decoded, (bytes, bytearray)):
        return bytes(decoded)
    if isinstance(payload, str):
        return payload.encode("utf-8", errors="replace")
    return b""


def _serialize_multipart_attachment(
    part: email.message.Message,
    filename: str,
    warnings: list[str],
) -> bytes:
    """Return the re-serialized bytes of a ``multipart/*`` attachment for its size and digest (#1877).

    ``get_payload(decode=True)`` is ``None`` for multipart parts, so they used to be
    recorded as 0 bytes. The digest covers the re-serialized form, not the original
    wire bytes, and the content is not extracted; the warning says both. A part that
    cannot be serialized gives ``b""`` and a warning.
    """
    try:
        payload = part.as_bytes()
    except (UnicodeError, LookupError, ValueError, TypeError, KeyError, RecursionError):
        # Raised by the generator on malformed headers or charsets, or on parts nested some
        # hundreds deep; the parse must go on.
        warnings.append(
            f"Multipart attachment {filename} could not be read; its content is recorded as empty."
        )
        return b""
    warnings.append(
        f"Multipart attachment {filename}: the size and SHA-256 are of its re-serialized form, "
        "and its content was not extracted."
    )
    return payload


def _collect_email_provenance(
    message: email.message.Message,
    timestamp_iso: str | None,
) -> list[ProvenanceNote]:
    """Extract sender and recipient headers strictly into provenance records."""
    notes: list[ProvenanceNote] = []
    for header_name, role in (("From", "from"), ("Reply-To", "reply_to"), ("To", "to"), ("Cc", "cc")):
        raw_values = message.get_all(header_name, [])
        if not raw_values:
            continue
        for display_name, addr in email.utils.getaddresses(raw_values):
            display = display_name.strip()
            address = addr.strip()
            if display and address:
                author = f"{display} <{address}>"
            else:
                author = display or address
            if author:
                notes.append(
                    ProvenanceNote(
                        kind="email_header",
                        author=author,
                        role=role,
                        timestamp_iso=timestamp_iso,
                    )
                )
    return notes


def _iter_multipart_children(part: email.message.Message) -> list[email.message.Message]:
    """Return child MIME parts for both ``EmailMessage`` and base ``Message`` instances."""
    if isinstance(part, email.message.MIMEPart):
        return list(part.iter_parts())
    payload = part.get_payload()
    if isinstance(payload, list):
        return [item for item in payload if isinstance(item, email.message.Message)]
    return []


def _is_attachment_part(part: email.message.Message) -> bool:
    """Return True when a MIME part is an attachment rather than message body (#1877).

    A ``text/plain`` or ``text/html`` part is body unless its disposition is
    ``attachment``: some clients put a ``filename`` or ``name`` on inline body
    parts. Every other part with a filename, ``message/rfc822`` parts, and
    non-text inline parts are attachments.
    """
    ctype = part.get_content_type().lower()
    disposition = (part.get_content_disposition() or "").lower()
    if disposition == "attachment" or ctype == "message/rfc822":
        return True
    if ctype in {"text/plain", "text/html"}:
        return False
    return part.get_filename() is not None or disposition == "inline"


def _read_body_part(part: email.message.Message, warnings: list[str]) -> str:
    """The text of a body part; a file name on it is told, since no attachment records it (#1877)."""
    raw_filename = part.get_filename()
    if raw_filename is not None:
        warnings.append(f"Inline text part {sanitize_attachment_filename(raw_filename)}: read as message body.")
    return _extract_email_body_text(part, warnings)


def _collect_body_sections(
    message: email.message.Message,
    warnings: list[str],
) -> tuple[list[str], list[email.message.Message]]:
    """Collect body text chunks (preferring plain text per multipart/alternative) and attachments.

    Inline ``text/plain`` and ``text/html`` parts are read as body even when they carry a
    filename; see :func:`_is_attachment_part`.
    """
    body_sections: list[str] = []
    attachment_parts: list[email.message.Message] = []

    def _visit(part: email.message.Message) -> None:
        ctype = part.get_content_type().lower()

        if _is_attachment_part(part):
            attachment_parts.append(part)
            return

        if ctype == "multipart/alternative" and part.is_multipart():
            plain_texts: list[str] = []
            html_texts: list[str] = []
            nested_other: list[email.message.Message] = []
            for child in _iter_multipart_children(part):
                child_type = child.get_content_type().lower()
                if _is_attachment_part(child):
                    attachment_parts.append(child)
                elif child_type == "text/plain":
                    rendered = _read_body_part(child, warnings)
                    if rendered:
                        plain_texts.append(rendered)
                elif child_type == "text/html":
                    rendered = _read_body_part(child, warnings)
                    if rendered:
                        html_texts.append(rendered)
                else:
                    nested_other.append(child)
            if plain_texts:
                body_sections.extend(plain_texts)
            elif html_texts:
                body_sections.extend(html_texts)
            for other in nested_other:
                _visit(other)
            return

        if part.is_multipart():
            for child in _iter_multipart_children(part):
                _visit(child)
            return

        if ctype in {"text/plain", "text/html"}:
            rendered = _read_body_part(part, warnings)
            if rendered:
                body_sections.append(rendered)
            return

        attachment_parts.append(part)

    _visit(message)
    return body_sections, attachment_parts


def _parse_eml_internal(
    data: bytes,
    *,
    limits: IngestLimits,
    depth: int,
    state: _BudgetState,
) -> MessagingIngestResult:
    """Internal recursive RFC 5322 parser sharing an attachment budget state."""
    message = email.message_from_bytes(bytes(data), policy=email.policy.default)
    warnings: list[str] = []
    subject = str(message.get("Subject") or "").strip() or "(no subject)"

    raw_date = message.get("Date")
    x_source_published = _normalize_timestamp_iso(str(raw_date) if raw_date is not None else None)
    if raw_date is not None and x_source_published is None:
        warnings.append(f"Unparseable email Date header: {str(raw_date)!r}")

    provenance = _collect_email_provenance(message, x_source_published)
    body_sections, attachment_parts = _collect_body_sections(message, warnings)

    attachments: list[QuarantinedAttachment] = []
    bytes_before = state.total_bytes

    for part in attachment_parts:
        ctype = part.get_content_type().lower()
        raw_filename = part.get_filename()
        fallback_name = "nested.eml" if ctype == "message/rfc822" else "attachment.bin"
        filename = sanitize_attachment_filename(raw_filename or fallback_name)

        if ctype == "message/rfc822":
            payload = _extract_rfc822_payload_bytes(part)
        elif part.is_multipart():
            payload = _serialize_multipart_attachment(part, filename, warnings)
        else:
            decoded = part.get_payload(decode=True)
            payload = bytes(decoded) if isinstance(decoded, (bytes, bytearray)) else b""

        size_bytes = len(payload)
        digest = hashlib.sha256(payload).hexdigest()
        next_depth = depth + 1

        if state.count >= limits.max_attachments:
            reason = f"Attachment count exceeds max_attachments ({limits.max_attachments})."
            warnings.append(f"Rejected {filename}: {reason}")
            attachments.append(
                QuarantinedAttachment(
                    filename=filename,
                    content_type=ctype,
                    size_bytes=size_bytes,
                    sha256=digest,
                    nesting_depth=next_depth,
                    status="rejected_count",
                    reason=reason,
                )
            )
            continue

        if size_bytes > limits.max_single_attachment_bytes:
            state.count += 1
            reason = (
                f"Attachment size {size_bytes} exceeds max_single_attachment_bytes "
                f"({limits.max_single_attachment_bytes})."
            )
            warnings.append(f"Rejected {filename}: {reason}")
            attachments.append(
                QuarantinedAttachment(
                    filename=filename,
                    content_type=ctype,
                    size_bytes=size_bytes,
                    sha256=digest,
                    nesting_depth=next_depth,
                    status="rejected_single_size",
                    reason=reason,
                )
            )
            continue

        if state.total_bytes + size_bytes > limits.max_total_bytes:
            state.count += 1
            reason = (
                f"Attachment size {size_bytes} would exceed max_total_bytes "
                f"({limits.max_total_bytes})."
            )
            warnings.append(f"Rejected {filename}: {reason}")
            attachments.append(
                QuarantinedAttachment(
                    filename=filename,
                    content_type=ctype,
                    size_bytes=size_bytes,
                    sha256=digest,
                    nesting_depth=next_depth,
                    status="rejected_total_size",
                    reason=reason,
                )
            )
            continue

        state.count += 1
        state.total_bytes += size_bytes

        # A multipart part is never parsed as a nested message, even when it is named .eml (#1877).
        is_nested_eml = ctype == "message/rfc822" or (filename.lower().endswith(".eml") and not part.is_multipart())
        if is_nested_eml:
            if next_depth > limits.max_nesting_depth:
                reason = (
                    f"Nested message depth {next_depth} exceeds max_nesting_depth "
                    f"({limits.max_nesting_depth})."
                )
                warnings.append(f"Rejected {filename}: {reason}")
                attachments.append(
                    QuarantinedAttachment(
                        filename=filename,
                        content_type=ctype,
                        size_bytes=size_bytes,
                        sha256=digest,
                        nesting_depth=next_depth,
                        status="rejected_depth",
                        reason=reason,
                    )
                )
                continue

            nested_result = _parse_eml_internal(payload, limits=limits, depth=next_depth, state=state)
            warnings.extend(f"[{filename}] {w}" for w in nested_result.warnings)
            attachments.append(
                QuarantinedAttachment(
                    filename=filename,
                    content_type=ctype,
                    size_bytes=size_bytes,
                    sha256=digest,
                    nesting_depth=next_depth,
                    status="parsed_nested",
                    reason=f"Nested RFC 5322 message parsed at depth {next_depth}.",
                    nested_message=nested_result,
                )
            )
            if nested_result.text:
                body_sections.append(f"[Nested message: {filename}]\n{nested_result.text}")
            continue

        attachments.append(
            QuarantinedAttachment(
                filename=filename,
                content_type=ctype,
                size_bytes=size_bytes,
                sha256=digest,
                nesting_depth=next_depth,
                status="quarantined",
                reason="Attachment quarantined in memory without disk write or execution.",
            )
        )

    combined_text = "\n\n".join(section.strip() for section in body_sections if section.strip())
    return MessagingIngestResult(
        format_name="eml",
        x_source_published=x_source_published,
        title=subject,
        text=combined_text,
        provenance=tuple(provenance),
        attachments=tuple(attachments),
        warnings=tuple(warnings),
        total_attachment_bytes=state.total_bytes - bytes_before,
    )


def parse_eml_bytes(
    data: bytes,
    *,
    limits: IngestLimits | None = None,
    _depth: int = 0,
) -> MessagingIngestResult:
    """Parse raw RFC 5322 ``.eml`` bytes with quarantine bounds and provenance separation.

    Extracts subject, UTC ISO-8601 ``x_source_published`` (ADR-0063 anchor),
    plain-text and HTML-to-text bodies, and quarantines attachments in memory
    using SHA-256 digests.  A ``text/plain`` or ``text/html`` part is body unless
    its disposition is ``attachment``, even when it has a filename (#1877).
    Senders and recipients are stored strictly in
    ``provenance``.  Nested ``message/rfc822`` or ``.eml`` attachments are
    recursively parsed up to ``limits.max_nesting_depth``; deeper nesting is
    refused with ``status="rejected_depth"``.
    """
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError(f"Expected bytes for .eml payload, got {type(data).__name__}")
    resolved_limits = limits or IngestLimits()
    if _depth < 0:
        raise ValueError(f"_depth must be non-negative, got {_depth!r}")
    return _parse_eml_internal(bytes(data), limits=resolved_limits, depth=_depth, state=_BudgetState())


def _participant_label(author_key: str, mapping: dict[str, str]) -> str:
    """Return a stable neutral participant token so real author names stay out of text."""
    if author_key not in mapping:
        mapping[author_key] = f"participant-{len(mapping) + 1}"
    return mapping[author_key]


def _extract_slack_author(msg: dict[str, Any]) -> str:
    """Resolve the best available author identifier from a Slack message object."""
    profile = msg.get("user_profile")
    if isinstance(profile, dict):
        for key in ("real_name", "display_name", "name"):
            value = str(profile.get(key) or "").strip()
            if value:
                return value
    for key in ("username", "user", "bot_id"):
        value = str(msg.get(key) or "").strip()
        if value:
            return value
    return "unknown"


def _slack_sort_key(msg: dict[str, Any], index: int) -> tuple[float, int]:
    """Chronological sort key for Slack messages."""
    raw_ts = msg.get("ts")
    if isinstance(raw_ts, (int, float)):
        return (float(raw_ts), index)
    if isinstance(raw_ts, str):
        try:
            return (float(raw_ts.strip()), index)
        except ValueError:
            pass
    return (float("inf"), index)


def parse_slack_export_json(
    data: bytes | str,
    *,
    limits: IngestLimits | None = None,
) -> MessagingIngestResult:
    """Parse a Slack channel export JSON message list.

    Orders messages chronologically, groups threaded replies under their parent
    ``thread_ts``, formats each line with a neutral participant token
    (``participant-N @ ISO-8601 : text``) so real author names stay strictly in
    ``provenance``, and records ``files``/``attachments`` references as
    metadata-only quarantine records with ``status="reference_only"``.
    """
    resolved_limits = limits or IngestLimits()
    warnings: list[str] = []
    raw_text = _decode_bytes_utf8(bytes(data), warnings, "slack_json") if isinstance(
        data, (bytes, bytearray)
    ) else data
    try:
        parsed = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid Slack export JSON: {exc}") from exc

    if isinstance(parsed, dict) and isinstance(parsed.get("messages"), list):
        messages_raw = parsed["messages"]
        title = str(parsed.get("name") or parsed.get("channel") or "Slack channel export").strip()
    elif isinstance(parsed, list):
        messages_raw = parsed
        title = "Slack channel export"
    else:
        raise ValueError("Slack export JSON must be a list of messages or an object with a 'messages' list.")

    valid_messages: list[tuple[int, dict[str, Any]]] = []
    for idx, item in enumerate(messages_raw):
        if isinstance(item, dict):
            valid_messages.append((idx, item))
        else:
            warnings.append(f"Skipped non-object Slack entry at index {idx}.")

    valid_messages.sort(key=lambda pair: _slack_sort_key(pair[1], pair[0]))

    # Group replies under their parent thread_ts while preserving thread order.
    roots: list[dict[str, Any]] = []
    replies_by_thread: dict[str, list[dict[str, Any]]] = {}

    for _, msg in valid_messages:
        ts_str = str(msg.get("ts") or "").strip()
        thread_ts = str(msg.get("thread_ts") or "").strip()
        if thread_ts and ts_str and thread_ts != ts_str:
            replies_by_thread.setdefault(thread_ts, []).append(msg)
        else:
            roots.append(msg)

    ordered_groups: list[tuple[dict[str, Any] | None, list[dict[str, Any]]]] = []
    for root in roots:
        root_ts = str(root.get("ts") or "").strip()
        ordered_groups.append((root, replies_by_thread.pop(root_ts, [])))
    # Orphan replies whose parent message is absent from the slice stay grouped chronologically.
    for thread_ts, orphans in sorted(
        replies_by_thread.items(),
        key=lambda item: _slack_sort_key({"ts": item[0]}, 0),
    ):
        warnings.append(f"Thread {thread_ts} has replies without a root message in this export.")
        ordered_groups.append((None, orphans))

    provenance: list[ProvenanceNote] = []
    attachments: list[QuarantinedAttachment] = []
    lines: list[str] = []
    labels: dict[str, str] = {}
    timestamps: list[str] = []
    att_count = 0

    def _process_slack_msg(msg: dict[str, Any], *, is_reply: bool) -> None:
        nonlocal att_count
        author = _extract_slack_author(msg)
        ts_iso = _normalize_timestamp_iso(msg.get("ts"))
        if ts_iso is not None:
            timestamps.append(ts_iso)
        ts_display = ts_iso or "unknown-time"
        label = _participant_label(author, labels)

        provenance.append(
            ProvenanceNote(
                kind="slack_message",
                author=author,
                role="thread_reply" if is_reply else "sender",
                timestamp_iso=ts_iso,
            )
        )

        body = str(msg.get("text") or "").replace("\r\n", "\n").replace("\r", "\n").strip()
        prefix = "  " if is_reply else ""
        lines.append(f"{prefix}{label} @ {ts_display} : {body}")

        refs: list[dict[str, Any]] = []
        for field in ("files", "attachments"):
            value = msg.get(field)
            if isinstance(value, list):
                for entry in value:
                    if isinstance(entry, dict):
                        refs.append(entry)

        for ref in refs:
            raw_name = str(ref.get("name") or ref.get("title") or ref.get("fallback") or "slack-ref.bin")
            filename = sanitize_attachment_filename(raw_name)
            ctype = str(ref.get("mimetype") or ref.get("content_type") or "application/octet-stream").lower()
            raw_size = ref.get("size", 0)
            size_bytes = (
                int(raw_size)
                if isinstance(raw_size, int) and not isinstance(raw_size, bool) and raw_size >= 0
                else 0
            )
            digest_seed = json.dumps(ref, sort_keys=True, ensure_ascii=True).encode("utf-8")
            sha256 = hashlib.sha256(digest_seed).hexdigest()
            if att_count >= resolved_limits.max_attachments:
                reason = f"Attachment reference count exceeds max_attachments ({resolved_limits.max_attachments})."
                warnings.append(f"Rejected {filename}: {reason}")
                attachments.append(
                    QuarantinedAttachment(
                        filename=filename,
                        content_type=ctype,
                        size_bytes=size_bytes,
                        sha256=sha256,
                        nesting_depth=1,
                        status="rejected_count",
                        reason=reason,
                    )
                )
                continue
            att_count += 1
            attachments.append(
                QuarantinedAttachment(
                    filename=filename,
                    content_type=ctype,
                    size_bytes=size_bytes,
                    sha256=sha256,
                    nesting_depth=1,
                    status="reference_only",
                    reason="Slack file/attachment reference recorded as metadata only; never fetched.",
                )
            )

    for group_root, replies in ordered_groups:
        if group_root is not None:
            _process_slack_msg(group_root, is_reply=False)
        for reply in replies:
            _process_slack_msg(reply, is_reply=True)

    timestamps.sort()
    x_source_published = timestamps[0] if timestamps else None

    return MessagingIngestResult(
        format_name="slack_json",
        x_source_published=x_source_published,
        title=title,
        text="\n".join(lines).strip(),
        provenance=tuple(provenance),
        attachments=tuple(attachments),
        warnings=tuple(warnings),
        total_attachment_bytes=0,
    )


def _extract_teams_author(msg: dict[str, Any]) -> str:
    """Extract the sender display name or identifier from a Teams JSON message."""
    sender = msg.get("from")
    if isinstance(sender, dict):
        for container_key in ("user", "application", "device"):
            container = sender.get(container_key)
            if isinstance(container, dict):
                for field in ("displayName", "userIdentityType", "id"):
                    val = str(container.get(field) or "").strip()
                    if val:
                        return val
    for field in ("author", "sender", "displayName"):
        val = str(msg.get(field) or "").strip()
        if val:
            return val
    return "unknown"


def _parse_teams_json(
    raw_text: str,
    *,
    limits: IngestLimits,
    warnings: list[str],
) -> MessagingIngestResult:
    """Parse a Microsoft Teams JSON message list export."""
    try:
        parsed = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid Teams export JSON: {exc}") from exc

    if isinstance(parsed, dict):
        if isinstance(parsed.get("value"), list):
            messages_raw = parsed["value"]
        elif isinstance(parsed.get("messages"), list):
            messages_raw = parsed["messages"]
        else:
            raise ValueError(
                "Teams export JSON must be a list of messages or an object with 'value'/'messages'."
            )
        title = str(parsed.get("displayName") or parsed.get("topic") or "Teams export").strip()
    elif isinstance(parsed, list):
        messages_raw = parsed
        title = "Teams export"
    else:
        raise ValueError("Teams export JSON must be a list of messages or an object with 'value'/'messages'.")

    indexed: list[tuple[str, int, dict[str, Any]]] = []
    for idx, item in enumerate(messages_raw):
        if not isinstance(item, dict):
            warnings.append(f"Skipped non-object Teams entry at index {idx}.")
            continue
        raw_ts = item.get("createdDateTime") or item.get("timestamp") or item.get("created_at")
        ts_iso = _normalize_timestamp_iso(raw_ts)
        indexed.append((ts_iso or "9999-99-99T99:99:99Z", idx, item))

    indexed.sort(key=lambda entry: (entry[0], entry[1]))

    provenance: list[ProvenanceNote] = []
    attachments: list[QuarantinedAttachment] = []
    lines: list[str] = []
    labels: dict[str, str] = {}
    timestamps: list[str] = []
    att_count = 0

    for sort_ts, _, msg in indexed:
        ts_iso = None if sort_ts.startswith("9999-") else sort_ts
        if ts_iso is not None:
            timestamps.append(ts_iso)
        author = _extract_teams_author(msg)
        label = _participant_label(author, labels)

        provenance.append(
            ProvenanceNote(
                kind="teams_message",
                author=author,
                role="sender",
                timestamp_iso=ts_iso,
            )
        )

        body_obj = msg.get("body")
        if isinstance(body_obj, dict):
            content_type = str(body_obj.get("contentType") or "text").lower()
            content = str(body_obj.get("content") or "")
            body_text = html_to_plain_text(content) if content_type == "html" else content.strip()
        elif isinstance(body_obj, str):
            body_text = html_to_plain_text(body_obj) if "<" in body_obj and ">" in body_obj else body_obj.strip()
        else:
            body_text = str(msg.get("text") or "").strip()

        lines.append(f"{label} @ {ts_iso or 'unknown-time'} : {body_text}")

        raw_atts = msg.get("attachments")
        if isinstance(raw_atts, list):
            for entry in raw_atts:
                if not isinstance(entry, dict):
                    continue
                filename = sanitize_attachment_filename(str(entry.get("name") or "teams-ref.bin"))
                ctype = str(entry.get("contentType") or "application/octet-stream").lower()
                digest_seed = json.dumps(entry, sort_keys=True, ensure_ascii=True).encode("utf-8")
                sha256 = hashlib.sha256(digest_seed).hexdigest()
                if att_count >= limits.max_attachments:
                    reason = f"Attachment reference count exceeds max_attachments ({limits.max_attachments})."
                    warnings.append(f"Rejected {filename}: {reason}")
                    attachments.append(
                        QuarantinedAttachment(
                            filename=filename,
                            content_type=ctype,
                            size_bytes=0,
                            sha256=sha256,
                            nesting_depth=1,
                            status="rejected_count",
                            reason=reason,
                        )
                    )
                    continue
                att_count += 1
                attachments.append(
                    QuarantinedAttachment(
                        filename=filename,
                        content_type=ctype,
                        size_bytes=0,
                        sha256=sha256,
                        nesting_depth=1,
                        status="reference_only",
                        reason="Teams attachment reference recorded as metadata only; never fetched.",
                    )
                )

    timestamps.sort()
    return MessagingIngestResult(
        format_name="teams_json",
        x_source_published=timestamps[0] if timestamps else None,
        title=title,
        text="\n".join(lines).strip(),
        provenance=tuple(provenance),
        attachments=tuple(attachments),
        warnings=tuple(warnings),
        total_attachment_bytes=0,
    )


def _parse_teams_html(raw_html: str, *, warnings: list[str]) -> MessagingIngestResult:
    """Parse a Microsoft Teams HTML export, isolating author metadata into provenance."""
    parser = _SafeHTMLTextParser(skip_author_nodes=True)
    parser.feed(raw_html)
    parser.close()
    if parser.unclosed_author:
        warnings.append("Teams HTML: an author element is never closed; the text after it was not extracted.")

    normalized_timestamps: list[str] = []
    if parser.meta_published:
        meta_iso = _normalize_timestamp_iso(parser.meta_published)
        if meta_iso:
            normalized_timestamps.append(meta_iso)
        else:
            warnings.append(f"Unparseable Teams HTML published meta timestamp: {parser.meta_published!r}")

    for raw_ts in parser.timestamps:
        ts_iso = _normalize_timestamp_iso(raw_ts)
        if ts_iso:
            normalized_timestamps.append(ts_iso)

    normalized_timestamps.sort()
    x_source_published = normalized_timestamps[0] if normalized_timestamps else None

    seen_authors: set[str] = set()
    provenance: list[ProvenanceNote] = []
    for author in (*parser.meta_authors, *parser.node_authors):
        cleaned = author.strip()
        if cleaned and cleaned not in seen_authors:
            seen_authors.add(cleaned)
            provenance.append(
                ProvenanceNote(
                    kind="teams_html",
                    author=cleaned,
                    role="author",
                    timestamp_iso=x_source_published,
                )
            )

    return MessagingIngestResult(
        format_name="teams_html",
        x_source_published=x_source_published,
        title=parser.title or "Teams HTML export",
        text=parser.get_text(),
        provenance=tuple(provenance),
        attachments=(),
        warnings=tuple(warnings),
        total_attachment_bytes=0,
    )


def parse_teams_export(
    data: bytes | str,
    *,
    filename: str | None = None,
    limits: IngestLimits | None = None,
) -> MessagingIngestResult:
    """Parse a Microsoft Teams JSON or HTML export.

    Detects JSON versus HTML payload shape, preserves UTC ISO-8601
    ``x_source_published`` anchors, and isolates author/sender metadata strictly
    in ``provenance``.
    """
    resolved_limits = limits or IngestLimits()
    warnings: list[str] = []
    raw_bytes = data.encode("utf-8") if isinstance(data, str) else bytes(data)
    detected = detect_messaging_format(raw_bytes, filename=filename)
    if detected == "msg_unsupported":
        raise ValueError(_MSG_UNSUPPORTED_MESSAGE)

    raw_text = _decode_bytes_utf8(raw_bytes, warnings, "teams_export") if isinstance(
        data, (bytes, bytearray)
    ) else data
    stripped = raw_text.lstrip().removeprefix("\ufeff").lstrip()

    if detected == "teams_json" or stripped.startswith(("[", "{")):
        return _parse_teams_json(stripped, limits=resolved_limits, warnings=warnings)
    if detected == "teams_html" or stripped.startswith("<"):
        return _parse_teams_html(stripped, warnings=warnings)
    raise ValueError("Unable to parse Teams export: expected JSON or HTML content.")


def ingest_messaging_bytes(
    data: bytes,
    *,
    filename: str | None = None,
    fmt: str | None = None,
    limits: IngestLimits | None = None,
) -> MessagingIngestResult:
    """Ingest a messaging export payload using automatic or explicit format selection.

    Raises ``ValueError`` for unsupported ``.msg`` files with guidance on using
    an external parser, or when the format cannot be recognized.
    """
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError(f"Expected bytes payload, got {type(data).__name__}")
    raw_bytes = bytes(data)
    resolved_limits = limits or IngestLimits()

    selected = (fmt or "auto").strip().lower()
    if selected == "auto":
        selected = detect_messaging_format(raw_bytes, filename=filename)
    if selected in {"msg", "msg_unsupported"}:
        raise ValueError(_MSG_UNSUPPORTED_MESSAGE)
    if selected not in _SUPPORTED_FORMATS:
        raise ValueError(f"Unsupported or unrecognized messaging format: {selected!r}")

    if selected == "eml":
        return parse_eml_bytes(raw_bytes, limits=resolved_limits)
    if selected == "slack_json":
        return parse_slack_export_json(raw_bytes, limits=resolved_limits)
    return parse_teams_export(raw_bytes, filename=filename, limits=resolved_limits)


def build_demo_samples() -> dict[str, bytes]:
    """Build synthetic benign payloads using RFC 2606 domains for offline demos."""
    nested_eml = (
        b"From: Carol Coordinator <carol@example.net>\r\n"
        b"To: Alice Analyst <alice@example.org>\r\n"
        b"Date: Fri, 09 Jan 2026 16:40:00 +0000\r\n"
        b"Subject: Forwarded indicator note\r\n"
        b"MIME-Version: 1.0\r\n"
        b"Content-Type: text/plain; charset=utf-8\r\n"
        b"\r\n"
        b"Nested advisory confirmed beacon traffic toward 203.0.113.20 using T1071.001.\r\n"
    )

    msg = email.message.EmailMessage()
    msg["From"] = "Alice Analyst <alice@example.org>"
    msg["To"] = "Bob Responder <bob@example.org>"
    msg["Date"] = "Sat, 10 Jan 2026 09:15:00 +0000"
    msg["Subject"] = "Advisory Digest: Example Campaign"
    msg.set_content("Observed DNS tunneling toward 198.51.100.10 (example.com).")
    msg.add_alternative(
        "<html><head><title>Digest</title></head><body>"
        "<script>alert('unsafe')</script>"
        "<p>Observed DNS tunneling toward <b>198.51.100.10</b> (example.com).</p>"
        "</body></html>",
        subtype="html",
    )
    msg.add_attachment(
        b"benign synthetic artifact notes\n",
        maintype="text",
        subtype="plain",
        filename="..\\..\\drop\\notes.txt",
    )
    rfc822_part = email.message.EmailMessage()
    rfc822_part["Content-Type"] = "message/rfc822"
    rfc822_part["Content-Disposition"] = 'attachment; filename="forwarded.eml"'
    rfc822_part.set_payload([email.message_from_bytes(nested_eml, policy=email.policy.default)])
    msg.attach(rfc822_part)

    slack_messages = [
        {
            "type": "message",
            "user": "U01ANALYST",
            "user_profile": {"real_name": "Alice Analyst"},
            "ts": "1768036560.000200",
            "thread_ts": "1768036500.000100",
            "text": "Follow-up: mapped beacon interval to T1071.001.",
        },
        {
            "type": "message",
            "user": "U01ANALYST",
            "user_profile": {"real_name": "Alice Analyst"},
            "ts": "1768036500.000100",
            "thread_ts": "1768036500.000100",
            "text": "Initial triage flagged outbound connection to 198.51.100.10.",
            "files": [
                {
                    "name": "triage-notes.pdf",
                    "mimetype": "application/pdf",
                    "size": 4096,
                    "url_private": "https://files.example.org/triage-notes.pdf",
                }
            ],
        },
        {
            "type": "message",
            "user": "U02RESPONDER",
            "user_profile": {"real_name": "Bob Responder"},
            "ts": "1768036620.000300",
            "text": "Isolated host and blocked example.com at egress.",
        },
    ]

    teams_messages = [
        {
            "createdDateTime": "2026-01-11T10:30:00Z",
            "from": {"user": {"displayName": "Dana Defender"}},
            "body": {
                "contentType": "html",
                "content": "<script>evil()</script><p>Detected staging archive referencing 192.0.2.15.</p>",
            },
            "attachments": [
                {
                    "name": "timeline.csv",
                    "contentType": "text/csv",
                }
            ],
        },
        {
            "createdDateTime": "2026-01-11T10:05:00Z",
            "from": {"user": {"displayName": "Evan Engineer"}},
            "body": {
                "contentType": "text",
                "content": "Alert raised for anomalous HTTPS traffic to example.net.",
            },
        },
    ]

    teams_html = (
        "<!DOCTYPE html><html><head><title>Incident Bridge</title>"
        '<meta name="author" content="Dana Defender">'
        '<meta property="article:published_time" content="2026-01-12T08:00:00Z">'
        "<style>.hidden{display:none}</style>"
        "<script>window.unsafe = true;</script></head><body>"
        '<div data-tid="message-author-name">Dana Defender</div>'
        '<time datetime="2026-01-12T08:05:00Z">08:05 UTC</time>'
        "<p>Summary: blocked outbound callback to 198.51.100.10 (example.org).</p>"
        "</body></html>"
    ).encode("utf-8")

    return {
        "eml": msg.as_bytes(),
        "slack_json": json.dumps(slack_messages, indent=2).encode("utf-8"),
        "teams_json": json.dumps(teams_messages, indent=2).encode("utf-8"),
        "teams_html": teams_html,
    }
