"""Standalone pure-stdlib read-only TAXII 2.1 conformance prototype and study (#701).

Provides an in-memory, read-only TAXII 2.1 server model, a deterministic
conformance suite, and an architecture assessment comparing an external TAXII
server paired with CTIParsor's existing push client (#1023) against an embedded
read-only TAXII MVP.

This module uses only the Python standard library and never opens network
sockets, stores plaintext credentials, or defines custom ``*Error``/``*Exception``
classes.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import math
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any
from urllib.parse import parse_qs, urlsplit

TAXII_MEDIA_TYPE = "application/taxii+json;version=2.1"
STIX_MEDIA_TYPE = "application/stix+json;version=2.1"
TAXII_BASE_MEDIA_TYPE = "application/taxii+json"
DEFAULT_API_ROOT = "api1"
DEFAULT_CONFORMANCE_BASE_URL = "https://taxii.example.invalid"

_ALLOWED_ACCEPT_TYPES = frozenset({"*/*", TAXII_BASE_MEDIA_TYPE})
_ALLOWED_VERSIONS = frozenset({"first", "last", "all"})


def hash_token(token: str) -> str:
    """Return the lowercase SHA-256 hex digest of a bearer credential."""
    if not isinstance(token, str) or not token or any(ch.isspace() for ch in token):
        raise ValueError("credential must be a non-empty string without whitespace")
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _is_sha256_hex(value: str) -> bool:
    return len(value) == 64 and all(ch in "0123456789abcdef" for ch in value)


def _parse_iso8601_utc(value: str, *, field_name: str) -> datetime:
    """Parse an ISO-8601 timestamp with timezone offset into UTC."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field_name} must be a non-empty ISO-8601 string")
    raw = value.strip()
    if raw.endswith(("Z", "z")):
        raw = raw[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(raw)
    except ValueError as exc:
        raise ValueError(f"invalid ISO-8601 timestamp for {field_name}") from exc
    if parsed.tzinfo is None:
        raise ValueError(f"{field_name} must include a timezone offset or trailing 'Z'")
    return parsed.astimezone(timezone.utc)


def _encode_cursor(offset: int, filter_digest: str) -> str:
    """Encode a deterministic opaque pagination cursor bound to a query filter."""
    raw = json.dumps({"o": offset, "f": filter_digest}, separators=(",", ":"), sort_keys=True).encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _decode_cursor(cursor: str, expected_filter_digest: str) -> int:
    """Decode and validate an opaque pagination cursor against the active filter."""
    if not isinstance(cursor, str) or not cursor or any(ch.isspace() for ch in cursor):
        raise ValueError("invalid pagination cursor")
    padding = "=" * (-len(cursor) % 4)
    try:
        decoded = base64.urlsafe_b64decode((cursor + padding).encode("ascii"))
        payload = json.loads(decoded.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        raise ValueError("malformed pagination cursor") from exc
    if not isinstance(payload, dict):
        raise ValueError("malformed pagination cursor")
    offset = payload.get("o")
    digest = payload.get("f")
    if type(offset) is not int or offset < 0:
        raise ValueError("pagination cursor offset must be a non-negative integer")
    if not isinstance(digest, str) or not hmac.compare_digest(digest, expected_filter_digest):
        raise ValueError("pagination cursor does not match the requested filter parameters")
    return offset


def _json_bytes(payload: Mapping[str, Any]) -> bytes:
    """Serialize a mapping to compact UTF-8 JSON bytes."""
    return json.dumps(payload, separators=(",", ":"), sort_keys=True, ensure_ascii=False).encode("utf-8")


@dataclass(frozen=True)
class TaxiiQuotaPolicy:
    """Bounded pagination, response-size, and per-principal rate-limit policy."""

    max_page_size: int = 100
    max_response_bytes: int = 256 * 1024
    max_requests_per_window: int = 60
    window_seconds: float = 60.0

    def __post_init__(self) -> None:
        """Validate that all quota bounds are finite and strictly positive."""
        if type(self.max_page_size) is not int or self.max_page_size <= 0:
            raise ValueError("max_page_size must be a positive integer")
        if type(self.max_response_bytes) is not int or self.max_response_bytes <= 0:
            raise ValueError("max_response_bytes must be a positive integer")
        if type(self.max_requests_per_window) is not int or self.max_requests_per_window <= 0:
            raise ValueError("max_requests_per_window must be a positive integer")
        if (
            isinstance(self.window_seconds, bool)
            or not isinstance(self.window_seconds, (int, float))
            or not math.isfinite(self.window_seconds)
            or self.window_seconds <= 0
        ):
            raise ValueError("window_seconds must be a positive finite number")

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable representation of the quota policy."""
        return {
            "max_page_size": self.max_page_size,
            "max_response_bytes": self.max_response_bytes,
            "max_requests_per_window": self.max_requests_per_window,
            "window_seconds": float(self.window_seconds),
        }


@dataclass(frozen=True)
class TaxiiPrincipal:
    """Authenticated read-only TAXII principal storing only a SHA-256 digest."""

    principal_id: str
    token_sha256: str
    allowed_collections: frozenset[str] = field(default_factory=frozenset)

    def __post_init__(self) -> None:
        """Validate principal identifier and lowercase SHA-256 credential digest."""
        if not isinstance(self.principal_id, str) or not self.principal_id.strip():
            raise ValueError("principal_id must be a non-empty string")
        normalized = self.token_sha256.strip().lower() if isinstance(self.token_sha256, str) else ""
        if not _is_sha256_hex(normalized):
            raise ValueError("token_sha256 must be a 64-character lowercase hexadecimal SHA-256 digest")
        object.__setattr__(self, "token_sha256", normalized)
        object.__setattr__(self, "allowed_collections", frozenset(self.allowed_collections))

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable summary without exposing any credential material."""
        return {
            "principal_id": self.principal_id,
            "allowed_collections": sorted(self.allowed_collections),
            "credential_digest_configured": bool(self.token_sha256),
        }


@dataclass(frozen=True)
class TaxiiCollectionConfig:
    """Configuration for a strictly read-only TAXII 2.1 collection."""

    collection_id: str
    title: str
    description: str
    media_types: tuple[str, ...] = (STIX_MEDIA_TYPE,)
    can_read: bool = True
    can_write: bool = False

    def __post_init__(self) -> None:
        """Validate collection metadata and enforce read-only semantics."""
        if not isinstance(self.collection_id, str) or not self.collection_id.strip():
            raise ValueError("collection_id must be a non-empty string")
        if "/" in self.collection_id or ".." in self.collection_id or any(ch.isspace() for ch in self.collection_id):
            raise ValueError("collection_id must be a single path segment without whitespace or '..'")
        if not isinstance(self.title, str) or not self.title.strip():
            raise ValueError("title must be a non-empty string")
        if not isinstance(self.description, str):
            raise ValueError("description must be a string")
        if type(self.can_read) is not bool:
            raise ValueError("can_read must be a boolean")
        if self.can_write is not False:
            raise ValueError("read-only TAXII collections must enforce can_write=False")
        media = tuple(self.media_types)
        if not media or not all(isinstance(mt, str) and mt.strip() for mt in media):
            raise ValueError("media_types must be a non-empty sequence of non-empty strings")
        object.__setattr__(self, "media_types", media)

    def to_dict(self) -> dict[str, Any]:
        """Return the TAXII 2.1 Collection JSON object representation."""
        return {
            "id": self.collection_id,
            "title": self.title,
            "description": self.description,
            "can_read": self.can_read,
            "can_write": False,
            "media_types": list(self.media_types),
        }


@dataclass(frozen=True)
class TaxiiStoredObject:
    """Stored STIX object version or explicit tombstone inside a collection."""

    object_id: str
    object_type: str
    version: str
    date_added: str
    payload: dict[str, Any]
    revoked: bool = False
    is_tombstone: bool = False

    def __post_init__(self) -> None:
        """Validate object identifiers, timestamps, and flags."""
        if not isinstance(self.object_id, str) or not self.object_id.strip():
            raise ValueError("object_id must be a non-empty string")
        if not isinstance(self.object_type, str) or not self.object_type.strip():
            raise ValueError("object_type must be a non-empty string")
        _parse_iso8601_utc(self.version, field_name="version")
        _parse_iso8601_utc(self.date_added, field_name="date_added")
        if not isinstance(self.payload, Mapping):
            raise ValueError("payload must be a mapping")
        if type(self.revoked) is not bool or type(self.is_tombstone) is not bool:
            raise ValueError("revoked and is_tombstone must be booleans")
        object.__setattr__(self, "payload", dict(self.payload))

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable snapshot of the stored object record."""
        return {
            "object_id": self.object_id,
            "object_type": self.object_type,
            "version": self.version,
            "date_added": self.date_added,
            "payload": dict(self.payload),
            "revoked": self.revoked,
            "is_tombstone": self.is_tombstone,
        }


@dataclass(frozen=True)
class TaxiiResponse:
    """Structured HTTP-like response produced by ``TaxiiReadOnlyServer``."""

    status_code: int
    headers: dict[str, str]
    body: bytes

    def __post_init__(self) -> None:
        """Normalize headers and body to immutable copies."""
        object.__setattr__(self, "headers", dict(self.headers))
        if not isinstance(self.body, bytes):
            raise ValueError("body must be bytes")

    def json_body(self) -> dict[str, Any]:
        """Parse and return the UTF-8 JSON body as a dictionary."""
        parsed = json.loads(self.body.decode("utf-8"))
        if not isinstance(parsed, dict):
            raise ValueError("TAXII response body must be a JSON object")
        return parsed

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable representation of the response."""
        decoded: Any
        try:
            decoded = json.loads(self.body.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            decoded = self.body.decode("utf-8", errors="replace")
        return {
            "status_code": self.status_code,
            "headers": dict(self.headers),
            "body": decoded,
            "body_bytes": len(self.body),
        }


@dataclass(frozen=True)
class TaxiiConformanceResult:
    """Outcome of one read-only TAXII 2.1 conformance check."""

    case_id: str
    description: str
    passed: bool
    expected: str
    actual: str

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable representation of the conformance result."""
        return {
            "case_id": self.case_id,
            "description": self.description,
            "passed": self.passed,
            "expected": self.expected,
            "actual": self.actual,
        }


@dataclass(frozen=True)
class TaxiiDeploymentAssessment:
    """Comparison score between an external TAXII server and an embedded read-only MVP."""

    recommended_option: str
    external_server_score: int
    embedded_mvp_score: int
    reasons: tuple[str, ...]

    def __post_init__(self) -> None:
        """Normalize reasons to an immutable tuple of strings."""
        object.__setattr__(self, "reasons", tuple(self.reasons))

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable representation of the deployment assessment."""
        return {
            "recommended_option": self.recommended_option,
            "external_server_score": self.external_server_score,
            "embedded_mvp_score": self.embedded_mvp_score,
            "reasons": list(self.reasons),
        }


def _accept_header_supported(header_value: str | None) -> bool:
    """Validate an HTTP Accept header against TAXII 2.1 media-type negotiation rules."""
    if header_value is None or not header_value.strip():
        return True
    for raw_range in header_value.split(","):
        token = raw_range.strip()
        if not token:
            continue
        parts = [segment.strip() for segment in token.split(";")]
        media_type = parts[0].lower()
        params: dict[str, str] = {}
        malformed = False
        for param in parts[1:]:
            if not param:
                continue
            key, sep, value = param.partition("=")
            if not sep:
                malformed = True
                break
            params[key.strip().lower()] = value.strip().strip('"').lower()
        if malformed:
            continue
        q_raw = params.get("q")
        if q_raw is not None:
            try:
                q_val = float(q_raw)
            except ValueError:
                continue
            if not math.isfinite(q_val) or q_val <= 0.0 or q_val > 1.0:
                continue
        if media_type not in _ALLOWED_ACCEPT_TYPES:
            continue
        version = params.get("version")
        if version is not None and version != "2.1":
            continue
        return True
    return False


def _normalize_query(
    path: str,
    query: Mapping[str, str | Sequence[str]] | None,
) -> tuple[str, dict[str, list[str]]]:
    """Split a path and query string and merge explicit query parameters."""
    parsed = urlsplit(path)
    merged: dict[str, list[str]] = {}
    for key, values in parse_qs(parsed.query, keep_blank_values=True).items():
        merged.setdefault(key, []).extend(values)
    if query:
        for key, value in query.items():
            if isinstance(value, str):
                merged.setdefault(key, []).append(value)
            else:
                merged.setdefault(key, []).extend(str(item) for item in value)
    return parsed.path, merged


def _split_csv_values(values: Sequence[str]) -> list[str]:
    """Expand repeated or comma-separated filter values into a clean list."""
    out: list[str] = []
    for raw in values:
        for part in raw.split(","):
            item = part.strip()
            if item:
                out.append(item)
    return out


class TaxiiReadOnlyServer:
    """In-memory read-only TAXII 2.1 request handler enforcing conformance guarantees."""

    def __init__(
        self,
        *,
        title: str = "CTIParsor Read-Only TAXII 2.1 Study Server",
        description: str = "Pure-stdlib in-memory read-only TAXII 2.1 conformance prototype.",
        base_url: str = DEFAULT_CONFORMANCE_BASE_URL,
        api_root: str = DEFAULT_API_ROOT,
        api_root_title: str = "CTIParsor Default API Root",
        collections: Sequence[TaxiiCollectionConfig] = (),
        objects_by_collection: Mapping[str, Sequence[TaxiiStoredObject]] | None = None,
        principals: Sequence[TaxiiPrincipal] = (),
        quota: TaxiiQuotaPolicy | None = None,
        clock: Callable[[], float] | None = None,
    ) -> None:
        """Initialize the in-memory read-only TAXII 2.1 server."""
        if not title.strip():
            raise ValueError("title must be a non-empty string")
        if not api_root.strip() or "/" in api_root or ".." in api_root:
            raise ValueError("api_root must be a single non-empty path segment")
        self._title = title
        self._description = description
        self._base_url = base_url.rstrip("/")
        self._api_root = api_root
        self._api_root_title = api_root_title
        self._quota = quota if quota is not None else TaxiiQuotaPolicy()
        self._clock: Callable[[], float] = clock if clock is not None else time.monotonic

        self._collections: dict[str, TaxiiCollectionConfig] = {}
        for col in collections:
            if col.collection_id in self._collections:
                raise ValueError(f"duplicate collection_id: {col.collection_id}")
            self._collections[col.collection_id] = col

        self._objects: dict[str, tuple[TaxiiStoredObject, ...]] = {}
        source_objects = objects_by_collection or {}
        for cid, items in source_objects.items():
            if cid not in self._collections:
                raise ValueError(f"objects provided for unknown collection_id: {cid}")
            ordered = tuple(
                sorted(
                    items,
                    key=lambda obj: (
                        _parse_iso8601_utc(obj.date_added, field_name="date_added"),
                        obj.object_id,
                        _parse_iso8601_utc(obj.version, field_name="version"),
                    ),
                )
            )
            self._objects[cid] = ordered
        for cid in self._collections:
            self._objects.setdefault(cid, ())

        seen_principals: set[str] = set()
        principal_list: list[TaxiiPrincipal] = []
        for principal in principals:
            if principal.principal_id in seen_principals:
                raise ValueError(f"duplicate principal_id: {principal.principal_id}")
            seen_principals.add(principal.principal_id)
            principal_list.append(principal)
        self._principals: tuple[TaxiiPrincipal, ...] = tuple(principal_list)
        self._rate_history: dict[str, list[float]] = {}

    def _error_response(
        self,
        status_code: int,
        title: str,
        description: str,
        *,
        extra_headers: Mapping[str, str] | None = None,
    ) -> TaxiiResponse:
        headers = {"Content-Type": TAXII_MEDIA_TYPE}
        if extra_headers:
            headers.update(extra_headers)
        body = _json_bytes(
            {
                "title": title,
                "description": description,
                "http_status": str(status_code),
            }
        )
        return TaxiiResponse(status_code=status_code, headers=headers, body=body)

    def _json_response(
        self,
        status_code: int,
        payload: Mapping[str, Any],
        *,
        extra_headers: Mapping[str, str] | None = None,
    ) -> TaxiiResponse:
        headers = {"Content-Type": TAXII_MEDIA_TYPE}
        if extra_headers:
            headers.update(extra_headers)
        return TaxiiResponse(status_code=status_code, headers=headers, body=_json_bytes(payload))

    def _authenticate(self, auth_header: str | None) -> TaxiiPrincipal | None:
        if not auth_header:
            return None
        scheme, sep, raw_token = auth_header.partition(" ")
        if not sep or scheme.lower() != "bearer":
            return None
        token = raw_token.strip()
        if not token or any(ch.isspace() for ch in token):
            return None
        candidate_digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
        matched: TaxiiPrincipal | None = None
        for principal in self._principals:
            if hmac.compare_digest(candidate_digest, principal.token_sha256):
                matched = principal
        return matched

    def _check_rate_limit(self, principal_id: str) -> int | None:
        now = float(self._clock())
        window = float(self._quota.window_seconds)
        history = [ts for ts in self._rate_history.get(principal_id, ()) if (now - ts) < window]
        if len(history) >= self._quota.max_requests_per_window:
            self._rate_history[principal_id] = history
            retry_after = max(1, math.ceil(window - (now - history[0])))
            return retry_after
        history.append(now)
        self._rate_history[principal_id] = history
        return None

    def _filter_objects(
        self,
        items: Sequence[TaxiiStoredObject],
        query: Mapping[str, list[str]],
    ) -> tuple[list[TaxiiStoredObject], int, str]:
        """Apply TAXII 2.1 query filters and return ``(filtered, limit, filter_digest)``."""
        raw_limit_values = query.get("limit")
        if raw_limit_values:
            raw_limit = raw_limit_values[-1].strip()
            try:
                parsed_limit = int(raw_limit)
            except ValueError as exc:
                raise ValueError("limit must be a positive integer") from exc
            if parsed_limit <= 0:
                raise ValueError("limit must be a positive integer")
            limit = min(parsed_limit, self._quota.max_page_size)
        else:
            limit = self._quota.max_page_size

        added_after_raw = query.get("added_after")
        added_after_dt: datetime | None = None
        if added_after_raw:
            added_after_dt = _parse_iso8601_utc(added_after_raw[-1], field_name="added_after")

        match_ids = set(_split_csv_values(query.get("match[id]", ())))
        match_types = set(_split_csv_values(query.get("match[type]", ())))
        raw_versions = _split_csv_values(query.get("match[version]", ()))
        if not raw_versions:
            raw_versions = ["last"]

        want_all = "all" in raw_versions
        want_first = "first" in raw_versions
        want_last = "last" in raw_versions
        exact_versions: set[datetime] = set()
        for ver in raw_versions:
            if ver in _ALLOWED_VERSIONS:
                continue
            exact_versions.add(_parse_iso8601_utc(ver, field_name="match[version]"))

        filtered: list[TaxiiStoredObject] = []
        for obj in items:
            if added_after_dt is not None:
                added_dt = _parse_iso8601_utc(obj.date_added, field_name="date_added")
                if not (added_dt > added_after_dt):
                    continue
            if match_ids and obj.object_id not in match_ids:
                continue
            if match_types and obj.object_type not in match_types:
                continue
            filtered.append(obj)

        if not want_all:
            selected: list[TaxiiStoredObject] = []
            by_id: dict[str, list[TaxiiStoredObject]] = {}
            for obj in filtered:
                by_id.setdefault(obj.object_id, []).append(obj)
            for group in by_id.values():
                ordered = sorted(
                    group,
                    key=lambda o: (
                        _parse_iso8601_utc(o.version, field_name="version"),
                        _parse_iso8601_utc(o.date_added, field_name="date_added"),
                    ),
                )
                chosen: list[TaxiiStoredObject] = []
                if want_first and ordered:
                    chosen.append(ordered[0])
                if want_last and ordered and (not chosen or ordered[-1] is not chosen[0]):
                    chosen.append(ordered[-1])
                if exact_versions:
                    for obj in ordered:
                        obj_ver = _parse_iso8601_utc(obj.version, field_name="version")
                        if obj_ver in exact_versions and all(obj is not c for c in chosen):
                            chosen.append(obj)
                selected.extend(chosen)
            filtered = sorted(
                selected,
                key=lambda o: (
                    _parse_iso8601_utc(o.date_added, field_name="date_added"),
                    o.object_id,
                    _parse_iso8601_utc(o.version, field_name="version"),
                ),
            )

        canonical_filter = {
            "added_after": added_after_dt.isoformat() if added_after_dt else None,
            "match_id": sorted(match_ids),
            "match_type": sorted(match_types),
            "match_version": sorted(raw_versions),
        }
        filter_digest = hashlib.sha256(_json_bytes(canonical_filter)).hexdigest()[:16]
        return filtered, limit, filter_digest

    def _serialize_object_entry(self, obj: TaxiiStoredObject) -> dict[str, Any]:
        entry = dict(obj.payload)
        entry.setdefault("id", obj.object_id)
        entry.setdefault("type", obj.object_type)
        entry.setdefault("spec_version", "2.1")
        entry.setdefault("modified", obj.version)
        if obj.revoked or obj.is_tombstone:
            entry["revoked"] = True
        if obj.is_tombstone:
            entry["x_ctiparsor_tombstone"] = True
        return entry

    def _serialize_manifest_entry(self, obj: TaxiiStoredObject) -> dict[str, Any]:
        entry: dict[str, Any] = {
            "id": obj.object_id,
            "date_added": obj.date_added,
            "version": obj.version,
            "media_type": STIX_MEDIA_TYPE,
            "revoked": bool(obj.revoked or obj.is_tombstone),
            "x_ctiparsor_tombstone": bool(obj.is_tombstone),
        }
        return entry

    def _build_envelope_response(
        self,
        *,
        envelope_key: str,
        filtered: Sequence[TaxiiStoredObject],
        offset: int,
        limit: int,
        filter_digest: str,
        serializer: Callable[[TaxiiStoredObject], dict[str, Any]],
    ) -> TaxiiResponse:
        page_candidates = list(filtered[offset : offset + limit])
        if not page_candidates:
            payload: dict[str, Any] = {"more": False, envelope_key: []}
            encoded = _json_bytes(payload)
            if len(encoded) > self._quota.max_response_bytes:
                return self._error_response(
                    413,
                    "Payload Too Large",
                    "TAXII envelope exceeds configured max_response_bytes",
                )
            return TaxiiResponse(
                status_code=200,
                headers={"Content-Type": TAXII_MEDIA_TYPE},
                body=encoded,
            )

        count = len(page_candidates)
        while count >= 1:
            subset = page_candidates[:count]
            next_offset = offset + count
            more = next_offset < len(filtered)
            payload = {"more": more, envelope_key: [serializer(obj) for obj in subset]}
            if more:
                payload["next"] = _encode_cursor(next_offset, filter_digest)
            encoded = _json_bytes(payload)
            if len(encoded) <= self._quota.max_response_bytes:
                headers = {
                    "Content-Type": TAXII_MEDIA_TYPE,
                    "X-TAXII-Date-Added-First": subset[0].date_added,
                    "X-TAXII-Date-Added-Last": subset[-1].date_added,
                }
                return TaxiiResponse(status_code=200, headers=headers, body=encoded)
            count -= 1

        return self._error_response(
            413,
            "Payload Too Large",
            "Single TAXII item exceeds configured max_response_bytes",
        )

    def _handle_collection_envelope(
        self,
        *,
        collection_id: str,
        envelope_key: str,
        query: Mapping[str, list[str]],
        serializer: Callable[[TaxiiStoredObject], dict[str, Any]],
    ) -> TaxiiResponse:
        try:
            filtered, limit, filter_digest = self._filter_objects(self._objects[collection_id], query)
            raw_next = query.get("next")
            offset = _decode_cursor(raw_next[-1], filter_digest) if raw_next else 0
        except ValueError as exc:
            return self._error_response(400, "Bad Request", str(exc))
        return self._build_envelope_response(
            envelope_key=envelope_key,
            filtered=filtered,
            offset=offset,
            limit=limit,
            filter_digest=filter_digest,
            serializer=serializer,
        )

    def handle_request(
        self,
        method: str,
        path: str,
        *,
        headers: Mapping[str, str] | None = None,
        query: Mapping[str, str | Sequence[str]] | None = None,
    ) -> TaxiiResponse:
        """Process a structured read-only TAXII 2.1 request and return a ``TaxiiResponse``."""
        norm_method = method.strip().upper()
        if norm_method != "GET":
            return self._error_response(
                405,
                "Method Not Allowed",
                "This TAXII 2.1 endpoint is strictly read-only; only GET is permitted.",
                extra_headers={"Allow": "GET"},
            )

        lower_headers = {k.lower(): v for k, v in (headers or {}).items()}
        if not _accept_header_supported(lower_headers.get("accept")):
            return self._error_response(
                406,
                "Not Acceptable",
                f"Accept header must allow {TAXII_MEDIA_TYPE}.",
            )

        principal = self._authenticate(lower_headers.get("authorization"))
        if principal is None:
            return self._error_response(
                401,
                "Unauthorized",
                "Valid Bearer authentication is required.",
                extra_headers={"WWW-Authenticate": "Bearer"},
            )

        retry_after = self._check_rate_limit(principal.principal_id)
        if retry_after is not None:
            return self._error_response(
                429,
                "Too Many Requests",
                "Per-principal TAXII rate limit exceeded.",
                extra_headers={"Retry-After": str(retry_after)},
            )

        clean_path, merged_query = _normalize_query(path, query)
        api_root_url = f"{self._base_url}/taxii2/{self._api_root}/"

        if clean_path == "/taxii2/":
            return self._json_response(
                200,
                {
                    "title": self._title,
                    "description": self._description,
                    "default": api_root_url,
                    "api_roots": [api_root_url],
                },
            )

        parts = [seg for seg in clean_path.split("/") if seg]
        if not clean_path.endswith("/") or len(parts) < 2 or parts[0] != "taxii2":
            return self._error_response(404, "Not Found", "Unknown TAXII 2.1 endpoint.")

        root = parts[1]
        if root != self._api_root:
            return self._error_response(404, "Not Found", "Unknown TAXII 2.1 API root.")

        if len(parts) == 2:
            return self._json_response(
                200,
                {
                    "title": self._api_root_title,
                    "description": self._description,
                    "versions": [TAXII_MEDIA_TYPE],
                    "max_content_length": self._quota.max_response_bytes,
                },
            )

        if parts[2] != "collections":
            return self._error_response(404, "Not Found", "Unknown TAXII 2.1 resource.")

        if len(parts) == 3:
            visible = [
                col.to_dict()
                for cid, col in sorted(self._collections.items())
                if cid in principal.allowed_collections
            ]
            return self._json_response(200, {"collections": visible})

        cid = parts[3]
        if cid not in self._collections:
            return self._error_response(404, "Not Found", "Unknown TAXII 2.1 collection.")
        if cid not in principal.allowed_collections:
            return self._error_response(403, "Forbidden", "Principal is not authorized to read this collection.")

        if len(parts) == 4:
            return self._json_response(200, self._collections[cid].to_dict())

        if len(parts) == 5 and parts[4] == "objects":
            return self._handle_collection_envelope(
                collection_id=cid,
                envelope_key="objects",
                query=merged_query,
                serializer=self._serialize_object_entry,
            )

        if len(parts) == 5 and parts[4] == "manifest":
            return self._handle_collection_envelope(
                collection_id=cid,
                envelope_key="objects",
                query=merged_query,
                serializer=self._serialize_manifest_entry,
            )

        return self._error_response(404, "Not Found", "Unknown TAXII 2.1 collection resource.")


def build_conformance_server(
    *,
    quota: TaxiiQuotaPolicy | None = None,
    clock: Callable[[], float] | None = None,
) -> TaxiiReadOnlyServer:
    """Create the deterministic in-memory server used by the conformance suite."""
    public_col = TaxiiCollectionConfig(
        collection_id="col-public",
        title="CTIParsor Public Indicators",
        description="Read-only sample collection for TAXII 2.1 conformance verification.",
    )
    restricted_col = TaxiiCollectionConfig(
        collection_id="col-restricted",
        title="CTIParsor Restricted Feed",
        description="Collection used to verify 403 access denial.",
    )
    objects_public = (
        TaxiiStoredObject(
            object_id="indicator--11111111-1111-4111-8111-111111111111",
            object_type="indicator",
            version="2026-12-01T10:00:00.000Z",
            date_added="2026-12-01T10:01:00.000Z",
            payload={
                "type": "indicator",
                "spec_version": "2.1",
                "id": "indicator--11111111-1111-4111-8111-111111111111",
                "name": "Initial C2 indicator",
                "created": "2026-12-01T10:00:00.000Z",
                "modified": "2026-12-01T10:00:00.000Z",
                "pattern": "[ipv4-addr:value = '203.0.113.10']",
                "pattern_type": "stix",
                "valid_from": "2026-12-01T10:00:00.000Z",
            },
        ),
        TaxiiStoredObject(
            object_id="indicator--11111111-1111-4111-8111-111111111111",
            object_type="indicator",
            version="2026-12-02T12:00:00.000Z",
            date_added="2026-12-02T12:01:00.000Z",
            payload={
                "type": "indicator",
                "spec_version": "2.1",
                "id": "indicator--11111111-1111-4111-8111-111111111111",
                "name": "Updated C2 indicator",
                "created": "2026-12-01T10:00:00.000Z",
                "modified": "2026-12-02T12:00:00.000Z",
                "pattern": "[ipv4-addr:value = '203.0.113.10']",
                "pattern_type": "stix",
                "valid_from": "2026-12-01T10:00:00.000Z",
            },
            revoked=True,
        ),
        TaxiiStoredObject(
            object_id="malware--22222222-2222-4222-8222-222222222222",
            object_type="malware",
            version="2026-12-03T08:00:00.000Z",
            date_added="2026-12-03T08:01:00.000Z",
            payload={
                "type": "malware",
                "spec_version": "2.1",
                "id": "malware--22222222-2222-4222-8222-222222222222",
                "name": "Sample Loader",
                "created": "2026-12-03T08:00:00.000Z",
                "modified": "2026-12-03T08:00:00.000Z",
                "is_family": False,
            },
        ),
        TaxiiStoredObject(
            object_id="indicator--33333333-3333-4333-8333-333333333333",
            object_type="indicator",
            version="2026-12-04T09:00:00.000Z",
            date_added="2026-12-04T09:01:00.000Z",
            payload={
                "type": "indicator",
                "spec_version": "2.1",
                "id": "indicator--33333333-3333-4333-8333-333333333333",
                "name": "Retracted indicator tombstone",
                "created": "2026-12-04T08:00:00.000Z",
                "modified": "2026-12-04T09:00:00.000Z",
                "pattern": "[domain-name:value = 'retracted.example.invalid']",
                "pattern_type": "stix",
                "valid_from": "2026-12-04T08:00:00.000Z",
            },
            revoked=True,
            is_tombstone=True,
        ),
    )
    objects_restricted = (
        TaxiiStoredObject(
            object_id="threat-actor--44444444-4444-4444-8444-444444444444",
            object_type="threat-actor",
            version="2026-12-05T10:00:00.000Z",
            date_added="2026-12-05T10:01:00.000Z",
            payload={
                "type": "threat-actor",
                "spec_version": "2.1",
                "id": "threat-actor--44444444-4444-4444-8444-444444444444",
                "name": "Restricted Actor",
                "created": "2026-12-05T10:00:00.000Z",
                "modified": "2026-12-05T10:00:00.000Z",
            },
        ),
    )
    principals = (
        TaxiiPrincipal(
            principal_id="alpha",
            token_sha256=hash_token("reader-alpha"),
            allowed_collections=frozenset({"col-public"}),
        ),
        TaxiiPrincipal(
            principal_id="beta",
            token_sha256=hash_token("reader-beta"),
            allowed_collections=frozenset({"col-public", "col-restricted"}),
        ),
    )
    return TaxiiReadOnlyServer(
        collections=(public_col, restricted_col),
        objects_by_collection={
            "col-public": objects_public,
            "col-restricted": objects_restricted,
        },
        principals=principals,
        quota=quota,
        clock=clock,
    )


def run_taxii_conformance_suite() -> list[TaxiiConformanceResult]:
    """Run all read-only TAXII 2.1 conformance cases and return their outcomes."""
    server = build_conformance_server()
    alpha_headers = {
        "Authorization": "Bearer reader-alpha",
        "Accept": TAXII_MEDIA_TYPE,
    }
    results: list[TaxiiConformanceResult] = []

    def record(case_id: str, description: str, passed: bool, expected: str, actual: str) -> None:
        results.append(
            TaxiiConformanceResult(
                case_id=case_id,
                description=description,
                passed=passed,
                expected=expected,
                actual=actual,
            )
        )

    # 1. Discovery
    disc = server.handle_request("GET", "/taxii2/", headers=alpha_headers)
    disc_body = disc.json_body()
    disc_ok = (
        disc.status_code == 200
        and disc.headers.get("Content-Type") == TAXII_MEDIA_TYPE
        and bool(disc_body.get("title"))
        and disc_body.get("default") in disc_body.get("api_roots", [])
    )
    record(
        "discovery-metadata",
        "Discovery returns 200 with TAXII 2.1 media type and default API root",
        disc_ok,
        "200 with title, default, api_roots, TAXII 2.1 Content-Type",
        f"status={disc.status_code}, ct={disc.headers.get('Content-Type')}, roots={disc_body.get('api_roots')}",
    )

    # 2. API root metadata
    root = server.handle_request("GET", "/taxii2/api1/", headers=alpha_headers)
    root_body = root.json_body()
    root_ok = (
        root.status_code == 200
        and TAXII_MEDIA_TYPE in root_body.get("versions", [])
        and type(root_body.get("max_content_length")) is int
    )
    record(
        "api-root-metadata",
        "API root metadata advertises TAXII 2.1 version and max_content_length",
        root_ok,
        "200 with versions containing TAXII 2.1 and int max_content_length",
        f"status={root.status_code}, versions={root_body.get('versions')}",
    )

    # 3. Collections list filtered by authorization
    cols = server.handle_request("GET", "/taxii2/api1/collections/", headers=alpha_headers)
    cols_list = cols.json_body().get("collections", [])
    cols_ok = (
        cols.status_code == 200
        and [c["id"] for c in cols_list] == ["col-public"]
        and all(c["can_read"] is True and c["can_write"] is False for c in cols_list)
    )
    record(
        "collections-listing",
        "Collections listing returns only authorized read-only collections",
        cols_ok,
        "200 with ['col-public'] and can_write=False",
        f"status={cols.status_code}, ids={[c.get('id') for c in cols_list]}",
    )

    # 4. Single collection metadata
    col_one = server.handle_request("GET", "/taxii2/api1/collections/col-public/", headers=alpha_headers)
    col_body = col_one.json_body()
    col_ok = (
        col_one.status_code == 200
        and col_body.get("id") == "col-public"
        and col_body.get("can_read") is True
        and col_body.get("can_write") is False
    )
    record(
        "collection-single",
        "Single collection endpoint reports read-only capability flags",
        col_ok,
        "200 with id=col-public, can_read=True, can_write=False",
        f"status={col_one.status_code}, id={col_body.get('id')}, can_write={col_body.get('can_write')}",
    )

    # 5. Missing auth -> 401
    no_auth = server.handle_request("GET", "/taxii2/", headers={"Accept": TAXII_MEDIA_TYPE})
    record(
        "auth-missing-token",
        "Missing Bearer credential returns 401 with WWW-Authenticate",
        no_auth.status_code == 401 and no_auth.headers.get("WWW-Authenticate") == "Bearer",
        "401 with WWW-Authenticate: Bearer",
        f"status={no_auth.status_code}, www_auth={no_auth.headers.get('WWW-Authenticate')}",
    )

    # 6. Invalid auth -> 401 without echoing credential
    bad_cred = "wrong-pass"
    bad_auth = server.handle_request(
        "GET",
        "/taxii2/",
        headers={"Authorization": f"Bearer {bad_cred}", "Accept": TAXII_MEDIA_TYPE},
    )
    bad_ok = (
        bad_auth.status_code == 401
        and bad_auth.headers.get("WWW-Authenticate") == "Bearer"
        and bad_cred.encode("utf-8") not in bad_auth.body
    )
    record(
        "auth-invalid-token",
        "Invalid Bearer credential returns 401 and never echoes credentials",
        bad_ok,
        "401 with WWW-Authenticate: Bearer and no echoed credential",
        f"status={bad_auth.status_code}, echoed={bad_cred.encode('utf-8') in bad_auth.body}",
    )

    # 7. Unauthorized collection -> 403
    denied = server.handle_request("GET", "/taxii2/api1/collections/col-restricted/", headers=alpha_headers)
    denied_ok = denied.status_code == 403 and b"reader-alpha" not in denied.body
    record(
        "authz-denied-collection",
        "Unauthorized collection access returns 403 without echoing credentials",
        denied_ok,
        "403 without echoed credential",
        f"status={denied.status_code}, echoed={b'reader-alpha' in denied.body}",
    )

    # 8. Unknown root -> 404
    bad_root = server.handle_request("GET", "/taxii2/missing/", headers=alpha_headers)
    record(
        "unknown-root-404",
        "Unknown API root returns 404",
        bad_root.status_code == 404,
        "404",
        f"status={bad_root.status_code}",
    )

    # 9. Unknown collection -> 404
    bad_col = server.handle_request("GET", "/taxii2/api1/collections/missing/", headers=alpha_headers)
    record(
        "unknown-collection-404",
        "Unknown collection returns 404",
        bad_col.status_code == 404,
        "404",
        f"status={bad_col.status_code}",
    )

    # 10. Write methods -> 405 with Allow: GET
    write_statuses = {}
    write_allows = {}
    for verb in ("POST", "PUT", "PATCH", "DELETE"):
        resp = server.handle_request(verb, "/taxii2/api1/collections/col-public/objects/", headers=alpha_headers)
        write_statuses[verb] = resp.status_code
        write_allows[verb] = resp.headers.get("Allow")
    write_ok = all(s == 405 for s in write_statuses.values()) and all(a == "GET" for a in write_allows.values())
    record(
        "readonly-method-405",
        "Write HTTP verbs return 405 Method Not Allowed with Allow: GET",
        write_ok,
        "all 405 with Allow: GET",
        f"statuses={write_statuses}, allows={write_allows}",
    )

    # 11. Accept negotiation -> 406 on bad MIME/version, 200 on allowed forms
    bad_mime = server.handle_request(
        "GET", "/taxii2/", headers={"Authorization": "Bearer reader-alpha", "Accept": "application/json"}
    )
    bad_ver = server.handle_request(
        "GET",
        "/taxii2/",
        headers={"Authorization": "Bearer reader-alpha", "Accept": "application/taxii+json;version=2.0"},
    )
    ok_accepts = [
        server.handle_request(
            "GET",
            "/taxii2/",
            headers={"Authorization": "Bearer reader-alpha", "Accept": mt},
        ).status_code
        for mt in ("*/*", TAXII_BASE_MEDIA_TYPE, TAXII_MEDIA_TYPE)
    ]
    accept_ok = bad_mime.status_code == 406 and bad_ver.status_code == 406 and ok_accepts == [200, 200, 200]
    record(
        "accept-negotiation-406",
        "Strict Accept header negotiation rejects unsupported MIME or version != 2.1",
        accept_ok,
        "406 for bad MIME/version, 200 for */*, base TAXII, TAXII 2.1",
        f"bad_mime={bad_mime.status_code}, bad_ver={bad_ver.status_code}, allowed={ok_accepts}",
    )

    # 12. Stable pagination
    p1 = server.handle_request(
        "GET",
        "/taxii2/api1/collections/col-public/objects/",
        headers=alpha_headers,
        query={"limit": "2", "match[version]": "all"},
    )
    p1_body = p1.json_body()
    p2 = server.handle_request(
        "GET",
        "/taxii2/api1/collections/col-public/objects/",
        headers=alpha_headers,
        query={"limit": "2", "match[version]": "all", "next": str(p1_body.get("next", ""))},
    )
    p2_body = p2.json_body()
    page_ok = (
        p1.status_code == 200
        and p2.status_code == 200
        and p1_body.get("more") is True
        and bool(p1_body.get("next"))
        and len(p1_body.get("objects", [])) == 2
        and p1.headers.get("X-TAXII-Date-Added-First") == "2026-12-01T10:01:00.000Z"
        and p1.headers.get("X-TAXII-Date-Added-Last") == "2026-12-02T12:01:00.000Z"
        and p2_body.get("more") is False
        and len(p2_body.get("objects", [])) == 2
    )
    record(
        "pagination-stable",
        "Pagination enforces limit, opaque next cursor, more flag, and X-TAXII-Date-Added-* headers",
        page_ok,
        "2 pages of 2 items with accurate more/next and date-added headers",
        (
            f"p1_count={len(p1_body.get('objects', []))}, "
            f"p1_more={p1_body.get('more')}, "
            f"p2_count={len(p2_body.get('objects', []))}"
        ),
    )

    # 13. added_after strict-greater
    after = server.handle_request(
        "GET",
        "/taxii2/api1/collections/col-public/objects/",
        headers=alpha_headers,
        query={"added_after": "2026-12-03T08:01:00.000Z", "match[version]": "all"},
    )
    after_objs = after.json_body().get("objects", [])
    after_ok = (
        after.status_code == 200
        and [o["id"] for o in after_objs] == ["indicator--33333333-3333-4333-8333-333333333333"]
    )
    record(
        "filter-added-after-strict",
        "added_after applies strict greater-than ISO-8601 comparison",
        after_ok,
        "only objects added strictly after 2026-12-03T08:01:00.000Z",
        f"ids={[o.get('id') for o in after_objs]}",
    )

    # 14. match[id] and match[type]
    by_id = server.handle_request(
        "GET",
        "/taxii2/api1/collections/col-public/objects/",
        headers=alpha_headers,
        query={"match[id]": "malware--22222222-2222-4222-8222-222222222222"},
    )
    by_type = server.handle_request(
        "GET",
        "/taxii2/api1/collections/col-public/objects/",
        headers=alpha_headers,
        query={"match[type]": "indicator", "match[version]": "last"},
    )
    filter_ok = (
        [o["id"] for o in by_id.json_body().get("objects", [])]
        == ["malware--22222222-2222-4222-8222-222222222222"]
        and len(by_type.json_body().get("objects", [])) == 2
        and all(o["type"] == "indicator" for o in by_type.json_body().get("objects", []))
    )
    record(
        "filter-match-id-and-type",
        "match[id] and match[type] filter objects deterministically",
        filter_ok,
        "1 malware for match[id], 2 latest indicators for match[type]",
        f"by_id={len(by_id.json_body().get('objects', []))}, by_type={len(by_type.json_body().get('objects', []))}",
    )

    # 15. match[version] modes
    ind_id = "indicator--11111111-1111-4111-8111-111111111111"
    v_last = server.handle_request(
        "GET", "/taxii2/api1/collections/col-public/objects/", headers=alpha_headers, query={"match[id]": ind_id}
    )
    v_first = server.handle_request(
        "GET",
        "/taxii2/api1/collections/col-public/objects/",
        headers=alpha_headers,
        query={"match[id]": ind_id, "match[version]": "first"},
    )
    v_all = server.handle_request(
        "GET",
        "/taxii2/api1/collections/col-public/objects/",
        headers=alpha_headers,
        query={"match[id]": ind_id, "match[version]": "all"},
    )
    v_exact = server.handle_request(
        "GET",
        "/taxii2/api1/collections/col-public/objects/",
        headers=alpha_headers,
        query={"match[id]": ind_id, "match[version]": "2026-12-01T10:00:00Z"},
    )
    ver_ok = (
        [o["modified"] for o in v_last.json_body()["objects"]] == ["2026-12-02T12:00:00.000Z"]
        and [o["modified"] for o in v_first.json_body()["objects"]] == ["2026-12-01T10:00:00.000Z"]
        and len(v_all.json_body()["objects"]) == 2
        and [o["modified"] for o in v_exact.json_body()["objects"]] == ["2026-12-01T10:00:00.000Z"]
    )
    record(
        "filter-match-version",
        "match[version] supports last (default), first, all, and exact ISO-8601 timestamp",
        ver_ok,
        "last=2026-12-02, first=2026-12-01, all=2, exact=2026-12-01",
        f"all_count={len(v_all.json_body()['objects'])}, last={[o['modified'] for o in v_last.json_body()['objects']]}",
    )

    # 16. Modified objects and tombstones in manifest
    manifest = server.handle_request(
        "GET",
        "/taxii2/api1/collections/col-public/manifest/",
        headers=alpha_headers,
        query={"match[version]": "all"},
    )
    m_entries = manifest.json_body().get("objects", [])
    tombstones = [e for e in m_entries if e.get("x_ctiparsor_tombstone") is True]
    revoked_entries = [e for e in m_entries if e.get("revoked") is True]
    tomb_ok = (
        manifest.status_code == 200
        and len(m_entries) == 4
        and len(tombstones) == 1
        and len(revoked_entries) == 2
    )
    record(
        "modified-and-tombstone",
        "Manifest and objects preserve multiple versions, revoked flag, and explicit tombstones",
        tomb_ok,
        "4 manifest entries, 2 revoked, 1 explicit tombstone",
        f"entries={len(m_entries)}, revoked={len(revoked_entries)}, tombstones={len(tombstones)}",
    )

    # 17. Per-principal rate limit -> 429 + Retry-After
    now = [100.0]
    rl_server = build_conformance_server(
        quota=TaxiiQuotaPolicy(max_requests_per_window=2, window_seconds=30.0),
        clock=lambda: now[0],
    )
    rl1 = rl_server.handle_request("GET", "/taxii2/", headers=alpha_headers)
    rl2 = rl_server.handle_request("GET", "/taxii2/", headers=alpha_headers)
    rl3 = rl_server.handle_request("GET", "/taxii2/", headers=alpha_headers)
    retry_hdr = rl3.headers.get("Retry-After", "")
    rl_ok = (
        rl1.status_code == 200
        and rl2.status_code == 200
        and rl3.status_code == 429
        and retry_hdr.isdigit()
        and int(retry_hdr) > 0
    )
    record(
        "quota-rate-limit-429",
        "Rate limiter returns 429 with positive Retry-After when quota is exhausted",
        rl_ok,
        "200, 200, then 429 with Retry-After > 0",
        f"statuses={[rl1.status_code, rl2.status_code, rl3.status_code]}, retry_after={retry_hdr!r}",
    )

    # 18. Response-byte quota shrinking and 413 fallback
    shrink_server = build_conformance_server(
        quota=TaxiiQuotaPolicy(max_page_size=10, max_response_bytes=450),
    )
    shrunk = shrink_server.handle_request(
        "GET",
        "/taxii2/api1/collections/col-public/objects/",
        headers=alpha_headers,
        query={"match[version]": "all"},
    )
    shrunk_body = shrunk.json_body()
    tiny_server = build_conformance_server(
        quota=TaxiiQuotaPolicy(max_page_size=10, max_response_bytes=120),
    )
    too_large = tiny_server.handle_request(
        "GET",
        "/taxii2/api1/collections/col-public/objects/",
        headers=alpha_headers,
        query={"match[version]": "all"},
    )
    bytes_ok = (
        shrunk.status_code == 200
        and len(shrunk.body) <= 450
        and shrunk_body.get("more") is True
        and len(shrunk_body.get("objects", [])) < 4
        and too_large.status_code == 413
    )
    record(
        "quota-response-bytes",
        "max_response_bytes shrinks oversized pages deterministically and returns 413 for indivisible items",
        bytes_ok,
        "200 shrunk page <= 450 bytes with more=True, and 413 when single item > 120 bytes",
        f"shrunk_status={shrunk.status_code}, shrunk_len={len(shrunk.body)}, tiny_status={too_large.status_code}",
    )

    return results


def assess_taxii_deployment_option(
    *,
    existing_push_client: bool = True,
    require_multi_tenant_feeds: bool = False,
    require_external_subscribers: bool = False,
    single_maintainer: bool = True,
    require_inbound_write_api: bool = False,
    require_persistent_version_history: bool = True,
    has_external_taxii_server: bool = True,
) -> TaxiiDeploymentAssessment:
    """Compare external TAXII server + push client (#1023) vs an embedded read-only MVP."""
    external_score = 0
    embedded_score = 0
    reasons: list[str] = []

    if existing_push_client:
        external_score += 3
        reasons.append("Existing TAXII 2.1 push client (#1023) already supports outbound publication.")
    else:
        embedded_score += 2
        reasons.append("No push client available, reducing the advantage of delegating serving.")

    if has_external_taxii_server:
        external_score += 2
        reasons.append("An external TAXII server decouples subscriber lifecycle, ACLs, and storage from CTIParsor.")
    else:
        embedded_score += 2
        reasons.append("No external TAXII server is provisioned, favoring a self-contained read-only endpoint.")

    if single_maintainer:
        external_score += 2
        reasons.append("Single-maintainer project benefits from avoiding long-term TAXII server protocol maintenance.")
    else:
        embedded_score += 1
        reasons.append("Multiple maintainers reduce the operational cost of owning an embedded TAXII surface.")

    if require_persistent_version_history:
        external_score += 2
        reasons.append(
            "External TAXII servers natively persist version history and tombstones across retention cycles."
        )
    else:
        embedded_score += 1
        reasons.append("Snapshot-only feeds simplify an embedded read-only MVP.")

    if require_multi_tenant_feeds:
        external_score += 2
        reasons.append("Multi-tenant feed isolation falls outside CTIParsor 1.0's shared-team model.")
    else:
        embedded_score += 1
        reasons.append("Single-team scope reduces per-tenant authorization complexity for an embedded MVP.")

    if require_external_subscribers:
        external_score += 2
        reasons.append("External subscribers require dedicated rate-limiting, audit logging, and edge hardening.")
    else:
        embedded_score += 1
        reasons.append("Internal-only consumption lowers exposure risk for an embedded MVP.")

    if require_inbound_write_api:
        external_score += 2
        reasons.append("Inbound write/collection management requires a full TAXII server, not a read-only MVP.")

    recommended = (
        "external_server_with_push_client"
        if external_score >= embedded_score
        else "embedded_readonly_mvp"
    )
    return TaxiiDeploymentAssessment(
        recommended_option=recommended,
        external_server_score=external_score,
        embedded_mvp_score=embedded_score,
        reasons=tuple(reasons),
    )
