"""Lifecycle webhook delivery, egress validation, signing, and deduplication (#684).

Pure standard-library building blocks for outbound job lifecycle webhooks:

- Minimal event payloads (`WEBHOOK_SCHEMA_VERSION`, `WebhookEvent`,
  `validate_minimal_payload`) that forbid CTI report text or STIX bundles.
- Administered destinations (`WebhookDestination`) that never store raw signing
  bytes, paired with strict anti-SSRF and redirect-blocking guards
  (`validate_destination_url`, `REDIRECT_STATUS_CODES`).
- HMAC-SHA256 signing, key-rotation keyring lookup, and bounded replay-window
  verification (`sign_webhook_payload`, `verify_webhook_signature`).
- Thread-safe bounded consumer deduplication (`ConsumerEventDeduplicator`).
- Non-blocking outbox queueing and bounded retry/backoff/dead-letter dispatch
  (`WebhookDispatcher`, `DeliveryAttempt`, `DeadLetterEntry`, `DeliveryOutcome`).
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import threading
import time
from collections import OrderedDict, deque
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from http.client import HTTPException, InvalidURL
from typing import Any
from urllib.parse import urlsplit

WEBHOOK_SCHEMA_VERSION = "ctiparsor-webhook-event/1"
ALLOWED_EVENT_TYPES: frozenset[str] = frozenset(
    {
        "job.queued",
        "job.started",
        "job.completed",
        "job.failed",
        "job.finalized",
        "job.cancelled",
    }
)
SIGNATURE_HEADER = "X-CTIParsor-Signature"
TIMESTAMP_HEADER = "X-CTIParsor-Timestamp"
EVENT_ID_HEADER = "X-CTIParsor-Event-Id"
KEY_ID_HEADER = "X-CTIParsor-Key-Id"
DEFAULT_MAX_ATTEMPTS = 5
DEFAULT_REPLAY_WINDOW_SECONDS = 300
REDIRECT_STATUS_CODES: frozenset[int] = frozenset({301, 302, 303, 307, 308})

_REQUIRED_PAYLOAD_FIELDS: frozenset[str] = frozenset(
    {"schema_version", "event_id", "event_type", "job_id", "occurred_at", "status"}
)
_OPTIONAL_PAYLOAD_FIELDS: frozenset[str] = frozenset({"tlp", "report_sha256"})
_ALLOWED_PAYLOAD_FIELDS: frozenset[str] = _REQUIRED_PAYLOAD_FIELDS | _OPTIONAL_PAYLOAD_FIELDS
_FORBIDDEN_PAYLOAD_FIELDS: frozenset[str] = frozenset(
    {"text", "content", "report_text", "bundle", "entities", "relationships", "excerpt"}
)
_BLOCKED_HOST_SUFFIXES: tuple[str, ...] = (".local", ".internal", ".localhost")
_VALID_OUTCOMES: frozenset[str] = frozenset(
    {"delivered", "retryable_error", "permanent_error", "blocked_egress", "redirect_blocked"}
)
_VALID_DELIVERY_STATUSES: frozenset[str] = frozenset(
    {"delivered", "dead_lettered", "blocked", "skipped_disabled", "skipped_event_filter"}
)

TransportFn = Callable[[str, Mapping[str, str], bytes, float], tuple[int, Mapping[str, str]]]


def _format_iso_utc(epoch_seconds: float) -> str:
    """Format a POSIX timestamp as an ISO-8601 UTC string."""
    return datetime.fromtimestamp(epoch_seconds, tz=timezone.utc).isoformat()


def _normalize_host(raw_host: str) -> str:
    """Normalize a hostname or IP literal for allowlist and suffix comparison."""
    cleaned = raw_host.strip().lower().rstrip(".")
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1]
    return cleaned


def _ip_disallowed_reason(ip_text: str) -> str | None:
    """Return a block reason if `ip_text` falls in a non-public or special IP range."""
    addr = ipaddress.ip_address(ip_text)
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    if addr.is_unspecified:
        return "unspecified_ip_disallowed"
    if addr.is_loopback:
        return "loopback_ip_disallowed"
    if addr.is_link_local:
        return "link_local_ip_disallowed"
    if addr.is_multicast:
        return "multicast_ip_disallowed"
    if addr.is_private:
        return "private_ip_disallowed"
    if addr.is_reserved:
        return "reserved_ip_disallowed"
    return None


def _parse_retry_after(headers: Mapping[str, str], max_backoff_seconds: float) -> float | None:
    """Parse a numeric `Retry-After` header value and cap it by `max_backoff_seconds`."""
    raw_value: str | None = None
    for header_name, header_value in headers.items():
        if header_name.lower() == "retry-after":
            raw_value = header_value
            break
    if raw_value is None:
        return None
    try:
        parsed = float(raw_value.strip())
    except ValueError:
        return None
    if parsed < 0.0:
        return 0.0
    return min(parsed, max_backoff_seconds)


@dataclass(frozen=True)
class WebhookDestination:
    """Administered outbound webhook destination without raw signing bytes."""

    destination_id: str
    url: str
    enabled: bool = True
    allowed_events: frozenset[str] = ALLOWED_EVENT_TYPES
    key_id: str = "primary"
    previous_key_id: str | None = None
    timeout_seconds: float = 10.0
    allow_http_local: bool = False

    def __post_init__(self) -> None:
        """Validate non-network destination metadata invariants."""
        if not self.destination_id or not self.destination_id.strip():
            raise ValueError("destination_id must be a non-empty string")
        if not self.url or not self.url.strip():
            raise ValueError("url must be a non-empty string")
        if not self.key_id or not self.key_id.strip():
            raise ValueError("key_id must be a non-empty string")
        if self.timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be positive")
        unknown_events = set(self.allowed_events) - ALLOWED_EVENT_TYPES
        if unknown_events:
            raise ValueError(f"unsupported allowed_events: {sorted(unknown_events)}")

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable metadata dictionary with no signing material."""
        return {
            "destination_id": self.destination_id,
            "url": self.url,
            "enabled": self.enabled,
            "allowed_events": sorted(self.allowed_events),
            "key_id": self.key_id,
            "previous_key_id": self.previous_key_id,
            "timeout_seconds": self.timeout_seconds,
            "allow_http_local": self.allow_http_local,
        }


@dataclass(frozen=True)
class WebhookEvent:
    """Minimal job lifecycle event payload emitted to webhook destinations."""

    schema_version: str
    event_id: str
    event_type: str
    job_id: str
    occurred_at: str
    status: str
    tlp: str | None = None
    report_sha256: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Return the minimal JSON-serializable lifecycle event dictionary."""
        return {
            "schema_version": self.schema_version,
            "event_id": self.event_id,
            "event_type": self.event_type,
            "job_id": self.job_id,
            "occurred_at": self.occurred_at,
            "status": self.status,
            "tlp": self.tlp,
            "report_sha256": self.report_sha256,
        }


def validate_minimal_payload(payload: Mapping[str, Any]) -> None:
    """Validate that `payload` contains only minimal allowed lifecycle fields."""
    if not isinstance(payload, Mapping):
        raise ValueError("webhook payload must be a mapping")

    forbidden = sorted(set(payload.keys()) & _FORBIDDEN_PAYLOAD_FIELDS)
    if forbidden:
        raise ValueError(f"forbidden sensitive fields in webhook payload: {forbidden}")

    unexpected = sorted(set(payload.keys()) - _ALLOWED_PAYLOAD_FIELDS)
    if unexpected:
        raise ValueError(f"unexpected fields in webhook payload: {unexpected}")

    missing = sorted(_REQUIRED_PAYLOAD_FIELDS - set(payload.keys()))
    if missing:
        raise ValueError(f"missing required fields in webhook payload: {missing}")

    for field_name in sorted(_REQUIRED_PAYLOAD_FIELDS):
        value = payload[field_name]
        if not isinstance(value, str) or not value.strip():
            raise ValueError(f"webhook field {field_name!r} must be a non-empty string")

    if payload["schema_version"] != WEBHOOK_SCHEMA_VERSION:
        raise ValueError(f"unsupported schema_version: {payload['schema_version']!r}")

    if payload["event_type"] not in ALLOWED_EVENT_TYPES:
        raise ValueError(f"unsupported event_type: {payload['event_type']!r}")

    for field_name in sorted(_OPTIONAL_PAYLOAD_FIELDS):
        if field_name in payload and payload[field_name] is not None and not isinstance(payload[field_name], str):
            raise ValueError(f"webhook field {field_name!r} must be a string or None")


@dataclass(frozen=True)
class DeliveryAttempt:
    """Record of a single outbound delivery attempt or policy block."""

    attempt_number: int
    attempted_at: str
    status_code: int | None
    outcome: str
    error_code: str | None
    retry_after_seconds: float | None
    elapsed_ms: float

    def __post_init__(self) -> None:
        """Validate that the recorded outcome belongs to the documented set."""
        if self.outcome not in _VALID_OUTCOMES:
            raise ValueError(f"invalid delivery attempt outcome: {self.outcome!r}")

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable representation of this delivery attempt."""
        return {
            "attempt_number": self.attempt_number,
            "attempted_at": self.attempted_at,
            "status_code": self.status_code,
            "outcome": self.outcome,
            "error_code": self.error_code,
            "retry_after_seconds": self.retry_after_seconds,
            "elapsed_ms": self.elapsed_ms,
        }


@dataclass(frozen=True)
class DeadLetterEntry:
    """Record of an event delivery that failed permanently or exhausted retries."""

    event_id: str
    destination_id: str
    event_type: str
    job_id: str
    attempts_made: int
    final_error_code: str
    final_status_code: int | None
    failed_at: str
    payload_json: str

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable representation of this dead-letter entry."""
        return {
            "event_id": self.event_id,
            "destination_id": self.destination_id,
            "event_type": self.event_type,
            "job_id": self.job_id,
            "attempts_made": self.attempts_made,
            "final_error_code": self.final_error_code,
            "final_status_code": self.final_status_code,
            "failed_at": self.failed_at,
            "payload_json": self.payload_json,
        }


@dataclass(frozen=True)
class DeliveryOutcome:
    """Final result of dispatching one event to one webhook destination."""

    event_id: str
    destination_id: str
    status: str
    attempts: tuple[DeliveryAttempt, ...]
    dead_letter: DeadLetterEntry | None
    delivered_at: str | None

    def __post_init__(self) -> None:
        """Validate that the delivery status belongs to the documented set."""
        if self.status not in _VALID_DELIVERY_STATUSES:
            raise ValueError(f"invalid delivery outcome status: {self.status!r}")

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable representation of this delivery outcome."""
        return {
            "event_id": self.event_id,
            "destination_id": self.destination_id,
            "status": self.status,
            "attempts": [attempt.to_dict() for attempt in self.attempts],
            "dead_letter": self.dead_letter.to_dict() if self.dead_letter is not None else None,
            "delivered_at": self.delivered_at,
        }


def validate_destination_url(
    url: str,
    *,
    explicit_allowlist: frozenset[str] = frozenset(),
    allow_http_local: bool = False,
    resolver_fn: Callable[[str], Sequence[str]] | None = None,
) -> tuple[bool, str]:
    """Validate a webhook destination URL against scheme, credential, and SSRF rules."""
    if not url or not url.strip() or any(ord(ch) < 32 or ord(ch) == 127 or ch.isspace() for ch in url):
        return (False, "invalid_url")

    try:
        parsed = urlsplit(url)
        _ = parsed.port
    except ValueError:
        return (False, "invalid_url")

    if parsed.username is not None or parsed.password is not None:
        return (False, "embedded_credentials_disallowed")

    scheme = parsed.scheme.lower()
    raw_host = parsed.hostname
    if not scheme or not raw_host:
        return (False, "invalid_url")

    host = _normalize_host(raw_host)
    if not host:
        return (False, "invalid_url")

    normalized_allowlist = frozenset(_normalize_host(entry) for entry in explicit_allowlist if entry.strip())
    is_allowlisted = host in normalized_allowlist

    if scheme == "https":
        pass
    elif scheme == "http":
        if not (allow_http_local and is_allowlisted):
            return (False, "insecure_scheme_disallowed")
    else:
        return (False, "unsupported_scheme")

    if is_allowlisted:
        return (True, "allowed")

    if host == "localhost" or host.endswith(_BLOCKED_HOST_SUFFIXES):
        return (False, "local_host_disallowed")

    try:
        reason = _ip_disallowed_reason(host)
    except ValueError:
        reason = None
    else:
        if reason is not None:
            return (False, reason)
        return (True, "allowed")

    if resolver_fn is not None:
        try:
            resolved_ips = list(resolver_fn(host))
        except (OSError, ValueError):
            return (False, "dns_resolution_failed")
        if not resolved_ips:
            return (False, "dns_resolution_failed")
        for ip_text in resolved_ips:
            try:
                ip_reason = _ip_disallowed_reason(ip_text.strip())
            except ValueError:
                return (False, "dns_invalid_ip")
            if ip_reason is not None:
                return (False, ip_reason)

    return (True, "allowed")


def sign_webhook_payload(
    body_bytes: bytes,
    *,
    timestamp: int,
    event_id: str,
    signing_bytes: bytes,
) -> str:
    """Sign a webhook body with HMAC-SHA256 using `timestamp.event_id.body` input."""
    if not isinstance(timestamp, int) or isinstance(timestamp, bool):
        raise ValueError("timestamp must be an integer epoch value")
    if not event_id or not event_id.strip():
        raise ValueError("event_id must be a non-empty string")
    if not isinstance(signing_bytes, (bytes, bytearray)) or not signing_bytes:
        raise ValueError("signing_bytes must be non-empty bytes")

    canonical = f"{timestamp}.{event_id}.".encode("utf-8") + body_bytes
    digest_hex = hmac.new(bytes(signing_bytes), canonical, hashlib.sha256).hexdigest()
    return f"v1={digest_hex}"


def verify_webhook_signature(
    body_bytes: bytes,
    *,
    signature: str,
    timestamp: int,
    event_id: str,
    key_id: str,
    keyring: Mapping[str, bytes],
    now_epoch: int,
    replay_window_seconds: int = DEFAULT_REPLAY_WINDOW_SECONDS,
) -> tuple[bool, str]:
    """Verify a webhook HMAC-SHA256 signature against a keyring and replay window."""
    if replay_window_seconds < 0:
        raise ValueError("replay_window_seconds must be non-negative")
    if not isinstance(timestamp, int) or isinstance(timestamp, bool):
        return (False, "invalid_timestamp")
    if not isinstance(now_epoch, int) or isinstance(now_epoch, bool):
        return (False, "invalid_now_epoch")

    candidate_bytes = keyring.get(key_id)
    if candidate_bytes is None or not isinstance(candidate_bytes, (bytes, bytearray)) or not candidate_bytes:
        return (False, "unknown_key_id")

    if abs(now_epoch - timestamp) > replay_window_seconds:
        return (False, "replay_window_exceeded")

    if not signature or not signature.startswith("v1="):
        return (False, "invalid_signature_format")

    expected = sign_webhook_payload(
        body_bytes,
        timestamp=timestamp,
        event_id=event_id,
        signing_bytes=bytes(candidate_bytes),
    )
    if not hmac.compare_digest(signature, expected):
        return (False, "signature_mismatch")

    return (True, "valid")


class ConsumerEventDeduplicator:
    """Thread-safe bounded idempotency store tracking seen webhook `event_id` values."""

    def __init__(self, max_entries: int = 10_000) -> None:
        """Initialize the deduplicator with a positive FIFO capacity bound."""
        if max_entries <= 0:
            raise ValueError("max_entries must be positive")
        self._max_entries = max_entries
        self._seen: OrderedDict[str, None] = OrderedDict()
        self._lock = threading.Lock()

    def mark_if_new(self, event_id: str) -> bool:
        """Record `event_id` and return `True` if unseen, else `False`."""
        if not event_id or not event_id.strip():
            raise ValueError("event_id must be a non-empty string")
        with self._lock:
            if event_id in self._seen:
                return False
            self._seen[event_id] = None
            while len(self._seen) > self._max_entries:
                self._seen.popitem(last=False)
            return True

    def has_seen(self, event_id: str) -> bool:
        """Return `True` if `event_id` is currently recorded in the window."""
        with self._lock:
            return event_id in self._seen

    def __len__(self) -> int:
        """Return the number of event identifiers currently retained."""
        with self._lock:
            return len(self._seen)


class WebhookDispatcher:
    """Non-blocking outbox queue and bounded retry/dead-letter webhook dispatcher."""

    def __init__(self) -> None:
        """Initialize an empty in-memory outbox queue and dead-letter list."""
        self._outbox: deque[WebhookEvent] = deque()
        self.dead_letters: list[DeadLetterEntry] = []

    def pending_count(self) -> int:
        """Return the number of events currently queued in the outbox."""
        return len(self._outbox)

    def enqueue_event(self, event: WebhookEvent) -> str:
        """Validate a minimal lifecycle event and append it to the outbox without I/O."""
        validate_minimal_payload(event.to_dict())
        self._outbox.append(event)
        return event.event_id

    def pop_outbox(self) -> WebhookEvent | None:
        """Pop and return the oldest queued event, or `None` when empty."""
        if not self._outbox:
            return None
        return self._outbox.popleft()

    def _record_dead_letter(
        self,
        *,
        event: WebhookEvent,
        destination: WebhookDestination,
        attempts: list[DeliveryAttempt],
        final_error_code: str,
        final_status_code: int | None,
        failed_at: str,
        payload_json: str,
    ) -> DeliveryOutcome:
        """Append a dead-letter entry and return the matching `DeliveryOutcome`."""
        entry = DeadLetterEntry(
            event_id=event.event_id,
            destination_id=destination.destination_id,
            event_type=event.event_type,
            job_id=event.job_id,
            attempts_made=len(attempts),
            final_error_code=final_error_code,
            final_status_code=final_status_code,
            failed_at=failed_at,
            payload_json=payload_json,
        )
        self.dead_letters.append(entry)
        return DeliveryOutcome(
            event_id=event.event_id,
            destination_id=destination.destination_id,
            status="dead_lettered",
            attempts=tuple(attempts),
            dead_letter=entry,
            delivered_at=None,
        )

    def deliver_one(
        self,
        event: WebhookEvent,
        destination: WebhookDestination,
        *,
        transport_fn: TransportFn,
        signing_bytes: bytes,
        max_attempts: int = DEFAULT_MAX_ATTEMPTS,
        base_delay_seconds: float = 0.5,
        max_backoff_seconds: float = 30.0,
        explicit_allowlist: frozenset[str] = frozenset(),
        resolver_fn: Callable[[str], Sequence[str]] | None = None,
        sleep_fn: Callable[[float], None] = time.sleep,
        now_fn: Callable[[], float] = time.time,
    ) -> DeliveryOutcome:
        """Deliver one event to one destination with egress checks, retries, and dead-lettering."""
        if max_attempts < 1:
            raise ValueError("max_attempts must be at least 1")
        if base_delay_seconds < 0.0:
            raise ValueError("base_delay_seconds must be non-negative")
        if max_backoff_seconds < 0.0:
            raise ValueError("max_backoff_seconds must be non-negative")

        payload_dict = event.to_dict()
        validate_minimal_payload(payload_dict)

        if not destination.enabled:
            return DeliveryOutcome(
                event_id=event.event_id,
                destination_id=destination.destination_id,
                status="skipped_disabled",
                attempts=(),
                dead_letter=None,
                delivered_at=None,
            )

        if event.event_type not in destination.allowed_events:
            return DeliveryOutcome(
                event_id=event.event_id,
                destination_id=destination.destination_id,
                status="skipped_event_filter",
                attempts=(),
                dead_letter=None,
                delivered_at=None,
            )

        allowed, egress_reason = validate_destination_url(
            destination.url,
            explicit_allowlist=explicit_allowlist,
            allow_http_local=destination.allow_http_local,
            resolver_fn=resolver_fn,
        )
        if not allowed:
            blocked_attempt = DeliveryAttempt(
                attempt_number=1,
                attempted_at=_format_iso_utc(now_fn()),
                status_code=None,
                outcome="blocked_egress",
                error_code=egress_reason,
                retry_after_seconds=None,
                elapsed_ms=0.0,
            )
            return DeliveryOutcome(
                event_id=event.event_id,
                destination_id=destination.destination_id,
                status="blocked",
                attempts=(blocked_attempt,),
                dead_letter=None,
                delivered_at=None,
            )

        payload_json = json.dumps(payload_dict, sort_keys=True, separators=(",", ":"))
        body_bytes = payload_json.encode("utf-8")
        attempts: list[DeliveryAttempt] = []
        last_error_code = "delivery_failed"
        last_status_code: int | None = None
        last_attempted_at = _format_iso_utc(now_fn())

        for attempt_number in range(1, max_attempts + 1):
            started_epoch = now_fn()
            timestamp_int = int(started_epoch)
            attempted_at = _format_iso_utc(started_epoch)
            last_attempted_at = attempted_at

            signature = sign_webhook_payload(
                body_bytes,
                timestamp=timestamp_int,
                event_id=event.event_id,
                signing_bytes=signing_bytes,
            )
            headers = {
                "Content-Type": "application/json",
                EVENT_ID_HEADER: event.event_id,
                TIMESTAMP_HEADER: str(timestamp_int),
                KEY_ID_HEADER: destination.key_id,
                SIGNATURE_HEADER: signature,
            }

            status_code: int | None = None
            retry_after: float | None = None
            error_code: str | None = None
            permanent = False
            try:
                status_code, response_headers = transport_fn(
                    destination.url,
                    headers,
                    body_bytes,
                    destination.timeout_seconds,
                )
            except TimeoutError:
                error_code = "timeout"
            except (InvalidURL, UnicodeError):
                # The client refuses the request itself: a retry sends the same one (#1616).
                error_code, permanent = "invalid_request", True
            except (OSError, HTTPException):       # a certificate error is an OSError and a ValueError
                error_code = "network_error"
            except ValueError:
                error_code, permanent = "invalid_request", True

            if error_code is not None:
                last_error_code = error_code
                last_status_code = None
                attempts.append(
                    DeliveryAttempt(
                        attempt_number=attempt_number,
                        attempted_at=attempted_at,
                        status_code=None,
                        outcome="permanent_error" if permanent else "retryable_error",
                        error_code=error_code,
                        retry_after_seconds=None,
                        elapsed_ms=max((now_fn() - started_epoch) * 1000.0, 0.0),
                    )
                )
                if permanent:
                    return self._record_dead_letter(
                        event=event,
                        destination=destination,
                        attempts=attempts,
                        final_error_code=error_code,
                        final_status_code=None,
                        failed_at=attempted_at,
                        payload_json=payload_json,
                    )
            elif status_code is not None:
                elapsed_ms = max((now_fn() - started_epoch) * 1000.0, 0.0)
                last_status_code = status_code

                if 200 <= status_code < 300:
                    attempts.append(
                        DeliveryAttempt(
                            attempt_number=attempt_number,
                            attempted_at=attempted_at,
                            status_code=status_code,
                            outcome="delivered",
                            error_code=None,
                            retry_after_seconds=None,
                            elapsed_ms=elapsed_ms,
                        )
                    )
                    return DeliveryOutcome(
                        event_id=event.event_id,
                        destination_id=destination.destination_id,
                        status="delivered",
                        attempts=tuple(attempts),
                        dead_letter=None,
                        delivered_at=attempted_at,
                    )

                if status_code in REDIRECT_STATUS_CODES or 300 <= status_code < 400:
                    last_error_code = f"http_redirect_{status_code}"
                    attempts.append(
                        DeliveryAttempt(
                            attempt_number=attempt_number,
                            attempted_at=attempted_at,
                            status_code=status_code,
                            outcome="redirect_blocked",
                            error_code=last_error_code,
                            retry_after_seconds=None,
                            elapsed_ms=elapsed_ms,
                        )
                    )
                    return self._record_dead_letter(
                        event=event,
                        destination=destination,
                        attempts=attempts,
                        final_error_code=last_error_code,
                        final_status_code=status_code,
                        failed_at=attempted_at,
                        payload_json=payload_json,
                    )

                if status_code == 429:
                    last_error_code = "http_429"
                    retry_after = _parse_retry_after(response_headers, max_backoff_seconds)
                    attempts.append(
                        DeliveryAttempt(
                            attempt_number=attempt_number,
                            attempted_at=attempted_at,
                            status_code=status_code,
                            outcome="retryable_error",
                            error_code=last_error_code,
                            retry_after_seconds=retry_after,
                            elapsed_ms=elapsed_ms,
                        )
                    )
                elif 500 <= status_code < 600:
                    last_error_code = f"http_{status_code}"
                    attempts.append(
                        DeliveryAttempt(
                            attempt_number=attempt_number,
                            attempted_at=attempted_at,
                            status_code=status_code,
                            outcome="retryable_error",
                            error_code=last_error_code,
                            retry_after_seconds=None,
                            elapsed_ms=elapsed_ms,
                        )
                    )
                else:
                    last_error_code = f"http_{status_code}"
                    attempts.append(
                        DeliveryAttempt(
                            attempt_number=attempt_number,
                            attempted_at=attempted_at,
                            status_code=status_code,
                            outcome="permanent_error",
                            error_code=last_error_code,
                            retry_after_seconds=None,
                            elapsed_ms=elapsed_ms,
                        )
                    )
                    return self._record_dead_letter(
                        event=event,
                        destination=destination,
                        attempts=attempts,
                        final_error_code=last_error_code,
                        final_status_code=status_code,
                        failed_at=attempted_at,
                        payload_json=payload_json,
                    )

            if attempt_number < max_attempts:
                if retry_after is not None:
                    delay_seconds = retry_after
                else:
                    delay_seconds = min(base_delay_seconds * (2 ** (attempt_number - 1)), max_backoff_seconds)
                sleep_fn(delay_seconds)

        return self._record_dead_letter(
            event=event,
            destination=destination,
            attempts=attempts,
            final_error_code=last_error_code,
            final_status_code=last_status_code,
            failed_at=last_attempted_at,
            payload_json=payload_json,
        )
