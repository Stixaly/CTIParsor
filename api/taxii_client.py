"""In-house TAXII 2.1 push client (#1023, ADR-0137).

Pushes a validated STIX 2.1 bundle to an environment-configured TAXII 2.1
collection over the pinned-socket SSRF transport and bounded JSON parser
from `api/opencti_client.py`:

  * Server URL, collection ID, credentials, TLP ceiling, and TLS pinning are
    all admin-configured via environment variables, never supplied per request.
  * Every URL (server base, discovered API root, and every manual redirect hop)
    is validated and DNS-pinned at connection time. Private RFC1918/ULA hosts
    are allowed only over HTTPS when explicitly listed in TAXII_ALLOWED_HOSTS
    (never link-local, metadata, CGNAT, loopback, multicast, or unspecified).
    Plain HTTP and loopback addresses are allowed only via TAXII_DEV_ALLOWLIST
    (loopback-only).
  * Credentials are read from a chmod-600 regular file via O_NOFOLLOW + fstat
    and are never logged or included in exceptions.
  * Optional SHA-256 leaf certificate pinning (TAXII_CERT_SHA256) is enforced
    immediately after the TLS handshake, before any HTTP request or credential
    is transmitted.
  * TLP is enforced fail-closed against TAXII_MAX_TLP (default GREEN) before
    any DNS lookup or network call.
"""
from __future__ import annotations

import base64
import hashlib
import http.client
import ipaddress
import json
import os
import ssl
import stat
import time
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Any
from urllib.parse import quote, urljoin, urlsplit, urlunsplit

import httpx

from api.logging_config import get_logger
from api.opencti_client import (
    _BLOCKED_HOST_SUFFIXES,
    _REDIRECT_STATUSES,
    _SENSITIVE_HEADERS,
    _cross_origin,
    _ip_is_public,
    _PinnedTransport,
    _resolve_all,
    parse_json_bounded,
    tls_context,
)
from api.opencti_client import (
    DestinationError as _OpenCTIDestinationError,
)
from api.opencti_client import (
    ResponseError as _OpenCTIResponseError,
)
from api.routes._common import tlp_at_least
from pipeline.baseline_stix import _KNOWN_MARKINGS, _marking_states
from pipeline.env_flags import env_bool, env_float, env_int
from pipeline.regex_safety import compile_pattern
from pipeline.stage4_stix_mapping import normalise_tlp, tlp_default

logger = get_logger(__name__)

TAXII_MEDIA_TYPE = "application/taxii+json;version=2.1"
STIX_MEDIA_TYPE = "application/stix+json;version=2.1"

DEFAULT_TIMEOUT_S = 30.0
DEFAULT_MAX_ATTEMPTS = 3
DEFAULT_RETRY_BACKOFF_S = 2.0
DEFAULT_MAX_REDIRECTS = 5
DEFAULT_BATCH_SIZE = 100
DEFAULT_MAX_RESPONSE_BYTES = 10 * 1024 * 1024
DEFAULT_MAX_BUNDLE_BYTES = 32 * 1024 * 1024
DEFAULT_MAX_TLP = "GREEN"

_COLLECTION_ID_RE = compile_pattern(r"[A-Za-z0-9._-]{1,128}")
_AUTH_TYPES = frozenset({"none", "bearer", "basic"})
_ALWAYS_BLOCKED_HOSTS = frozenset({
    "metadata.google.internal",
    "169.254.169.254",
    "fd00:ec2::254",
})
_AWS_IPV6_METADATA = ipaddress.ip_address("fd00:ec2::254")
_IPV4_METADATA = ipaddress.ip_address("169.254.169.254")
_RFC1918_NETWORKS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
)
_ULA_NETWORK = ipaddress.ip_network("fc00::/7")
_PRIVATE_SUFFIXES = tuple(s for s in _BLOCKED_HOST_SUFFIXES if s != ".localhost")
_VALID_STATUS_STATES = frozenset({"complete", "pending"})
_MAX_AUTH_FILE_BYTES = 64 * 1024


class TaxiiError(Exception):
    """Base error for all TAXII 2.1 client failures."""


class TaxiiConfigError(TaxiiError):
    """Missing, invalid, or unsafe TAXII configuration."""


class TaxiiAuthError(TaxiiConfigError):
    """TAXII_AUTH_TYPE or TAXII_AUTH_FILE is missing, unreadable, permissive, or malformed."""


class TaxiiDestinationError(TaxiiConfigError):
    """Destination URL refused by SSRF or scheme policy."""


class TaxiiTlpError(TaxiiError):
    """Bundle TLP is unrecognized or exceeds TAXII_MAX_TLP (fail-closed)."""


class TaxiiBundleError(TaxiiError):
    """Bundle is malformed or exceeds TAXII_MAX_BUNDLE_BYTES."""


class TaxiiResponseError(TaxiiError):
    """Upstream response is malformed, oversized, or violated redirect/SSRF policy."""


class TaxiiCollectionError(TaxiiError):
    """Target TAXII collection does not exist or is not writable."""


class TaxiiUpstreamError(TaxiiError):
    """Upstream TAXII server rejected the request or failed transport."""

    def __init__(self, message: str, *, status_code: int | None = None):
        super().__init__(message)
        self.status_code = status_code


class TaxiiTlsError(TaxiiUpstreamError):
    """TLS handshake or certificate / SHA-256 pin verification failed."""


class _TaxiiTransientRetry(Exception):
    """Internal marker for errors eligible for bounded retry."""

    def __init__(self, message: str, *, status_code: int | None = None):
        super().__init__(message)
        self.status_code = status_code


class _TaxiiOutcomeUnknown(Exception):
    """A POST that may have been stored although no usable answer came back (#1556): sent again
    only after the server was asked what it holds."""

    def __init__(self, message: str, *, status_code: int | None = None):
        super().__init__(message)
        self.status_code = status_code


# The two answers of a server that did not take the request: any other 5xx may follow the storage.
_NOT_TAKEN = frozenset({429, 503})
# How many ids one read-back asks for: an id is 40 to 80 characters, and servers cap a URL near 8 KB.
_IDS_PER_READ = 50


# More pages than this for _IDS_PER_READ ids: the server does not filter, and would be read whole.
_PAGES_PER_READ = 20


def _never_sent(exc: Exception | None) -> bool:
    """Did the connection fail to open, so that no request left?  `_PinnedTransport` says so."""
    return getattr(exc, "never_sent", False) is True


def _version(obj: Mapping[str, Any]) -> tuple[Any, Any]:
    """(id, modified) of an object, the time as a moment: a server may write it with other digits."""
    modified = obj.get("modified")
    if isinstance(modified, str):
        try:
            return obj.get("id"), datetime.fromisoformat(modified)
        except ValueError:
            pass
    return obj.get("id"), modified


@dataclass(frozen=True)
class TaxiiDestination:
    """Validated TAXII URL destination with resolved IPs."""

    scheme: str
    host: str
    port: int
    base_path: str
    ips: tuple[str, ...]


@dataclass(frozen=True)
class TaxiiDiscovery:
    """Parsed TAXII 2.1 Discovery resource."""

    title: str
    default: str | None
    api_roots: list[str]


@dataclass(frozen=True)
class TaxiiCollection:
    """Parsed TAXII 2.1 Collection resource."""

    id: str
    title: str
    can_read: bool
    can_write: bool
    media_types: list[str]


@dataclass(frozen=True)
class TaxiiStatus:
    """Parsed TAXII 2.1 Status resource."""

    id: str
    status: str
    total_count: int
    success_count: int
    failure_count: int
    pending_count: int


@dataclass(frozen=True)
class TaxiiPushResult:
    """Aggregated outcome of pushing a STIX bundle to a TAXII collection."""

    collection_id: str
    api_root: str
    objects_sent: int
    batches: int
    status: str
    success_count: int
    failure_count: int
    pending_count: int
    status_ids: list[str]
    idempotency_key: str


def validate_collection_id(value: str) -> str:
    """Validate TAXII_COLLECTION_ID as a safe single path segment."""
    if not isinstance(value, str):
        raise TaxiiConfigError("TAXII_COLLECTION_ID must be a string")
    cleaned = value.strip()
    if (
        not cleaned
        or cleaned != value
        or ".." in cleaned
        or cleaned == "."
        or not _COLLECTION_ID_RE.fullmatch(cleaned)
    ):
        raise TaxiiConfigError(
            "TAXII_COLLECTION_ID must match ^[A-Za-z0-9._-]{1,128}$ without '..'"
        )
    return cleaned


def parse_cert_sha256(value: str | None) -> str | None:
    """Parse an optional 64-hex-char SHA-256 leaf fingerprint (colons allowed)."""
    if value is None:
        return None
    raw = value.strip()
    if not raw:
        return None
    if any(c.isspace() for c in raw):
        raise TaxiiConfigError("TAXII_CERT_SHA256 must not contain whitespace")
    cleaned = raw.replace(":", "").lower()
    if len(cleaned) != 64 or not all(c in "0123456789abcdef" for c in cleaned):
        raise TaxiiConfigError("TAXII_CERT_SHA256 must be 64 hexadecimal characters")
    return cleaned


def _parse_allowlist(raw: str | Iterable[str] | set[tuple[str, int | None]] | None,
                     *, env_var: str) -> set[tuple[str, int | None]]:
    """Parse host[:port] allowlist entries from env or explicit argument."""
    if raw is None:
        raw = os.getenv(env_var) or ""
    if isinstance(raw, set):
        return set(raw)
    items = raw.split(",") if isinstance(raw, str) else list(raw)
    out: set[tuple[str, int | None]] = set()
    for entry in items:
        if isinstance(entry, tuple):
            host, port = entry
            out.add((str(host).strip("[]").lower().rstrip("."), port))
            continue
        item = str(entry).strip().lower()
        if not item:
            continue
        if item.startswith("["):
            host, sep, rest = item[1:].partition("]")
            if not sep:
                continue
            if rest:
                if rest.startswith(":") and rest[1:].isascii() and rest[1:].isdigit():
                    port = int(rest[1:])
                else:
                    continue
            else:
                port = None
        elif item.count(":") == 1:
            host, _, p = item.partition(":")
            if not p.isascii() or not p.isdigit():
                continue
            port = int(p)
        else:
            host, port = item, None
        if port is not None and not (1 <= port <= 65535):
            continue
        host = host.rstrip(".")
        if host:
            out.add((host, port))
    return out


def _host_in_allowlist(host: str, port: int, allowlist: set[tuple[str, int | None]]) -> bool:
    h = host.lower().strip("[]").rstrip(".")
    return any(h == ah and ap in (None, port) for ah, ap in allowlist)


def _unwrap_ip(ip: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        obj = ipaddress.ip_address(ip)
    except ValueError:
        return None
    if isinstance(obj, ipaddress.IPv6Address) and obj.ipv4_mapped is not None:
        return obj.ipv4_mapped
    return obj


def _is_metadata_ip(obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return obj == _IPV4_METADATA or obj == _AWS_IPV6_METADATA


def _ip_is_allowed_private_or_public(ip: str) -> bool:
    """True for public IPs or private RFC1918/ULA IPs; NEVER link-local, metadata,
    CGNAT, loopback, multicast, reserved, site-local, 6to4/Teredo, this-net, or unspecified."""
    obj = _unwrap_ip(ip)
    if obj is None or _is_metadata_ip(obj) or getattr(obj, "is_site_local", False):
        return False
    if _ip_is_public(str(obj)):
        return True
    if isinstance(obj, ipaddress.IPv4Address):
        return any(obj in net for net in _RFC1918_NETWORKS)
    return obj in _ULA_NETWORK


def _ip_is_loopback(ip: str) -> bool:
    obj = _unwrap_ip(ip)
    if obj is None or _is_metadata_ip(obj):
        return False
    return obj.is_loopback


def check_taxii_url(
    raw: str,
    *,
    base: bool = True,
    allowed_hosts: str | Iterable[str] | set[tuple[str, int | None]] | None = None,
    dev_allowlist: str | Iterable[str] | set[tuple[str, int | None]] | None = None,
) -> TaxiiDestination:
    """Validate a TAXII 2.1 URL against SSRF rules and resolve its host."""
    if not isinstance(raw, str) or not raw.strip():
        raise TaxiiDestinationError("empty TAXII URL")
    url = raw.strip()
    if "\x00" in url or any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in url):
        raise TaxiiDestinationError("TAXII URL contains invalid whitespace or control characters")
    try:
        parts = urlsplit(url)
    except ValueError as exc:
        raise TaxiiDestinationError("malformed TAXII URL") from exc
    scheme = parts.scheme.lower()
    if parts.username or parts.password:
        raise TaxiiDestinationError("credentials in the TAXII URL are not allowed")
    host = (parts.hostname or "").lower().rstrip(".")
    if not host or "%" in host:
        raise TaxiiDestinationError("TAXII URL has no valid host")
    try:
        port = parts.port
    except ValueError as exc:
        raise TaxiiDestinationError("invalid port in TAXII URL") from exc
    if port is not None and not (1 <= port <= 65535):
        raise TaxiiDestinationError("invalid port in TAXII URL")
    if port is None:
        port = 443 if scheme == "https" else 80
    if ".." in parts.path.split("/"):
        raise TaxiiDestinationError("path traversal segment '..' is not allowed in TAXII URL")
    if base and (parts.query or parts.fragment):
        raise TaxiiDestinationError("TAXII base URL must not contain query or fragment")
    base_path = parts.path.rstrip("/") if base else (parts.path or "/")

    dev_set = _parse_allowlist(dev_allowlist, env_var="TAXII_DEV_ALLOWLIST")
    allowed_set = _parse_allowlist(allowed_hosts, env_var="TAXII_ALLOWED_HOSTS")
    dev = _host_in_allowlist(host, port, dev_set)
    allowed = _host_in_allowlist(host, port, allowed_set)

    if scheme == "https":
        pass
    elif scheme == "http" and dev:
        pass
    else:
        raise TaxiiDestinationError(
            "TAXII server URL must use https (http is allowed only for TAXII_DEV_ALLOWLIST loopback hosts)"
        )

    if host in _ALWAYS_BLOCKED_HOSTS:
        raise TaxiiDestinationError(f"host {host!r} is never an allowed TAXII destination")
    literal = _unwrap_ip(host)
    if literal is not None and _is_metadata_ip(literal):
        raise TaxiiDestinationError(f"host {host!r} is never an allowed TAXII destination")

    if (host == "localhost" or host.endswith(".localhost")) and not dev:
        raise TaxiiDestinationError(f"host {host!r} is allowed only under TAXII_DEV_ALLOWLIST")
    if not dev and not allowed and any(host.endswith(s) for s in _PRIVATE_SUFFIXES):
        raise TaxiiDestinationError(f"host {host!r} requires explicit TAXII_ALLOWED_HOSTS entry")

    try:
        ips = _resolve_all(host, port)
    except _OpenCTIDestinationError as exc:
        raise TaxiiDestinationError(str(exc)) from None

    if dev:
        for ip in ips:
            if not _ip_is_loopback(ip):
                raise TaxiiDestinationError(
                    f"TAXII_DEV_ALLOWLIST host {host!r} must resolve to loopback only (got {ip})"
                )
    elif allowed:
        for ip in ips:
            if not _ip_is_allowed_private_or_public(ip):
                raise TaxiiDestinationError(
                    f"TAXII_ALLOWED_HOSTS host {host!r} resolves to a disallowed address"
                )
    else:
        for ip in ips:
            ip_obj = _unwrap_ip(ip)
            if not _ip_is_public(ip) or (ip_obj is not None and getattr(ip_obj, "is_site_local", False)):
                raise TaxiiDestinationError(f"host {host!r} resolves to a non-public address")

    return TaxiiDestination(
        scheme=scheme,
        host=host,
        port=port,
        base_path=base_path,
        ips=tuple(ips),
    )


def _netloc(dest: TaxiiDestination) -> str:
    host = f"[{dest.host}]" if ":" in dest.host else dest.host
    default = 443 if dest.scheme == "https" else 80
    return host if dest.port == default else f"{host}:{dest.port}"


def read_taxii_auth(auth_type: str, auth_file: str | None) -> str | None:
    """Read TAXII credentials from a chmod-600 regular file (no symlinks).

    Never logs or includes credentials or file paths in exceptions.
    """
    kind = auth_type.strip().lower()
    if kind not in _AUTH_TYPES:
        raise TaxiiConfigError(f"unsupported TAXII_AUTH_TYPE: {auth_type!r}")
    if kind == "none":
        return None
    if not auth_file or not auth_file.strip():
        raise TaxiiAuthError("TAXII_AUTH_FILE is not set")
    path = auth_file.strip()
    if "\x00" in path:
        raise TaxiiAuthError("TAXII_AUTH_FILE contains a NUL byte")

    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = -1
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise TaxiiAuthError(f"TAXII_AUTH_FILE cannot be opened ({exc.strerror or type(exc).__name__})") from None

    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise TaxiiAuthError("TAXII_AUTH_FILE is not a regular file")
        if info.st_mode & 0o077:
            raise TaxiiAuthError("TAXII_AUTH_FILE is accessible to group or others (chmod 600)")
        handle = os.fdopen(fd, "r", encoding="utf-8")
        fd = -1
        with handle:
            raw = handle.read(_MAX_AUTH_FILE_BYTES + 1)
    except TaxiiAuthError:
        raise
    except (OSError, UnicodeDecodeError) as exc:
        raise TaxiiAuthError(f"TAXII_AUTH_FILE cannot be read ({type(exc).__name__})") from None
    finally:
        if fd >= 0:
            os.close(fd)

    if len(raw) > _MAX_AUTH_FILE_BYTES:
        raise TaxiiAuthError("TAXII_AUTH_FILE exceeds maximum allowed size")

    if kind == "bearer":
        token = raw.strip()
        if not token:
            raise TaxiiAuthError("TAXII_AUTH_FILE is empty")
        if any(ord(c) < 32 or ord(c) >= 127 for c in token):
            raise TaxiiAuthError("TAXII_AUTH_FILE contains invalid control or non-ASCII characters")
        return f"Bearer {token}"

    # basic
    cred = raw.rstrip("\r\n")
    if not cred.strip():
        raise TaxiiAuthError("TAXII_AUTH_FILE is empty")
    if any(ord(c) < 32 or ord(c) == 127 for c in cred):
        raise TaxiiAuthError("TAXII_AUTH_FILE contains invalid control characters")
    user, sep, _password = cred.partition(":")
    if not sep or not user:
        raise TaxiiAuthError("TAXII_AUTH_FILE basic credentials must be '<username>:<password>'")
    encoded = base64.b64encode(cred.encode("utf-8")).decode("ascii")
    return f"Basic {encoded}"


@dataclass(frozen=True)
class TaxiiConfig:
    """Environment-derived configuration for the TAXII 2.1 push client."""

    server_url: str
    collection_id: str
    api_root: str | None = None
    auth_type: str = "none"
    auth_file: str | None = None
    max_tlp: str = DEFAULT_MAX_TLP
    allowed_hosts: tuple[str, ...] = ()
    dev_allowlist: tuple[str, ...] = ()
    tls_verify: bool = True
    cert_sha256: str | None = None
    timeout_s: float = DEFAULT_TIMEOUT_S
    max_attempts: int = DEFAULT_MAX_ATTEMPTS
    retry_backoff_s: float = DEFAULT_RETRY_BACKOFF_S
    max_redirects: int = DEFAULT_MAX_REDIRECTS
    batch_size: int = DEFAULT_BATCH_SIZE
    max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES
    max_bundle_bytes: int = DEFAULT_MAX_BUNDLE_BYTES

    @classmethod
    def from_env(cls) -> TaxiiConfig:
        """Load and validate TAXII configuration from environment variables."""
        server_url = (os.getenv("TAXII_SERVER_URL") or "").strip()
        if not server_url:
            raise TaxiiConfigError("TAXII_SERVER_URL is not set")

        raw_cid = os.getenv("TAXII_COLLECTION_ID")
        if raw_cid is None or not raw_cid.strip():
            raise TaxiiConfigError("TAXII_COLLECTION_ID is not set")
        collection_id = validate_collection_id(raw_cid)

        api_root = (os.getenv("TAXII_API_ROOT") or "").strip() or None

        raw_auth_type = os.getenv("TAXII_AUTH_TYPE")
        auth_type = "none" if raw_auth_type is None or not raw_auth_type.strip() else raw_auth_type.strip().lower()
        if auth_type not in _AUTH_TYPES:
            raise TaxiiConfigError(f"unsupported TAXII_AUTH_TYPE: {auth_type!r}")
        auth_file = (os.getenv("TAXII_AUTH_FILE") or "").strip() or None
        if auth_type != "none" and not auth_file:
            raise TaxiiAuthError("TAXII_AUTH_FILE is not set")

        raw_max_tlp = os.getenv("TAXII_MAX_TLP")
        if raw_max_tlp is None:
            max_tlp = DEFAULT_MAX_TLP
        else:
            try:
                max_tlp = normalise_tlp(raw_max_tlp)
            except ValueError as exc:
                raise TaxiiConfigError(f"invalid TAXII_MAX_TLP: {exc}") from None

        allowed_hosts = tuple(
            e.strip() for e in (os.getenv("TAXII_ALLOWED_HOSTS") or "").split(",") if e.strip()
        )
        dev_allowlist = tuple(
            e.strip() for e in (os.getenv("TAXII_DEV_ALLOWLIST") or "").split(",") if e.strip()
        )

        tls_verify = env_bool("TAXII_TLS_VERIFY", default=True)
        cert_sha256 = parse_cert_sha256(os.getenv("TAXII_CERT_SHA256"))
        if not tls_verify:
            if cert_sha256 is None and not env_bool("TAXII_ALLOW_INSECURE_TLS", default=False):
                raise TaxiiConfigError(
                    "TAXII_TLS_VERIFY=false is refused: pin the server certificate with TAXII_CERT_SHA256, "
                    "or set TAXII_ALLOW_INSECURE_TLS=1 to send the credentials to an unverified server")
            logger.warning("[taxii] TAXII_TLS_VERIFY=false: TLS certificate verification is disabled")

        timeout_s = env_float("TAXII_TIMEOUT_S", default=DEFAULT_TIMEOUT_S)
        max_attempts = env_int("TAXII_MAX_ATTEMPTS", default=DEFAULT_MAX_ATTEMPTS)
        retry_backoff_s = env_float("TAXII_RETRY_BACKOFF_S", default=DEFAULT_RETRY_BACKOFF_S)
        max_redirects = env_int("TAXII_MAX_REDIRECTS", default=DEFAULT_MAX_REDIRECTS)
        batch_size = env_int("TAXII_BATCH_SIZE", default=DEFAULT_BATCH_SIZE)
        max_response_bytes = env_int("TAXII_MAX_RESPONSE_BYTES", default=DEFAULT_MAX_RESPONSE_BYTES)
        max_bundle_bytes = env_int("TAXII_MAX_BUNDLE_BYTES", default=DEFAULT_MAX_BUNDLE_BYTES)

        if timeout_s <= 0:
            raise TaxiiConfigError("TAXII_TIMEOUT_S must be > 0")
        if max_attempts < 1:
            raise TaxiiConfigError("TAXII_MAX_ATTEMPTS must be >= 1")
        if retry_backoff_s < 0:
            raise TaxiiConfigError("TAXII_RETRY_BACKOFF_S must be >= 0")
        if max_redirects < 0:
            raise TaxiiConfigError("TAXII_MAX_REDIRECTS must be >= 0")
        if batch_size < 1:
            raise TaxiiConfigError("TAXII_BATCH_SIZE must be >= 1")
        if max_response_bytes < 1:
            raise TaxiiConfigError("TAXII_MAX_RESPONSE_BYTES must be >= 1")
        if max_bundle_bytes < 1:
            raise TaxiiConfigError("TAXII_MAX_BUNDLE_BYTES must be >= 1")

        return cls(
            server_url=server_url,
            collection_id=collection_id,
            api_root=api_root,
            auth_type=auth_type,
            auth_file=auth_file,
            max_tlp=max_tlp,
            allowed_hosts=allowed_hosts,
            dev_allowlist=dev_allowlist,
            tls_verify=tls_verify,
            cert_sha256=cert_sha256,
            timeout_s=timeout_s,
            max_attempts=max_attempts,
            retry_backoff_s=retry_backoff_s,
            max_redirects=max_redirects,
            batch_size=batch_size,
            max_response_bytes=max_response_bytes,
            max_bundle_bytes=max_bundle_bytes,
        )


# ── Pure response parsers (fuzzed by fuzz/fuzz_taxii_response.py) ────────────

def _parse_json(data: bytes) -> Any:
    try:
        return parse_json_bounded(data)
    except _OpenCTIResponseError as exc:
        raise TaxiiResponseError(str(exc)) from None


def _require_nonempty_str(obj: Mapping[str, Any], field: str, *, context: str) -> str:
    val = obj.get(field)
    if not isinstance(val, str) or not val.strip():
        raise TaxiiResponseError(f"{context}: missing or invalid string field {field!r}")
    return val


def _require_nonneg_int(obj: Mapping[str, Any], field: str, *, context: str) -> int:
    val = obj.get(field)
    if type(val) is not int or val < 0:
        raise TaxiiResponseError(f"{context}: missing or invalid integer field {field!r}")
    return val


def _require_bool(obj: Mapping[str, Any], field: str, *, context: str) -> bool:
    val = obj.get(field)
    if type(val) is not bool:
        raise TaxiiResponseError(f"{context}: missing or invalid boolean field {field!r}")
    return val


def parse_taxii_discovery(data: bytes) -> TaxiiDiscovery:
    """Strictly parse a TAXII 2.1 Discovery resource."""
    payload = _parse_json(data)
    if not isinstance(payload, dict):
        raise TaxiiResponseError("discovery response must be a JSON object")
    title = _require_nonempty_str(payload, "title", context="discovery")
    default = payload.get("default")
    if default is not None:
        if not isinstance(default, str):
            raise TaxiiResponseError("discovery: 'default' must be a string")
        default = default.strip() or None
    raw_roots = payload.get("api_roots", [])
    if raw_roots is None:
        api_roots: list[str] = []
    elif isinstance(raw_roots, list) and all(isinstance(r, str) and r.strip() for r in raw_roots):
        api_roots = list(raw_roots)
    else:
        raise TaxiiResponseError("discovery: 'api_roots' must be a list of non-empty strings")
    return TaxiiDiscovery(title=title, default=default, api_roots=api_roots)


def parse_taxii_collections(data: bytes) -> list[TaxiiCollection]:
    """Strictly parse a TAXII 2.1 Collections resource."""
    payload = _parse_json(data)
    if not isinstance(payload, dict) or not isinstance(payload.get("collections"), list):
        raise TaxiiResponseError("collections response must be an object with a 'collections' list")
    out: list[TaxiiCollection] = []
    for item in payload["collections"]:
        if not isinstance(item, dict):
            raise TaxiiResponseError("collection entry must be an object")
        cid = _require_nonempty_str(item, "id", context="collection")
        title = _require_nonempty_str(item, "title", context="collection")
        can_read = _require_bool(item, "can_read", context="collection")
        can_write = _require_bool(item, "can_write", context="collection")
        raw_mt = item.get("media_types")
        if raw_mt is None:
            media_types: list[str] = []
        elif isinstance(raw_mt, list) and all(isinstance(m, str) and m.strip() for m in raw_mt):
            media_types = list(raw_mt)
        else:
            raise TaxiiResponseError("collection: 'media_types' must be a list of non-empty strings")
        out.append(
            TaxiiCollection(
                id=cid,
                title=title,
                can_read=can_read,
                can_write=can_write,
                media_types=media_types,
            )
        )
    return out


def parse_taxii_objects(data: bytes) -> tuple[list[dict[str, Any]], bool, str | None]:
    """Strictly parse a TAXII 2.1 objects response.

    Returns (objects, more, next). Accepts both the TAXII envelope
    ({"objects": [...], "more": ..., "next": ...}, as medallion returns) and a
    STIX 2.1 bundle wrapper ({"type": "bundle", "objects": [...]}); every entry
    must be a JSON object.
    """
    payload = _parse_json(data)
    if not isinstance(payload, dict) or not isinstance(payload.get("objects"), list):
        raise TaxiiResponseError("objects response must be an object with an 'objects' list")
    if any(not isinstance(obj, dict) for obj in payload["objects"]):
        raise TaxiiResponseError("objects response entries must be JSON objects")
    more = payload.get("more", False)
    if type(more) is not bool:
        raise TaxiiResponseError("objects response: 'more' must be a boolean")
    nxt = payload.get("next")
    if nxt is not None and (not isinstance(nxt, str) or not nxt.strip()):
        raise TaxiiResponseError("objects response: 'next' must be a non-empty string")
    if more and not nxt:
        raise TaxiiResponseError("objects response: 'more' is true without a 'next' cursor")
    return list(payload["objects"]), more, nxt


def parse_taxii_status(data: bytes) -> TaxiiStatus:
    """Strictly parse a TAXII 2.1 Status resource."""
    payload = _parse_json(data)
    if not isinstance(payload, dict):
        raise TaxiiResponseError("status response must be a JSON object")
    sid = _require_nonempty_str(payload, "id", context="status")
    status = _require_nonempty_str(payload, "status", context="status")
    if status not in _VALID_STATUS_STATES:
        raise TaxiiResponseError(f"status: invalid state {status!r}")
    total_count = _require_nonneg_int(payload, "total_count", context="status")
    success_count = _require_nonneg_int(payload, "success_count", context="status")
    failure_count = _require_nonneg_int(payload, "failure_count", context="status")
    pending_count = _require_nonneg_int(payload, "pending_count", context="status")
    return TaxiiStatus(
        id=sid,
        status=status,
        total_count=total_count,
        success_count=success_count,
        failure_count=failure_count,
        pending_count=pending_count,
    )


# ── TLP helpers ──────────────────────────────────────────────────────────────

def enforce_tlp(tlp_level: str | None, *, max_tlp: str) -> str:
    """Fail-closed check that the bundle/job TLP does not exceed `max_tlp`."""
    try:
        ceiling = normalise_tlp(max_tlp)
    except ValueError as exc:
        raise TaxiiConfigError(f"invalid TAXII_MAX_TLP: {exc}") from None

    if tlp_level is not None and tlp_level.strip():
        try:
            effective = normalise_tlp(tlp_level)
        except ValueError as exc:
            raise TaxiiTlpError(f"unrecognized TLP level: {exc}") from None
    else:
        try:
            effective = tlp_default()
        except ValueError as exc:
            raise TaxiiTlpError(f"unrecognized STIX_TLP default: {exc}") from None

    if not tlp_at_least(ceiling, effective):
        raise TaxiiTlpError(f"TLP:{effective} exceeds TAXII_MAX_TLP:{ceiling}")
    return effective


def _looks_like_tlp(marking: Mapping[str, Any]) -> bool:
    definition_type = marking.get("definition_type")
    if isinstance(definition_type, str) and definition_type.strip().casefold() == "tlp":
        return True
    name = marking.get("name")
    if isinstance(name, str):
        upper = name.strip().upper()
        if upper == "TLP" or upper.startswith(("TLP:", "TLP ")):
            return True
    definition = marking.get("definition")
    if isinstance(definition, Mapping) and "tlp" in definition:
        return True
    extensions = marking.get("extensions")
    return isinstance(extensions, Mapping) and any(
        isinstance(ext, Mapping) and "tlp_2_0" in ext for ext in extensions.values()
    )


def extract_bundle_tlp(bundle: bytes | Mapping[str, Any]) -> str | None:
    """Return the most restrictive TLP marking found inside a STIX bundle, or None.

    Fails closed with TaxiiTlpError if any referenced marking-definition claims to
    be TLP with an unrecognized level, conflicts with a well-known STIX TLP ID, or
    is an unresolved marking-definition reference.
    """
    if isinstance(bundle, bytes):
        parsed = _parse_json(bundle)
        if not isinstance(parsed, dict):
            return None
        objects = parsed.get("objects")
    else:
        objects = bundle.get("objects")
    if not isinstance(objects, list):
        return None

    markings_by_id: dict[str, Mapping[str, Any]] = {}
    for obj in objects:
        if isinstance(obj, dict) and obj.get("type") == "marking-definition" and isinstance(obj.get("id"), str):
            markings_by_id[obj["id"]] = obj

    levels: list[str] = []
    for obj in objects:
        if not isinstance(obj, dict):
            continue
        refs: list[str] = []
        omr = obj.get("object_marking_refs")
        if isinstance(omr, list):
            refs.extend(r for r in omr if isinstance(r, str))
        gm = obj.get("granular_markings")
        if isinstance(gm, list):
            for entry in gm:
                if isinstance(entry, dict) and isinstance(entry.get("marking_ref"), str):
                    refs.append(entry["marking_ref"])
        for ref in refs:
            known = _KNOWN_MARKINGS.get(ref)
            if known is not None:
                if ref in markings_by_id and _marking_states(markings_by_id[ref]) != {known}:
                    raise TaxiiTlpError("bundle contains a conflicting well-known marking-definition")
                if known[0] == "tlp":
                    levels.append(known[1])
            elif ref in markings_by_id:
                marking_obj = markings_by_id[ref]
                tlp_states = [lvl for kind, lvl in _marking_states(marking_obj) if kind == "tlp"]
                if tlp_states:
                    levels.extend(tlp_states)
                elif _looks_like_tlp(marking_obj):
                    raise TaxiiTlpError("bundle contains an unrecognized TLP marking-definition")
            elif ref.startswith("marking-definition--"):
                raise TaxiiTlpError("bundle references an unknown marking-definition")
    if not levels:
        return None
    from pipeline.stage4_stix_mapping import TLP_LEVELS
    return max(levels, key=TLP_LEVELS.index)


# ── TAXII 2.1 Client ─────────────────────────────────────────────────────────

class TaxiiClient:
    """TAXII 2.1 push client using pinned-socket SSRF protection and leaf cert pinning."""

    def __init__(self, config: TaxiiConfig):
        validate_collection_id(config.collection_id)
        cert_sha256 = parse_cert_sha256(config.cert_sha256)
        if config.auth_type.strip().lower() not in _AUTH_TYPES:
            raise TaxiiConfigError(f"unsupported TAXII_AUTH_TYPE: {config.auth_type!r}")
        try:
            normalise_tlp(config.max_tlp)
        except ValueError as exc:
            raise TaxiiConfigError(f"invalid TAXII_MAX_TLP: {exc}") from None

        self._config = config
        self._cert_sha256 = cert_sha256
        self._auth_header = read_taxii_auth(config.auth_type, config.auth_file)
        self._dest = check_taxii_url(
            config.server_url,
            base=True,
            allowed_hosts=config.allowed_hosts,
            dev_allowlist=config.dev_allowlist,
        )
        if self._cert_sha256 is not None and self._dest.scheme != "https":
            raise TaxiiDestinationError("TAXII_CERT_SHA256 requires an https TAXII_SERVER_URL")
        self._base_url = urlunsplit((
            self._dest.scheme,
            _netloc(self._dest),
            self._dest.base_path,
            "",
            "",
        ))
        self._base_url_slash = self._base_url.rstrip("/") + "/"
        self._configured_api_root: str | None = None
        if config.api_root:
            resolved_root = urljoin(self._base_url_slash, config.api_root)
            root_dest = check_taxii_url(
                resolved_root,
                base=True,
                allowed_hosts=config.allowed_hosts,
                dev_allowlist=config.dev_allowlist,
            )
            if self._cert_sha256 is not None and root_dest.scheme != "https":
                raise TaxiiDestinationError("TAXII_CERT_SHA256 requires an https TAXII_API_ROOT")
            self._configured_api_root = urlunsplit((
                root_dest.scheme,
                _netloc(root_dest),
                root_dest.base_path,
                "",
                "",
            )).rstrip("/")

        self._ssl_context = tls_context()
        if not config.tls_verify:
            self._ssl_context.check_hostname = False
            self._ssl_context.verify_mode = ssl.CERT_NONE

    def _send_once(
        self,
        dest: TaxiiDestination,
        ip: str,
        method: str,
        path: str,
        body: bytes | None,
        headers: dict[str, str],
    ) -> httpx.Response:
        transport = _PinnedTransport(
            scheme=dest.scheme,
            ip=ip,
            port=dest.port,
            max_response_bytes=self._config.max_response_bytes,
            ssl_context=self._ssl_context if dest.scheme == "https" else None,
            cert_sha256=self._cert_sha256 if dest.scheme == "https" else None,
        )
        url = urlunsplit((dest.scheme, _netloc(dest), path, "", ""))
        window = self._config.timeout_s
        timeout = httpx.Timeout(window, connect=min(10.0, window))
        with httpx.Client(
            transport=transport,
            follow_redirects=False,
            trust_env=False,
            timeout=timeout,
        ) as client:
            return client.request(method, url, content=body, headers=headers)

    def _request_single_attempt(
        self,
        method: str,
        url: str,
        *,
        body: bytes | None = None,
        expected_statuses: tuple[int, ...],
        extra_headers: dict[str, str] | None = None,
    ) -> httpx.Response:
        headers: dict[str, str] = {"Accept": TAXII_MEDIA_TYPE}
        if extra_headers:
            headers.update(extra_headers)
        if self._auth_header and not _cross_origin(self._base_url, url):
            headers["Authorization"] = self._auth_header

        current_url = url
        for _hop in range(self._config.max_redirects + 1):
            try:
                dest = check_taxii_url(
                    current_url,
                    base=False,
                    allowed_hosts=self._config.allowed_hosts,
                    dev_allowlist=self._config.dev_allowlist,
                )
            except TaxiiDestinationError as exc:
                raise TaxiiResponseError(str(exc)) from None
            if self._cert_sha256 is not None and dest.scheme != "https":
                raise TaxiiResponseError("TAXII_CERT_SHA256 refuses plain http redirect or target")

            target = urlsplit(current_url)
            path = (target.path or "/") + (f"?{target.query}" if target.query else "")
            resp: httpx.Response | None = None
            last_error: Exception | None = None

            for ip in dest.ips:
                try:
                    resp = self._send_once(dest, ip, method, path, body, headers)
                    last_error = None
                    break
                except ssl.SSLError as exc:
                    raise TaxiiTlsError(f"TLS verification failed: {type(exc).__name__}") from None
                except _OpenCTIResponseError as exc:
                    raise TaxiiResponseError(str(exc)) from None
                except (OSError, http.client.HTTPException, httpx.HTTPError) as exc:
                    last_error = exc
                    if method == "POST" and not _never_sent(exc):
                        break                   # the next address would send it a second time
                except (ValueError, httpx.InvalidURL) as exc:
                    raise TaxiiResponseError(
                        f"the TAXII server gave an unusable URL: {type(exc).__name__}") from None

            if resp is None:
                if method == "POST" and not _never_sent(last_error):
                    raise _TaxiiOutcomeUnknown(f"the TAXII server did not answer: {type(last_error).__name__}")
                raise _TaxiiTransientRetry(
                    f"cannot reach TAXII server: {type(last_error).__name__}"
                )

            if resp.status_code in _REDIRECT_STATUSES:
                if method == "POST":
                    raise TaxiiResponseError(f"HTTP {resp.status_code} redirect refused for POST")
                location = resp.headers.get("location")
                if not location:
                    raise TaxiiResponseError(f"HTTP {resp.status_code} without a Location header")
                try:
                    new_url = urljoin(current_url, location)
                    if urlsplit(new_url).fragment:
                        new_url = urlunsplit(urlsplit(new_url)[:4] + ("",))
                    cross_origin = _cross_origin(current_url, new_url)
                except ValueError:
                    # a hostile Location (bad IPv6 literal, port out of range) is a refusal, not a 500
                    raise TaxiiResponseError(f"HTTP {resp.status_code} with a malformed Location header") from None
                if cross_origin:
                    headers = {k: v for k, v in headers.items() if k.lower() not in _SENSITIVE_HEADERS}
                current_url = new_url
                continue

            if resp.status_code in expected_statuses:
                return resp

            if method == "POST" and 500 <= resp.status_code < 600 and resp.status_code not in _NOT_TAKEN:
                raise _TaxiiOutcomeUnknown(
                    f"TAXII server returned HTTP {resp.status_code}",
                    status_code=resp.status_code,
                )

            if resp.status_code == 429 or 500 <= resp.status_code < 600:
                raise _TaxiiTransientRetry(
                    f"TAXII server returned HTTP {resp.status_code}",
                    status_code=resp.status_code,
                )

            raise TaxiiUpstreamError(
                f"TAXII server rejected request with HTTP {resp.status_code}",
                status_code=resp.status_code,
            )

        raise TaxiiResponseError(f"more than {self._config.max_redirects} redirects")

    def _request(
        self,
        method: str,
        url: str,
        *,
        body: bytes | None = None,
        expected_statuses: tuple[int, ...],
        extra_headers: dict[str, str] | None = None,
    ) -> httpx.Response:
        max_attempts = self._config.max_attempts
        backoff = self._config.retry_backoff_s
        for attempt in range(1, max_attempts + 1):
            try:
                return self._request_single_attempt(
                    method,
                    url,
                    body=body,
                    expected_statuses=expected_statuses,
                    extra_headers=extra_headers,
                )
            except _TaxiiTransientRetry as exc:
                if attempt >= max_attempts:
                    raise TaxiiUpstreamError(str(exc), status_code=exc.status_code) from None
                if backoff > 0:
                    time.sleep(backoff * attempt)
        raise TaxiiUpstreamError("TAXII request exhausted attempts")

    def discover(self) -> str:
        """Discover the API root URL (or return the configured TAXII_API_ROOT override)."""
        if self._configured_api_root is not None:
            return self._configured_api_root
        discovery_path = (
            f"{self._dest.base_path}/"
            if self._dest.base_path == "/taxii2" or self._dest.base_path.endswith("/taxii2")
            else f"{self._dest.base_path}/taxii2/"
        )
        discovery_url = urlunsplit((
            self._dest.scheme,
            _netloc(self._dest),
            discovery_path,
            "",
            "",
        ))
        resp = self._request("GET", discovery_url, expected_statuses=(200,))
        discovery = parse_taxii_discovery(resp.content)
        raw_root = discovery.default or (discovery.api_roots[0] if discovery.api_roots else None)
        if not raw_root:
            raise TaxiiResponseError("TAXII discovery returned no default or api_roots")
        try:
            resolved = urljoin(self._base_url_slash, raw_root)
            root_dest = check_taxii_url(
                resolved,
                base=True,
                allowed_hosts=self._config.allowed_hosts,
                dev_allowlist=self._config.dev_allowlist,
            )
        except (TaxiiDestinationError, ValueError) as exc:
            raise TaxiiResponseError(f"discovered API root refused: {exc}") from None
        root_url = urlunsplit((
            root_dest.scheme,
            _netloc(root_dest),
            root_dest.base_path,
            "",
            "",
        )).rstrip("/")
        if _cross_origin(self._base_url, root_url):
            raise TaxiiResponseError(
                "discovered API root must share origin with TAXII_SERVER_URL (set TAXII_API_ROOT to override)"
            )
        return root_url

    def get_collection(self, api_root: str, collection_id: str) -> TaxiiCollection:
        """Verify that `collection_id` exists in `api_root` and allows writes."""
        cid = validate_collection_id(collection_id)
        collections_url = f"{api_root.rstrip('/')}/collections/"
        resp = self._request("GET", collections_url, expected_statuses=(200,))
        collections = parse_taxii_collections(resp.content)
        for col in collections:
            if col.id == cid:
                if not col.can_write:
                    raise TaxiiCollectionError(f"TAXII collection {cid!r} does not allow writes")
                return col
        raise TaxiiCollectionError(f"TAXII collection {cid!r} was not found")

    def get_status(self, api_root: str, status_id: str) -> TaxiiStatus:
        """Fetch a TAXII 2.1 Status resource (polling an asynchronous push)."""
        sid = status_id.strip() if isinstance(status_id, str) else ""
        if (
            not sid
            or len(sid) > 256
            or any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in sid)
            or any(c in sid for c in "/?#")
        ):
            raise TaxiiResponseError("invalid TAXII status id")
        status_url = f"{api_root.rstrip('/')}/status/{sid}/"
        resp = self._request("GET", status_url, expected_statuses=(200,))
        return parse_taxii_status(resp.content)

    def get_objects(
        self,
        api_root: str,
        collection_id: str,
        *,
        max_pages: int = 10000,
        ids: Sequence[str] | None = None,
    ) -> list[dict[str, Any]]:
        """Read back the objects of a TAXII 2.1 collection (GET .../objects/).

        Follows the `more`/`next` pagination of the TAXII envelope, bounded by
        `max_pages`. Used to qualify a push against a real server (ADR-0145).
        `ids` asks for these objects only, in all their versions.
        """
        cid = validate_collection_id(collection_id)
        base_url = f"{api_root.rstrip('/')}/collections/{cid}/objects/"
        match = ""
        if ids is not None:
            match = f"match%5Bid%5D={quote(','.join(ids), safe='')}&match%5Bversion%5D=all"
        url = f"{base_url}?{match}" if match else base_url
        objects: list[dict[str, Any]] = []
        for _page in range(max_pages):
            resp = self._request("GET", url, expected_statuses=(200,))
            page_objects, more, nxt = parse_taxii_objects(resp.content)
            objects.extend(page_objects)
            if not more:
                return objects
            if not nxt:
                raise TaxiiResponseError("objects response: 'more' is true without a 'next' cursor")
            try:
                url = f"{base_url}?{match}{'&' if match else ''}next={quote(nxt, safe='')}"
            except UnicodeEncodeError:
                raise TaxiiResponseError("objects response: 'next' is not valid Unicode text") from None
        raise TaxiiResponseError(f"objects pagination exceeded {max_pages} pages")

    def _held(self, api_root: str, chunk: list[dict[str, Any]]) -> set[tuple[Any, Any]]:
        """The (id, modified) of the objects of `chunk` that the collection already holds."""
        ids = list(dict.fromkeys(o["id"] for o in chunk if isinstance(o.get("id"), str)))
        held: set[tuple[Any, Any]] = set()
        for start in range(0, len(ids), _IDS_PER_READ):
            asked = ids[start : start + _IDS_PER_READ]
            try:
                found = self.get_objects(
                    api_root, self._config.collection_id, ids=asked, max_pages=_PAGES_PER_READ)
            except TaxiiUpstreamError as exc:
                if exc.status_code != 404:      # some servers answer 404 when nothing matches
                    raise
                found = []
            held.update(_version(o) for o in found)
        return held

    def _push_batch(
        self, api_root: str, chunk: list[dict[str, Any]], *, can_read: bool,
    ) -> tuple[TaxiiStatus | None, int]:
        """Send one batch: (its status, how many objects the server already held).

        When the answer to a POST is lost, or is a 5xx that may follow the storage, the batch is
        not sent again blindly: the server is asked what it holds, and only the rest is sent
        (#1556).  The status is None when nothing was left to send.
        """
        objects_url = f"{api_root.rstrip('/')}/collections/{self._config.collection_id}/objects/"
        left = chunk
        for attempt in range(1, self._config.max_attempts + 1):
            try:
                resp = self._request(
                    "POST",
                    objects_url,
                    body=json.dumps({"objects": left}, allow_nan=False).encode("utf-8"),
                    expected_statuses=(200, 202),
                    extra_headers={"Content-Type": TAXII_MEDIA_TYPE},
                )
                return parse_taxii_status(resp.content), len(chunk) - len(left)
            except _TaxiiOutcomeUnknown as exc:
                try:
                    if not can_read:
                        raise TaxiiCollectionError("the collection cannot be read")
                    held = self._held(api_root, left)
                except TaxiiError as check:
                    raise TaxiiUpstreamError(
                        f"{exc}; it may have stored this batch, and the check failed ({check}): "
                        "not sent again",
                        status_code=exc.status_code,
                    ) from None
                left = [o for o in left if _version(o) not in held]
                if not left:
                    return None, len(chunk)
                if attempt >= self._config.max_attempts:
                    raise TaxiiUpstreamError(
                        f"{exc}; it does not hold {len(left)} of the {len(chunk)} objects of this batch",
                        status_code=exc.status_code,
                    ) from None
                if self._config.retry_backoff_s > 0:
                    time.sleep(self._config.retry_backoff_s * attempt)
        raise TaxiiUpstreamError("TAXII request exhausted attempts")

    def push_bundle(self, bundle: dict[str, Any] | bytes) -> TaxiiPushResult:
        """Validate, batch, and push a STIX 2.1 bundle to the configured TAXII collection.

        Verifies discovery and a writable target collection first; if `objects` is empty,
        returns cleanly with `batches=0` and `objects_sent=0` without sending an empty POST.
        """
        if isinstance(bundle, bytes):
            if len(bundle) > self._config.max_bundle_bytes:
                raise TaxiiBundleError(
                    f"bundle is {len(bundle)} bytes, above cap of {self._config.max_bundle_bytes}"
                )
            try:
                parsed = parse_json_bounded(bundle)
            except _OpenCTIResponseError as exc:
                raise TaxiiBundleError(f"bundle is not valid JSON: {exc}") from None
            raw_bytes = bundle
        elif isinstance(bundle, dict):
            try:
                raw_bytes = json.dumps(
                    bundle,
                    sort_keys=True,
                    separators=(",", ":"),
                    ensure_ascii=False,
                    allow_nan=False,
                ).encode("utf-8")
            except (TypeError, ValueError) as exc:
                raise TaxiiBundleError(f"bundle is not valid JSON: {exc}") from None
            if len(raw_bytes) > self._config.max_bundle_bytes:
                raise TaxiiBundleError(
                    f"bundle is {len(raw_bytes)} bytes, above cap of {self._config.max_bundle_bytes}"
                )
            parsed = bundle
        else:
            raise TaxiiBundleError("bundle must be a dict or bytes")

        if (
            not isinstance(parsed, dict)
            or parsed.get("type") != "bundle"
            or not isinstance(parsed.get("objects"), list)
        ):
            raise TaxiiBundleError("not a STIX 2.1 bundle")
        objects = parsed["objects"]
        if any(not isinstance(obj, dict) for obj in objects):
            raise TaxiiBundleError("STIX bundle 'objects' must contain JSON objects only")

        bundle_tlp = extract_bundle_tlp(parsed)
        if bundle_tlp is not None:
            enforce_tlp(bundle_tlp, max_tlp=self._config.max_tlp)

        idempotency_key = hashlib.sha256(raw_bytes).hexdigest()
        api_root = self.discover()
        collection = self.get_collection(api_root, self._config.collection_id)

        batch_size = self._config.batch_size
        objects_sent = 0
        batches = 0
        success_count = 0
        failure_count = 0
        pending_count = 0
        status_ids: list[str] = []
        any_pending = False

        for start in range(0, len(objects), batch_size):
            chunk = objects[start : start + batch_size]
            st, already_held = self._push_batch(api_root, chunk, can_read=collection.can_read)
            objects_sent += len(chunk)
            batches += 1
            success_count += already_held
            if st is None:
                continue
            success_count += st.success_count
            failure_count += st.failure_count
            pending_count += st.pending_count
            status_ids.append(st.id)
            if st.status == "pending":
                any_pending = True

        overall_status = "pending" if any_pending else "complete"
        return TaxiiPushResult(
            collection_id=self._config.collection_id,
            api_root=api_root,
            objects_sent=objects_sent,
            batches=batches,
            status=overall_status,
            success_count=success_count,
            failure_count=failure_count,
            pending_count=pending_count,
            status_ids=status_ids,
            idempotency_key=idempotency_key,
        )


def push_validated_bundle_from_env(bundle: bytes, *, tlp_level: str | None) -> TaxiiPushResult:
    """Enforce TLP fail-closed before any network call, then push `bundle` per TAXII env config."""
    config = TaxiiConfig.from_env()
    if len(bundle) > config.max_bundle_bytes:
        raise TaxiiBundleError(
            f"bundle is {len(bundle)} bytes, above cap of {config.max_bundle_bytes}"
        )
    enforce_tlp(tlp_level, max_tlp=config.max_tlp)
    try:
        bundle_tlp = extract_bundle_tlp(bundle)
    except TaxiiResponseError as exc:
        raise TaxiiBundleError(f"bundle is not valid JSON: {exc}") from None
    if bundle_tlp is not None:
        enforce_tlp(bundle_tlp, max_tlp=config.max_tlp)
    client = TaxiiClient(config)
    return client.push_bundle(bundle)
