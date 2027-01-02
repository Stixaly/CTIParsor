"""The OpenCTI export client: push one validated STIX bundle to an administered
destination, and read its answer safely (#677, ADR-0118).

httpx is the HTTP client, but on a transport this module owns, because the two
things about the far end are treated as hostile by construction:

  * the DESTINATION URL is SSRF surface.  It is administered (an `admin` creates it
    in `export_destinations`), yet checked again here at creation and at EVERY
    export and EVERY redirect hop: https only — plain http only for an explicit
    dev-allowlist entry (OPENCTI_DEV_ALLOWLIST), which must itself resolve to
    loopback only, e.g. docker/opencti-test's 127.0.0.1:4000; every address the
    host resolves to must be public (loopback, private, link-local, reserved,
    multicast, unspecified and the RFC 6598 shared space are refused), and the
    connection is dialed to one of the VERIFIED addresses while the original
    hostname keeps the Host header, the TLS SNI and the certificate check — so a
    DNS answer that flips between the check and the connect (DNS rebinding)
    cannot be used.  No proxy is used: a proxy would re-resolve the name itself.
  * the RESPONSE is untrusted: it is read while streaming under a hard byte cap
    (OPENCTI_MAX_RESPONSE_BYTES, never trusting Content-Length) and parsed as
    JSON with a depth bound and no NaN/Infinity; it is never executed and never
    logged whole.

Redirects are followed by hand, never by httpx's automatic following: each hop
is re-validated like the first URL, and Authorization / Cookie /
Proxy-Authorization are dropped when the hop crosses origins.

The API token comes from OPENCTI_TOKEN_FILE — a regular file with no group/other
permission bits (chmod 600), read at each export, never logged, never in an env
var or git.

A push can also target a draft workspace instead of the knowledge base (#1146,
ADR-0143): with `draft_id`, every mutation carries the `opencti-draft-id` header
and OpenCTI (>= 6.6.0) applies it inside that draft — nothing reaches the base
until the draft is validated there.  A destination without draft workspaces
raises DraftUnsupportedError: the export is refused explicitly, never silently
sent to the base.
"""
from __future__ import annotations

import concurrent.futures
import hashlib
import hmac
import http.client
import ipaddress
import json
import os
import re
import socket
import ssl
import stat
import unicodedata
from contextlib import suppress
from dataclasses import dataclass
from functools import partial
from threading import BoundedSemaphore, Event, Lock, Timer
from time import monotonic as _monotonic
from typing import Any, Callable, TypeGuard, TypeVar
from urllib.parse import urljoin, urlsplit, urlunsplit

import httpx

from api.logging_config import get_logger
from pipeline.baseline_stix import _KNOWN_MARKINGS, _level_in, _looks_like_level, _marking_states
from pipeline.env_flags import env_float, env_int
from pipeline.stix_ids import js_trim

logger = get_logger(__name__)

DEFAULT_TIMEOUT_S = 30.0
DEFAULT_MAX_RESPONSE_BYTES = 10 * 1024 * 1024        # 10 Mo
DEFAULT_MAX_REDIRECTS = 5
MAX_JSON_DEPTH = 32
_READ_CHUNK = 65536

PREVIEW_TIMEOUT_S = 20.0          # Whole lookup budget from #1142.
_PREVIEW_DIAL_S = 5.0             # To connect, then for TLS: each address but the last one (#1557).
PREVIEW_MAX_REQUESTS = 20         # Bound total read work per call, even on a fast destination.
PREVIEW_NAMES_PER_REQUEST = 50   # Limit the size of each pair of OR filters.
PREVIEW_PAGE_SIZE = 50           # A page is sized like a name batch to limit returned data.
PREVIEW_MAX_PAGES = 4            # A common name must not consume the whole request budget.
_PREVIEW_NAME_LENGTH = 512       # OpenCTI 7.261210.0's keyword index ignores longer names/aliases.
_PREVIEW_ID_LENGTH = 128         # Well above the size of the platform's UUIDs.
_PREVIEW_CURSOR_LENGTH = 2048    # Allow encoded search sort keys while bounding what we send back.
_PREVIEW_MAX_ALIASES = 256       # Bound comparison work for any one returned object.
_PREVIEW_MAX_IO = 4              # Cap outstanding blocking I/O even if the caller has timed out.

_PREVIEW_POOL = concurrent.futures.ThreadPoolExecutor(max_workers=_PREVIEW_MAX_IO)
_PREVIEW_IO_SLOTS = BoundedSemaphore(_PREVIEW_MAX_IO)
# At most one blocking operation per destination host, on top of the global cap:
# a DNS lookup that never returns must not take every slot from the healthy hosts.
_PREVIEW_HOSTS_BUSY: set[str] = set()
_PREVIEW_HOSTS_LOCK = Lock()
_T = TypeVar("_T")

_PREVIEW_TYPES = {
    "threat-actor": "Threat-Actor-Group",
    "intrusion-set": "Intrusion-Set",
    "campaign": "Campaign",
    "malware": "Malware",
    "tool": "Tool",
}
# Type spellings and fragment fields checked in OpenCTI 7.261210.0. Other
# domain objects are only used to detect cross-type collisions.
_PREVIEW_ALIAS_FRAGMENTS = {
    "Threat-Actor-Group": "ThreatActor",
    "Threat-Actor-Individual": "ThreatActor",
    "Intrusion-Set": "IntrusionSet",
    "Campaign": "Campaign",
    "Malware": "Malware",
    "Tool": "Tool",
    "Attack-Pattern": "AttackPattern",
    "Infrastructure": "Infrastructure",
    "Incident": "Incident",
}
_PREVIEW_NAME_FRAGMENTS = {
    "Report": "Report",
    "Observed-Data": "ObservedData",
    "Course-Of-Action": "CourseOfAction",
    "Organization": "Organization",
    "Indicator": "Indicator",
    "Individual": "Individual",
    "Sector": "Sector",
    "System": "System",
    "Position": "Position",
    "City": "City",
    "Country": "Country",
    "Region": "Region",
    "Vulnerability": "Vulnerability",
}
_PREVIEW_FRAGMENTS = " ".join(
    [f"... on {kind} {{ name aliases }}" for kind in sorted(set(_PREVIEW_ALIAS_FRAGMENTS.values()))]
    + [f"... on {kind} {{ name }}" for kind in _PREVIEW_NAME_FRAGMENTS.values()]
)
_PREVIEW_QUERY = (
    "query Preview($types: [String], $filters: FilterGroup!, $first: Int!, $after: ID) { "
    "stixDomainObjects(types: $types, filters: $filters, first: $first, after: $after) { "
    f"edges {{ node {{ id entity_type {_PREVIEW_FRAGMENTS} }} }} "
    "pageInfo { hasNextPage endCursor globalCount } } }"
)

_REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
# Dropped from the request when a redirect crosses origins (a browser sends
# credentials only to the origin they belong to).
_SENSITIVE_HEADERS = frozenset({"authorization", "cookie", "proxy-authorization"})

# ── Draft workspaces (#1146, ADR-0143) ───────────────────────────────────────
# OpenCTI >= 6.6.0 scopes a GraphQL request to a draft workspace with the
# `opencti-draft-id` header: the mutations then land in the draft and stay
# invisible in the knowledge base until the draft is validated there.  Verified
# on the docker/opencti-test stack (platform 7.261215.0): an identityAdd sent with
# the header answered an id, a base search (no header) did not see the object, a
# search with the header did; re-sending the same stix_id kept a single object.
# Draft workspaces appeared in OpenCTI 6.6.0 (release notes), so that is the
# minimum version; introspection is disabled on production instances, so the
# support check is the `about.version` plus the answer of the draft lookup.
DRAFT_HEADER = "opencti-draft-id"
DRAFT_MIN_VERSION = (6, 6, 0)
DRAFT_NAME_PREFIX = "ctiparsor-export-"
_DRAFT_ABOUT = "query { about { version } }"
_DRAFT_LIST = (
    "query($filters: FilterGroup!) { draftWorkspaces(first: 100, filters: $filters) { "
    "edges { node { id name } } pageInfo { globalCount } } }"
)
_DRAFT_ADD = "mutation($input: DraftWorkspaceAddInput!){ draftWorkspaceAdd(input:$input){ id name } }"
_DRAFT_ID_RE = re.compile(r"[A-Za-z0-9-]{1,64}")

# The draft id belongs to the destination origin's platform: like a credential, it
# is dropped when a redirect crosses origins.
_CROSS_ORIGIN_DROPPED = _SENSITIVE_HEADERS | {DRAFT_HEADER}

# Same policy as pipeline/web_capture.py: carrier-grade NAT (RFC 6598) is counted
# by `ipaddress` as neither private nor global, and cloud metadata endpoints sit
# inside it (100.100.100.200 on Alibaba Cloud).
_SHARED_ADDRESS_SPACE = ipaddress.ip_network("100.64.0.0/10")
_PRIVATE_NETWORKS = tuple(map(ipaddress.ip_network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")))
_BLOCKED_HOST_SUFFIXES = (".localhost", ".local", ".internal", ".intranet", ".home.arpa")
_BLOCKED_LITERAL_HOSTS = frozenset({
    "localhost",
    "metadata.google.internal",
    "169.254.169.254",
    "fd00:ec2::254",
})

# The push is a per-object GraphQL import, the way the OpenCTI worker imports a
# bundle (pycti's stix2.import_bundle / scripts/opencti_import_check.py): one
# typed mutation per object against <base>/graphql, upserting by STIX id —
# which is also what makes a second push of the same bundle a no-op at OpenCTI.
# The bundle's content is sent as it stands (hostile report content included;
# OpenCTI is the one that must escape what it renders).  Per-object refusals are
# collected, not raised: the answer is a partial result.  Only a transport
# failure (unreachable, HTTP error, oversized or hostile answer) raises, and the
# caller retries the whole push — idempotent, since every object upserts by id.
#
# The generic mutations used (opencti.graphql of platform 7.260930.0):
#   stixDomainObjectAdd(input: StixDomainObjectAddInput!)     — SDOs (type in input)
#   stixCyberObservableAdd(type, stix_id, ..., <Type>: ...)   — SCOs (value per type)
#   stixCoreRelationshipAdd(input: StixCoreRelationshipAddInput!) — relationships
#   markingDefinitionAdd / labelAdd / externalReferenceAdd    — meta objects
# The types the generic SDO add cannot carry correctly have their own mutation
# (#1092): indicatorAdd (IndicatorAddInput keeps valid_from/valid_until,
# indicator_types), groupingAdd (GroupingAddInput carries the required
# `context`), threatActorGroupAdd / threatActorIndividualAdd (the generic add
# refuses Threat-Actor), and artifacts go through stixCyberObservableAdd with
# hashes or url, the two elements OpenCTI requires of an Artifact.
# The TLP and PAP markings the platform ships are not sent: they are under the same
# well-known STIX ids, and object_marking_refs resolve against them (#1873).

_SDO_ADD = "mutation($input: StixDomainObjectAddInput!){ stixDomainObjectAdd(input:$input){ id } }"
_REPORT_ADD = "mutation($input: ReportAddInput!){ reportAdd(input:$input){ id } }"
_IDENTITY_ADD = "mutation($input: IdentityAddInput!){ identityAdd(input:$input){ id } }"
_INDICATOR_ADD = "mutation($input: IndicatorAddInput!){ indicatorAdd(input:$input){ id } }"
_GROUPING_ADD = "mutation($input: GroupingAddInput!){ groupingAdd(input:$input){ id } }"
_THREAT_ACTOR_GROUP_ADD = "mutation($input: ThreatActorGroupAddInput!){ threatActorGroupAdd(input:$input){ id } }"
_THREAT_ACTOR_INDIVIDUAL_ADD = \
    "mutation($input: ThreatActorIndividualAddInput!){ threatActorIndividualAdd(input:$input){ id } }"
_IDENTITY_CLASS = {"organization": "Organization", "individual": "Individual",
                   "system": "System", "sector": "Sector", "group": "Organization"}
_SRO_ADD = "mutation($input: StixCoreRelationshipAddInput!){ stixCoreRelationshipAdd(input:$input){ id } }"
_MARKING_ADD = "mutation($input: MarkingDefinitionAddInput!){ markingDefinitionAdd(input:$input){ id } }"
_MARKING_KNOWN = "query($id: String!){ markingDefinition(id:$id){ id } }"
_LABEL_ADD = "mutation($input: LabelAddInput!){ labelAdd(input:$input){ id } }"
_EXTREF_ADD = "mutation($input: ExternalReferenceAddInput!){ externalReferenceAdd(input:$input){ id } }"

# STIX SCO type -> (OpenCTI type, the per-type input key, the field holding the value)
_SCO_TYPES = {
    "ipv4-addr": ("IPv4-Addr", "IPv4Addr", "value"),
    "ipv6-addr": ("IPv6-Addr", "IPv6Addr", "value"),
    "domain-name": ("Domain-Name", "DomainName", "value"),
    "url": ("Url", "Url", "value"),
    "email-addr": ("Email-Addr", "EmailAddr", "value"),
    "hostname": ("Hostname", "Hostname", "value"),
    "mac-addr": ("Mac-Addr", "MacAddr", "value"),
    "autonomous-system": ("Autonomous-System", "AutonomousSystem", "number"),
    "mutex": ("Mutex", "Mutex", "name"),
    "process": ("Process", "Process", "command_line"),
    "windows-registry-key": ("Windows-Registry-Key", "WindowsRegistryKey", "key"),
    "user-agent": ("User-Agent", "UserAgent", "value"),
    "software": ("Software", "Software", "name"),
    "file": ("StixFile", "StixFile", None),          # name + hashes mapped separately
    "artifact": ("Artifact", "Artifact", None),
    "x509-certificate": ("X509-Certificate", "X509Certificate", None),
}

# The definition OpenCTI gives each level of its own TLP and PAP markings (identifier.js,
# data-initialization.js).  A marking of another origin that states a level is sent
# as this one: OpenCTI files it under the same (definition_type, definition) (#1873).
_PLATFORM_DEFINITIONS: dict[tuple[str, str], tuple[str, str, int, str]] = {
    ("tlp", "CLEAR"): ("TLP", "TLP:CLEAR", 1, "#ffffff"),
    ("tlp", "GREEN"): ("TLP", "TLP:GREEN", 2, "#2e7d32"),
    ("tlp", "AMBER"): ("TLP", "TLP:AMBER", 3, "#d84315"),
    ("tlp", "AMBER+STRICT"): ("TLP", "TLP:AMBER+STRICT", 4, "#d84315"),
    ("tlp", "RED"): ("TLP", "TLP:RED", 5, "#c62828"),
    ("pap", "WHITE"): ("PAP", "PAP:CLEAR", 1, "#ffffff"),
    ("pap", "GREEN"): ("PAP", "PAP:GREEN", 2, "#2e7d32"),
    ("pap", "AMBER"): ("PAP", "PAP:AMBER", 3, "#d84315"),
    ("pap", "RED"): ("PAP", "PAP:RED", 4, "#c62828"),
}

MAX_BUNDLE_OBJECTS = 2000       # hard cap on the objects one push may carry


class DestinationError(Exception):
    """The destination URL is refused (scheme, host, resolved address, shape).
    The message is safe for the API answer: it names the host, never a credential."""


class TokenError(Exception):
    """OPENCTI_TOKEN_FILE is unset, unreadable, not a regular file, group/other
    accessible, or empty.  The message never holds the token."""


class ResponseError(Exception):
    """The far end could not be reached, or its answer is unusable (HTTP error,
    oversized, not JSON, nested too deeply, too many redirects)."""


class DraftUnsupportedError(ResponseError):
    """The destination's OpenCTI has no draft workspaces (version < 6.6.0, or the
    draftWorkspace* fields missing): a draft export is refused explicitly — never
    silently sent to the knowledge base (ADR-0143)."""


class _PreviewBudgetExceeded(ResponseError):
    """The preview cannot start or finish more work within its limits."""


class _PreviewHostBusy(Exception):
    """The destination already has a blocking operation still in progress."""


class _PreviewUnreachable(OSError):
    """No connection to this address of the destination: nothing was sent to it."""


class _PreviewUnattributable(ResponseError):
    """OpenCTI returned a node that no requested name or alias accounts for."""


_UNATTRIBUTABLE_REASON = "OpenCTI matched a name the preview cannot attribute"
_HOST_BUSY_REASON = "the OpenCTI destination still has a lookup in progress"


def _preview_remaining(deadline: float) -> float:
    remaining = deadline - _monotonic()
    if remaining <= 0:
        raise _PreviewBudgetExceeded
    return remaining


def _preview_host(base_url: str) -> str:
    """The lowercased host of a destination URL: the key of its blocking operations."""
    try:
        return (urlsplit(base_url).hostname or "").lower()
    except ValueError:
        return ""


def _preview_io(operation: Callable[[], _T], deadline: float, host: str,
                *, take_host_slot: bool = True) -> _T:
    """Bound the caller's wait even during system DNS or a slow HTTP response.
    One operation at a time per `host`, and the global slot cap.  Both are released
    when the operation itself ends (its done callback), even if the caller gave up.

    The per-host exclusion only protects the non-interruptible DNS resolution
    (`check_url` / `_resolve_all`, run when the client is created).  An HTTP
    request is already bounded by the deadline and the socket timeouts, so it does
    not take the per-host slot: pass `take_host_slot=False` for HTTP requests.
    The client-creation call keeps the default so that a slow DNS on one host
    cannot starve the other hosts (F3).
    """
    _preview_remaining(deadline)
    host_slot_taken = False
    if take_host_slot:
        with _PREVIEW_HOSTS_LOCK:
            if host in _PREVIEW_HOSTS_BUSY:
                raise _PreviewHostBusy
            _PREVIEW_HOSTS_BUSY.add(host)
            host_slot_taken = True

    def _free_host() -> None:
        if host_slot_taken:
            with _PREVIEW_HOSTS_LOCK:
                _PREVIEW_HOSTS_BUSY.discard(host)

    if not _PREVIEW_IO_SLOTS.acquire(blocking=False):
        _free_host()
        raise _PreviewBudgetExceeded
    try:
        future = _PREVIEW_POOL.submit(operation)
    except BaseException:
        _PREVIEW_IO_SLOTS.release()
        _free_host()
        raise

    def _finished(_: Any) -> None:
        _PREVIEW_IO_SLOTS.release()
        _free_host()

    future.add_done_callback(_finished)
    try:
        result = future.result(timeout=_preview_remaining(deadline))
    except TimeoutError as exc:
        raise _PreviewBudgetExceeded from exc
    _preview_remaining(deadline)
    return result


# ── Destination URL policy ───────────────────────────────────────────────────

@dataclass(frozen=True)
class Destination:
    """A validated destination base URL, with every address its host resolved to."""
    scheme: str
    host: str                 # as written: Host header, TLS SNI, certificate check
    port: int
    ips: tuple[str, ...]      # every resolved address, each verified by check_url


def _ip_is_public(ip: str) -> bool:
    """False for every address a destination must not be: loopback, private,
    link-local, reserved, multicast, unspecified, shared (100.64.0.0/10), and
    IPv4-mapped IPv6 unwrapped first."""
    try:
        obj = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if isinstance(obj, ipaddress.IPv6Address) and obj.ipv4_mapped is not None:
        return _ip_is_public(str(obj.ipv4_mapped))
    return not (
        obj.is_private
        or obj.is_loopback
        or obj.is_link_local
        or obj.is_reserved
        or obj.is_multicast
        or obj.is_unspecified
        or obj in _SHARED_ADDRESS_SPACE
        or getattr(obj, "is_site_local", False)      # fec0::/10, IPv6 only
    )


def dev_allowlist() -> set[tuple[str, int | None]]:
    """OPENCTI_DEV_ALLOWLIST as (host, port-or-None) entries, lowercased, brackets
    stripped.  An entry without a port matches any port of that host.  Dev only:
    it exists for docker/opencti-test's 127.0.0.1:4000, and check_url still
    requires an allowlisted host to resolve to loopback only."""
    out: set[tuple[str, int | None]] = set()
    for item in (os.getenv("OPENCTI_DEV_ALLOWLIST") or "").split(","):
        item = item.strip().lower()
        if not item:
            continue
        if item.startswith("["):
            host, _, rest = item[1:].partition("]")
            port = int(rest[1:]) if rest.startswith(":") and rest[1:].isdigit() else None
        elif item.count(":") == 1:
            host, _, p = item.partition(":")
            port = int(p) if p.isdigit() else None
            if port is None:
                host = item
        else:
            host, port = item, None
        if host:
            out.add((host, port))
    return out


def _allowlisted(host: str, port: int) -> bool:
    h = host.lower()
    if h.startswith("[") and h.endswith("]"):
        h = h[1:-1]
    return any(h == ah and ap in (None, port) for ah, ap in dev_allowlist())


def _resolve_all(host: str, port: int) -> list[str]:
    """Every address the host resolves to NOW (never cached: a cached answer is
    itself a rebinding window).  A literal IP answers itself, no DNS involved."""
    if "\x00" in host:
        raise DestinationError("host contains a NUL byte")
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except (socket.gaierror, UnicodeError, OSError) as exc:
        raise DestinationError(f"cannot resolve host {host!r}") from exc
    ips: list[str] = []
    for info in infos:
        ip = str(info[4][0])
        if ip not in ips:
            ips.append(ip)
    if not ips:
        raise DestinationError(f"host {host!r} resolves to nothing")
    return ips


def _ip_is_private(ip: str) -> bool:
    """A private network's address (RFC 1918, or fc00::/7), and nothing else _ip_is_public refuses: not loopback,
    link-local or a cloud's metadata address."""
    obj = ipaddress.ip_address(ip)
    if isinstance(obj, ipaddress.IPv6Address) and obj.ipv4_mapped is not None:
        obj = obj.ipv4_mapped
    return ip.lower() not in _BLOCKED_LITERAL_HOSTS and any(
        obj.version == net.version and obj in net for net in _PRIVATE_NETWORKS)


def check_url(raw: str, *, base: bool = True, private: bool = False) -> Destination:
    """Validate a destination URL and resolve its host; raises DestinationError.

    With `base` (the administered URL): scheme + host (+ optional port) only, no
    path, query, fragment or credentials — the client appends `/graphql` itself.
    Without it (a redirect hop): any path and query are allowed, the fragment is
    dropped.  https is required, except for a dev-allowlisted host, which must
    resolve to loopback only and may then use plain http.  Every resolved
    address must be public, unless the host is dev-allowlisted (loopback only) or
    `private` says that the operator allowed this host on a private network.
    """
    if not isinstance(raw, str) or not raw.strip():
        raise DestinationError("empty URL")
    url = raw.strip()
    if "\x00" in url:
        # getaddrinfo would read a host cut at the NUL (CVE-2026-116566).
        raise DestinationError("URL contains a NUL byte")
    try:
        parts = urlsplit(url)
    except ValueError as exc:
        raise DestinationError("malformed URL") from exc
    scheme = parts.scheme.lower()
    if parts.username or parts.password:
        raise DestinationError("credentials in the URL are not allowed")
    host = (parts.hostname or "").lower()
    if not host:
        raise DestinationError("URL has no host")
    try:
        port = parts.port
    except ValueError as exc:
        raise DestinationError("invalid port") from exc
    if port is None:
        port = 443 if scheme == "https" else 80
    if base and (parts.path not in ("", "/") or parts.query or parts.fragment):
        raise DestinationError("the destination is a base URL: no path, query or fragment")
    dev = _allowlisted(host, port)
    if scheme == "https":
        pass
    elif scheme == "http" and dev:
        pass
    else:
        raise DestinationError("the destination URL must be https "
                               "(http only for a dev-allowlisted loopback host)")
    if host in _BLOCKED_LITERAL_HOSTS or not private and any(host.endswith(s) for s in _BLOCKED_HOST_SUFFIXES):
        raise DestinationError(f"host {host!r} is never an export destination")
    ips = _resolve_all(host, port)
    if dev:
        for ip in ips:
            if not ipaddress.ip_address(ip).is_loopback:
                raise DestinationError(f"a dev-allowlisted destination must resolve to loopback only, "
                                       f"and {host!r} also resolves to {ip}")
    else:
        for ip in ips:
            if not (_ip_is_public(ip) or private and _ip_is_private(ip)):
                raise DestinationError(f"host {host!r} resolves to a non-public address")
    return Destination(scheme=scheme, host=host, port=port, ips=tuple(ips))


def _netloc(dest: Destination) -> str:
    host = f"[{dest.host}]" if ":" in dest.host else dest.host
    default = 443 if dest.scheme == "https" else 80
    return host if dest.port == default else f"{host}:{dest.port}"


def _cross_origin(a: str, b: str) -> bool:
    pa, pb = urlsplit(a), urlsplit(b)
    return (pa.scheme.lower(), (pa.hostname or "").lower(), pa.port or (443 if pa.scheme == "https" else 80)) != \
           (pb.scheme.lower(), (pb.hostname or "").lower(), pb.port or (443 if pb.scheme == "https" else 80))


# ── The pinned transport ─────────────────────────────────────────────────────

def _read_capped(resp: http.client.HTTPResponse, cap: int) -> bytes:
    """Read the body while it streams, under `cap` bytes, without trusting
    Content-Length: one byte past the cap aborts the read."""
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = resp.read(min(_READ_CHUNK, cap + 1 - total))
        if not chunk:
            break
        chunks.append(chunk)
        total += len(chunk)
        if total > cap:
            raise ResponseError(f"the answer exceeds the {cap} byte cap")
    return b"".join(chunks)


def tls_context() -> ssl.SSLContext:
    """Python's default checks, with TLS 1.2 as the oldest version whatever the system allows."""
    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    return context


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPS to the ORIGIN hostname (SNI and certificate check against it), dialed
    to `dial_ip`, an address check_url has just verified."""

    def __init__(self, dial_ip: str, *, hostname: str, port: int, timeout: float, context: ssl.SSLContext,
                 cert_sha256: str | None = None):
        super().__init__(hostname, port, timeout=timeout, context=context)
        self._dial_ip = dial_ip
        self._own_context = context          # our own reference: typeshed hides _context
        self._cert_sha256 = cert_sha256.lower() if cert_sha256 is not None else None

    def connect(self) -> None:
        """Dial the verified IP and wrap the socket in TLS; Host/SNI keep the hostname."""
        sock = socket.create_connection((self._dial_ip, self.port), timeout=self.timeout)
        try:
            wrapped = self._own_context.wrap_socket(sock, server_hostname=self.host)
            if self._cert_sha256 is not None:
                der = wrapped.getpeercert(binary_form=True)
                if not der:
                    wrapped.close()
                    raise ssl.SSLError("peer presented no certificate for SHA-256 verification")
                actual = hashlib.sha256(der).hexdigest().lower()
                if not hmac.compare_digest(actual, self._cert_sha256):
                    wrapped.close()
                    raise ssl.SSLCertVerificationError(
                        f"peer certificate SHA-256 {actual} does not match pinned {self._cert_sha256}"
                    )
            self.sock = wrapped
        except BaseException:
            sock.close()
            raise


class _PinnedHTTPConnection(http.client.HTTPConnection):
    """Plain http (dev allowlist only), dialed to the verified `dial_ip`."""

    def __init__(self, dial_ip: str, *, hostname: str, port: int, timeout: float):
        super().__init__(hostname, port, timeout=timeout)
        self._dial_ip = dial_ip

    def connect(self) -> None:
        """Dial the verified IP over plain TCP (dev allowlist only)."""
        self.sock = socket.create_connection((self._dial_ip, self.port), timeout=self.timeout)


def _cut_after(sock: socket.socket, seconds: float, late: Event) -> Timer:
    """Shut `sock` down in `seconds` and set `late`, unless the returned timer is cancelled
    first.  A socket timeout alone starts again at every byte received."""
    def _cut() -> None:
        late.set()
        with suppress(OSError):
            sock.shutdown(socket.SHUT_RDWR)

    alarm = Timer(seconds, _cut)
    alarm.daemon = True
    alarm.start()
    return alarm


class _PinnedTransport(httpx.BaseTransport):
    """httpx transport whose socket dials `ip` (verified by check_url) while the
    request URL keeps the original hostname for Host, SNI and the certificate
    check.  The response body is read under the byte cap inside handle_request."""

    def __init__(self, *, scheme: str, ip: str, port: int, max_response_bytes: int, ssl_context: ssl.SSLContext | None,
                 deadline: float | None = None, cert_sha256: str | None = None):
        self._scheme = scheme
        self._ip = ip
        self._port = port
        self._cap = max_response_bytes
        self._ssl_context = ssl_context
        self._deadline = deadline
        self._cert_sha256 = cert_sha256

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        """Send the request through the pinned connection; read the body under the byte cap."""
        timeouts = request.extensions.get("timeout") or {}
        connect_t = float(timeouts.get("connect", 10.0))
        read_t = float(timeouts.get("read", 30.0))
        host = request.url.host
        port = request.url.port or (443 if request.url.scheme == "https" else 80)
        path = request.url.raw_path.decode("ascii")
        if self._scheme == "https":
            context = self._ssl_context
            if context is None:                       # only possible for plain http, refused here
                raise ResponseError("https needs an SSL context")
            conn: http.client.HTTPConnection = _PinnedHTTPSConnection(
                self._ip, hostname=host, port=port, timeout=connect_t, context=context,
                cert_sha256=self._cert_sha256)
        else:
            conn = _PinnedHTTPConnection(self._ip, hostname=host, port=port, timeout=connect_t)
        alarm = None
        late = Event()
        try:
            if self._deadline is not None:
                # Socket timeouts alone reset on each received fragment. Interrupt
                # the socket at the preview deadline even during header parsing.
                try:
                    conn.connect()
                except OSError as exc:
                    raise _PreviewUnreachable(f"{type(exc).__name__}: {exc}") from exc
                sock = conn.sock
                if sock is None:
                    raise ResponseError("the connection has no socket")

                def _interrupt(connected: socket.socket = sock) -> None:
                    with suppress(OSError):
                        connected.shutdown(socket.SHUT_RDWR)

                alarm = Timer(_preview_remaining(self._deadline), _interrupt)
                alarm.daemon = True
                alarm.start()
            else:
                try:
                    conn.connect()
                except OSError as exc:
                    exc.never_sent = True   # type: ignore[attr-defined]  # the push may try again (#1556)
                    raise
            conn.request(request.method, path, body=request.content,
                         headers={k: v for k, v in request.headers.items()})
            # Kept here: http.client drops conn.sock once it has read "Connection: close".
            push_sock = conn.sock if self._deadline is None else None
            if push_sock is not None:
                alarm = _cut_after(push_sock, read_t, late)
            resp = conn.getresponse()
            if self._deadline is not None:
                encodings = resp.headers.get_all("Content-Encoding", [])
                if any(value.strip().lower() != "identity" for value in encodings):
                    raise ResponseError("compressed preview response refused")
            if conn.sock is not None:
                conn.sock.settimeout(read_t)
            if push_sock is not None and alarm is not None:
                alarm.cancel()
                push_sock.settimeout(read_t)
                alarm = _cut_after(push_sock, read_t, late)
            body = _read_capped(resp, self._cap)
            if late.is_set():
                raise ResponseError(f"the answer did not arrive within {read_t:g} s")
            if self._deadline is not None:
                # A preview answer shorter than its own Content-Length was cut off in
                # transit: it is not an empty answer. The push reader is unchanged.
                declared = resp.headers.get("Content-Length")
                if declared is not None and (not declared.isdigit() or int(declared) != len(body)):
                    raise ResponseError("the preview answer is shorter than its Content-Length")
            status, headers = resp.status, resp.getheaders()
        except (OSError, http.client.HTTPException) as exc:
            # Our own cut, seen by TLS or a chunked body as a broken connection.  The request
            # was sent and may have been accepted: not an error that may be sent again.
            if late.is_set():
                raise ResponseError(f"the answer did not arrive within {read_t:g} s") from exc
            raise
        finally:
            if alarm is not None:
                alarm.cancel()
            conn.close()
        # As bytes: http.client reads the headers as latin-1, httpx would encode them as ASCII.
        raw_headers = [(k.encode("latin-1"), v.encode("latin-1")) for k, v in headers]
        return httpx.Response(status, headers=raw_headers, content=body, request=request)


# ── Bounded parsing of the answer ────────────────────────────────────────────

def _reject_constant(name: str) -> Any:
    raise ValueError(f"{name} is not valid JSON")


def _unique_json_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON field")
        result[key] = value
    return result


def _depth(value: Any) -> int:
    """The nesting depth of a parsed JSON value, measured iteratively (a hostile
    answer must not blow the recursion limit while being measured)."""
    deepest = 0
    stack = [(value, 1)]
    while stack:
        node, d = stack.pop()
        if d > deepest:
            deepest = d
        if isinstance(node, dict):
            stack.extend((v, d + 1) for v in node.values())
        elif isinstance(node, list):
            stack.extend((v, d + 1) for v in node)
    return deepest


def parse_json_bounded(data: bytes, *, max_depth: int = MAX_JSON_DEPTH, reject_duplicates: bool = False) -> Any:
    """Parse the answer of OpenCTI: UTF-8 JSON, no NaN/Infinity, depth bounded.
    Raises ResponseError; the value is data, never executed."""
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ResponseError("the answer is not UTF-8") from exc
    try:
        value = json.loads(text, parse_constant=_reject_constant,
                           object_pairs_hook=_unique_json_object if reject_duplicates else None)
    except (ValueError, RecursionError) as exc:
        raise ResponseError("the answer is not JSON") from exc
    if _depth(value) > max_depth:
        raise ResponseError(f"the answer is nested deeper than {max_depth}")
    return value


# ── The token file ───────────────────────────────────────────────────────────

def read_token() -> str:
    """The OpenCTI API token, read from OPENCTI_TOKEN_FILE at each call.  The file
    must be a regular file with no group/other permission bits (chmod 600) and a
    non-empty first line.  Raises TokenError; the token is never logged and never
    appears in an exception message."""
    path = (os.getenv("OPENCTI_TOKEN_FILE") or "").strip()
    if not path:
        raise TokenError("OPENCTI_TOKEN_FILE is not set")
    try:
        info = os.stat(path)
    except OSError as exc:
        raise TokenError(f"OPENCTI_TOKEN_FILE cannot be read: {exc.strerror or 'error'}") from None
    if not stat.S_ISREG(info.st_mode):
        raise TokenError("OPENCTI_TOKEN_FILE is not a regular file")
    if info.st_mode & 0o077:
        raise TokenError("OPENCTI_TOKEN_FILE is accessible to group or others (chmod 600)")
    try:
        with open(path, encoding="utf-8") as handle:
            token = handle.read().strip()
    except (OSError, UnicodeDecodeError) as exc:
        raise TokenError(f"OPENCTI_TOKEN_FILE cannot be read: {exc}") from None
    if not token:
        raise TokenError("OPENCTI_TOKEN_FILE is empty")
    return token


# ── The client ───────────────────────────────────────────────────────────────

def _octi_type(stix_type: str) -> str:
    """`attack-pattern` -> `Attack-Pattern` (OpenCTI's type spelling)."""
    return "-".join(w[:1].upper() + w[1:] for w in stix_type.split("-"))


def _version_tuple(version: str) -> tuple[int, int, int] | None:
    """`7.261215.0` -> (7, 261215, 0); a missing patch component counts as 0."""
    match = re.match(r"(\d+)\.(\d+)(?:\.(\d+))?", version.strip())
    if not match:
        return None
    return (int(match.group(1)), int(match.group(2)), int(match.group(3) or 0))


def _marking_refs(obj: dict) -> list[Any]:
    """`object_marking_refs` as a list: a bare string (a malformed bundle) is one id, not its characters."""
    refs = obj.get("object_marking_refs") or []
    return [refs] if isinstance(refs, str) else list(refs)


def _common_input(obj: dict) -> dict:
    """The fields every import input shares, taken from a STIX object as it stands."""
    inp: dict[str, Any] = {"stix_id": obj.get("id"), "update": True}
    if obj.get("created_by_ref"):
        inp["createdBy"] = obj["created_by_ref"]
    if obj.get("object_marking_refs"):
        inp["objectMarking"] = _marking_refs(obj)
    if obj.get("labels"):
        inp["objectLabel"] = list(obj["labels"])
    if obj.get("external_references"):
        inp["externalReferences"] = [r.get("url") or r.get("external_id") for r in obj["external_references"]]
    if obj.get("created"):
        inp["created"] = obj["created"]
    if obj.get("modified"):
        inp["modified"] = obj["modified"]
    if obj.get("confidence") is not None:
        inp["confidence"] = obj["confidence"]
    return inp


def _str_list(value: Any) -> list[str]:
    """A STIX list field as a list of strings: a bare string (a malformed bundle)
    is the single element, never iterated into characters."""
    if isinstance(value, str):
        return [value]
    return [str(x) for x in value]


def _individual_threat_actor(actor_types: Any) -> bool:
    if isinstance(actor_types, str):
        actor_types = [actor_types]
    return any(str(value).lower() == "individual" for value in actor_types or [])


def _threat_actor_types(obj: dict) -> Any:
    """The STIX 2.1 `threat_actor_types` (plural, §4.17) of a threat-actor.
    The legacy singular key is honoured only as a fallback (#1262): a malformed
    bundle carrying it keeps its class instead of losing the property."""
    value = obj.get("threat_actor_types")
    if value is None:
        value = obj.get("threat_actor_type")
    return value


def preview_entity_type(obj: dict) -> str | None:
    """The concrete OpenCTI type the push would use, if covered by preview."""
    kind = obj["type"]
    if kind == "threat-actor":
        actor_types = _threat_actor_types(obj)
        if actor_types is not None and not isinstance(actor_types, (str, list)):
            return None
        if _individual_threat_actor(actor_types):
            return "Threat-Actor-Individual"
    return _PREVIEW_TYPES.get(kind)


def _shipped_by_platform(obj: dict) -> bool:
    """Is this marking one the platform ships (its id is one of the nine of `_KNOWN_MARKINGS`)?"""
    marking_id = obj.get("id")
    return isinstance(marking_id, str) and marking_id in _KNOWN_MARKINGS


def _marking_input(obj: dict) -> dict | None:
    """The MarkingDefinitionAddInput of a marking the platform does not ship (#1873),
    or None when its level or its definition cannot be read.  Only the fields of the
    input are built: an untrusted bundle may hold anything else in the object."""
    inp: dict[str, Any] = {"stix_id": obj.get("id"), "update": True}
    if obj.get("created"):
        inp["created"] = obj["created"]
    if obj.get("modified"):
        inp["modified"] = obj["modified"]
    definition = obj.get("definition")
    states = _marking_states(obj)
    if len(states) > 1:
        return None                                # half of a restriction is never dropped silently
    if states:
        statement = definition.get("statement") if isinstance(definition, dict) else None
        if isinstance(statement, str) and statement.strip() and _level_in(statement) is None:
            return None                            # says more than its level: sending the level alone drops it
        own_type, own_text, order, color = _PLATFORM_DEFINITIONS[next(iter(states))]
        inp.update(definition_type=own_type, definition=own_text, x_opencti_order=order, x_opencti_color=color)
        return inp
    if _looks_like_level(obj):
        return None                                # presents itself as a TLP or a PAP, and states no level
    definition_type = obj.get("definition_type")
    if not isinstance(definition_type, str) or not definition_type:
        definition_type = "statement"
    text = definition.get(definition_type) if isinstance(definition, dict) else None
    if not isinstance(text, str) or not text:
        text = obj.get("name")
    if not isinstance(text, str) or not text:
        return None
    inp.update(definition_type=definition_type, definition=text, x_opencti_order=0)
    return inp


def _mutation_for(obj: dict) -> tuple[str, dict] | None:
    """(query, variables) importing one STIX object, or None when the type is not
    one this MVP imports (the caller records it as refused — a partial result,
    never a silent drop)."""
    t = obj.get("type")
    if t == "marking-definition":
        if _shipped_by_platform(obj):
            return None                            # shipped by the platform, same id
        inp = _marking_input(obj)
        return None if inp is None else (_MARKING_ADD, {"input": inp})
    if t == "label":
        return _LABEL_ADD, {"input": {**_common_input(obj), "value": obj.get("value", ""),
                                      "color": obj.get("color", "#ffffff")}}
    if t == "external-reference":
        return _EXTREF_ADD, {"input": {**_common_input(obj), "source_name": obj.get("source_name", ""),
                                       "url": obj.get("url"), "external_id": obj.get("external_id"),
                                       "description": obj.get("description")}}
    if t == "relationship":
        return _SRO_ADD, {"input": {**_common_input(obj),
                                    "fromId": obj.get("source_ref"), "toId": obj.get("target_ref"),
                                    "relationship_type": obj.get("relationship_type"),
                                    "description": obj.get("description"),
                                    "start_time": obj.get("start_time"), "stop_time": obj.get("stop_time")}}
    if t in _SCO_TYPES:
        octi_type, key, value_field = _SCO_TYPES[t]
        sub: dict[str, Any] = {}
        if value_field and obj.get(value_field) is not None:
            sub[value_field] = obj[value_field]
        if t == "file":
            if obj.get("name"):
                sub["name"] = obj["name"]
            if obj.get("hashes"):
                # StixFileAddInput.hashes is [HashInput{algorithm, hash}] — STIX gives a map
                sub["hashes"] = [{"algorithm": k, "hash": v} for k, v in obj["hashes"].items()]
        if t == "artifact":
            # ArtifactAddInput requires hashes or url (#1092): an artifact with
            # neither is refused by the platform, so it is refused here, without
            # a call.
            if obj.get("url"):
                sub["url"] = obj["url"]
            if obj.get("hashes"):
                sub["hashes"] = [{"algorithm": k, "hash": v} for k, v in obj["hashes"].items()]
            if obj.get("mime_type"):
                sub["mime_type"] = obj["mime_type"]
            if obj.get("payload_bin"):
                sub["payload_bin"] = obj["payload_bin"]
            if not (sub.get("hashes") or sub.get("url")):
                return None
        if not sub:
            return None
        common = _common_input(obj)
        common.pop("confidence", None)
        # per-type input key as a mutation argument, plus the shared fields
        args = ", ".join(f"${k}: {v}" for k, v in
                         [("type", "String!"), ("stix_id", "StixId"), (key, f"{key}AddInput"),
                          ("createdBy", "String"), ("objectMarking", "[String]"), ("objectLabel", "[String]"),
                          ("update", "Boolean")])
        arg_values = {"type": octi_type, "stix_id": obj.get("id"), key: sub, "update": True,
                      "createdBy": common.get("createdBy"), "objectMarking": common.get("objectMarking"),
                      "objectLabel": common.get("objectLabel")}
        fields = ", ".join(f"{k}: ${k}" for k in arg_values)
        return f"mutation({args}){{ stixCyberObservableAdd({fields}){{ id }} }}", arg_values
    if t == "identity":
        # the generic SDO add has no identity_class; identities need the typed mutation
        name = obj.get("name")
        if not name:
            return None
        inp = _common_input(obj)
        inp.update({"type": _IDENTITY_CLASS.get(str(obj.get("identity_class", "")).lower(), "Organization"),
                    "name": name})
        if obj.get("description"):
            inp["description"] = obj["description"]
        return _IDENTITY_ADD, {"input": inp}
    if isinstance(t, str) and t not in ("bundle", "sighting", "observed-data"):
        inp = _common_input(obj)
        name = obj.get("name")
        if t == "indicator":
            # IndicatorAddInput, not the generic SDO add: the generic input drops
            # valid_from/valid_until and indicator_types (#1092).
            pattern = obj.get("pattern")
            if not pattern:
                return None                        # indicatorAdd requires a pattern
            inp["pattern"] = pattern
            inp["pattern_type"] = obj.get("pattern_type") or "stix"
            inp["name"] = name or pattern
            if obj.get("description"):
                inp["description"] = obj["description"]
            if obj.get("valid_from"):
                inp["valid_from"] = obj["valid_from"]
            if obj.get("valid_until"):
                inp["valid_until"] = obj["valid_until"]
            if obj.get("indicator_types"):
                inp["indicator_types"] = _str_list(obj["indicator_types"])
            if obj.get("kill_chain_phases"):
                inp["killChainPhases"] = [p.get("phase_name", "") for p in obj["kill_chain_phases"]
                                          if isinstance(p, dict)]
            return _INDICATOR_ADD, {"input": inp}
        if t == "grouping":
            # GroupingAddInput carries the `context` the generic add lacks (#1092).
            if not name or not obj.get("context"):
                return None                        # groupingAdd requires name and context
            inp["name"] = name
            inp["context"] = obj["context"]
            if obj.get("description"):
                inp["description"] = obj["description"]
            if obj.get("content"):
                inp["content"] = obj["content"]
            if obj.get("object_refs"):
                inp["objects"] = _str_list(obj["object_refs"])
            return _GROUPING_ADD, {"input": inp}
        if t == "threat-actor":
            # The generic add refuses Threat-Actor ("not available resolution"):
            # the STIX class picks the mutation, group or individual (#1092).
            if not name:
                return None
            inp["name"] = name
            if obj.get("description"):
                inp["description"] = obj["description"]
            if obj.get("aliases"):
                inp["aliases"] = _str_list(obj["aliases"])
            actor_types = _threat_actor_types(obj) or []
            if isinstance(actor_types, str):
                actor_types = [actor_types]
            if actor_types:
                inp["threat_actor_types"] = [str(x) for x in actor_types]
            for key in ("roles", "goals", "sophistication", "resource_level", "primary_motivation",
                        "secondary_motivations", "personal_motivations", "first_seen", "last_seen"):
                if obj.get(key):
                    inp[key] = obj[key]
            mutation = (_THREAT_ACTOR_INDIVIDUAL_ADD if _individual_threat_actor(actor_types)
                        else _THREAT_ACTOR_GROUP_ADD)
            return mutation, {"input": inp}
        if not name:
            return None                            # stixDomainObjectAdd requires a name
        inp["name"] = name
        if obj.get("description"):
            inp["description"] = obj["description"]
        if obj.get("object_refs"):
            inp["objects"] = [str(r) for r in obj["object_refs"]]
        if t == "report":
            if not obj.get("published"):
                return None
            inp["published"] = obj["published"]
            if "report_types" in obj:
                inp["report_types"] = obj["report_types"]
            return _REPORT_ADD, {"input": inp}
        inp["type"] = _octi_type(t)
        if obj.get("aliases"):
            inp["aliases"] = list(obj["aliases"])
        if obj.get("pattern"):
            inp["pattern"] = obj["pattern"]
        if obj.get("pattern_type"):
            inp["pattern_type"] = obj["pattern_type"]
        if obj.get("kill_chain_phases"):
            inp["killChainPhases"] = [p.get("phase_name", "") for p in obj["kill_chain_phases"]
                                      if isinstance(p, dict)]
        return _SDO_ADD, {"input": inp}
    return None


def _first_error(answer: dict) -> str:
    """The first message of a GraphQL answer's `errors`, whatever shape the
    destination gave it: a malformed list is quoted, never indexed (#1550)."""
    errors = answer.get("errors")
    first = errors[0] if isinstance(errors, list) and errors else errors
    return str(first.get("message") if isinstance(first, dict) and "message" in first else first)


def _field(answer: Any, *path: str) -> Any:
    """The value at `path` in an answer, None when a level is absent or null.
    Raises ResponseError when a level is not an object (#1550)."""
    value = answer
    for key in path:
        if value is None:
            return None
        if not isinstance(value, dict):
            raise ResponseError(f"the destination's answer is malformed at {key!r}")
        value = value.get(key)
    return value


class OpenCTIClient:
    """One export destination: `push_bundle` imports the bundle object by object
    (one typed GraphQL mutation per object, upserting by STIX id), with redirects
    followed by hand and re-validated.  Timeouts and caps come from the
    environment (OPENCTI_TIMEOUT_S, OPENCTI_MAX_RESPONSE_BYTES, OPENCTI_MAX_REDIRECTS)
    unless given."""

    def __init__(self, base_url: str, *, token: str,
                 timeout_s: float | None = None, max_response_bytes: int | None = None,
                 max_redirects: int | None = None):
        self._dest = check_url(base_url)
        self._token = token
        self._timeout_s = timeout_s if timeout_s is not None \
            else env_float("OPENCTI_TIMEOUT_S", default=DEFAULT_TIMEOUT_S)
        self._cap = max_response_bytes if max_response_bytes is not None \
            else env_int("OPENCTI_MAX_RESPONSE_BYTES", default=DEFAULT_MAX_RESPONSE_BYTES)
        self._max_redirects = max_redirects if max_redirects is not None \
            else env_int("OPENCTI_MAX_REDIRECTS", default=DEFAULT_MAX_REDIRECTS)
        self._ssl_context = tls_context()
        # The address that answered the preview: its next requests start with it.
        self._preview_ip: str | None = None

    def _post(self, dest: Destination, ip: str, path: str, body: bytes, headers: dict[str, str],
              *, deadline: float | None = None, dial_s: float = 10.0) -> httpx.Response:
        """One HTTP attempt to the verified `ip` of `dest`.  The request URL keeps
        the hostname, so Host, SNI and the certificate check use it; only the dial
        address is the pinned ip."""
        transport = _PinnedTransport(scheme=dest.scheme, ip=ip, port=dest.port, max_response_bytes=self._cap,
                                     ssl_context=self._ssl_context if dest.scheme == "https" else None,
                                     deadline=deadline)
        url = urlunsplit((dest.scheme, _netloc(dest), path, "", ""))
        window = self._timeout_s if deadline is None else min(self._timeout_s, _preview_remaining(deadline))
        timeout = httpx.Timeout(window, connect=min(dial_s, window))
        with httpx.Client(transport=transport, follow_redirects=False, timeout=timeout) as client:
            return client.post(url, content=body, headers=headers)

    def graphql(self, query: str, variables: dict, *, deadline: float | None = None,
                extra_headers: dict[str, str] | None = None) -> Any:
        """One GraphQL call to <base>/graphql with the token as a bearer, following
        redirects by hand: each hop's URL is re-checked by check_url (DNS
        re-resolved, every address re-verified), and the sensitive headers are
        dropped on a cross-origin hop.  `extra_headers` (e.g. the draft id) rides
        on the same-origin hops only.  Returns the bounded, parsed answer; raises
        ResponseError when the call could not be made or the answer is unusable.
        For a preview (deadline set), send the request once, to the first address that
        accepts a connection, and refuse all redirects."""
        body = json.dumps({"query": query, "variables": variables}).encode("utf-8")
        headers = {
            "Authorization": f"Bearer {self._token}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        if deadline is not None:
            headers["Accept-Encoding"] = "identity"
        if extra_headers:
            headers.update(extra_headers)
        url = urlunsplit((self._dest.scheme, _netloc(self._dest), "/graphql", "", ""))
        hops = self._max_redirects + 1 if deadline is None else 1
        for _hop in range(hops):
            if deadline is None:
                try:
                    dest = check_url(url, base=False)   # re-validate every push hop
                except DestinationError as exc:
                    raise ResponseError(str(exc)) from None
            else:
                dest = self._dest                      # validated and pinned on preview entry
            target = urlsplit(url)
            path = (target.path or "/") + (f"?{target.query}" if target.query else "")
            resp: httpx.Response | None = None
            last_error: Exception | None = None
            ips = sorted(dest.ips, key=lambda ip: ip != self._preview_ip)
            for tried, ip in enumerate(ips, start=1):
                if deadline is not None and last_error and not isinstance(last_error, _PreviewUnreachable):
                    break  # the preview does not send a request twice
                dial_s = _PREVIEW_DIAL_S if deadline is not None and tried < len(ips) else 10.0
                try:
                    resp = self._post(dest, ip, path, body, headers, deadline=deadline, dial_s=dial_s)
                    if deadline is not None:
                        self._preview_ip = ip
                    last_error = None
                    break
                except (OSError, http.client.HTTPException, ssl.SSLError, httpx.HTTPError) as exc:
                    last_error = exc
                except (ValueError, httpx.InvalidURL) as exc:
                    raise ResponseError(f"the destination gave an unusable URL: {type(exc).__name__}") from exc
            if resp is None:
                cause = last_error.__cause__ if isinstance(last_error, _PreviewUnreachable) else last_error
                raise ResponseError(f"cannot reach the destination: {type(cause).__name__}") from last_error
            if resp.status_code in _REDIRECT_STATUSES:
                if deadline is not None:
                    raise ResponseError("redirect refused")
                location = resp.headers.get("location")
                if not location:
                    raise ResponseError(f"HTTP {resp.status_code} without a Location header")
                try:
                    new_url = urljoin(url, location)
                    if urlsplit(new_url).fragment:
                        new_url = urlunsplit(urlsplit(new_url)[:4] + ("",))
                    cross_origin = _cross_origin(url, new_url)
                except ValueError as exc:
                    # a hostile Location (bad IPv6 literal, port out of range) is a refusal, not a 500
                    raise ResponseError("the destination sent a malformed Location header") from exc
                if cross_origin:
                    headers = {k: v for k, v in headers.items() if k.lower() not in _CROSS_ORIGIN_DROPPED}
                url = new_url
                continue
            if resp.status_code != 200:
                raise ResponseError(f"HTTP {resp.status_code} from the destination")
            return parse_json_bounded(resp.content, reject_duplicates=deadline is not None)
        raise ResponseError(f"more than {self._max_redirects} redirects")

    def platform_version(self) -> str:
        """The destination's OpenCTI version (`about.version`), e.g. `7.261215.0`."""
        answer = self.graphql(_DRAFT_ABOUT, {})
        try:
            version = answer["data"]["about"]["version"]
        except (KeyError, TypeError) as exc:
            raise ResponseError("the destination did not answer about.version") from exc
        if not isinstance(version, str) or not version.strip():
            raise ResponseError("the destination did not answer about.version")
        return version

    def ensure_draft(self, name: str) -> dict:
        """The draft workspace `name` of this destination, created when absent.

        Returns {"id", "name", "created"}.  Idempotent: an existing workspace with
        exactly that name is reused, so a second export of the same bundle never
        creates a second draft.  Raises DraftUnsupportedError when the platform
        has no draft workspaces (OpenCTI < 6.6.0, or the draftWorkspace* fields
        missing — introspection is off on production instances, so the support
        check is the `about.version` and then the answer of the draft lookup): a
        draft export is then refused explicitly, never sent to the base.
        """
        if not isinstance(name, str) or not name or len(name) > 128 \
                or not name.isprintable() or "\x00" in name:
            raise ResponseError("invalid draft name")
        version = self.platform_version()
        parsed = _version_tuple(version)
        if parsed is None or parsed < DRAFT_MIN_VERSION:
            raise DraftUnsupportedError(
                f"the destination runs OpenCTI {version}: draft workspaces need OpenCTI >= "
                f"{'.'.join(str(part) for part in DRAFT_MIN_VERSION)}; the draft export was "
                "refused and nothing was sent to the knowledge base"
            )
        answer = self.graphql(_DRAFT_LIST, {"filters": {
            "mode": "and", "filterGroups": [],
            "filters": [{"key": ["name"], "operator": "eq", "mode": "or", "values": [name]}],
        }})
        if not isinstance(answer, dict):
            raise ResponseError("the draft lookup answer is not a GraphQL object")
        if answer.get("errors"):
            # A build without the draft fields answers "Cannot query field ...": same refusal.
            reason = self._masked(_first_error(answer))[:200]
            raise DraftUnsupportedError(f"the destination has no draft workspaces: {reason}")
        edges = _field(answer, "data", "draftWorkspaces", "edges") or []
        if not isinstance(edges, list):
            raise ResponseError("the destination's answer is malformed at 'edges'")
        for edge in edges:
            found = _field(edge, "node", "id")
            if _field(edge, "node", "name") == name and isinstance(found, str) and found:
                return {"id": found, "name": name, "created": False}
        added = self.graphql(_DRAFT_ADD, {"input": {"name": name}})
        if not isinstance(added, dict) or added.get("errors"):
            reason = _first_error(added) if isinstance(added, dict) else "the answer is not a GraphQL object"
            raise ResponseError(f"the destination refused the draft creation: {self._masked(reason)[:200]}")
        draft_id = _field(added, "data", "draftWorkspaceAdd", "id")
        if not isinstance(draft_id, str) or not draft_id:
            raise ResponseError("the destination created no draft id")
        return {"id": draft_id, "name": name, "created": True}

    def _masked(self, text: str) -> str:
        """`text` without the token, in case the destination echoes it.  Applied
        before any truncation, which could otherwise keep a part of it."""
        return text.replace(self._token, "[token]")

    def draft_url(self, draft_id: str) -> str:
        """The platform UI page of a draft workspace: <base>/dashboard/drafts/<id>."""
        return urlunsplit((self._dest.scheme, _netloc(self._dest), f"/dashboard/drafts/{draft_id}", "", ""))

    def _holds_marking(self, marking_id: str, extra_headers: dict[str, str] | None) -> bool:
        """Does the destination already hold this marking?  No when its answer does not say so."""
        answer = self.graphql(_MARKING_KNOWN, {"id": marking_id}, extra_headers=extra_headers)
        data = answer.get("data") if isinstance(answer, dict) and not answer.get("errors") else None
        known = data.get("markingDefinition") if isinstance(data, dict) else None
        return isinstance(known, dict) and bool(known.get("id"))

    def push_bundle(self, bundle: bytes, *, draft_id: str | None = None) -> dict:
        """Import every object of the bundle, one typed mutation each, meta objects
        and containers before relationships.  Returns the partial result:
        {"objects": N, "imported": [ids], "skipped": [{id,type,reason}],
         "refused": [{id,type,error}]} — a mutation answered null (or without an
        id) is a refusal, counted in `refused` with its reason, never an import
        (#1092).  Raises ResponseError only on a transport failure — the caller
        then retries the whole push, which is idempotent (every object upserts
        by STIX id, so a re-push adds no duplicate).

        With `draft_id`, every mutation carries the `opencti-draft-id` header, so
        OpenCTI applies it inside that draft workspace instead of the knowledge
        base (ADR-0143): nothing reaches the base until the draft is validated
        there.  The id is shape-checked (a header value is never taken raw)."""
        extra_headers: dict[str, str] | None = None
        if draft_id is not None:
            if not _DRAFT_ID_RE.fullmatch(draft_id):
                raise ResponseError("invalid draft id")
            extra_headers = {DRAFT_HEADER: draft_id}
        parsed = parse_json_bounded(bundle)
        if (not isinstance(parsed, dict) or parsed.get("type") != "bundle"
                or not isinstance(parsed.get("objects"), list)):
            raise ResponseError("not a STIX bundle")
        objects = parsed["objects"]
        if len(objects) > MAX_BUNDLE_OBJECTS:
            raise ResponseError(f"the bundle holds {len(objects)} objects, above the cap of {MAX_BUNDLE_OBJECTS}")

        def rank(o: dict) -> int:
            """Import order: markings, then labels, relationships and sightings last."""
            t = o.get("type")
            if t == "marking-definition":
                return -1                              # before any object that can carry one
            if t in ("relationship", "sighting"):
                return 2
            if t in ("label", "external-reference"):
                return 0
            return 1

        result: dict[str, Any] = {"objects": len(objects), "imported": [], "skipped": [], "refused": []}
        # Ids of the markings the destination does not hold after this push.  OpenCTI ignores an
        # unresolved objectMarking id, so an object carrying one would be created unrestricted:
        # such an object is refused too (#1873).
        refused_markings: set[str] = set()

        def refuse(obj: dict, error: str) -> None:
            """Record one refused object, and a refused marking the destination does not hold."""
            result["refused"].append({"id": obj.get("id"), "type": obj.get("type"), "error": error})
            marking_id = obj.get("id")
            # A token without the right to write markings is refused one the destination already holds.
            if (obj.get("type") == "marking-definition" and isinstance(marking_id, str)
                    and not self._holds_marking(marking_id, extra_headers)):
                refused_markings.add(marking_id)

        for obj in sorted(objects, key=rank):          # stable: bundle order within a rank
            if not isinstance(obj, dict):
                result["refused"].append({"id": None, "type": None, "error": "not an object"})
                continue
            if any(isinstance(ref, str) and ref in refused_markings for ref in _marking_refs(obj)):
                refuse(obj, "one of its markings was not imported")
                continue
            built = _mutation_for(obj)
            if built is None:
                if obj.get("type") == "marking-definition" and _shipped_by_platform(obj):
                    result["skipped"].append({"id": obj.get("id"), "type": obj.get("type"),
                                              "reason": "marking shipped by the platform"})
                elif obj.get("type") == "marking-definition":
                    refuse(obj, "the marking's level or definition cannot be read")
                else:
                    result["refused"].append({"id": obj.get("id"), "type": obj.get("type"),
                                              "error": "unsupported type or missing required field"})
                continue
            query, variables = built
            # a transport failure raises and the caller retries the whole push
            answer = self.graphql(query, variables, extra_headers=extra_headers)
            if not isinstance(answer, dict):
                refuse(obj, "the answer is not a GraphQL object")
            elif answer.get("errors"):
                refuse(obj, self._masked(_first_error(answer))[:300])
            else:
                # A 200 whose mutation field is null (or carries no id) is a refusal
                # of the destination, not an import (#1092): it is counted apart, in
                # `refused`, with its reason — never in `imported`.
                data = answer.get("data")
                value = next(iter(data.values())) if isinstance(data, dict) and len(data) == 1 else None
                if isinstance(value, dict) and value.get("id"):
                    result["imported"].append(obj.get("id"))
                else:
                    reason = ("the mutation returned null — the destination refused the object"
                              if value is None else
                              "the mutation returned no id — the destination refused the object")
                    refuse(obj, reason)
        return result


@dataclass(frozen=True)
class PreviewMatch:
    """Only validated data needed to identify an OpenCTI match."""

    id: str
    entity_type: str
    name: str
    # Its name and aliases as `same_name` compares them: the import joins these only.
    spellings: frozenset[str]


def same_name(value: str) -> str:
    """The spelling OpenCTI builds an object's id from (identifier.js `normalizeName`):
    case and outer blanks do not count, accents do (measured on 7.261215.0, #1142)."""
    return js_trim(value).lower()


def _preview_key(value: str) -> str:
    """The comparison key that attributes a returned node to a requested name:
    NFKD, then the Latin combining marks U+0300-U+036F removed (what OpenCTI's
    ASCII folding removes), then lowercased.  Other marks stay: the kana dakuten
    U+3099 keeps 'が' distinct from 'か'.  Anything else OpenCTI folds (ß, æ, ø…)
    matches no key here, so its batch is refused as unverified.  The key only says
    why OpenCTI returned the node: `same_name` says whether an import joins it."""
    folded = "".join(c for c in unicodedata.normalize("NFKD", value) if not (0x0300 <= ord(c) <= 0x036F))
    return folded.lower()


def _preview_text(value: Any, limit: int) -> TypeGuard[str]:
    return isinstance(value, str) and 0 < len(value) <= limit and value.isprintable()


def _preview_page(answer: Any, names: list[str], token: str) -> tuple[
    list[tuple[PreviewMatch, set[str]]], bool, str, int
]:
    if not isinstance(answer, dict) or set(answer) - {"data", "extensions"}:
        raise ResponseError("invalid GraphQL envelope")
    if "extensions" in answer and not isinstance(answer["extensions"], dict):
        raise ResponseError("invalid GraphQL extensions")
    data = answer.get("data")
    if not isinstance(data, dict) or set(data) != {"stixDomainObjects"}:
        raise ResponseError("missing GraphQL data")
    connection = data["stixDomainObjects"]
    if not isinstance(connection, dict) or set(connection) != {"edges", "pageInfo"}:
        raise ResponseError("invalid connection")
    edges, info = connection["edges"], connection["pageInfo"]
    if not isinstance(edges, list) or len(edges) > PREVIEW_PAGE_SIZE or not isinstance(info, dict):
        raise ResponseError("invalid page")
    more, cursor, count = info.get("hasNextPage"), info.get("endCursor"), info.get("globalCount")
    if (set(info) != {"hasNextPage", "endCursor", "globalCount"} or type(more) is not bool
            or type(count) is not int or count < len(edges) or not isinstance(cursor, str)
            or (edges and not _preview_text(cursor, _PREVIEW_CURSOR_LENGTH))
            or (not edges and (more or cursor != ""))):
        raise ResponseError("invalid pagination")

    matches = []
    for edge in edges:
        if not isinstance(edge, dict) or set(edge) != {"node"} or not isinstance(edge["node"], dict):
            raise ResponseError("invalid edge")
        node = edge["node"]
        oid, kind, name = node.get("id"), node.get("entity_type"), node.get("name")
        if not isinstance(kind, str) or not _preview_text(oid, _PREVIEW_ID_LENGTH) \
                or not _preview_text(name, _PREVIEW_NAME_LENGTH) or token in oid or token in name:
            raise ResponseError("invalid node")
        if kind in _PREVIEW_ALIAS_FRAGMENTS and set(node) == {"id", "entity_type", "name", "aliases"}:
            aliases = node["aliases"]
        elif kind in _PREVIEW_NAME_FRAGMENTS and set(node) == {"id", "entity_type", "name"}:
            aliases = None
        else:
            raise ResponseError("unknown entity type or fields")
        if aliases is not None and (not isinstance(aliases, list) or len(aliases) > _PREVIEW_MAX_ALIASES
                                    or any(not _preview_text(alias, _PREVIEW_NAME_LENGTH) for alias in aliases)):
            raise ResponseError("invalid aliases")
        held = [name, *(aliases or [])]
        node_keys = {_preview_key(value) for value in held}
        matched_names = {requested for requested in names if _preview_key(requested) in node_keys}
        if not matched_names:
            raise _PreviewUnattributable
        matches.append((PreviewMatch(oid, kind, name, frozenset(map(same_name, held))), matched_names))
    return matches, more, cursor, count


def preview_names(base_url: str, token: str, names: list[str]) -> dict[str, list[PreviewMatch] | str]:
    """Read exact matches by name. A string result is a safe reason the name is unverified."""
    deadline = _monotonic() + PREVIEW_TIMEOUT_S
    budget_reason = "the OpenCTI preview budget was exceeded"
    read_reason = "the OpenCTI lookup could not be verified"
    results: dict[str, list[PreviewMatch] | str] = {}
    usable = []
    for name in names:
        # The upstream engine interprets this filter value as a field-exists
        # test, so it cannot be used for a literal equality lookup.
        if name == "EXISTS":
            results[name] = "the name or alias is reserved by the OpenCTI filter"
        elif not _preview_text(name, _PREVIEW_NAME_LENGTH) or len(name.encode("utf-16-le")) > 2 * _PREVIEW_NAME_LENGTH:
            results[name] = "the name or alias exceeds the preview limits"
        else:
            usable.append(name)
    if not usable:
        return results

    host = _preview_host(base_url)
    try:
        client = _preview_io(lambda: OpenCTIClient(base_url, token=token), deadline, host)
    except _PreviewHostBusy:
        return {**results, **dict.fromkeys(usable, _HOST_BUSY_REASON)}
    except _PreviewBudgetExceeded:
        return {**results, **dict.fromkeys(usable, budget_reason)}
    except (DestinationError, OSError):
        return {**results, **dict.fromkeys(usable, read_reason)}

    remaining_requests = PREVIEW_MAX_REQUESTS
    for offset in range(0, len(usable), PREVIEW_NAMES_PER_REQUEST):
        batch = usable[offset:offset + PREVIEW_NAMES_PER_REQUEST]
        found: dict[str, list[PreviewMatch]] = {name: [] for name in batch}
        cursors: set[str] = set()
        ids: set[str] = set()
        expected_count = None
        after = None
        short_page_said_more = False
        try:
            for _ in range(PREVIEW_MAX_PAGES):
                if remaining_requests <= 0:
                    raise _PreviewBudgetExceeded
                remaining_requests -= 1
                variables = {
                    # Search all domain types; narrowing to the input kind would
                    # miss a homonym stored under a different type.
                    "types": None, "first": PREVIEW_PAGE_SIZE, "after": after,
                    "filters": {
                        "mode": "or", "filterGroups": [],
                        "filters": [{"key": [key], "operator": "eq", "mode": "or", "values": batch}
                                    for key in ("name", "aliases")],
                    },
                }
                answer = _preview_io(partial(client.graphql, _PREVIEW_QUERY, variables, deadline=deadline),
                                     deadline, host, take_host_slot=False)
                matches, more, cursor, count = _preview_page(answer, batch, token)
                if expected_count is not None and count != expected_count:
                    raise ResponseError("inconsistent page count")
                # A short page that announced a next page, followed by an empty one, is
                # contradictory. A full page may be followed by an empty one: OpenCTI
                # reports hasNextPage on a full final page too.
                if short_page_said_more and not matches:
                    raise ResponseError("inconsistent next page")
                short_page_said_more = more and len(matches) < PREVIEW_PAGE_SIZE
                expected_count = count
                for match, matched_names in matches:
                    if match.id in ids:
                        raise ResponseError("repeated object on a page")
                    ids.add(match.id)
                    for name in matched_names:
                        found[name].append(match)
                if not more:
                    if len(ids) != count:
                        raise ResponseError("incomplete result")
                    _preview_remaining(deadline)
                    results.update(found)
                    break
                # OpenCTI reports hasNextPage on a full final page too.
                if cursor in cursors or len(ids) > count:
                    raise ResponseError("inconsistent next page")
                cursors.add(cursor)
                after = cursor
            else:
                results.update(dict.fromkeys(batch, "the OpenCTI result exceeded the page limit"))
        except _PreviewHostBusy:
            results.update(dict.fromkeys(usable[offset:], _HOST_BUSY_REASON))
            break
        except _PreviewBudgetExceeded:
            results.update(dict.fromkeys(usable[offset:], budget_reason))
            break
        except _PreviewUnattributable:
            # A returned node cannot be attributed to any name of the batch: the
            # local key may differ from OpenCTI's, so no name of the batch is trusted.
            results.update(dict.fromkeys(batch, _UNATTRIBUTABLE_REASON))
        except (ResponseError, httpx.HTTPError, ValueError):
            results.update(dict.fromkeys(batch, read_reason))
    return results
