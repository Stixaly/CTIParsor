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
"""
from __future__ import annotations

import http.client
import ipaddress
import json
import os
import socket
import ssl
import stat
from dataclasses import dataclass
from typing import Any
from urllib.parse import urljoin, urlsplit, urlunsplit

import httpx

from api.logging_config import get_logger
from pipeline.env_flags import env_float, env_int

logger = get_logger(__name__)

DEFAULT_TIMEOUT_S = 30.0
DEFAULT_MAX_RESPONSE_BYTES = 10 * 1024 * 1024        # 10 Mo
DEFAULT_MAX_REDIRECTS = 5
MAX_JSON_DEPTH = 32
_READ_CHUNK = 65536

_REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
# Dropped from the request when a redirect crosses origins (a browser sends
# credentials only to the origin they belong to).
_SENSITIVE_HEADERS = frozenset({"authorization", "cookie", "proxy-authorization"})

# Same policy as pipeline/web_capture.py: carrier-grade NAT (RFC 6598) is counted
# by `ipaddress` as neither private nor global, and cloud metadata endpoints sit
# inside it (100.100.100.200 on Alibaba Cloud).
_SHARED_ADDRESS_SPACE = ipaddress.ip_network("100.64.0.0/10")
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
# TLP marking-definitions are not sent: the platform ships them under the same
# well-known STIX ids, and object_marking_refs resolve against them.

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

# TLP marking-definition ids the platform ships by default (STIX 2.1 well-known
# constants): never re-sent, the markings already resolve.
_TLP_MARKING_IDS = frozenset({
    "marking-definition--613f2e26-407d-48c7-9e0b-5f0c4b2f8b1a",   # TLP:CLEAR/WHITE
    "marking-definition--34098fce-860f-48ae-8e50-ebd3cc5e41da",   # TLP:GREEN
    "marking-definition--f88d31f6-486f-44da-b317-01333bde0b82",   # TLP:AMBER
    "marking-definition--5e57c739-391a-4eb3-b6be-7d15ca92d5eb",   # TLP:AMBER+STRICT
    "marking-definition--939a9414-2ddd-4d32-bb46-0c701a979dda",   # TLP:RED
})

_TLP_ORDER = {"clear": 0, "white": 0, "green": 1, "amber": 2, "amber+strict": 3, "red": 4}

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


def check_url(raw: str, *, base: bool = True) -> Destination:
    """Validate a destination URL and resolve its host; raises DestinationError.

    With `base` (the administered URL): scheme + host (+ optional port) only, no
    path, query, fragment or credentials — the client appends `/graphql` itself.
    Without it (a redirect hop): any path and query are allowed, the fragment is
    dropped.  https is required, except for a dev-allowlisted host, which must
    resolve to loopback only and may then use plain http.  Every resolved
    address must be public, unless the host is dev-allowlisted (loopback only).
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
    if host in _BLOCKED_LITERAL_HOSTS or any(host.endswith(s) for s in _BLOCKED_HOST_SUFFIXES):
        raise DestinationError(f"host {host!r} is never an export destination")
    ips = _resolve_all(host, port)
    if dev:
        for ip in ips:
            if not ipaddress.ip_address(ip).is_loopback:
                raise DestinationError(f"a dev-allowlisted destination must resolve to loopback only, "
                                       f"and {host!r} also resolves to {ip}")
    else:
        for ip in ips:
            if not _ip_is_public(ip):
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


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPS to the ORIGIN hostname (SNI and certificate check against it), dialed
    to `dial_ip`, an address check_url has just verified."""

    def __init__(self, dial_ip: str, *, hostname: str, port: int, timeout: float, context: ssl.SSLContext):
        super().__init__(hostname, port, timeout=timeout, context=context)
        self._dial_ip = dial_ip
        self._own_context = context          # our own reference: typeshed hides _context

    def connect(self) -> None:
        """Dial the verified IP and wrap the socket in TLS; Host/SNI keep the hostname."""
        sock = socket.create_connection((self._dial_ip, self.port), timeout=self.timeout)
        try:
            self.sock = self._own_context.wrap_socket(sock, server_hostname=self.host)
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


class _PinnedTransport(httpx.BaseTransport):
    """httpx transport whose socket dials `ip` (verified by check_url) while the
    request URL keeps the original hostname for Host, SNI and the certificate
    check.  The response body is read under the byte cap inside handle_request."""

    def __init__(self, *, scheme: str, ip: str, port: int, max_response_bytes: int, ssl_context: ssl.SSLContext | None):
        self._scheme = scheme
        self._ip = ip
        self._port = port
        self._cap = max_response_bytes
        self._ssl_context = ssl_context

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
                self._ip, hostname=host, port=port, timeout=connect_t, context=context)
        else:
            conn = _PinnedHTTPConnection(self._ip, hostname=host, port=port, timeout=connect_t)
        try:
            conn.request(request.method, path, body=request.content,
                         headers={k: v for k, v in request.headers.items()})
            resp = conn.getresponse()
            if conn.sock is not None:
                conn.sock.settimeout(read_t)
            body = _read_capped(resp, self._cap)
            status, headers = resp.status, resp.getheaders()
        finally:
            conn.close()
        return httpx.Response(status, headers=headers, content=body, request=request)


# ── Bounded parsing of the answer ────────────────────────────────────────────

def _reject_constant(name: str) -> Any:
    raise ValueError(f"{name} is not valid JSON")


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


def parse_json_bounded(data: bytes, *, max_depth: int = MAX_JSON_DEPTH) -> Any:
    """Parse the answer of OpenCTI: UTF-8 JSON, no NaN/Infinity, depth bounded.
    Raises ResponseError; the value is data, never executed."""
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ResponseError("the answer is not UTF-8") from exc
    try:
        value = json.loads(text, parse_constant=_reject_constant)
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


def _common_input(obj: dict) -> dict:
    """The fields every import input shares, taken from a STIX object as it stands."""
    inp: dict[str, Any] = {"stix_id": obj.get("id"), "update": True}
    if obj.get("created_by_ref"):
        inp["createdBy"] = obj["created_by_ref"]
    if obj.get("object_marking_refs"):
        inp["objectMarking"] = list(obj["object_marking_refs"])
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


def _mutation_for(obj: dict) -> tuple[str, dict] | None:
    """(query, variables) importing one STIX object, or None when the type is not
    one this MVP imports (the caller records it as refused — a partial result,
    never a silent drop)."""
    t = obj.get("type")
    if t == "marking-definition":
        if obj.get("id") in _TLP_MARKING_IDS:
            return None                            # shipped by the platform, same id
        definition = obj.get("definition") or {}
        tlp = str(definition.get("tlp", "")).lower()
        return _MARKING_ADD, {"input": {**_common_input(obj),
                                        "definition_type": obj.get("definition_type", "tlp"),
                                        "definition": json.dumps(definition),
                                        "x_opencti_order": _TLP_ORDER.get(tlp, 0)}}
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
            actor_types = obj.get("threat_actor_type") or []
            if isinstance(actor_types, str):
                actor_types = [actor_types]
            if actor_types:
                inp["threat_actor_types"] = [str(x) for x in actor_types]
            for key in ("roles", "goals", "sophistication", "resource_level", "primary_motivation",
                        "secondary_motivations", "personal_motivations", "first_seen", "last_seen"):
                if obj.get(key):
                    inp[key] = obj[key]
            individual = any(str(x).lower() == "individual" for x in actor_types)
            mutation = _THREAT_ACTOR_INDIVIDUAL_ADD if individual else _THREAT_ACTOR_GROUP_ADD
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
        self._ssl_context = ssl.create_default_context()

    def _post(self, dest: Destination, ip: str, path: str, body: bytes, headers: dict[str, str]) -> httpx.Response:
        """One HTTP attempt to the verified `ip` of `dest`.  The request URL keeps
        the hostname, so Host, SNI and the certificate check use it; only the dial
        address is the pinned ip."""
        transport = _PinnedTransport(scheme=dest.scheme, ip=ip, port=dest.port, max_response_bytes=self._cap,
                                     ssl_context=self._ssl_context if dest.scheme == "https" else None)
        url = urlunsplit((dest.scheme, _netloc(dest), path, "", ""))
        timeout = httpx.Timeout(self._timeout_s, connect=min(10.0, self._timeout_s))
        with httpx.Client(transport=transport, follow_redirects=False, timeout=timeout) as client:
            return client.post(url, content=body, headers=headers)

    def graphql(self, query: str, variables: dict) -> Any:
        """One GraphQL call to <base>/graphql with the token as a bearer, following
        redirects by hand: each hop's URL is re-checked by check_url (DNS
        re-resolved, every address re-verified), and the sensitive headers are
        dropped on a cross-origin hop.  Returns the bounded, parsed answer; raises
        ResponseError when the call could not be made or the answer is unusable."""
        body = json.dumps({"query": query, "variables": variables}).encode("utf-8")
        headers = {
            "Authorization": f"Bearer {self._token}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        url = urlunsplit((self._dest.scheme, _netloc(self._dest), "/graphql", "", ""))
        for _hop in range(self._max_redirects + 1):
            try:
                dest = check_url(url, base=False)       # re-validate every hop
            except DestinationError as exc:
                raise ResponseError(str(exc)) from None
            target = urlsplit(url)
            path = (target.path or "/") + (f"?{target.query}" if target.query else "")
            resp: httpx.Response | None = None
            last_error: Exception | None = None
            for ip in dest.ips:                         # try each verified address
                try:
                    resp = self._post(dest, ip, path, body, headers)
                    last_error = None
                    break
                except (OSError, http.client.HTTPException, ssl.SSLError, httpx.HTTPError) as exc:
                    last_error = exc
            if resp is None:
                raise ResponseError(f"cannot reach the destination: {type(last_error).__name__}") from last_error
            if resp.status_code in _REDIRECT_STATUSES:
                location = resp.headers.get("location")
                if not location:
                    raise ResponseError(f"HTTP {resp.status_code} without a Location header")
                new_url = urljoin(url, location)
                if urlsplit(new_url).fragment:
                    new_url = urlunsplit(urlsplit(new_url)[:4] + ("",))
                if _cross_origin(url, new_url):
                    headers = {k: v for k, v in headers.items() if k.lower() not in _SENSITIVE_HEADERS}
                url = new_url
                continue
            if resp.status_code != 200:
                raise ResponseError(f"HTTP {resp.status_code} from the destination")
            return parse_json_bounded(resp.content)
        raise ResponseError(f"more than {self._max_redirects} redirects")

    def push_bundle(self, bundle: bytes) -> dict:
        """Import every object of the bundle, one typed mutation each, meta objects
        and containers before relationships.  Returns the partial result:
        {"objects": N, "imported": [ids], "skipped": [{id,type,reason}],
         "refused": [{id,type,error}]} — a mutation answered null (or without an
        id) is a refusal, counted in `refused` with its reason, never an import
        (#1092).  Raises ResponseError only on a transport failure — the caller
        then retries the whole push, which is idempotent (every object upserts
        by STIX id, so a re-push adds no duplicate)."""
        parsed = parse_json_bounded(bundle)
        if (not isinstance(parsed, dict) or parsed.get("type") != "bundle"
                or not isinstance(parsed.get("objects"), list)):
            raise ResponseError("not a STIX bundle")
        objects = parsed["objects"]
        if len(objects) > MAX_BUNDLE_OBJECTS:
            raise ResponseError(f"the bundle holds {len(objects)} objects, above the cap of {MAX_BUNDLE_OBJECTS}")

        def rank(o: dict) -> int:
            """Import order: markings/labels first, relationships and sightings last."""
            t = o.get("type")
            if t in ("relationship", "sighting"):
                return 2
            if t in ("marking-definition", "label", "external-reference"):
                return 0
            return 1

        result: dict[str, Any] = {"objects": len(objects), "imported": [], "skipped": [], "refused": []}
        for obj in sorted(objects, key=rank):          # stable: bundle order within a rank
            if not isinstance(obj, dict):
                result["refused"].append({"id": None, "type": None, "error": "not an object"})
                continue
            built = _mutation_for(obj)
            if built is None:
                if obj.get("type") == "marking-definition" and obj.get("id") in _TLP_MARKING_IDS:
                    result["skipped"].append({"id": obj.get("id"), "type": obj.get("type"),
                                              "reason": "TLP marking shipped by the platform"})
                else:
                    result["refused"].append({"id": obj.get("id"), "type": obj.get("type"),
                                              "error": "unsupported type or missing required field"})
                continue
            query, variables = built
            answer = self.graphql(query, variables)     # transport failure raises and retries the push
            if not isinstance(answer, dict):
                result["refused"].append({"id": obj.get("id"), "type": obj.get("type"),
                                          "error": "the answer is not a GraphQL object"})
            elif answer.get("errors"):
                first = answer["errors"][0]
                msg = first.get("message") if isinstance(first, dict) else str(first)
                result["refused"].append({"id": obj.get("id"), "type": obj.get("type"),
                                          "error": str(msg)[:300]})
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
                    result["refused"].append({"id": obj.get("id"), "type": obj.get("type"),
                                              "error": reason})
        return result
