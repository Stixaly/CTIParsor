# SPDX-FileCopyrightText: CTIParsor contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""Standalone offline evaluation harness for network-traffic flow proposals (#1388).

Compares a naive first-host baseline (simulating direct reuse of the manual-entry
convention in ``pipeline/network_traffic.py`` on raw prose or table lines)
against a flow-aware review-proposal strategy designed for ADR-0069:

- ``naive_first_host`` — picks the first recognized host token as destination
  without separating source/destination roles, table column headers, negation,
  or multi-destination ambiguity.
- ``flow_aware_review`` — parses prose and Markdown table rows explicitly,
  separates source and destination roles before reusing host/port/protocol
  parsing conventions, preserves exact verbatim character spans and quotes,
  abstains explicitly on ambiguity or negation while preserving isolated
  observables, and enforces zero inferred application protocols from port
  numbers and zero inferred maliciousness or threat attribution.

Also simulates the STIX 2.1 review lifecycle (``proposed`` -> ``accept`` /
``reject`` / ``pending``) with deterministic UUIDv5 object IDs to verify
destination-object reuse, absence of dangling references on rejection, and
byte-identical rebuild determinism with analyst decision persistence.

Pure standard library; does not import or mutate ``pipeline/*`` or ``api/*``.
All built-in fixtures use RFC 5737, RFC 3849, and RFC 2606 documentation
addresses and domains exclusively.
"""
from __future__ import annotations

import ipaddress
import json
import random
import re
import uuid
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "ctiparsor-network-traffic-flow-eval/1"
EVALUATION_SOURCE = "synthetic_offline_fixture"
DEFAULT_SEED = 1388
MAX_INPUT_BYTES = 20 * 1024 * 1024

# Fixed namespace for deterministic STIX-like UUIDv5 identifiers in the offline simulator.
_STIX_EVAL_NAMESPACE = uuid.UUID("7f3b6e5c-2c1e-5a84-9b7a-13880000ad69")

# Transport and application protocol vocabularies aligned with pipeline/network_traffic.py (STIX 2.1 §6.12).
TRANSPORT_PROTOCOLS: tuple[str, ...] = ("tcp", "udp", "icmp")
APPLICATION_PROTOCOLS: tuple[str, ...] = ("http", "https", "dns", "tls", "smtp", "ftp", "ssh")
KNOWN_PROTOCOLS: tuple[str, ...] = TRANSPORT_PROTOCOLS + APPLICATION_PROTOCOLS

# Generic TLDs aligned with pipeline/detection/tlds.py plus RFC 2606 documentation TLD `.example`.
_EVAL_GTLDS: frozenset[str] = frozenset({
    "com", "net", "org", "info", "biz", "edu", "gov", "mil", "int", "arpa",
    "top", "xyz", "online", "site", "club", "shop", "app", "dev", "cloud",
    "live", "icu", "vip", "work", "website", "space", "store", "tech", "fun",
    "pro", "news", "today", "one", "link", "click", "download", "stream",
    "win", "bid", "loan", "men", "party", "review", "trade", "date", "racing",
    "science", "accountant", "faith", "cricket", "name", "mobi", "asia", "tel",
    "email", "life", "world", "host", "press", "wiki", "blog", "agency",
    "onion", "example",
})

_RE_DOMAIN = re.compile(
    r"^[a-z0-9]([a-z0-9\-]{0,61}[a-z0-9])?"
    r"(\.[a-z0-9]([a-z0-9\-]{0,61}[a-z0-9])?)+$"
)
_RE_WORD = re.compile(r"[a-z0-9]+", re.IGNORECASE)
_RE_SCHEME = re.compile(r"^([a-z][a-z0-9+.-]*)://", re.IGNORECASE)
_RE_HOST_PORT = re.compile(r"^\[?([0-9A-Za-z.:-]+?)\]?(?::([0-9]{1,7}))?$")
_RE_BRACKETED_IPV6 = re.compile(r"^\[([0-9A-Fa-f:]+)\](?::([0-9]{1,7}))?$")
_RE_ARROW = re.compile(r"->|=>|→")
_RE_BIDIR_ARROW = re.compile(r"<->|<=>|↔")
_RE_PORT_TOKEN = re.compile(
    r"\b(?:port|tcp/|udp/)[\s\xa0]*([0-9]{1,7})\b",
    re.IGNORECASE | re.ASCII,
)
_RE_NEGATION = re.compile(
    r"\b(?:no|not|never|none|without|absence of|failed to observe|did not observe|did not connect)\b",
    re.IGNORECASE,
)
_RE_SOURCE_ONLY = re.compile(r"\bfrom\b", re.IGNORECASE)
_RE_TO_PREP = re.compile(r"\b(?:to|toward|towards|targeted|targeting|reached|contacted)\b", re.IGNORECASE)
_RE_BARE_PORT_NUM = re.compile(r"^[0-9]{1,7}$")
_RE_MULTI_DEST_SEP = re.compile(r"\s*(?:,|\band\b|\bor\b|/)\s*", re.IGNORECASE)
_RE_URL_OR_TOKEN = re.compile(r"\S+")

_SRC_HEADERS: frozenset[str] = frozenset({
    "source", "src", "source ip", "src ip", "source host", "src host", "from", "client",
})
_DST_HEADERS: frozenset[str] = frozenset({
    "destination", "dst", "dest", "destination ip", "dst ip", "destination host",
    "dst host", "target", "to", "server",
})
_PROTO_HEADERS: frozenset[str] = frozenset({"protocol", "proto", "transport"})
_PORT_HEADERS: frozenset[str] = frozenset({"port", "dst port", "destination port", "dest port", "dport"})
_SERVICE_HEADERS: frozenset[str] = frozenset({"service", "protocol/port", "proto/port"})
_FLOW_HEADERS: frozenset[str] = frozenset({"flow", "connection", "traffic"})

_VALID_DECISIONS: frozenset[str] = frozenset({"accept", "reject", "pending"})
_VALID_FORMATS: frozenset[str] = frozenset({"prose", "table"})
_VALID_HOST_TYPES: frozenset[str] = frozenset({"ipv4-addr", "ipv6-addr", "domain-name"})
_VALID_MODES: tuple[str, ...] = ("naive_first_host", "flow_aware_review")


@dataclass(frozen=True)
class HostMatch:
    """Normalized host endpoint extracted from a single text token."""

    value: str
    host_type: str
    port: int | None
    raw_token: str
    scheme: str | None
    invalid_port_dropped: bool = False

    def to_dict(self) -> dict[str, Any]:
        """Serialize the host match into a JSON-safe dictionary."""
        return {
            "value": self.value,
            "host_type": self.host_type,
            "port": self.port,
            "raw_token": self.raw_token,
            "scheme": self.scheme,
            "invalid_port_dropped": self.invalid_port_dropped,
        }


@dataclass(frozen=True)
class FlowScenario:
    """One labeled synthetic or caller-supplied evaluation scenario."""

    scenario_id: str
    category: str
    input_format: str
    text: str
    expected_status: str
    expected_src: str | None = None
    expected_dst: str | None = None
    expected_dst_type: str | None = None
    expected_port: int | None = None
    expected_protocols: tuple[str, ...] = ()
    expected_abstention_reason: str | None = None
    expected_isolated_observables: tuple[str, ...] = ()
    expected_invalid_port_dropped: bool = False
    review_decision: str = "accept"
    preexisting_hosts: tuple[str, ...] = ()
    notes: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serialize the scenario definition into a JSON-safe dictionary."""
        return {
            "scenario_id": self.scenario_id,
            "category": self.category,
            "input_format": self.input_format,
            "text": self.text,
            "expected_status": self.expected_status,
            "expected_src": self.expected_src,
            "expected_dst": self.expected_dst,
            "expected_dst_type": self.expected_dst_type,
            "expected_port": self.expected_port,
            "expected_protocols": list(self.expected_protocols),
            "expected_abstention_reason": self.expected_abstention_reason,
            "expected_isolated_observables": list(self.expected_isolated_observables),
            "expected_invalid_port_dropped": self.expected_invalid_port_dropped,
            "review_decision": self.review_decision,
            "preexisting_hosts": list(self.preexisting_hosts),
            "notes": self.notes,
        }


@dataclass(frozen=True)
class FlowProposal:
    """Outcome of parsing a scenario into either a review proposal or an abstention."""

    scenario_id: str
    mode: str
    status: str
    src: str | None
    src_type: str | None
    dst: str | None
    dst_type: str | None
    dst_port: int | None
    protocols: tuple[str, ...]
    stix_pattern: str | None
    quote: str
    span_start: int
    span_end: int
    abstention_reason: str | None
    isolated_observables: tuple[str, ...]
    warnings: tuple[str, ...] = ()
    malicious: bool = False
    threat_attribution: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize the flow proposal into a JSON-safe dictionary."""
        return {
            "scenario_id": self.scenario_id,
            "mode": self.mode,
            "status": self.status,
            "src": self.src,
            "src_type": self.src_type,
            "dst": self.dst,
            "dst_type": self.dst_type,
            "dst_port": self.dst_port,
            "protocols": list(self.protocols),
            "stix_pattern": self.stix_pattern,
            "quote": self.quote,
            "span_start": self.span_start,
            "span_end": self.span_end,
            "abstention_reason": self.abstention_reason,
            "isolated_observables": list(self.isolated_observables),
            "warnings": list(self.warnings),
            "malicious": self.malicious,
            "threat_attribution": self.threat_attribution,
        }


@dataclass(frozen=True)
class ScenarioScore:
    """Per-scenario grading outcome for one strategy mode."""

    scenario_id: str
    category: str
    mode: str
    status_match: bool
    exact_flow_match: bool
    direction_inverted: bool
    fabricated_ports: int
    fabricated_protocols: tuple[str, ...]
    invalid_port_dropped: bool
    span_quote_exact: bool
    isolated_expected: int
    isolated_preserved: int
    abstention_correct: bool
    review_decision: str
    proposal: FlowProposal
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Serialize the per-scenario score into a JSON-safe dictionary."""
        return {
            "scenario_id": self.scenario_id,
            "category": self.category,
            "mode": self.mode,
            "status_match": self.status_match,
            "exact_flow_match": self.exact_flow_match,
            "direction_inverted": self.direction_inverted,
            "fabricated_ports": self.fabricated_ports,
            "fabricated_protocols": list(self.fabricated_protocols),
            "invalid_port_dropped": self.invalid_port_dropped,
            "span_quote_exact": self.span_quote_exact,
            "isolated_expected": self.isolated_expected,
            "isolated_preserved": self.isolated_preserved,
            "abstention_correct": self.abstention_correct,
            "review_decision": self.review_decision,
            "proposal": self.proposal.to_dict(),
            "notes": list(self.notes),
        }


def _looks_like_domain(candidate: str) -> bool:
    """Return True when ``candidate`` is a hostname with a ccTLD or allowed GTLD."""
    value = candidate.strip().lower()
    if not value or "." not in value or not _RE_DOMAIN.match(value):
        return False
    tld = value.rsplit(".", 1)[-1]
    if not tld.isalpha():
        return False
    return len(tld) == 2 or tld in _EVAL_GTLDS


def _strip_token_punctuation(token: str) -> str:
    """Strip surrounding prose punctuation while keeping IPv6 brackets and ports."""
    return token.strip(".,;()'\"<>")


def _parse_host_token(token: str) -> HostMatch | None:
    """Parse a single token into a normalized host, type, and optional valid port."""
    cleaned = _strip_token_punctuation(token)
    if not cleaned:
        return None
    scheme: str | None = None
    scheme_match = _RE_SCHEME.match(cleaned)
    if scheme_match:
        scheme = scheme_match.group(1).lower()
        cleaned = cleaned[scheme_match.end():]
    cleaned = cleaned.split("/", 1)[0]
    if not cleaned:
        return None

    # Handle bracketed IPv6 explicitly first so `:port` is unambiguous.
    bracket_match = _RE_BRACKETED_IPV6.match(cleaned)
    if bracket_match:
        raw_ip = bracket_match.group(1)
        raw_port = bracket_match.group(2)
        try:
            ip = ipaddress.ip_address(raw_ip)
        except ValueError:
            return None
        if ip.version != 6:
            return None
        port: int | None = None
        invalid_port = False
        if raw_port is not None:
            parsed_port = int(raw_port)
            if 0 < parsed_port < 65536:
                port = parsed_port
            else:
                invalid_port = True
        return HostMatch(
            value=str(ip),
            host_type="ipv6-addr",
            port=port,
            raw_token=token,
            scheme=scheme,
            invalid_port_dropped=invalid_port,
        )

    # Full-token parse MUST come before host:port splitting so bare IPv6 like
    # `2001:db8::1:443` is never truncated to `2001:db8::1` with port 443.
    candidates: list[tuple[str, int | None, bool]] = [(cleaned, None, False)]
    hp_match = _RE_HOST_PORT.match(cleaned)
    if hp_match and not cleaned.startswith("["):
        raw_host = hp_match.group(1)
        raw_port = hp_match.group(2)
        if raw_port is not None:
            parsed_port = int(raw_port)
            if 0 < parsed_port < 65536:
                candidates.append((raw_host, parsed_port, False))
            else:
                candidates.append((raw_host, None, True))
        else:
            candidates.append((raw_host, None, False))

    for host_candidate, port_candidate, invalid_port in candidates:
        try:
            ip = ipaddress.ip_address(host_candidate)
        except ValueError:
            if _looks_like_domain(host_candidate):
                return HostMatch(
                    value=host_candidate.lower(),
                    host_type="domain-name",
                    port=port_candidate,
                    raw_token=token,
                    scheme=scheme,
                    invalid_port_dropped=invalid_port,
                )
            continue
        return HostMatch(
            value=str(ip),
            host_type="ipv4-addr" if ip.version == 4 else "ipv6-addr",
            port=port_candidate,
            raw_token=token,
            scheme=scheme,
            invalid_port_dropped=invalid_port,
        )
    return None


def _extract_hosts_in_segment(segment: str) -> list[HostMatch]:
    """Extract all recognized host matches in order from a text segment."""
    normalized = _RE_BIDIR_ARROW.sub(" ", _RE_ARROW.sub(" ", segment))
    matches: list[HostMatch] = []
    for raw in _RE_URL_OR_TOKEN.findall(normalized):
        hm = _parse_host_token(raw)
        if hm is not None:
            matches.append(hm)
    return matches


def _dedupe_preserve_order(items: Sequence[str]) -> tuple[str, ...]:
    """Return unique strings preserving first-seen order."""
    seen: set[str] = set()
    ordered: list[str] = []
    for item in items:
        if item not in seen:
            seen.add(item)
            ordered.append(item)
    return tuple(ordered)


def _strip_hosts_for_protocol_scan(text: str, hosts: Sequence[HostMatch]) -> str:
    """Remove matched host tokens before searching for protocol words.

    Preserves only an explicit ``scheme://`` prefix so a domain label such as
    ``tcp`` in ``tcp-portal.example`` or ``http`` in ``http-gateway.example``
    is never misread as a protocol mention.
    """
    sanitized = text
    for hm in hosts:
        bare = _strip_token_punctuation(hm.raw_token)
        if not bare:
            continue
        if hm.scheme is not None and "://" in bare:
            sanitized = sanitized.replace(bare, f" {hm.scheme} ")
        else:
            sanitized = sanitized.replace(bare, " ")
    return sanitized


def _extract_explicit_protocols(text: str, hosts: Sequence[HostMatch], dst_type: str) -> tuple[str, ...]:
    """Extract protocols from explicit words outside host tokens plus IP layer."""
    sanitized = _strip_hosts_for_protocol_scan(text, hosts)
    words = {w.lower() for w in _RE_WORD.findall(sanitized)}
    network: tuple[str, ...] = ()
    if dst_type == "ipv4-addr":
        network = ("ipv4",)
    elif dst_type == "ipv6-addr":
        network = ("ipv6",)
    explicit = tuple(p for p in KNOWN_PROTOCOLS if p in words)
    return network + explicit


def _extract_explicit_port(text: str, dst_host: HostMatch | None) -> tuple[int | None, bool]:
    """Extract an explicit port without inventing one; drop ports outside 1..65535."""
    if dst_host is not None:
        if dst_host.port is not None:
            return dst_host.port, False
        if dst_host.invalid_port_dropped:
            return None, True
    port_match = _RE_PORT_TOKEN.search(text)
    if port_match is None:
        return None, False
    raw_port = int(port_match.group(1))
    if 0 < raw_port < 65536:
        return raw_port, False
    return None, True


def _escape_stix_value(value: str) -> str:
    """Escape single quotes and backslashes for STIX 2.1 pattern literals."""
    return value.replace("\\", "\\\\").replace("'", "\\'")


def _build_stix_pattern(
    dst: str,
    dst_port: int | None,
    protocols: Sequence[str],
    src: str | None = None,
) -> str:
    """Build the ADR-0069 STIX 2.1 indicator pattern for a proposed flow."""
    terms: list[str] = []
    if src is not None:
        terms.append(f"network-traffic:src_ref.value = '{_escape_stix_value(src)}'")
    terms.append(f"network-traffic:dst_ref.value = '{_escape_stix_value(dst)}'")
    if dst_port is not None:
        terms.append(f"network-traffic:dst_port = {dst_port}")
    non_network = sorted(p for p in protocols if p not in ("ipv4", "ipv6"))
    for proto in non_network:
        terms.append(f"network-traffic:protocols[*] = '{proto}'")
    return "[" + " AND ".join(terms) + "]"


def _deterministic_stix_id(stix_type: str, key: str) -> str:
    """Create a deterministic STIX-shaped UUIDv5 identifier for offline simulation."""
    digest = uuid.uuid5(_STIX_EVAL_NAMESPACE, f"{stix_type}:{key}")
    return f"{stix_type}--{digest}"


def _parse_markdown_table(text: str) -> tuple[list[str], list[tuple[int, int, str, list[str]]]] | None:
    """Parse a Markdown table into normalized headers and data rows with exact spans."""
    lines: list[tuple[int, int, str]] = []
    offset = 0
    for raw_line in text.splitlines(keepends=True):
        stripped = raw_line.rstrip("\r\n")
        start = offset
        end = offset + len(stripped)
        offset += len(raw_line)
        if stripped.strip():
            lines.append((start, end, stripped))
    if len(lines) < 3:
        return None
    if not lines[0][2].lstrip().startswith("|"):
        return None
    headers = [cell.strip().lower() for cell in lines[0][2].strip().strip("|").split("|")]
    separator = lines[1][2].strip().strip("|")
    if not separator or not all(set(cell.strip()) <= {"-", ":", " "} for cell in separator.split("|")):
        return None
    data_rows: list[tuple[int, int, str, list[str]]] = []
    for start, end, row_text in lines[2:]:
        cells = [cell.strip() for cell in row_text.strip().strip("|").split("|")]
        if len(cells) != len(headers):
            continue
        data_rows.append((start, end, row_text, cells))
    if not data_rows:
        return None
    return headers, data_rows


def _abstain(
    scenario: FlowScenario,
    mode: str,
    reason: str,
    isolated: Sequence[str],
    span_start: int = 0,
    span_end: int | None = None,
    quote: str | None = None,
    warnings: Sequence[str] = (),
) -> FlowProposal:
    """Construct an explicit abstention proposal preserving isolated observables."""
    actual_end = len(scenario.text) if span_end is None else span_end
    actual_quote = scenario.text[span_start:actual_end] if quote is None else quote
    return FlowProposal(
        scenario_id=scenario.scenario_id,
        mode=mode,
        status="abstained",
        src=None,
        src_type=None,
        dst=None,
        dst_type=None,
        dst_port=None,
        protocols=(),
        stix_pattern=None,
        quote=actual_quote,
        span_start=span_start,
        span_end=actual_end,
        abstention_reason=reason,
        isolated_observables=_dedupe_preserve_order(isolated),
        warnings=tuple(warnings),
        malicious=False,
        threat_attribution=None,
    )


def _propose_naive_first_host(scenario: FlowScenario) -> FlowProposal:
    """Baseline simulating naive reuse of first-host manual-entry parsing on raw text."""
    text = scenario.text
    all_hosts = _extract_hosts_in_segment(text)
    if not all_hosts:
        return _abstain(scenario, "naive_first_host", "no_traffic_endpoint", ())
    first_host = all_hosts[0]
    port, invalid_dropped = _extract_explicit_port(text, first_host)
    protocols = _extract_explicit_protocols(text, [first_host], first_host.host_type)
    if not protocols:
        return _abstain(scenario, "naive_first_host", "missing_protocol", [h.value for h in all_hosts])
    warnings = ("invalid_port_dropped",) if invalid_dropped else ()
    pattern = _build_stix_pattern(first_host.value, port, protocols)
    return FlowProposal(
        scenario_id=scenario.scenario_id,
        mode="naive_first_host",
        status="proposed",
        src=None,
        src_type=None,
        dst=first_host.value,
        dst_type=first_host.host_type,
        dst_port=port,
        protocols=protocols,
        stix_pattern=pattern,
        quote=text,
        span_start=0,
        span_end=len(text),
        abstention_reason=None,
        isolated_observables=(),
        warnings=warnings,
        malicious=False,
        threat_attribution=None,
    )


def _parse_service_cell(cell: str) -> tuple[list[str], int | None, bool]:
    """Parse a table ``Service`` / ``Protocol/Port`` cell without guessing app protocol."""
    warnings_dropped = False
    port: int | None = None
    words = {w.lower() for w in _RE_WORD.findall(cell)}
    protocols = [p for p in KNOWN_PROTOCOLS if p in words]
    port_match = _RE_PORT_TOKEN.search(cell)
    if port_match is not None:
        raw_port = int(port_match.group(1))
        if 0 < raw_port < 65536:
            port = raw_port
        else:
            warnings_dropped = True
    elif _RE_BARE_PORT_NUM.match(cell.strip()):
        raw_port = int(cell.strip())
        if 0 < raw_port < 65536:
            port = raw_port
        else:
            warnings_dropped = True
    return protocols, port, warnings_dropped


def _extract_hosts_from_cell(cell: str) -> list[HostMatch]:
    """Extract distinct host candidates inside a single table cell."""
    parts = [part.strip() for part in _RE_MULTI_DEST_SEP.split(cell) if part.strip()]
    hosts: list[HostMatch] = []
    for part in parts:
        hosts.extend(_extract_hosts_in_segment(part))
    return hosts


def _propose_from_table(scenario: FlowScenario) -> FlowProposal:
    """Parse a Markdown table scenario by semantic column header, never position."""
    parsed = _parse_markdown_table(scenario.text)
    if parsed is None:
        return _propose_from_prose(scenario)
    headers, rows = parsed
    row_start, row_end, row_text, cells = rows[0]

    src_idx = next((i for i, h in enumerate(headers) if h in _SRC_HEADERS), None)
    dst_idx = next((i for i, h in enumerate(headers) if h in _DST_HEADERS), None)
    proto_idx = next((i for i, h in enumerate(headers) if h in _PROTO_HEADERS), None)
    port_idx = next((i for i, h in enumerate(headers) if h in _PORT_HEADERS), None)
    service_idx = next((i for i, h in enumerate(headers) if h in _SERVICE_HEADERS), None)
    flow_idx = next((i for i, h in enumerate(headers) if h in _FLOW_HEADERS), None)

    if flow_idx is not None and dst_idx is None:
        cell_start = scenario.text.find(cells[flow_idx], row_start, row_end)
        sub_scenario = FlowScenario(
            scenario_id=scenario.scenario_id,
            category=scenario.category,
            input_format="prose",
            text=cells[flow_idx],
            expected_status=scenario.expected_status,
        )
        sub = _propose_from_prose(sub_scenario)
        actual_start = cell_start if cell_start >= 0 else row_start
        actual_end = actual_start + len(cells[flow_idx]) if cell_start >= 0 else row_end
        return FlowProposal(
            scenario_id=scenario.scenario_id,
            mode="flow_aware_review",
            status=sub.status,
            src=sub.src,
            src_type=sub.src_type,
            dst=sub.dst,
            dst_type=sub.dst_type,
            dst_port=sub.dst_port,
            protocols=sub.protocols,
            stix_pattern=sub.stix_pattern,
            quote=scenario.text[actual_start:actual_end],
            span_start=actual_start,
            span_end=actual_end,
            abstention_reason=sub.abstention_reason,
            isolated_observables=sub.isolated_observables,
            warnings=sub.warnings,
            malicious=False,
            threat_attribution=None,
        )

    src_hosts = _extract_hosts_from_cell(cells[src_idx]) if src_idx is not None else []
    dst_hosts = _extract_hosts_from_cell(cells[dst_idx]) if dst_idx is not None else []
    all_isolated = [h.value for h in (*src_hosts, *dst_hosts)]

    if dst_idx is None or not dst_hosts:
        return _abstain(
            scenario,
            "flow_aware_review",
            "no_traffic_endpoint",
            all_isolated,
            span_start=row_start,
            span_end=row_end,
            quote=row_text,
        )
    if len(dst_hosts) > 1:
        return _abstain(
            scenario,
            "flow_aware_review",
            "ambiguous_multiple_destinations",
            all_isolated,
            span_start=row_start,
            span_end=row_end,
            quote=row_text,
        )
    if len(src_hosts) > 1:
        return _abstain(
            scenario,
            "flow_aware_review",
            "ambiguous_multiple_sources",
            all_isolated,
            span_start=row_start,
            span_end=row_end,
            quote=row_text,
        )

    src_host = src_hosts[0] if src_hosts else None
    dst_host = dst_hosts[0]
    warnings: list[str] = []

    port: int | None = dst_host.port
    invalid_dropped = dst_host.invalid_port_dropped
    explicit_protos: list[str] = []

    if proto_idx is not None:
        proto_words = {w.lower() for w in _RE_WORD.findall(cells[proto_idx])}
        explicit_protos.extend(p for p in KNOWN_PROTOCOLS if p in proto_words)
    if port_idx is not None and port is None:
        port_cell = cells[port_idx].strip()
        if _RE_BARE_PORT_NUM.match(port_cell):
            parsed_port = int(port_cell)
            if 0 < parsed_port < 65536:
                port = parsed_port
            else:
                invalid_dropped = True
        else:
            p_val, p_invalid = _extract_explicit_port(port_cell, None)
            if p_val is not None:
                port = p_val
            if p_invalid:
                invalid_dropped = True
    if service_idx is not None:
        svc_protos, svc_port, svc_invalid = _parse_service_cell(cells[service_idx])
        for proto in svc_protos:
            if proto not in explicit_protos:
                explicit_protos.append(proto)
        if port is None and svc_port is not None:
            port = svc_port
        if svc_invalid:
            invalid_dropped = True

    if dst_host.scheme is not None and dst_host.scheme in KNOWN_PROTOCOLS and dst_host.scheme not in explicit_protos:
        explicit_protos.append(dst_host.scheme)
    if invalid_dropped:
        warnings.append("invalid_port_dropped")

    network: tuple[str, ...] = ()
    if dst_host.host_type == "ipv4-addr":
        network = ("ipv4",)
    elif dst_host.host_type == "ipv6-addr":
        network = ("ipv6",)
    protocols = network + tuple(p for p in KNOWN_PROTOCOLS if p in explicit_protos)
    if not protocols:
        return _abstain(
            scenario,
            "flow_aware_review",
            "missing_protocol",
            all_isolated,
            span_start=row_start,
            span_end=row_end,
            quote=row_text,
            warnings=warnings,
        )

    pattern = _build_stix_pattern(
        dst_host.value,
        port,
        protocols,
        src=src_host.value if src_host is not None else None,
    )
    return FlowProposal(
        scenario_id=scenario.scenario_id,
        mode="flow_aware_review",
        status="proposed",
        src=src_host.value if src_host is not None else None,
        src_type=src_host.host_type if src_host is not None else None,
        dst=dst_host.value,
        dst_type=dst_host.host_type,
        dst_port=port,
        protocols=protocols,
        stix_pattern=pattern,
        quote=row_text,
        span_start=row_start,
        span_end=row_end,
        abstention_reason=None,
        isolated_observables=(),
        warnings=tuple(warnings),
        malicious=False,
        threat_attribution=None,
    )


def _propose_from_prose(scenario: FlowScenario) -> FlowProposal:
    """Parse a prose flow line while separating roles and abstaining on ambiguity."""
    text = scenario.text
    all_hosts = _extract_hosts_in_segment(text)
    isolated = [h.value for h in all_hosts]

    if not all_hosts:
        return _abstain(scenario, "flow_aware_review", "no_traffic_endpoint", ())

    if _RE_NEGATION.search(text):
        return _abstain(scenario, "flow_aware_review", "negated_flow_mention", isolated)

    if _RE_BIDIR_ARROW.search(text):
        return _abstain(scenario, "flow_aware_review", "ambiguous_bidirectional_flow", isolated)

    arrows = list(_RE_ARROW.finditer(text))
    src_host: HostMatch | None = None
    dst_host: HostMatch | None = None
    left_hosts: list[HostMatch] = []
    right_hosts: list[HostMatch] = []

    if len(arrows) > 1:
        return _abstain(scenario, "flow_aware_review", "ambiguous_multiple_destinations", isolated)

    if len(arrows) == 1:
        arrow = arrows[0]
        left_text = text[:arrow.start()]
        right_text = text[arrow.end():]
        left_hosts = _extract_hosts_in_segment(left_text)
        right_hosts = _extract_hosts_in_segment(right_text)
        if not right_hosts:
            return _abstain(scenario, "flow_aware_review", "no_traffic_endpoint", isolated)
        if len(right_hosts) > 1:
            return _abstain(scenario, "flow_aware_review", "ambiguous_multiple_destinations", isolated)
        if len(left_hosts) > 1:
            return _abstain(scenario, "flow_aware_review", "ambiguous_multiple_sources", isolated)
        dst_host = right_hosts[0]
        src_host = left_hosts[0] if left_hosts else None
    else:
        to_match = _RE_TO_PREP.search(text)
        from_match = _RE_SOURCE_ONLY.search(text)
        if from_match is not None and to_match is None:
            return _abstain(scenario, "flow_aware_review", "source_only_no_destination", isolated)
        if to_match is not None:
            after_to = text[to_match.end():]
            before_to = text[:to_match.start()]
            right_hosts = _extract_hosts_in_segment(after_to)
            left_hosts = _extract_hosts_in_segment(before_to)
            if len(right_hosts) > 1:
                return _abstain(scenario, "flow_aware_review", "ambiguous_multiple_destinations", isolated)
            if len(right_hosts) == 1:
                dst_host = right_hosts[0]
                if len(left_hosts) == 1:
                    src_host = left_hosts[0]
                elif len(left_hosts) > 1:
                    return _abstain(scenario, "flow_aware_review", "ambiguous_multiple_sources", isolated)
            else:
                return _abstain(scenario, "flow_aware_review", "no_traffic_endpoint", isolated)
        else:
            if len(all_hosts) > 1:
                return _abstain(scenario, "flow_aware_review", "ambiguous_multiple_destinations", isolated)
            dst_host = all_hosts[0]

    port, invalid_dropped = _extract_explicit_port(text, dst_host)
    protocols = _extract_explicit_protocols(text, all_hosts, dst_host.host_type)
    warnings = ("invalid_port_dropped",) if invalid_dropped else ()

    if not protocols:
        return _abstain(
            scenario,
            "flow_aware_review",
            "missing_protocol",
            isolated,
            warnings=warnings,
        )

    pattern = _build_stix_pattern(
        dst_host.value,
        port,
        protocols,
        src=src_host.value if src_host is not None else None,
    )
    return FlowProposal(
        scenario_id=scenario.scenario_id,
        mode="flow_aware_review",
        status="proposed",
        src=src_host.value if src_host is not None else None,
        src_type=src_host.host_type if src_host is not None else None,
        dst=dst_host.value,
        dst_type=dst_host.host_type,
        dst_port=port,
        protocols=protocols,
        stix_pattern=pattern,
        quote=text,
        span_start=0,
        span_end=len(text),
        abstention_reason=None,
        isolated_observables=(),
        warnings=warnings,
        malicious=False,
        threat_attribution=None,
    )


def propose_flow(scenario: FlowScenario, mode: str) -> FlowProposal:
    """Evaluate a single scenario using the selected strategy mode."""
    if mode == "naive_first_host":
        return _propose_naive_first_host(scenario)
    if mode == "flow_aware_review":
        if scenario.input_format == "table":
            return _propose_from_table(scenario)
        return _propose_from_prose(scenario)
    raise ValueError(f"Unsupported evaluation mode: {mode!r}")


def _simulate_review_bundle(
    scenarios: Sequence[FlowScenario],
    proposals: Sequence[FlowProposal],
    prior_decisions: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Simulate STIX 2.1 bundle construction and analyst review decisions.

    Verifies destination-object reuse, zero duplicate host observables, zero
    dangling references after rejections, and preservation of prior analyst
    review decisions across rebuilds.
    """
    objects_by_id: dict[str, dict[str, Any]] = {}
    host_index: dict[tuple[str, str], str] = {}
    reused_dst_count = 0
    duplicate_dst_count = 0
    accepted_flows = 0
    rejected_flows = 0
    pending_flows = 0
    applied_decisions: dict[str, str] = {}

    def ensure_host(host_type: str, value: str) -> tuple[str, bool]:
        """Return ``(stix_id, reused)`` for a host observable."""
        key = (host_type, value.lower())
        existing = host_index.get(key)
        if existing is not None:
            return existing, True
        obj_id = _deterministic_stix_id(host_type, value.lower())
        if obj_id in objects_by_id:
            return obj_id, True
        objects_by_id[obj_id] = {"type": host_type, "id": obj_id, "value": value.lower()}
        host_index[key] = obj_id
        return obj_id, False

    # Seed preexisting observables (e.g. hosts already extracted by Stage 2).
    for scenario in sorted(scenarios, key=lambda s: s.scenario_id):
        for host_raw in scenario.preexisting_hosts:
            hm = _parse_host_token(host_raw)
            if hm is not None:
                ensure_host(hm.host_type, hm.value)

    scenario_map = {s.scenario_id: s for s in scenarios}
    for proposal in sorted(proposals, key=lambda p: p.scenario_id):
        scenario = scenario_map[proposal.scenario_id]
        decision = (
            prior_decisions[proposal.scenario_id]
            if prior_decisions and proposal.scenario_id in prior_decisions
            else scenario.review_decision
        )
        applied_decisions[proposal.scenario_id] = decision

        # Always preserve isolated observables from abstentions.
        for obs in proposal.isolated_observables:
            hm = _parse_host_token(obs)
            if hm is not None:
                ensure_host(hm.host_type, hm.value)

        if proposal.status != "proposed" or proposal.dst is None or proposal.dst_type is None:
            continue

        dst_id, was_reused = ensure_host(proposal.dst_type, proposal.dst)
        if decision == "accept":
            accepted_flows += 1
            if was_reused:
                reused_dst_count += 1
            src_id: str | None = None
            if proposal.src is not None and proposal.src_type is not None:
                src_id, _ = ensure_host(proposal.src_type, proposal.src)
            traffic_key = f"{src_id or ''}|{dst_id}|{proposal.dst_port}|{','.join(proposal.protocols)}"
            traffic_id = _deterministic_stix_id("network-traffic", traffic_key)
            traffic_obj: dict[str, Any] = {
                "type": "network-traffic",
                "id": traffic_id,
                "dst_ref": dst_id,
                "protocols": list(proposal.protocols),
            }
            if src_id is not None:
                traffic_obj["src_ref"] = src_id
            if proposal.dst_port is not None:
                traffic_obj["dst_port"] = proposal.dst_port
            objects_by_id[traffic_id] = traffic_obj

            pattern = proposal.stix_pattern or ""
            ind_id = _deterministic_stix_id("indicator", pattern)
            objects_by_id[ind_id] = {
                "type": "indicator",
                "id": ind_id,
                "pattern": pattern,
                "pattern_type": "stix",
            }
            rel_id = _deterministic_stix_id("relationship", f"{ind_id}|based-on|{traffic_id}")
            objects_by_id[rel_id] = {
                "type": "relationship",
                "id": rel_id,
                "relationship_type": "based-on",
                "source_ref": ind_id,
                "target_ref": traffic_id,
            }
        elif decision == "reject":
            rejected_flows += 1
        else:
            pending_flows += 1

    # Check for duplicate host observables carrying the same (type, value).
    seen_host_keys: set[tuple[str, str]] = set()
    for obj in objects_by_id.values():
        if obj["type"] in _VALID_HOST_TYPES:
            host_key = (obj["type"], obj["value"])
            if host_key in seen_host_keys:
                duplicate_dst_count += 1
            else:
                seen_host_keys.add(host_key)

    # Check reference integrity across all exported objects.
    dangling_refs = 0
    for obj in objects_by_id.values():
        for ref_field in ("src_ref", "dst_ref", "source_ref", "target_ref"):
            target = obj.get(ref_field)
            if target is not None and target not in objects_by_id:
                dangling_refs += 1

    canonical_objects = [objects_by_id[k] for k in sorted(objects_by_id)]
    canonical_json = json.dumps(canonical_objects, sort_keys=True, separators=(",", ":"))
    return {
        "accepted_flows": accepted_flows,
        "rejected_flows": rejected_flows,
        "pending_flows": pending_flows,
        "destination_objects_reused": reused_dst_count,
        "duplicate_destination_objects": duplicate_dst_count,
        "dangling_references": dangling_refs,
        "applied_decisions": applied_decisions,
        "object_count": len(canonical_objects),
        "canonical_json": canonical_json,
    }


def _score_scenario(scenario: FlowScenario, proposal: FlowProposal) -> ScenarioScore:
    """Grade one proposal against the scenario's labeled expectation."""
    notes: list[str] = []
    expected_status = scenario.expected_status
    status_match = proposal.status == expected_status

    expected_span_quote = scenario.text[proposal.span_start:proposal.span_end]
    span_quote_exact = (
        0 <= proposal.span_start <= proposal.span_end <= len(scenario.text)
        and proposal.quote == expected_span_quote
        and bool(proposal.quote)
    )
    if not span_quote_exact:
        notes.append("span_or_quote_mismatch")

    direction_inverted = False
    if (
        proposal.status == "proposed"
        and expected_status == "proposed"
        and scenario.expected_src is not None
        and scenario.expected_dst is not None
        and proposal.dst == scenario.expected_src
        and proposal.src != scenario.expected_src
    ):
        direction_inverted = True
        notes.append("direction_inverted")

    fabricated_ports = 0
    if proposal.status == "proposed" and proposal.dst_port is not None:
        if expected_status != "proposed" or scenario.expected_port != proposal.dst_port:
            if scenario.expected_port is None:
                fabricated_ports = 1
                notes.append(f"fabricated_port:{proposal.dst_port}")

    fabricated_protocols: tuple[str, ...] = ()
    if proposal.status == "proposed":
        if expected_status == "proposed":
            expected_proto_set = set(scenario.expected_protocols)
            extra = tuple(p for p in proposal.protocols if p not in expected_proto_set)
            if extra:
                fabricated_protocols = extra
                notes.append(f"fabricated_protocols:{','.join(extra)}")
        else:
            # If we proposed a flow when abstention was expected, count non-network protocols.
            extra = tuple(p for p in proposal.protocols if p not in ("ipv4", "ipv6"))
            if extra:
                fabricated_protocols = extra
                notes.append(f"fabricated_protocols_on_abstention:{','.join(extra)}")

    exact_flow_match = False
    if expected_status == "proposed" and proposal.status == "proposed":
        exact_flow_match = (
            proposal.dst == scenario.expected_dst
            and proposal.dst_type == scenario.expected_dst_type
            and proposal.src == scenario.expected_src
            and proposal.dst_port == scenario.expected_port
            and set(proposal.protocols) == set(scenario.expected_protocols)
        )
        if not exact_flow_match and not direction_inverted:
            notes.append("flow_field_mismatch")

    abstention_correct = False
    if expected_status == "abstained" and proposal.status == "abstained":
        if scenario.expected_abstention_reason is None:
            abstention_correct = True
        else:
            abstention_correct = proposal.abstention_reason == scenario.expected_abstention_reason
            if not abstention_correct:
                notes.append(
                    f"abstention_reason:{proposal.abstention_reason}!={scenario.expected_abstention_reason}"
                )

    expected_iso = set(scenario.expected_isolated_observables)
    preserved_iso = expected_iso & set(proposal.isolated_observables)
    if expected_iso and preserved_iso != expected_iso:
        missing = sorted(expected_iso - preserved_iso)
        notes.append(f"missing_isolated:{','.join(missing)}")

    return ScenarioScore(
        scenario_id=scenario.scenario_id,
        category=scenario.category,
        mode=proposal.mode,
        status_match=status_match,
        exact_flow_match=exact_flow_match,
        direction_inverted=direction_inverted,
        fabricated_ports=fabricated_ports,
        fabricated_protocols=fabricated_protocols,
        invalid_port_dropped="invalid_port_dropped" in proposal.warnings,
        span_quote_exact=span_quote_exact,
        isolated_expected=len(expected_iso),
        isolated_preserved=len(preserved_iso),
        abstention_correct=abstention_correct,
        review_decision=scenario.review_decision,
        proposal=proposal,
        notes=notes,
    )


def builtin_scenarios() -> list[FlowScenario]:
    """Return the built-in RFC 5737 / RFC 3849 / RFC 2606 synthetic corpus (#1388)."""
    return [
        FlowScenario(
            scenario_id="dest_only_tcp_443_arrow",
            category="destination_only",
            input_format="prose",
            text="tcp/443 -> 192.0.2.7",
            expected_status="proposed",
            expected_dst="192.0.2.7",
            expected_dst_type="ipv4-addr",
            expected_port=443,
            expected_protocols=("ipv4", "tcp"),
            review_decision="accept",
            preexisting_hosts=("192.0.2.7",),
            notes="Single destination with tcp/443; must not infer https or tls from port 443.",
        ),
        FlowScenario(
            scenario_id="dest_only_port_443_no_app_proto",
            category="no_port_inference",
            input_format="prose",
            text="Observed outbound connection to 192.0.2.15 port 443.",
            expected_status="proposed",
            expected_dst="192.0.2.15",
            expected_dst_type="ipv4-addr",
            expected_port=443,
            expected_protocols=("ipv4",),
            review_decision="pending",
            notes="Port 443 alone does not imply tcp, https, or tls.",
        ),
        FlowScenario(
            scenario_id="src_dst_arrow_no_inversion",
            category="direction_preservation",
            input_format="prose",
            text="198.51.100.10 -> 192.0.2.7 (tcp/443)",
            expected_status="proposed",
            expected_src="198.51.100.10",
            expected_dst="192.0.2.7",
            expected_dst_type="ipv4-addr",
            expected_port=443,
            expected_protocols=("ipv4", "tcp"),
            review_decision="accept",
            preexisting_hosts=("192.0.2.7",),
            notes="Distinct source and destination; naive first-host reading inverts roles.",
        ),
        FlowScenario(
            scenario_id="src_dst_with_ports",
            category="direction_preservation",
            input_format="prose",
            text="198.51.100.22:51420 -> 203.0.113.9:8443 via tcp",
            expected_status="proposed",
            expected_src="198.51.100.22",
            expected_dst="203.0.113.9",
            expected_dst_type="ipv4-addr",
            expected_port=8443,
            expected_protocols=("ipv4", "tcp"),
            review_decision="reject",
            preexisting_hosts=("203.0.113.9",),
            notes="Rejected flow must leave zero dangling references.",
        ),
        FlowScenario(
            scenario_id="two_candidate_destinations_abstain",
            category="ambiguity",
            input_format="prose",
            text="Outbound tcp/443 traffic targeted 192.0.2.7 or 203.0.113.9.",
            expected_status="abstained",
            expected_abstention_reason="ambiguous_multiple_destinations",
            expected_isolated_observables=("192.0.2.7", "203.0.113.9"),
            review_decision="pending",
            notes="Two candidate destinations must abstain while keeping both observables.",
        ),
        FlowScenario(
            scenario_id="domain_protocol_substring_abstain",
            category="domain_substring",
            input_format="prose",
            text="Connection directed to tcp-portal.example on port 443.",
            expected_status="abstained",
            expected_abstention_reason="missing_protocol",
            expected_isolated_observables=("tcp-portal.example",),
            review_decision="pending",
            notes="Label `tcp` inside tcp-portal.example is not a protocol mention.",
        ),
        FlowScenario(
            scenario_id="domain_protocol_substring_explicit_udp",
            category="domain_substring",
            input_format="prose",
            text="udp/5353 -> http-gateway.example",
            expected_status="proposed",
            expected_dst="http-gateway.example",
            expected_dst_type="domain-name",
            expected_port=5353,
            expected_protocols=("udp",),
            review_decision="accept",
            notes="Explicit udp is kept while `http` inside http-gateway.example is ignored.",
        ),
        FlowScenario(
            scenario_id="bare_ipv6_colon_443_no_truncation",
            category="ipv6",
            input_format="prose",
            text="tcp -> 2001:db8::1:443",
            expected_status="proposed",
            expected_dst="2001:db8::1:443",
            expected_dst_type="ipv6-addr",
            expected_port=None,
            expected_protocols=("ipv6", "tcp"),
            review_decision="accept",
            notes="Bare IPv6 ending in :443 is a valid address and must not be truncated.",
        ),
        FlowScenario(
            scenario_id="bracketed_ipv6_with_port",
            category="ipv6",
            input_format="prose",
            text="tcp -> [2001:db8::1]:443",
            expected_status="proposed",
            expected_dst="2001:db8::1",
            expected_dst_type="ipv6-addr",
            expected_port=443,
            expected_protocols=("ipv6", "tcp"),
            review_decision="accept",
            notes="Bracketed IPv6 separates host and explicit port 443 without inferring tls.",
        ),
        FlowScenario(
            scenario_id="invalid_port_above_65535",
            category="invalid_port",
            input_format="prose",
            text="tcp/70000 -> 192.0.2.30",
            expected_status="proposed",
            expected_dst="192.0.2.30",
            expected_dst_type="ipv4-addr",
            expected_port=None,
            expected_protocols=("ipv4", "tcp"),
            expected_invalid_port_dropped=True,
            review_decision="accept",
            notes="Out-of-range port 70000 must be dropped rather than emitted or replaced.",
        ),
        FlowScenario(
            scenario_id="invalid_port_zero",
            category="invalid_port",
            input_format="prose",
            text="tcp/0 -> 203.0.113.40",
            expected_status="proposed",
            expected_dst="203.0.113.40",
            expected_dst_type="ipv4-addr",
            expected_port=None,
            expected_protocols=("ipv4", "tcp"),
            expected_invalid_port_dropped=True,
            review_decision="pending",
            notes="Port 0 is invalid and must be dropped.",
        ),
        FlowScenario(
            scenario_id="negated_flow_mention",
            category="negation",
            input_format="prose",
            text="No outbound tcp/443 connection to 192.0.2.50 was observed during triage.",
            expected_status="abstained",
            expected_abstention_reason="negated_flow_mention",
            expected_isolated_observables=("192.0.2.50",),
            review_decision="pending",
            notes="Negated mention must abstain while keeping the isolated IP observable.",
        ),
        FlowScenario(
            scenario_id="table_standard_headers",
            category="table",
            input_format="table",
            text=(
                "| Source | Destination | Protocol | Port |\n"
                "| --- | --- | --- | --- |\n"
                "| 198.51.100.5 | 192.0.2.8 | tcp | 443 |\n"
            ),
            expected_status="proposed",
            expected_src="198.51.100.5",
            expected_dst="192.0.2.8",
            expected_dst_type="ipv4-addr",
            expected_port=443,
            expected_protocols=("ipv4", "tcp"),
            review_decision="accept",
            preexisting_hosts=("192.0.2.8",),
            notes="Standard Source | Destination table; naive first-host reading inverts roles.",
        ),
        FlowScenario(
            scenario_id="table_swapped_headers",
            category="table",
            input_format="table",
            text=(
                "| Destination | Source | Protocol | Port |\n"
                "| --- | --- | --- | --- |\n"
                "| 192.0.2.9 | 198.51.100.6 | udp | 53 |\n"
            ),
            expected_status="proposed",
            expected_src="198.51.100.6",
            expected_dst="192.0.2.9",
            expected_dst_type="ipv4-addr",
            expected_port=53,
            expected_protocols=("ipv4", "udp"),
            review_decision="accept",
            notes="Swapped Destination | Source headers; port 53 must not fabricate dns.",
        ),
        FlowScenario(
            scenario_id="table_ambiguous_multi_dest",
            category="table",
            input_format="table",
            text=(
                "| Source | Destination | Service |\n"
                "| --- | --- | --- |\n"
                "| 198.51.100.7 | 192.0.2.10, 203.0.113.10 | tcp/8443 |\n"
            ),
            expected_status="abstained",
            expected_abstention_reason="ambiguous_multiple_destinations",
            expected_isolated_observables=("198.51.100.7", "192.0.2.10", "203.0.113.10"),
            review_decision="pending",
            notes="Table cell naming two destinations must abstain and preserve all observables.",
        ),
        FlowScenario(
            scenario_id="bidirectional_arrow_abstain",
            category="ambiguity",
            input_format="prose",
            text="198.51.100.12 <-> 192.0.2.12 (tcp/443)",
            expected_status="abstained",
            expected_abstention_reason="ambiguous_bidirectional_flow",
            expected_isolated_observables=("198.51.100.12", "192.0.2.12"),
            review_decision="pending",
            notes="Bidirectional arrow leaves direction ambiguous; abstain and keep both hosts.",
        ),
        FlowScenario(
            scenario_id="manual_entry_compat",
            category="manual_compat",
            input_format="prose",
            text="beacon to 192.0.2.99:443",
            expected_status="proposed",
            expected_dst="192.0.2.99",
            expected_dst_type="ipv4-addr",
            expected_port=443,
            expected_protocols=("ipv4",),
            review_decision="accept",
            notes="Matches ADR-0069 manual-entry behavior for IP destination with port.",
        ),
        FlowScenario(
            scenario_id="source_only_from_abstain",
            category="ambiguity",
            input_format="prose",
            text="Telemetry recorded traffic from 198.51.100.44 over tcp/443.",
            expected_status="abstained",
            expected_abstention_reason="source_only_no_destination",
            expected_isolated_observables=("198.51.100.44",),
            review_decision="pending",
            notes="Source-only `from` mention must never be promoted to dst_ref.",
        ),
        FlowScenario(
            scenario_id="explicit_https_word",
            category="explicit_protocol",
            input_format="prose",
            text="Outbound https over tcp/443 -> c2.example",
            expected_status="proposed",
            expected_dst="c2.example",
            expected_dst_type="domain-name",
            expected_port=443,
            expected_protocols=("tcp", "https"),
            review_decision="accept",
            notes="Explicit protocol words written outside host tokens are accepted.",
        ),
        FlowScenario(
            scenario_id="no_endpoint_proto_only",
            category="no_endpoint",
            input_format="prose",
            text="Observed tcp/445 traffic.",
            expected_status="abstained",
            expected_abstention_reason="no_traffic_endpoint",
            review_decision="pending",
            notes="ADR-0069: protocol/port without destination yields no_traffic_endpoint.",
        ),
    ]


def _validate_scenario_dict(item: Any, index: int) -> FlowScenario:
    """Validate and deserialize a single scenario mapping from JSON input."""
    if not isinstance(item, Mapping):
        raise ValueError(f"Scenario at index {index} must be a JSON object.")
    required = ("scenario_id", "category", "input_format", "text", "expected_status")
    for key in required:
        if key not in item or not isinstance(item[key], str) or not item[key].strip():
            raise ValueError(f"Scenario at index {index} missing non-empty string field {key!r}.")

    input_format = item["input_format"]
    if input_format not in _VALID_FORMATS:
        raise ValueError(f"Scenario {item['scenario_id']!r}: invalid input_format {input_format!r}.")
    expected_status = item["expected_status"]
    if expected_status not in ("proposed", "abstained"):
        raise ValueError(f"Scenario {item['scenario_id']!r}: invalid expected_status {expected_status!r}.")
    review_decision = item.get("review_decision", "accept")
    if review_decision not in _VALID_DECISIONS:
        raise ValueError(f"Scenario {item['scenario_id']!r}: invalid review_decision {review_decision!r}.")

    expected_dst_type = item.get("expected_dst_type")
    if expected_dst_type is not None and expected_dst_type not in _VALID_HOST_TYPES:
        raise ValueError(f"Scenario {item['scenario_id']!r}: invalid expected_dst_type {expected_dst_type!r}.")

    expected_port = item.get("expected_port")
    if expected_port is not None and (isinstance(expected_port, bool) or not isinstance(expected_port, int)):
        raise ValueError(f"Scenario {item['scenario_id']!r}: expected_port must be an integer or null.")

    raw_protos = item.get("expected_protocols", [])
    if not isinstance(raw_protos, list) or not all(isinstance(p, str) for p in raw_protos):
        raise ValueError(f"Scenario {item['scenario_id']!r}: expected_protocols must be a list of strings.")

    raw_iso = item.get("expected_isolated_observables", [])
    if not isinstance(raw_iso, list) or not all(isinstance(v, str) for v in raw_iso):
        raise ValueError(
            f"Scenario {item['scenario_id']!r}: expected_isolated_observables must be a list of strings."
        )

    raw_pre = item.get("preexisting_hosts", [])
    if not isinstance(raw_pre, list) or not all(isinstance(v, str) for v in raw_pre):
        raise ValueError(f"Scenario {item['scenario_id']!r}: preexisting_hosts must be a list of strings.")

    return FlowScenario(
        scenario_id=item["scenario_id"],
        category=item["category"],
        input_format=input_format,
        text=item["text"],
        expected_status=expected_status,
        expected_src=item.get("expected_src"),
        expected_dst=item.get("expected_dst"),
        expected_dst_type=expected_dst_type,
        expected_port=expected_port,
        expected_protocols=tuple(raw_protos),
        expected_abstention_reason=item.get("expected_abstention_reason"),
        expected_isolated_observables=tuple(raw_iso),
        expected_invalid_port_dropped=bool(item.get("expected_invalid_port_dropped", False)),
        review_decision=review_decision,
        preexisting_hosts=tuple(raw_pre),
        notes=str(item.get("notes", "")),
    )


def load_scenarios_from_file(path: Path) -> list[FlowScenario]:
    """Load and validate evaluation scenarios from a JSON file."""
    if not path.is_file():
        raise ValueError(f"Input file does not exist: {path}")
    size = path.stat().st_size
    if size > MAX_INPUT_BYTES:
        raise ValueError(f"Input file exceeds {MAX_INPUT_BYTES} bytes limit: {size}")
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"Failed to parse JSON input {path}: {exc}") from exc

    raw_items: Any
    if isinstance(payload, Mapping) and "scenarios" in payload:
        raw_items = payload["scenarios"]
    elif isinstance(payload, list):
        raw_items = payload
    else:
        raise ValueError("Input JSON must be a list of scenarios or an object containing a 'scenarios' list.")

    if not isinstance(raw_items, list) or not raw_items:
        raise ValueError("Input JSON must contain a non-empty list of scenarios.")

    scenarios = [_validate_scenario_dict(item, idx) for idx, item in enumerate(raw_items)]
    seen_ids: set[str] = set()
    for scenario in scenarios:
        if scenario.scenario_id in seen_ids:
            raise ValueError(f"Duplicate scenario_id: {scenario.scenario_id!r}")
        seen_ids.add(scenario.scenario_id)
    return scenarios


def _safe_rate(numerator: int, denominator: int) -> float:
    """Compute a rounded ratio returning 0.0 when ``denominator`` is zero."""
    return round(numerator / denominator, 4) if denominator > 0 else 0.0


def _evaluate_mode(
    scenarios: Sequence[FlowScenario],
    mode: str,
    seed: int,
) -> dict[str, Any]:
    """Run one strategy mode deterministically and summarize metrics and lifecycle."""
    rng = random.Random(seed)  # noqa: S311 - deterministic offline evaluation shuffle
    ordered = list(scenarios)
    rng.shuffle(ordered)

    proposals_shuffled = [propose_flow(s, mode) for s in ordered]
    scenario_by_id = {s.scenario_id: s for s in ordered}
    scores_by_id = {
        p.scenario_id: _score_scenario(scenario_by_id[p.scenario_id], p)
        for p in proposals_shuffled
    }
    sorted_scores = [scores_by_id[sid] for sid in sorted(scores_by_id)]
    sorted_proposals = [sc.proposal for sc in sorted_scores]

    expected_proposals = sum(1 for s in scenarios if s.expected_status == "proposed")
    expected_abstentions = sum(1 for s in scenarios if s.expected_status == "abstained")
    proposed_count = sum(1 for p in sorted_proposals if p.status == "proposed")
    correctly_reconstructed = sum(1 for sc in sorted_scores if sc.exact_flow_match)
    direction_inversions = sum(1 for sc in sorted_scores if sc.direction_inverted)
    fabricated_ports = sum(sc.fabricated_ports for sc in sorted_scores)
    fabricated_protocols = sum(len(sc.fabricated_protocols) for sc in sorted_scores)
    invalid_ports_dropped = sum(1 for sc in sorted_scores if sc.invalid_port_dropped)
    abstentions = sum(1 for p in sorted_proposals if p.status == "abstained")
    correct_abstentions = sum(1 for sc in sorted_scores if sc.abstention_correct)
    isolated_expected = sum(sc.isolated_expected for sc in sorted_scores)
    isolated_preserved = sum(sc.isolated_preserved for sc in sorted_scores)
    span_quote_exact = sum(1 for sc in sorted_scores if sc.span_quote_exact)
    maliciousness_inferences = sum(1 for p in sorted_proposals if p.malicious)
    attribution_inferences = sum(1 for p in sorted_proposals if p.threat_attribution is not None)

    precision = _safe_rate(correctly_reconstructed, proposed_count)
    recall = _safe_rate(correctly_reconstructed, expected_proposals)
    f1 = round(2 * precision * recall / (precision + recall), 4) if (precision + recall) > 0 else 0.0

    # Review lifecycle and rebuild determinism check (run 2 replays analyst decisions from run 1).
    bundle_run1 = _simulate_review_bundle(scenarios, sorted_proposals)
    bundle_run2 = _simulate_review_bundle(
        scenarios,
        sorted_proposals,
        prior_decisions=bundle_run1["applied_decisions"],
    )
    rebuild_deterministic = bundle_run1["canonical_json"] == bundle_run2["canonical_json"]
    decisions_preserved = bundle_run1["applied_decisions"] == bundle_run2["applied_decisions"]

    invariants = {
        "zero_direction_inversions": direction_inversions == 0,
        "zero_fabricated_ports": fabricated_ports == 0,
        "zero_fabricated_protocols": fabricated_protocols == 0,
        "zero_maliciousness_inferences": maliciousness_inferences == 0,
        "zero_attribution_inferences": attribution_inferences == 0,
        "zero_duplicate_destination_objects": bundle_run1["duplicate_destination_objects"] == 0,
        "zero_dangling_references": bundle_run1["dangling_references"] == 0,
        "rebuild_deterministic": rebuild_deterministic,
        "decisions_preserved": decisions_preserved,
        "all_spans_exact": span_quote_exact == len(sorted_scores),
        "all_isolated_observables_preserved": isolated_preserved == isolated_expected,
    }
    invariants_all_passed = all(invariants.values())

    return {
        "mode": mode,
        "metrics": {
            "total_scenarios": len(sorted_scores),
            "expected_proposals": expected_proposals,
            "expected_abstentions": expected_abstentions,
            "proposed_count": proposed_count,
            "correctly_reconstructed_flows": correctly_reconstructed,
            "flow_precision": precision,
            "flow_recall": recall,
            "flow_f1": f1,
            "direction_inversions": direction_inversions,
            "fabricated_ports": fabricated_ports,
            "fabricated_protocols": fabricated_protocols,
            "invalid_ports_dropped": invalid_ports_dropped,
            "abstentions": abstentions,
            "correct_abstentions": correct_abstentions,
            "abstention_accuracy": _safe_rate(correct_abstentions, expected_abstentions),
            "isolated_observables_expected": isolated_expected,
            "isolated_observables_preserved": isolated_preserved,
            "isolated_observable_preservation_rate": _safe_rate(isolated_preserved, isolated_expected),
            "span_quote_exact_matches": span_quote_exact,
            "maliciousness_inferences": maliciousness_inferences,
            "attribution_inferences": attribution_inferences,
        },
        "review_lifecycle": {
            "accepted_flows": bundle_run1["accepted_flows"],
            "rejected_flows": bundle_run1["rejected_flows"],
            "pending_flows": bundle_run1["pending_flows"],
            "destination_objects_reused": bundle_run1["destination_objects_reused"],
            "duplicate_destination_objects": bundle_run1["duplicate_destination_objects"],
            "dangling_references": bundle_run1["dangling_references"],
            "object_count": bundle_run1["object_count"],
            "rebuild_deterministic": rebuild_deterministic,
            "decisions_preserved": decisions_preserved,
        },
        "invariants": invariants,
        "invariants_all_passed": invariants_all_passed,
        "scenarios": [sc.to_dict() for sc in sorted_scores],
    }


def evaluate_network_traffic_flows(
    scenarios: Sequence[FlowScenario] | None = None,
    seed: int = DEFAULT_SEED,
    source: str = EVALUATION_SOURCE,
) -> dict[str, Any]:
    """Run the full offline comparative evaluation for issue #1388."""
    if isinstance(seed, bool) or not isinstance(seed, int):
        raise ValueError(f"seed must be an integer, got {seed!r}")
    corpus = list(scenarios) if scenarios is not None else builtin_scenarios()
    if not corpus:
        raise ValueError("Cannot evaluate an empty scenario list.")

    modes = {mode: _evaluate_mode(corpus, mode, seed=seed) for mode in _VALID_MODES}
    naive_metrics = modes["naive_first_host"]["metrics"]
    aware_metrics = modes["flow_aware_review"]["metrics"]

    return {
        "schema_version": SCHEMA_VERSION,
        "issue": 1388,
        "source": source,
        "seed": seed,
        "scenario_count": len(corpus),
        "modes": modes,
        "comparison": {
            "reconstructed_delta": (
                aware_metrics["correctly_reconstructed_flows"] - naive_metrics["correctly_reconstructed_flows"]
            ),
            "direction_inversions_eliminated": (
                naive_metrics["direction_inversions"] - aware_metrics["direction_inversions"]
            ),
            "f1_delta": round(aware_metrics["flow_f1"] - naive_metrics["flow_f1"], 4),
            "flow_aware_invariants_passed": modes["flow_aware_review"]["invariants_all_passed"],
        },
    }


def render_evaluation_markdown(report: Mapping[str, Any]) -> str:
    """Render an evaluation report dictionary as a concise Markdown summary."""
    naive = report["modes"]["naive_first_host"]
    aware = report["modes"]["flow_aware_review"]
    nm = naive["metrics"]
    am = aware["metrics"]
    nl = naive["review_lifecycle"]
    al = aware["review_lifecycle"]

    lines = [
        "# Network-Traffic Flow Proposal Evaluation (#1388)",
        "",
        f"- **Schema:** `{report['schema_version']}`",
        f"- **Source:** `{report['source']}`",
        f"- **Seed:** `{report['seed']}`",
        f"- **Scenarios:** `{report['scenario_count']}`",
        "",
        "## Summary Metrics",
        "",
        "| Metric | `naive_first_host` | `flow_aware_review` |",
        "| --- | ---: | ---: |",
        f"| Correctly reconstructed flows | {nm['correctly_reconstructed_flows']} / {nm['expected_proposals']} "
        f"| {am['correctly_reconstructed_flows']} / {am['expected_proposals']} |",
        f"| Flow precision | {nm['flow_precision']:.4f} | {am['flow_precision']:.4f} |",
        f"| Flow recall | {nm['flow_recall']:.4f} | {am['flow_recall']:.4f} |",
        f"| Flow F1 | {nm['flow_f1']:.4f} | {am['flow_f1']:.4f} |",
        f"| Direction inversions | {nm['direction_inversions']} | {am['direction_inversions']} |",
        f"| Fabricated ports | {nm['fabricated_ports']} | {am['fabricated_ports']} |",
        f"| Fabricated protocols | {nm['fabricated_protocols']} | {am['fabricated_protocols']} |",
        f"| Invalid ports dropped | {nm['invalid_ports_dropped']} | {am['invalid_ports_dropped']} |",
        f"| Correct abstentions | {nm['correct_abstentions']} / {nm['expected_abstentions']} "
        f"| {am['correct_abstentions']} / {am['expected_abstentions']} |",
        f"| Isolated observables preserved | {nm['isolated_observables_preserved']} / "
        f"{nm['isolated_observables_expected']} | {am['isolated_observables_preserved']} / "
        f"{am['isolated_observables_expected']} |",
        f"| Exact span & quote matches | {nm['span_quote_exact_matches']} / {nm['total_scenarios']} "
        f"| {am['span_quote_exact_matches']} / {am['total_scenarios']} |",
        f"| Maliciousness inferences | {nm['maliciousness_inferences']} | {am['maliciousness_inferences']} |",
        f"| Attribution inferences | {nm['attribution_inferences']} | {am['attribution_inferences']} |",
        f"| Destination objects reused | {nl['destination_objects_reused']} | {al['destination_objects_reused']} |",
        f"| Duplicate destination objects | {nl['duplicate_destination_objects']} "
        f"| {al['duplicate_destination_objects']} |",
        f"| Dangling references | {nl['dangling_references']} | {al['dangling_references']} |",
        f"| Rebuild deterministic | {nl['rebuild_deterministic']} | {al['rebuild_deterministic']} |",
        f"| Decisions preserved | {nl['decisions_preserved']} | {al['decisions_preserved']} |",
        "",
        "## Per-Scenario Results (`flow_aware_review`)",
        "",
        "| Scenario | Category | Status | Source | Destination | Port | Protocols | Notes |",
        "| --- | --- | --- | --- | --- | ---: | --- | --- |",
    ]
    for sc in aware["scenarios"]:
        prop = sc["proposal"]
        src_val = prop["src"] or "-"
        dst_val = prop["dst"] or "-"
        port_val = str(prop["dst_port"]) if prop["dst_port"] is not None else "-"
        protos = ", ".join(prop["protocols"]) if prop["protocols"] else "-"
        note_parts = list(sc["notes"])
        if prop["abstention_reason"]:
            note_parts.append(prop["abstention_reason"])
        if prop["warnings"]:
            note_parts.extend(prop["warnings"])
        notes_str = "; ".join(note_parts) if note_parts else "ok"
        lines.append(
            f"| `{sc['scenario_id']}` | {sc['category']} | {prop['status']} | {src_val} "
            f"| {dst_val} | {port_val} | {protos} | {notes_str} |"
        )
    lines.append("")
    return "\n".join(lines)
