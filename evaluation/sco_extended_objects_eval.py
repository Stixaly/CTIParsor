# SPDX-FileCopyrightText: CTIParsor contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""Standalone offline evaluation harness for extended SCO objects (#1379).

Evaluates context-anchored extraction, separation invariants, link accuracy,
and deterministic STIX 2.1 projection for:

- ``email-message`` (phase 1): subject, RFC 2606 sender (``from_ref``), and
  optional attachment filename link.
- ``x509-certificate`` (phase 2): serial number, subject DN, and thumbprint
  explicitly separated from file hashes so certificate thumbprints never leak
  into file-hash indicators.
- ``software`` (phase 3): product and version pairs with optional explicit
  same-clause CVE link.
- ``tool-version`` (phase 4, optional): version anchored explicitly to a tool
  name without guessing versions for version-less mentions.

All four extraction phases are modeled as **default-off** feature flags until
evaluated. Out-of-scope host and network artifacts from ``#974`` (mutex,
command line, crypto wallet, user-agent, scheduled task, JA3) are explicitly
tracked as excluded boundaries and never emitted as ``#1379`` SCOs.

Pure standard library; performs zero network calls, zero LLM calls, and zero
mutations to ``pipeline/``, ``api/``, ``frontend/``, or ``contract/``.
"""
from __future__ import annotations

import ast
import json
import random
import re
import uuid
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "ctiparsor-sco-extended-objects-eval/1"
EVALUATION_SOURCE = "synthetic_offline_fixture"
DEFAULT_SEED = 1379
MAX_INPUT_BYTES = 50 * 1024 * 1024

OASIS_SCO_NAMESPACE = uuid.UUID("00abedb4-aa42-466c-9c01-fed23315a9b7")

EVALUATION_PHASES: tuple[str, ...] = (
    "email-message",
    "x509-certificate",
    "software",
    "tool-version",
)

SUPPORTED_TYPES: tuple[str, ...] = ("all",) + EVALUATION_PHASES

DEFAULT_FEATURE_FLAGS: dict[str, bool] = {
    "extract_email_message": False,
    "extract_x509_certificate": False,
    "extract_software": False,
    "extract_tool_version": False,
}

OUT_OF_SCOPE_974_TYPES: tuple[str, ...] = (
    "mutex",
    "command_line",
    "crypto_wallet",
    "user_agent",
    "scheduled_task",
    "ja3",
)

_NON_FILE_LABELS_973: frozenset[str] = frozenset(
    {"imphash", "ja3", "ja3s", "ja4", "commit", "guid", "uuid", "ssdeep", "tlsh"}
)

_CERT_LABEL_TERMS: tuple[str, ...] = (
    "thumbprint",
    "certificate",
    "cert",
    "x509",
    "x.509",
)

_RFC2606_EXACT_DOMAINS: frozenset[str] = frozenset(
    {"example.com", "example.org", "example.net"}
)
_RFC2606_TLDS: tuple[str, ...] = (".example", ".test", ".invalid", ".localhost")

_HASH_ALG_BY_LEN: dict[int, str] = {
    32: "MD5",
    40: "SHA-1",
    64: "SHA-256",
    128: "SHA-512",
}

_NEGATION_OR_HYPOTHETICAL_RE = re.compile(
    r"\b(?:"
    r"no\s+(?:phishing\s+)?e-?mail|"
    r"never\s+sent|"
    r"not\s+actually\s+sent|"
    r"did\s+not\s+send|"
    r"without\s+sending|"
    r"hypothetical(?:ly)?|"
    r"simulated\s+(?:example|phishing|e-?mail|lure)|"
    r"mock\s+e-?mail|"
    r"would\s+have\s+subject|"
    r"if\s+an?\s+attacker\s+sent|"
    r"for\s+illustration|"
    r"aucun\s+(?:e-?mail|courriel)|"
    r"jamais\s+envoy|"
    r"hypoth[eé]tique|"
    r"simul[eé]"
    r")\b",
    re.IGNORECASE,
)

_EMAIL_ADDR_RE = re.compile(r"\b([A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,})\b")

_HEADER_SUBJECT_RE = re.compile(
    r"(?:^|[\s\"'“])(?:Subject|Objet)\s*:\s*[\"“]?([^\"\n\r”]{2,180}?)[\"”]?(?=\s*(?:;|,?\s+(?:From|Sender|Exp[eé]diteur|Attachment|Pi[eè]ce\s+jointe|attached)\b|\n|\r|$))",
    re.IGNORECASE | re.MULTILINE,
)

_HEADER_FROM_RE = re.compile(
    r"\b(?:From|Sender|Exp[eé]diteur)\s*:\s*<?([A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,})>?",
    re.IGNORECASE,
)

_INLINE_FROM_RE = re.compile(
    r"\b(?:from|de)\s+<?([A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,})>?",
    re.IGNORECASE,
)

_ATTACHMENT_RE = re.compile(
    r"\b(?:Attachment|Attached(?:\s+file)?|with\s+attachment|Pi[eè]ce\s+jointe|avec\s+la\s+pi[eè]ce\s+jointe)"
    r"\s*[:\-]?\s*([A-Za-z0-9_\-]+\.(?:docm|docx|xlsm|xlsx|pdf|zip|rar|7z|iso|lnk|exe|dll|js|vbs|ps1|bat|msi))\b",
    re.IGNORECASE,
)

_CERT_BLOCK_HEADER_RE = re.compile(
    r"\b(?:X\.?509\s+certificate|code-?signing\s+certificate|TLS\s+certificate|SSL\s+certificate|certificate|certificat)\b",
    re.IGNORECASE,
)

_CERT_SERIAL_RE = re.compile(
    r"\bserial(?:\s+number)?\s*[:=]\s*([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){2,19}|[0-9A-Fa-f]{6,40})\b",
    re.IGNORECASE,
)

_CERT_SUBJECT_DN_RE = re.compile(
    r"\bsubject(?:\s+DN)?\s*[:=]\s*(CN=[^;\n\r]+)",
    re.IGNORECASE,
)

_CERT_THUMBPRINT_RE = re.compile(
    r"\b(?:certificate|cert|x\.?509)(?:\s+code-?signing)?\s+"
    r"(?:thumbprint|fingerprint|SHA-?1|SHA-?256)"
    r"(?:\s*\((?:SHA-?1|SHA-?256)\))?\s*[:=]?\s*"
    r"((?:[0-9A-Fa-f]{2}:){19}[0-9A-Fa-f]{2}|(?:[0-9A-Fa-f]{2}:){31}[0-9A-Fa-f]{2}|[0-9A-Fa-f]{64}|[0-9A-Fa-f]{40})\b"
    r"|"
    r"\bthumbprint(?:\s*\((?:SHA-?1|SHA-?256)\))?\s*[:=]?\s*"
    r"((?:[0-9A-Fa-f]{2}:){19}[0-9A-Fa-f]{2}|(?:[0-9A-Fa-f]{2}:){31}[0-9A-Fa-f]{2}|[0-9A-Fa-f]{64}|[0-9A-Fa-f]{40})\b",
    re.IGNORECASE,
)

_HEX_CANDIDATE_RE = re.compile(
    r"(?<![0-9A-Fa-f:])((?:[0-9A-Fa-f]{2}:){19}[0-9A-Fa-f]{2}|(?:[0-9A-Fa-f]{2}:){31}[0-9A-Fa-f]{2}|[0-9A-Fa-f]{128}|[0-9A-Fa-f]{64}|[0-9A-Fa-f]{40}|[0-9A-Fa-f]{32})(?![0-9A-Fa-f:])"
)

_CERT_PROXIMITY_LABEL_RE = re.compile(
    r"\b(?:thumbprint|certificate|cert|x\.?509|certificat|code-?signing)\b",
    re.IGNORECASE,
)

_FILE_PROXIMITY_LABEL_RE = re.compile(
    r"\b(?:file|payload|sample|dropper|binary|executable|artifact|malware|fichier)\b",
    re.IGNORECASE,
)

_NON_FILE_973_LABEL_RE = re.compile(
    r"\b(?:imphash|ja3s?|ja4|commit|guid|uuid|ssdeep|tlsh)\b",
    re.IGNORECASE,
)

_SOFTWARE_VERSION_OF_RE = re.compile(
    r"\bversion\s+(v?\d+(?:\.\d+){1,3}(?:-[A-Za-z0-9.\-]+)?)\s+of\s+"
    r"([A-Z][A-Za-z0-9\-]*(?:\.[A-Za-z0-9\-]+)*(?:\s+[A-Z][A-Za-z0-9\-]*(?:\.[A-Za-z0-9\-]+)*){0,2})",
)

_SOFTWARE_NAME_VERSION_RE = re.compile(
    r"\b([A-Z][A-Za-z0-9\-]*(?:\.[A-Za-z0-9\-]+)*(?:\s+[A-Z][A-Za-z0-9\-]*(?:\.[A-Za-z0-9\-]+)*){0,2})"
    r"\s+(?:version\s+|v)(\d+(?:\.\d+){1,3}(?:-[A-Za-z0-9.\-]+)?)\b"
)

_KNOWN_TOOLS: tuple[str, ...] = (
    "Cobalt Strike",
    "Mimikatz",
    "Chisel",
    "Impacket",
    "PsExec",
    "Rclone",
    "Plink",
    "Netcat",
    "Sliver",
    "BloodHound",
    "7-Zip",
)

_TOOL_VERSION_RE = re.compile(
    r"\b("
    + "|".join(re.escape(name) for name in _KNOWN_TOOLS)
    + r")\s+(?:version\s+|v)(\d+(?:\.\d+){1,3}(?:-[A-Za-z0-9.\-]+)?)\b",
    re.IGNORECASE,
)

_TOOL_GENERIC_RE = re.compile(
    r"\b(?:tool|utility|framework)\s+([A-Z][A-Za-z0-9.\-]+)\s+(?:version\s+|v)(\d+(?:\.\d+){1,3}(?:-[A-Za-z0-9.\-]+)?)\b",
    re.IGNORECASE,
)

_CVE_RE = re.compile(r"\b(CVE-\d{4}-\d{4,7})\b", re.IGNORECASE)

_CVE_NEGATION_RE = re.compile(
    r"\b(?:not\s+affected|unaffected|does\s+not\s+affect|not\s+vulnerable|fixed\s+before|patched\s+in\s+an\s+earlier|non\s+affect[eé])\b",
    re.IGNORECASE,
)

_MUTEX_974_RE = re.compile(r"\b(?:mutex|mutant)\s*[:=]\s*([^\s,;]+)", re.IGNORECASE)
_CMDLINE_974_RE = re.compile(
    r"\b((?:powershell(?:\.exe)?|cmd(?:\.exe)?)\s+(?:-[A-Za-z]+|/c)\s+[^\n\r;]+)",
    re.IGNORECASE,
)
_WALLET_974_RE = re.compile(
    r"\b(?:wallet(?:\s+BTC|\s+ETH)?|bitcoin|btc\s+address)\s*[:=]\s*([A-Za-z0-9]{20,64})",
    re.IGNORECASE,
)
_UA_974_RE = re.compile(r"\bUser-Agent\s*:\s*([^\n\r;]+)", re.IGNORECASE)
_SCHTASKS_974_RE = re.compile(
    r"\b(schtasks(?:\.exe)?\s+/create[^\n\r;]+)",
    re.IGNORECASE,
)
_JA3_974_RE = re.compile(r"\b(JA3S?)\s*[:=]\s*([0-9A-Fa-f]{32})\b", re.IGNORECASE)

_KNOWN_TOOL_LOWER: dict[str, str] = {name.lower(): name for name in _KNOWN_TOOLS}


def _normalize_hex(raw: str) -> str:
    """Normalize a hex digest or colon-separated fingerprint to lowercase hex."""
    return raw.replace(":", "").lower()


def _is_rfc2606_email(address: str) -> bool:
    """Return True when an email address uses an RFC 2606 reserved domain or subdomain."""
    if "@" not in address:
        return False
    domain = address.rsplit("@", 1)[1].strip().lower().rstrip(".")
    if domain in _RFC2606_EXACT_DOMAINS:
        return True
    if any(domain.endswith("." + base) for base in _RFC2606_EXACT_DOMAINS):
        return True
    return any(domain.endswith(suffix) for suffix in _RFC2606_TLDS)


def _canonical_json(data: Any) -> str:
    """Serialize data into RFC 8785-compatible canonical JSON for UUIDv5 hashing."""
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def compute_stix_id(stix_type: str, id_contributing: dict[str, Any]) -> str:
    """Compute a deterministic UUIDv5 STIX 2.1 identifier under the OASIS namespace."""
    canonical = _canonical_json(id_contributing)
    return f"{stix_type}--{uuid.uuid5(OASIS_SCO_NAMESPACE, canonical)}"


def _split_clauses(text: str) -> list[tuple[int, int, str]]:
    """Split text into sentence-like spans while preserving exact character offsets."""
    spans: list[tuple[int, int, str]] = []
    start = 0
    length = len(text)
    idx = 0
    while idx < length:
        ch = text[idx]
        if ch in "\n\r":
            if idx > start:
                spans.append((start, idx, text[start:idx]))
            start = idx + 1
        elif ch == "." and (idx + 1 == length or text[idx + 1].isspace()):
            # Avoid splitting abbreviations such as X.509 or versions 1.2.3
            prev_word_start = max(start, idx - 6)
            prev_chunk = text[prev_word_start:idx]
            if re.search(r"\b(?:Mr|Mrs|Dr|St|vs|e\.g|i\.e)$", prev_chunk, re.IGNORECASE):
                idx += 1
                continue
            spans.append((start, idx + 1, text[start : idx + 1]))
            start = idx + 1
        idx += 1
    if start < length:
        spans.append((start, length, text[start:length]))
    return [(s, e, seg) for s, e, seg in spans if seg.strip()]


def _clause_at(text: str, pos: int) -> tuple[int, int, str]:
    """Return the enclosing sentence/line clause around character offset ``pos``."""
    for start, end, seg in _split_clauses(text):
        if start <= pos < end:
            return start, end, seg
    return 0, len(text), text


def _same_line_before(text: str, pos: int, max_chars: int = 64) -> str:
    """Return up to ``max_chars`` immediately before ``pos`` on the same line."""
    line_start = max(text.rfind("\n", 0, pos), text.rfind("\r", 0, pos)) + 1
    floor = max(line_start, pos - max_chars)
    window = text[floor:pos]
    # Stop at the nearest semicolon or sentence break so adjacent values never bleed.
    last_sep = max(window.rfind(";"), window.rfind(". "))
    if last_sep >= 0:
        window = window[last_sep + 1 :]
    return window


def _is_negated_or_hypothetical(text: str, start: int, end: int) -> bool:
    """Return True if the enclosing context negates or marks a mention hypothetical."""
    c_start, c_end, _ = _clause_at(text, start)
    # Include slight context before/after when spanning multi-word header lines.
    window = text[c_start : max(c_end, min(len(text), end + 32))]
    return _NEGATION_OR_HYPOTHETICAL_RE.search(window) is not None


def _precision_recall_f1(tp: int, fp: int, fn: int) -> tuple[float, float, float]:
    """Compute precision, recall, and F1 score with zero-safe division."""
    precision = tp / (tp + fp) if (tp + fp) > 0 else 1.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 1.0
    f1 = (2.0 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0
    if tp == 0 and fp == 0 and fn == 0:
        f1 = 1.0
    return round(precision, 4), round(recall, 4), round(f1, 4)


def _norm_opt(value: str | None) -> str | None:
    """Normalize an optional string by trimming whitespace and lowercasing."""
    if value is None:
        return None
    cleaned = value.strip().lower()
    return cleaned if cleaned else None


@dataclass(frozen=True)
class BaselineInspection:
    """Read-only AST inspection of current repository extraction and mapping gaps."""

    inspected: bool
    stage2_non_file_labels: tuple[str, ...]
    stage2_has_cert_thumbprint_label: bool
    stage4_observable_sco_types: tuple[str, ...]
    stage4_has_email_message_sco: bool
    stage4_has_x509_certificate_sco: bool
    stage4_has_software_sco_emitter: bool
    stage4_tool_sets_tool_version: bool

    def to_dict(self) -> dict[str, Any]:
        """Convert baseline inspection findings to a JSON-serializable dictionary."""
        return {
            "inspected": self.inspected,
            "stage2_non_file_labels": list(self.stage2_non_file_labels),
            "stage2_has_cert_thumbprint_label": self.stage2_has_cert_thumbprint_label,
            "stage4_observable_sco_types": list(self.stage4_observable_sco_types),
            "stage4_has_email_message_sco": self.stage4_has_email_message_sco,
            "stage4_has_x509_certificate_sco": self.stage4_has_x509_certificate_sco,
            "stage4_has_software_sco_emitter": self.stage4_has_software_sco_emitter,
            "stage4_tool_sets_tool_version": self.stage4_tool_sets_tool_version,
        }


def inspect_pipeline_baseline(repo_root: Path | None = None) -> BaselineInspection:
    """Inspect ``pipeline/stage2_extraction.py`` and ``pipeline/stage4_stix_mapping.py`` read-only via AST."""
    root = repo_root if repo_root is not None else Path(__file__).resolve().parent.parent
    stage2_path = root / "pipeline" / "stage2_extraction.py"
    stage4_path = root / "pipeline" / "stage4_stix_mapping.py"

    if not stage2_path.is_file() or not stage4_path.is_file():
        return BaselineInspection(
            inspected=False,
            stage2_non_file_labels=(),
            stage2_has_cert_thumbprint_label=False,
            stage4_observable_sco_types=(),
            stage4_has_email_message_sco=False,
            stage4_has_x509_certificate_sco=False,
            stage4_has_software_sco_emitter=False,
            stage4_tool_sets_tool_version=False,
        )

    stage2_tree = ast.parse(stage2_path.read_text(encoding="utf-8"), filename=str(stage2_path))
    non_file_labels: list[str] = []
    for node in ast.walk(stage2_tree):
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id == "_NON_FILE_LABELS":
                    if isinstance(node.value, ast.Dict):
                        for key in node.value.keys:
                            if isinstance(key, ast.Constant) and isinstance(key.value, str):
                                non_file_labels.append(key.value)

    label_set = {lbl.lower() for lbl in non_file_labels}
    has_cert_label = any(term in lbl for lbl in label_set for term in _CERT_LABEL_TERMS)

    stage4_tree = ast.parse(stage4_path.read_text(encoding="utf-8"), filename=str(stage4_path))
    sco_types: list[str] = []
    has_email_msg = False
    has_x509 = False
    has_software_emitter = False
    tool_sets_version = False

    for node in ast.walk(stage4_tree):
        if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            if node.target.id == "_OBSERVABLE_SCO_TYPES" and isinstance(node.value, ast.Call):
                for arg in node.value.args:
                    if isinstance(arg, (ast.Set, ast.List, ast.Tuple)):
                        for elt in arg.elts:
                            if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                                sco_types.append(elt.value)
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            if isinstance(node.func.value, ast.Name) and node.func.value.id == "stix2":
                attr = node.func.attr
                if attr == "EmailMessage":
                    has_email_msg = True
                elif attr == "X509Certificate":
                    has_x509 = True
                elif attr == "Software":
                    has_software_emitter = True
                elif attr == "Tool":
                    if any(kw.arg == "tool_version" for kw in node.keywords):
                        tool_sets_version = True

    return BaselineInspection(
        inspected=True,
        stage2_non_file_labels=tuple(sorted(set(non_file_labels))),
        stage2_has_cert_thumbprint_label=has_cert_label,
        stage4_observable_sco_types=tuple(sorted(set(sco_types))),
        stage4_has_email_message_sco=has_email_msg,
        stage4_has_x509_certificate_sco=has_x509,
        stage4_has_software_sco_emitter=has_software_emitter,
        stage4_tool_sets_tool_version=tool_sets_version,
    )


@dataclass(frozen=True)
class ExpectedEmailMessage:
    """Expected ``email-message`` outcome for a scenario."""

    subject: str
    from_ref: str
    attachment_name: str | None = None
    emitted: bool = True

    def to_dict(self) -> dict[str, Any]:
        """Serialize expected email record."""
        return {
            "subject": self.subject,
            "from_ref": self.from_ref,
            "attachment_name": self.attachment_name,
            "emitted": self.emitted,
        }


@dataclass(frozen=True)
class ExpectedX509Certificate:
    """Expected ``x509-certificate`` outcome for a scenario."""

    serial_number: str | None = None
    subject_dn: str | None = None
    thumbprint_alg: str | None = None
    thumbprint_value: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize expected certificate record."""
        return {
            "serial_number": self.serial_number,
            "subject_dn": self.subject_dn,
            "thumbprint_alg": self.thumbprint_alg,
            "thumbprint_value": self.thumbprint_value,
        }


@dataclass(frozen=True)
class ExpectedSoftware:
    """Expected ``software`` SCO outcome for a scenario."""

    name: str
    version: str
    linked_cve: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize expected software record."""
        return {
            "name": self.name,
            "version": self.version,
            "linked_cve": self.linked_cve,
        }


@dataclass(frozen=True)
class ExpectedToolVersion:
    """Expected explicit ``tool_version`` outcome for a scenario."""

    tool_name: str
    tool_version: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize expected tool version record."""
        return {
            "tool_name": self.tool_name,
            "tool_version": self.tool_version,
        }


@dataclass(frozen=True)
class ExpectedFileHash:
    """Expected file hash outcome for separation testing."""

    algorithm: str
    value: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize expected file hash record."""
        return {"algorithm": self.algorithm, "value": self.value}


@dataclass(frozen=True)
class ExpectedExcludedArtifact:
    """Expected out-of-scope ``#974`` artifact that must remain excluded."""

    artifact_type: str
    value: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize expected excluded artifact record."""
        return {"artifact_type": self.artifact_type, "value": self.value}


@dataclass(frozen=True)
class ExtendedScoScenario:
    """One synthetic or replay scenario for extended SCO evaluation."""

    scenario_id: str
    description: str
    text: str
    tags: tuple[str, ...] = ()
    expected_emails: tuple[ExpectedEmailMessage, ...] = ()
    expected_certificates: tuple[ExpectedX509Certificate, ...] = ()
    expected_software: tuple[ExpectedSoftware, ...] = ()
    expected_tool_versions: tuple[ExpectedToolVersion, ...] = ()
    expected_file_hashes: tuple[ExpectedFileHash, ...] = ()
    expected_excluded_974: tuple[ExpectedExcludedArtifact, ...] = ()
    notes: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serialize scenario definition."""
        return {
            "scenario_id": self.scenario_id,
            "description": self.description,
            "text": self.text,
            "tags": list(self.tags),
            "expected_emails": [e.to_dict() for e in self.expected_emails],
            "expected_certificates": [c.to_dict() for c in self.expected_certificates],
            "expected_software": [s.to_dict() for s in self.expected_software],
            "expected_tool_versions": [t.to_dict() for t in self.expected_tool_versions],
            "expected_file_hashes": [h.to_dict() for h in self.expected_file_hashes],
            "expected_excluded_974": [x.to_dict() for x in self.expected_excluded_974],
            "notes": self.notes,
        }


@dataclass(frozen=True)
class ExtractedEmailMessage:
    """Extracted ``email-message`` candidate with exact spans and projection."""

    subject: str
    from_ref: str
    attachment_name: str | None
    quote: str
    span_start: int
    span_end: int
    is_negated_or_hypothetical: bool
    rfc2606_valid: bool
    emitted: bool
    suppression_reason: str | None
    stix_id: str | None
    stix_object: dict[str, Any] | None

    def to_dict(self) -> dict[str, Any]:
        """Serialize extracted email-message candidate."""
        return {
            "subject": self.subject,
            "from_ref": self.from_ref,
            "attachment_name": self.attachment_name,
            "quote": self.quote,
            "span_start": self.span_start,
            "span_end": self.span_end,
            "is_negated_or_hypothetical": self.is_negated_or_hypothetical,
            "rfc2606_valid": self.rfc2606_valid,
            "emitted": self.emitted,
            "suppression_reason": self.suppression_reason,
            "stix_id": self.stix_id,
            "stix_object": self.stix_object,
        }


@dataclass(frozen=True)
class ExtractedX509Certificate:
    """Extracted ``x509-certificate`` candidate with exact spans and projection."""

    serial_number: str | None
    subject_dn: str | None
    thumbprint_alg: str | None
    thumbprint_value: str | None
    quote: str
    span_start: int
    span_end: int
    emitted: bool
    stix_id: str
    stix_object: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        """Serialize extracted x509-certificate candidate."""
        return {
            "serial_number": self.serial_number,
            "subject_dn": self.subject_dn,
            "thumbprint_alg": self.thumbprint_alg,
            "thumbprint_value": self.thumbprint_value,
            "quote": self.quote,
            "span_start": self.span_start,
            "span_end": self.span_end,
            "emitted": self.emitted,
            "stix_id": self.stix_id,
            "stix_object": self.stix_object,
        }


@dataclass(frozen=True)
class ExtractedFileHash:
    """Extracted file hash separated from certificate thumbprints."""

    algorithm: str
    value: str
    quote: str
    span_start: int
    span_end: int
    is_cert_thumbprint_leak: bool

    def to_dict(self) -> dict[str, Any]:
        """Serialize extracted file hash record."""
        return {
            "algorithm": self.algorithm,
            "value": self.value,
            "quote": self.quote,
            "span_start": self.span_start,
            "span_end": self.span_end,
            "is_cert_thumbprint_leak": self.is_cert_thumbprint_leak,
        }


@dataclass(frozen=True)
class ExtractedSoftware:
    """Extracted ``software`` SCO candidate with optional explicit CVE link."""

    name: str
    version: str
    linked_cve: str | None
    quote: str
    span_start: int
    span_end: int
    emitted: bool
    stix_id: str
    stix_object: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        """Serialize extracted software candidate."""
        return {
            "name": self.name,
            "version": self.version,
            "linked_cve": self.linked_cve,
            "quote": self.quote,
            "span_start": self.span_start,
            "span_end": self.span_end,
            "emitted": self.emitted,
            "stix_id": self.stix_id,
            "stix_object": self.stix_object,
        }


@dataclass(frozen=True)
class ExtractedToolVersion:
    """Extracted explicit ``tool_version`` candidate anchored to a tool name."""

    tool_name: str
    tool_version: str
    quote: str
    span_start: int
    span_end: int
    emitted: bool
    stix_id: str
    stix_object: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        """Serialize extracted tool version candidate."""
        return {
            "tool_name": self.tool_name,
            "tool_version": self.tool_version,
            "quote": self.quote,
            "span_start": self.span_start,
            "span_end": self.span_end,
            "emitted": self.emitted,
            "stix_id": self.stix_id,
            "stix_object": self.stix_object,
        }


@dataclass(frozen=True)
class ExcludedArtifactRecord:
    """Recorded out-of-scope ``#974`` artifact excluded from ``#1379`` emission."""

    artifact_type: str
    value: str
    reason: str
    span_start: int
    span_end: int

    def to_dict(self) -> dict[str, Any]:
        """Serialize excluded artifact record."""
        return {
            "artifact_type": self.artifact_type,
            "value": self.value,
            "reason": self.reason,
            "span_start": self.span_start,
            "span_end": self.span_end,
        }


@dataclass(frozen=True)
class TypeMetrics:
    """Precision, recall, and F1 metrics for a single evaluated object type."""

    object_type: str
    tp: int
    fp: int
    fn: int
    precision: float
    recall: float
    f1: float

    def to_dict(self) -> dict[str, Any]:
        """Serialize per-type metrics."""
        return {
            "object_type": self.object_type,
            "tp": self.tp,
            "fp": self.fp,
            "fn": self.fn,
            "precision": self.precision,
            "recall": self.recall,
            "f1": self.f1,
        }


@dataclass(frozen=True)
class LinkMetrics:
    """Accuracy metrics for email-attachment and software-CVE links."""

    email_attachment_correct: int
    email_attachment_total: int
    email_attachment_accuracy: float
    software_cve_correct: int
    software_cve_total: int
    software_cve_accuracy: float
    combined_correct: int
    combined_total: int
    combined_accuracy: float

    def to_dict(self) -> dict[str, Any]:
        """Serialize link accuracy metrics."""
        return {
            "email_attachment_correct": self.email_attachment_correct,
            "email_attachment_total": self.email_attachment_total,
            "email_attachment_accuracy": self.email_attachment_accuracy,
            "software_cve_correct": self.software_cve_correct,
            "software_cve_total": self.software_cve_total,
            "software_cve_accuracy": self.software_cve_accuracy,
            "combined_correct": self.combined_correct,
            "combined_total": self.combined_total,
            "combined_accuracy": self.combined_accuracy,
        }


@dataclass(frozen=True)
class StixStabilityReport:
    """Deterministic STIX 2.1 projection and ID stability check results."""

    object_count: int
    unique_id_count: int
    pass_one_equals_pass_two: bool
    shuffled_ids_match: bool
    deterministic_id_collisions: int
    ids_stable: bool
    sample_ids: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        """Serialize STIX stability report."""
        return {
            "object_count": self.object_count,
            "unique_id_count": self.unique_id_count,
            "pass_one_equals_pass_two": self.pass_one_equals_pass_two,
            "shuffled_ids_match": self.shuffled_ids_match,
            "deterministic_id_collisions": self.deterministic_id_collisions,
            "ids_stable": self.ids_stable,
            "sample_ids": list(self.sample_ids),
        }


@dataclass(frozen=True)
class ScenarioEvaluationResult:
    """Evaluation output for a single scenario."""

    scenario_id: str
    description: str
    tags: tuple[str, ...]
    emails: tuple[ExtractedEmailMessage, ...]
    certificates: tuple[ExtractedX509Certificate, ...]
    file_hashes: tuple[ExtractedFileHash, ...]
    software: tuple[ExtractedSoftware, ...]
    tool_versions: tuple[ExtractedToolVersion, ...]
    excluded_974: tuple[ExcludedArtifactRecord, ...]
    cert_thumbprint_as_file_hash_leaks: int
    out_of_scope_974_emitted: int
    errors: tuple[str, ...] = field(default_factory=tuple)

    def to_dict(self) -> dict[str, Any]:
        """Serialize scenario evaluation result."""
        return {
            "scenario_id": self.scenario_id,
            "description": self.description,
            "tags": list(self.tags),
            "emails": [e.to_dict() for e in self.emails],
            "certificates": [c.to_dict() for c in self.certificates],
            "file_hashes": [h.to_dict() for h in self.file_hashes],
            "software": [s.to_dict() for s in self.software],
            "tool_versions": [t.to_dict() for t in self.tool_versions],
            "excluded_974": [x.to_dict() for x in self.excluded_974],
            "cert_thumbprint_as_file_hash_leaks": self.cert_thumbprint_as_file_hash_leaks,
            "out_of_scope_974_emitted": self.out_of_scope_974_emitted,
            "errors": list(self.errors),
        }


@dataclass(frozen=True)
class ScoExtendedObjectsEvalResult:
    """Aggregate offline evaluation result for extended SCO objects (#1379)."""

    schema_version: str
    source: str
    seed: int
    selected_type: str
    network_calls_made: int
    real_llm_executed: bool
    feature_flags: dict[str, bool]
    evaluation_phases: tuple[str, ...]
    baseline_inspection: BaselineInspection
    scenario_count: int
    type_metrics: dict[str, TypeMetrics]
    link_metrics: LinkMetrics
    cert_thumbprint_as_file_hash_leakage: int
    out_of_scope_974_emitted: int
    non_rfc2606_email_count: int
    stix_stability: StixStabilityReport
    scenarios: tuple[ScenarioEvaluationResult, ...]
    all_invariants_ok: bool

    def to_dict(self) -> dict[str, Any]:
        """Serialize full evaluation report to a JSON-compatible dictionary."""
        return {
            "schema_version": self.schema_version,
            "source": self.source,
            "seed": self.seed,
            "selected_type": self.selected_type,
            "network_calls_made": self.network_calls_made,
            "real_llm_executed": self.real_llm_executed,
            "feature_flags": dict(self.feature_flags),
            "evaluation_phases": list(self.evaluation_phases),
            "baseline_inspection": self.baseline_inspection.to_dict(),
            "scenario_count": self.scenario_count,
            "type_metrics": {k: v.to_dict() for k, v in self.type_metrics.items()},
            "link_metrics": self.link_metrics.to_dict(),
            "cert_thumbprint_as_file_hash_leakage": self.cert_thumbprint_as_file_hash_leakage,
            "out_of_scope_974_emitted": self.out_of_scope_974_emitted,
            "non_rfc2606_email_count": self.non_rfc2606_email_count,
            "stix_stability": self.stix_stability.to_dict(),
            "scenarios": [s.to_dict() for s in self.scenarios],
            "all_invariants_ok": self.all_invariants_ok,
        }


def project_email_message_stix(
    subject: str,
    from_ref: str,
    attachment_name: str | None = None,
) -> tuple[str, dict[str, Any]]:
    """Project an ``email-message`` SCO and optional RFC-aligned ``from_ref`` / attachment."""
    from_norm = from_ref.strip().lower()
    email_addr_id = compute_stix_id("email-addr", {"value": from_norm})
    id_contrib: dict[str, Any] = {
        "from_ref": email_addr_id,
        "subject": subject.strip(),
    }
    msg_id = compute_stix_id("email-message", id_contrib)
    obj: dict[str, Any] = {
        "type": "email-message",
        "id": msg_id,
        "is_multipart": attachment_name is not None,
        "subject": subject.strip(),
        "from_ref": email_addr_id,
    }
    if attachment_name is not None:
        file_id = compute_stix_id("file", {"name": attachment_name.strip()})
        obj["body_multipart"] = [
            {
                "content_disposition": f'attachment; filename="{attachment_name.strip()}"',
                "body_raw_ref": file_id,
            }
        ]
    return msg_id, obj


def project_x509_certificate_stix(
    serial_number: str | None,
    subject_dn: str | None,
    thumbprint_alg: str | None,
    thumbprint_value: str | None,
) -> tuple[str, dict[str, Any]]:
    """Project an ``x509-certificate`` SCO with deterministic STIX 2.1 ID."""
    id_contrib: dict[str, Any] = {}
    hashes: dict[str, str] | None = None
    if thumbprint_alg and thumbprint_value:
        hashes = {thumbprint_alg: _normalize_hex(thumbprint_value)}
        id_contrib["hashes"] = hashes
    if serial_number:
        id_contrib["serial_number"] = serial_number.strip().lower()
    if not id_contrib and subject_dn:
        id_contrib["subject"] = subject_dn.strip()
    cert_id = compute_stix_id("x509-certificate", id_contrib)
    obj: dict[str, Any] = {
        "type": "x509-certificate",
        "id": cert_id,
    }
    if hashes is not None:
        obj["hashes"] = hashes
    if serial_number:
        obj["serial_number"] = serial_number.strip().lower()
    if subject_dn:
        obj["subject"] = subject_dn.strip()
    return cert_id, obj


def project_software_stix(
    name: str,
    version: str,
    linked_cve: str | None = None,
) -> tuple[str, dict[str, Any]]:
    """Project a ``software`` SCO with deterministic STIX 2.1 ID and optional CVE note."""
    clean_name = name.strip()
    clean_version = version.strip()
    id_contrib = {"name": clean_name.lower(), "version": clean_version}
    sw_id = compute_stix_id("software", id_contrib)
    obj: dict[str, Any] = {
        "type": "software",
        "id": sw_id,
        "name": clean_name,
        "version": clean_version,
    }
    if linked_cve is not None:
        vuln_id = compute_stix_id("vulnerability", {"name": linked_cve.upper()})
        obj["x_linked_vulnerability_ref"] = vuln_id
    return sw_id, obj


def project_tool_version_stix(
    tool_name: str,
    tool_version: str,
) -> tuple[str, dict[str, Any]]:
    """Project a STIX 2.1 ``tool`` SDO carrying ``tool_version`` with OpenCTI-parity ID."""
    clean_name = tool_name.strip()
    # OpenCTI identifies `tool` by normalized name alone; `tool_version` is an attribute.
    tool_id = compute_stix_id("tool", {"name": clean_name.lower()})
    obj: dict[str, Any] = {
        "type": "tool",
        "spec_version": "2.1",
        "id": tool_id,
        "name": clean_name,
        "tool_version": tool_version.strip(),
    }
    return tool_id, obj


def extract_email_messages(text: str) -> tuple[ExtractedEmailMessage, ...]:
    """Extract context-anchored ``email-message`` candidates with RFC 2606 checks."""
    results: list[ExtractedEmailMessage] = []
    seen: set[tuple[str, str, str | None]] = set()

    for subj_match in _HEADER_SUBJECT_RE.finditer(text):
        subject = subj_match.group(1).strip().rstrip(".,;")
        # Search within the same paragraph / block (or enclosing clause) for sender & attachment.
        para_start = text.rfind("\n\n", 0, subj_match.start())
        para_start = 0 if para_start < 0 else para_start + 2
        para_end = text.find("\n\n", subj_match.end())
        para_end = len(text) if para_end < 0 else para_end
        block = text[para_start:para_end]

        from_match = _HEADER_FROM_RE.search(block)
        if from_match is None:
            from_match = _INLINE_FROM_RE.search(block)
        if from_match is None:
            continue

        from_ref = from_match.group(1).strip()
        from_abs_start = para_start + from_match.start()
        from_abs_end = para_start + from_match.end()

        att_match = _ATTACHMENT_RE.search(block)
        attachment_name: str | None = None
        span_end = max(subj_match.end(), from_abs_end)
        if att_match is not None:
            attachment_name = att_match.group(1).strip()
            span_end = max(span_end, para_start + att_match.end())

        span_start = min(subj_match.start(), from_abs_start)
        if att_match is not None:
            span_start = min(span_start, para_start + att_match.start())
        while span_start < span_end and text[span_start].isspace():
            span_start += 1

        quote = text[span_start:span_end]
        key = (subject.lower(), from_ref.lower(), attachment_name.lower() if attachment_name else None)
        if key in seen:
            continue
        seen.add(key)

        negated = _is_negated_or_hypothetical(text, span_start, span_end)
        rfc_ok = _is_rfc2606_email(from_ref)
        suppression_reason: str | None = None
        if negated:
            suppression_reason = "negated_or_hypothetical"
        elif not rfc_ok:
            suppression_reason = "non_rfc2606_address"

        emitted = suppression_reason is None
        stix_id: str | None = None
        stix_obj: dict[str, Any] | None = None
        if emitted:
            stix_id, stix_obj = project_email_message_stix(subject, from_ref, attachment_name)

        results.append(
            ExtractedEmailMessage(
                subject=subject,
                from_ref=from_ref,
                attachment_name=attachment_name,
                quote=quote,
                span_start=span_start,
                span_end=span_end,
                is_negated_or_hypothetical=negated,
                rfc2606_valid=rfc_ok,
                emitted=emitted,
                suppression_reason=suppression_reason,
                stix_id=stix_id,
                stix_object=stix_obj,
            )
        )

    return tuple(results)


def _extract_block_certificate(block: str, offset: int) -> ExtractedX509Certificate | None:
    """Extract a single ``x509-certificate`` record from a certificate-anchored block."""
    serial_match = _CERT_SERIAL_RE.search(block)
    subject_match = _CERT_SUBJECT_DN_RE.search(block)
    thumb_match = _CERT_THUMBPRINT_RE.search(block)

    if serial_match is None and subject_match is None and thumb_match is None:
        return None

    spans: list[tuple[int, int]] = []
    serial_val: str | None = None
    subject_val: str | None = None
    thumb_alg: str | None = None
    thumb_val: str | None = None

    if serial_match is not None:
        serial_val = serial_match.group(1).strip().lower()
        spans.append((offset + serial_match.start(), offset + serial_match.end()))
    if subject_match is not None:
        subject_val = subject_match.group(1).strip().rstrip(".,;")
        spans.append((offset + subject_match.start(), offset + subject_match.end()))
    if thumb_match is not None:
        raw_thumb = thumb_match.group(1) or thumb_match.group(2)
        if raw_thumb is not None:
            norm_thumb = _normalize_hex(raw_thumb)
            thumb_alg = _HASH_ALG_BY_LEN.get(len(norm_thumb))
            thumb_val = norm_thumb
            spans.append((offset + thumb_match.start(), offset + thumb_match.end()))

    if not spans:
        return None

    span_start = min(s for s, _ in spans)
    span_end = max(e for _, e in spans)
    # Use the full underlying slice spanning all matched certificate fields.
    full_slice_start = span_start - offset
    full_slice_end = span_end - offset
    quote = block[full_slice_start:full_slice_end]

    cert_id, cert_obj = project_x509_certificate_stix(serial_val, subject_val, thumb_alg, thumb_val)
    return ExtractedX509Certificate(
        serial_number=serial_val,
        subject_dn=subject_val,
        thumbprint_alg=thumb_alg,
        thumbprint_value=thumb_val,
        quote=quote,
        span_start=span_start,
        span_end=span_end,
        emitted=True,
        stix_id=cert_id,
        stix_object=cert_obj,
    )


def extract_x509_and_file_hashes(
    text: str,
    *,
    known_cert_thumbprints: frozenset[str] = frozenset(),
) -> tuple[tuple[ExtractedX509Certificate, ...], tuple[ExtractedFileHash, ...]]:
    """Extract ``x509-certificate`` SCOs and file hashes with strict separation."""
    certificates: list[ExtractedX509Certificate] = []
    cert_thumb_spans: list[tuple[int, int]] = []
    extracted_thumbprints: set[str] = set()

    # Process paragraphs / lines separated by blank lines, keeping exact offsets.
    block_start = 0
    for sep_match in re.finditer(r"\n\s*\n", text):
        block_end = sep_match.start()
        block = text[block_start:block_end]
        if _CERT_BLOCK_HEADER_RE.search(block) or _CERT_THUMBPRINT_RE.search(block):
            cert = _extract_block_certificate(block, block_start)
            if cert is not None:
                certificates.append(cert)
                if cert.thumbprint_value is not None:
                    extracted_thumbprints.add(cert.thumbprint_value)
        block_start = sep_match.end()
    if block_start < len(text):
        tail = text[block_start:]
        if _CERT_BLOCK_HEADER_RE.search(tail) or _CERT_THUMBPRINT_RE.search(tail):
            cert = _extract_block_certificate(tail, block_start)
            if cert is not None:
                certificates.append(cert)
                if cert.thumbprint_value is not None:
                    extracted_thumbprints.add(cert.thumbprint_value)

    for tm in _CERT_THUMBPRINT_RE.finditer(text):
        cert_thumb_spans.append((tm.start(), tm.end()))
        raw_t = tm.group(1) or tm.group(2)
        if raw_t is not None:
            extracted_thumbprints.add(_normalize_hex(raw_t))

    all_cert_thumbprints = extracted_thumbprints | {t.lower() for t in known_cert_thumbprints}

    file_hashes: list[ExtractedFileHash] = []
    for hm in _HEX_CANDIDATE_RE.finditer(text):
        h_start, h_end = hm.start(1), hm.end(1)
        # Skip spans explicitly matched as certificate thumbprints.
        if any(cs <= h_start and h_end <= ce for cs, ce in cert_thumb_spans):
            continue

        raw_hex = hm.group(1)
        norm_hex = _normalize_hex(raw_hex)
        alg = _HASH_ALG_BY_LEN.get(len(norm_hex))
        if alg is None:
            continue

        before = _same_line_before(text, h_start, max_chars=64)
        # Never classify #973 non-file labels as file hashes.
        if _NON_FILE_973_LABEL_RE.search(before):
            continue

        # Decide strictly by the nearest label on the same clause/line before the digest.
        cert_hits = list(_CERT_PROXIMITY_LABEL_RE.finditer(before))
        file_hits = list(_FILE_PROXIMITY_LABEL_RE.finditer(before))
        last_cert = cert_hits[-1].end() if cert_hits else -1
        last_file = file_hits[-1].end() if file_hits else -1
        if last_cert > last_file:
            continue

        is_leak = norm_hex in all_cert_thumbprints
        file_hashes.append(
            ExtractedFileHash(
                algorithm=alg,
                value=norm_hex,
                quote=text[h_start:h_end],
                span_start=h_start,
                span_end=h_end,
                is_cert_thumbprint_leak=is_leak,
            )
        )

    return tuple(certificates), tuple(file_hashes)


def _find_clause_cve(text: str, start: int, end: int) -> str | None:
    """Return an explicitly associated same-clause CVE if unnegated, else None."""
    c_start, c_end, clause = _clause_at(text, start)
    # Reject negated CVE linkage within the same clause.
    if _CVE_NEGATION_RE.search(clause):
        return None
    matches = list(_CVE_RE.finditer(clause))
    if not matches:
        return None
    # Prefer the closest CVE in the same clause.
    mid = (start + end) / 2.0
    best = min(matches, key=lambda m: abs((c_start + m.start() + c_start + m.end()) / 2.0 - mid))
    return best.group(1).upper()


def extract_software_objects(text: str) -> tuple[ExtractedSoftware, ...]:
    """Extract context-anchored ``software`` product+version pairs with optional CVE link."""
    found: list[ExtractedSoftware] = []
    seen: set[tuple[str, str]] = set()
    occupied_spans: list[tuple[int, int]] = []

    def _record(name: str, version: str, start: int, end: int) -> None:
        clean_name = name.strip().rstrip(".,;")
        clean_ver = version.strip().lstrip("vV")
        # Avoid capturing known offensive tools as generic software when paired with tool patterns.
        if clean_name.lower() in _KNOWN_TOOL_LOWER:
            return
        # Skip common prose stop-phrases.
        if clean_name.lower() in {"tls", "ssl", "http", "python", "ip", "stix", "cve"}:
            return
        if any(not (end <= os_ or start >= oe) for os_, oe in occupied_spans):
            return
        key = (clean_name.lower(), clean_ver.lower())
        if key in seen:
            return
        seen.add(key)
        occupied_spans.append((start, end))
        linked_cve = _find_clause_cve(text, start, end)
        sw_id, sw_obj = project_software_stix(clean_name, clean_ver, linked_cve)
        found.append(
            ExtractedSoftware(
                name=clean_name,
                version=clean_ver,
                linked_cve=linked_cve,
                quote=text[start:end],
                span_start=start,
                span_end=end,
                emitted=True,
                stix_id=sw_id,
                stix_object=sw_obj,
            )
        )

    for m in _SOFTWARE_VERSION_OF_RE.finditer(text):
        _record(m.group(2), m.group(1), m.start(), m.end())

    for m in _SOFTWARE_NAME_VERSION_RE.finditer(text):
        # Trim leading sentence verbs if captured in multi-word match.
        raw_name = m.group(1).strip()
        parts = raw_name.split()
        if len(parts) > 1 and parts[0].lower() in {"in", "on", "of", "the", "a", "an", "for", "using", "affecting"}:
            trimmed = " ".join(parts[1:])
            shift = raw_name.index(trimmed)
            _record(trimmed, m.group(2), m.start() + shift, m.end())
        else:
            _record(raw_name, m.group(2), m.start(), m.end())

    found.sort(key=lambda item: item.span_start)
    return tuple(found)


def extract_tool_versions(text: str) -> tuple[ExtractedToolVersion, ...]:
    """Extract optional ``tool_version`` values only when explicitly anchored to a tool name."""
    found: list[ExtractedToolVersion] = []
    seen: set[tuple[str, str]] = set()

    for m in _TOOL_VERSION_RE.finditer(text):
        canonical_name = _KNOWN_TOOL_LOWER.get(m.group(1).lower(), m.group(1).strip())
        ver = m.group(2).strip().lstrip("vV")
        key = (canonical_name.lower(), ver.lower())
        if key in seen:
            continue
        seen.add(key)
        tool_id, tool_obj = project_tool_version_stix(canonical_name, ver)
        found.append(
            ExtractedToolVersion(
                tool_name=canonical_name,
                tool_version=ver,
                quote=text[m.start() : m.end()],
                span_start=m.start(),
                span_end=m.end(),
                emitted=True,
                stix_id=tool_id,
                stix_object=tool_obj,
            )
        )

    for m in _TOOL_GENERIC_RE.finditer(text):
        name = m.group(1).strip()
        ver = m.group(2).strip().lstrip("vV")
        key = (name.lower(), ver.lower())
        if key in seen:
            continue
        seen.add(key)
        tool_id, tool_obj = project_tool_version_stix(name, ver)
        found.append(
            ExtractedToolVersion(
                tool_name=name,
                tool_version=ver,
                quote=text[m.start() : m.end()],
                span_start=m.start(),
                span_end=m.end(),
                emitted=True,
                stix_id=tool_id,
                stix_object=tool_obj,
            )
        )

    found.sort(key=lambda item: item.span_start)
    return tuple(found)


def scan_excluded_974_artifacts(text: str) -> tuple[ExcludedArtifactRecord, ...]:
    """Identify out-of-scope ``#974`` artifacts that must remain excluded from ``#1379``."""
    excluded: list[ExcludedArtifactRecord] = []

    for m in _MUTEX_974_RE.finditer(text):
        excluded.append(
            ExcludedArtifactRecord(
                artifact_type="mutex",
                value=m.group(1).strip().rstrip(".,;"),
                reason="out_of_scope_974",
                span_start=m.start(1),
                span_end=m.end(1),
            )
        )
    for m in _CMDLINE_974_RE.finditer(text):
        excluded.append(
            ExcludedArtifactRecord(
                artifact_type="command_line",
                value=m.group(1).strip().rstrip(".,;"),
                reason="out_of_scope_974",
                span_start=m.start(1),
                span_end=m.end(1),
            )
        )
    for m in _WALLET_974_RE.finditer(text):
        excluded.append(
            ExcludedArtifactRecord(
                artifact_type="crypto_wallet",
                value=m.group(1).strip().rstrip(".,;"),
                reason="out_of_scope_974",
                span_start=m.start(1),
                span_end=m.end(1),
            )
        )
    for m in _UA_974_RE.finditer(text):
        excluded.append(
            ExcludedArtifactRecord(
                artifact_type="user_agent",
                value=m.group(1).strip().rstrip(".,;"),
                reason="out_of_scope_974",
                span_start=m.start(1),
                span_end=m.end(1),
            )
        )
    for m in _SCHTASKS_974_RE.finditer(text):
        excluded.append(
            ExcludedArtifactRecord(
                artifact_type="scheduled_task",
                value=m.group(1).strip().rstrip(".,;"),
                reason="out_of_scope_974",
                span_start=m.start(1),
                span_end=m.end(1),
            )
        )
    for m in _JA3_974_RE.finditer(text):
        excluded.append(
            ExcludedArtifactRecord(
                artifact_type="ja3",
                value=m.group(2).lower(),
                reason="out_of_scope_974",
                span_start=m.start(2),
                span_end=m.end(2),
            )
        )

    excluded.sort(key=lambda item: item.span_start)
    return tuple(excluded)


def build_synthetic_scenarios() -> tuple[ExtendedScoScenario, ...]:
    """Return 13 deterministic, RFC 2606 and Gitleaks-safe synthetic scenarios."""
    cert_sha256_a = "aa" * 32
    file_sha256_b = "bb" * 32
    cert_sha1_c_raw = ":".join(["cc"] * 20)
    cert_sha1_c = "cc" * 20
    file_sha1_d = "dd" * 20
    ja3_e = "11" * 16
    mixed_cert_sha256 = "22" * 32
    mixed_file_sha256 = "33" * 32

    return (
        ExtendedScoScenario(
            scenario_id="phishing_email_full",
            description="Phishing email with subject, RFC 2606 sender, and attachment.",
            text=(
                "The initial lure arrived with the following headers:\n"
                'Subject: "Urgent Q4 Invoice Review"\n'
                "From: billing-alert@mail.example.com\n"
                "Attachment: quarterly_invoice.docm\n"
            ),
            tags=("email-message", "attachment-link", "rfc2606"),
            expected_emails=(
                ExpectedEmailMessage(
                    subject="Urgent Q4 Invoice Review",
                    from_ref="billing-alert@mail.example.com",
                    attachment_name="quarterly_invoice.docm",
                    emitted=True,
                ),
            ),
        ),
        ExtendedScoScenario(
            scenario_id="phishing_email_inline_fr",
            description="French-language phishing email description with attachment.",
            text=(
                'Objet: "Facture en attente de validation"; '
                "Expéditeur: support@client.example.org; "
                "Pièce jointe: facture_octobre.zip."
            ),
            tags=("email-message", "french", "attachment-link"),
            expected_emails=(
                ExpectedEmailMessage(
                    subject="Facture en attente de validation",
                    from_ref="support@client.example.org",
                    attachment_name="facture_octobre.zip",
                    emitted=True,
                ),
            ),
        ),
        ExtendedScoScenario(
            scenario_id="email_subject_sender_no_attachment",
            description="Email header pair without an attachment must not fabricate one.",
            text=(
                'Subject: "Password Expiry Notice"\n'
                "From: admin@portal.example.net\n"
            ),
            tags=("email-message", "no-attachment"),
            expected_emails=(
                ExpectedEmailMessage(
                    subject="Password Expiry Notice",
                    from_ref="admin@portal.example.net",
                    attachment_name=None,
                    emitted=True,
                ),
            ),
        ),
        ExtendedScoScenario(
            scenario_id="email_negated_hypothetical",
            description="Negated or hypothetical phishing email must be suppressed.",
            text=(
                "No phishing email was actually sent; this is a simulated example: "
                'Subject: "Urgent Token Reset" From: decoy@example.net Attachment: fake_lure.pdf'
            ),
            tags=("email-message", "negation", "suppression"),
            expected_emails=(
                ExpectedEmailMessage(
                    subject="Urgent Token Reset",
                    from_ref="decoy@example.net",
                    attachment_name="fake_lure.pdf",
                    emitted=False,
                ),
            ),
        ),
        ExtendedScoScenario(
            scenario_id="cert_thumbprint_adjacent_file_hash",
            description="Certificate thumbprint adjacent to a file SHA-256 must not swap types.",
            text=(
                f"X.509 certificate thumbprint (SHA-256): {cert_sha256_a}; "
                f"Payload file SHA-256: {file_sha256_b}."
            ),
            tags=("x509-certificate", "separation", "leakage-check"),
            expected_certificates=(
                ExpectedX509Certificate(
                    thumbprint_alg="SHA-256",
                    thumbprint_value=cert_sha256_a,
                ),
            ),
            expected_file_hashes=(
                ExpectedFileHash(algorithm="SHA-256", value=file_sha256_b),
            ),
        ),
        ExtendedScoScenario(
            scenario_id="cert_thumbprint_sha1_colon_and_file_sha1",
            description="Colon-separated SHA-1 certificate thumbprint next to file SHA-1.",
            text=(
                "Code-signing certificate details:\n"
                f"Certificate thumbprint (SHA-1): {cert_sha1_c_raw}\n"
                f"File SHA-1: {file_sha1_d}\n"
            ),
            tags=("x509-certificate", "sha1", "colon-hex"),
            expected_certificates=(
                ExpectedX509Certificate(
                    thumbprint_alg="SHA-1",
                    thumbprint_value=cert_sha1_c,
                ),
            ),
            expected_file_hashes=(
                ExpectedFileHash(algorithm="SHA-1", value=file_sha1_d),
            ),
        ),
        ExtendedScoScenario(
            scenario_id="cert_serial_and_subject_only",
            description="Certificate with serial number and subject DN only (no thumbprint).",
            text=(
                "The dropper carried an invalid X.509 certificate.\n"
                "Serial number: 01:23:45:67:89:ab:cd:ef\n"
                "Subject DN: CN=Example Signer, O=Example Corp, C=US\n"
            ),
            tags=("x509-certificate", "serial-only", "subject-dn"),
            expected_certificates=(
                ExpectedX509Certificate(
                    serial_number="01:23:45:67:89:ab:cd:ef",
                    subject_dn="CN=Example Signer, O=Example Corp, C=US",
                ),
            ),
        ),
        ExtendedScoScenario(
            scenario_id="software_version_pair",
            description="Two phrasing forms for vulnerable software product+version pairs.",
            text=(
                "Analysts identified version 2.4.1 of Acme Gateway exposed to the internet, "
                "alongside ExamplePortal v1.9.0."
            ),
            tags=("software", "version-pair"),
            expected_software=(
                ExpectedSoftware(name="Acme Gateway", version="2.4.1", linked_cve=None),
                ExpectedSoftware(name="ExamplePortal", version="1.9.0", linked_cve=None),
            ),
        ),
        ExtendedScoScenario(
            scenario_id="software_cve_explicit_link",
            description="Explicit same-clause CVE link without cross-sentence leakage.",
            text=(
                "Attackers exploited CVE-2025-10001 against version 4.2.0 of ExampleServer. "
                "Separately, defenders remediated CVE-2025-10099 in an earlier audit."
            ),
            tags=("software", "cve-link"),
            expected_software=(
                ExpectedSoftware(
                    name="ExampleServer",
                    version="4.2.0",
                    linked_cve="CVE-2025-10001",
                ),
            ),
        ),
        ExtendedScoScenario(
            scenario_id="software_negated_cve_no_link",
            description="Negated CVE claim must not link CVE to the software object.",
            text="ExampleAgent version 3.1.0 is not affected by CVE-2025-10042.",
            tags=("software", "negation", "cve-link"),
            expected_software=(
                ExpectedSoftware(name="ExampleAgent", version="3.1.0", linked_cve=None),
            ),
        ),
        ExtendedScoScenario(
            scenario_id="tool_explicit_vs_versionless",
            description="Explicit tool version extracted; version-less tools never guessed.",
            text=(
                "Operators deployed Cobalt Strike version 4.9.1 for beaconing, "
                "followed by Mimikatz and Chisel during post-exploitation."
            ),
            tags=("tool-version", "no-guessing"),
            expected_tool_versions=(
                ExpectedToolVersion(tool_name="Cobalt Strike", tool_version="4.9.1"),
            ),
        ),
        ExtendedScoScenario(
            scenario_id="excluded_974_artifacts",
            description="Out-of-scope #974 artifacts remain excluded from #1379 SCOs.",
            text=(
                "Mutex: Global\\ExampleMutex974\n"
                "powershell.exe -NoP -c whoami\n"
                "Wallet BTC: bc1qexample000000000000000000000000000000\n"
                "User-Agent: Mozilla/5.0 ExampleBot/1.0\n"
                "schtasks /create /tn ExampleTask /tr C:\\temp\\run.exe\n"
                f"JA3: {ja3_e}\n"
            ),
            tags=("exclusion-974", "boundary"),
            expected_excluded_974=(
                ExpectedExcludedArtifact(artifact_type="mutex", value="Global\\ExampleMutex974"),
                ExpectedExcludedArtifact(artifact_type="command_line", value="powershell.exe -NoP -c whoami"),
                ExpectedExcludedArtifact(
                    artifact_type="crypto_wallet",
                    value="bc1qexample000000000000000000000000000000",
                ),
                ExpectedExcludedArtifact(artifact_type="user_agent", value="Mozilla/5.0 ExampleBot/1.0"),
                ExpectedExcludedArtifact(
                    artifact_type="scheduled_task",
                    value="schtasks /create /tn ExampleTask /tr C:\\temp\\run.exe",
                ),
                ExpectedExcludedArtifact(artifact_type="ja3", value=ja3_e),
            ),
        ),
        ExtendedScoScenario(
            scenario_id="mixed_report_stix_stability",
            description="Combined multi-object report validating deterministic STIX 2.1 projection.",
            text=(
                'Subject: "Security Update Required"\n'
                "From: notice@service.example.com\n"
                "Attachment: update_bundle.iso\n\n"
                "The binary carried a signed X.509 certificate.\n"
                "Serial number: ab:cd:ef:01:23:45\n"
                "Subject DN: CN=Example Labs, O=Example Labs, C=FR\n"
                f"Certificate thumbprint (SHA-256): {mixed_cert_sha256}\n"
                f"Sample file SHA-256: {mixed_file_sha256}\n\n"
                "Post-exploitation targeted version 5.0.2 of ExampleProxy (CVE-2025-10077) "
                "using Impacket version 0.12.0."
            ),
            tags=("stix-stability", "mixed"),
            expected_emails=(
                ExpectedEmailMessage(
                    subject="Security Update Required",
                    from_ref="notice@service.example.com",
                    attachment_name="update_bundle.iso",
                    emitted=True,
                ),
            ),
            expected_certificates=(
                ExpectedX509Certificate(
                    serial_number="ab:cd:ef:01:23:45",
                    subject_dn="CN=Example Labs, O=Example Labs, C=FR",
                    thumbprint_alg="SHA-256",
                    thumbprint_value=mixed_cert_sha256,
                ),
            ),
            expected_file_hashes=(
                ExpectedFileHash(algorithm="SHA-256", value=mixed_file_sha256),
            ),
            expected_software=(
                ExpectedSoftware(
                    name="ExampleProxy",
                    version="5.0.2",
                    linked_cve="CVE-2025-10077",
                ),
            ),
            expected_tool_versions=(
                ExpectedToolVersion(tool_name="Impacket", tool_version="0.12.0"),
            ),
        ),
    )


def _match_email_key(item: ExtractedEmailMessage | ExpectedEmailMessage) -> tuple[str, str]:
    """Build normalized match key for email-message scoring."""
    return (item.subject.strip().lower(), item.from_ref.strip().lower())


def _match_cert_key(
    item: ExtractedX509Certificate | ExpectedX509Certificate,
) -> tuple[str | None, str | None, str | None]:
    """Build normalized match key for x509-certificate scoring."""
    return (
        _norm_opt(item.serial_number),
        _norm_opt(item.subject_dn),
        _norm_opt(item.thumbprint_value),
    )


def _match_sw_key(item: ExtractedSoftware | ExpectedSoftware) -> tuple[str, str]:
    """Build normalized match key for software scoring."""
    return (item.name.strip().lower(), item.version.strip().lower())


def _match_tool_key(item: ExtractedToolVersion | ExpectedToolVersion) -> tuple[str, str]:
    """Build normalized match key for tool-version scoring."""
    return (item.tool_name.strip().lower(), item.tool_version.strip().lower())


def _verify_stix_stability(
    scenario_results: Sequence[ScenarioEvaluationResult],
    seed: int,
) -> StixStabilityReport:
    """Verify deterministic STIX 2.1 IDs across repeated and shuffled projections."""
    pass_one: list[tuple[str, str]] = []
    pass_two: list[tuple[str, str]] = []
    semantic_to_id: dict[tuple[str, str], str] = {}
    id_to_semantic: dict[str, set[tuple[str, str]]] = {}

    def _collect(target: list[tuple[str, str]], results: Sequence[ScenarioEvaluationResult]) -> None:
        for res in results:
            for em in res.emails:
                if em.emitted and em.stix_id is not None:
                    sid, _ = project_email_message_stix(em.subject, em.from_ref, em.attachment_name)
                    target.append(("email-message", sid))
                    sem = ("email-message", f"{em.from_ref.lower()}|{em.subject.lower()}")
                    semantic_to_id[sem] = sid
                    id_to_semantic.setdefault(sid, set()).add(sem)
            for cert in res.certificates:
                if cert.emitted:
                    sid, _ = project_x509_certificate_stix(
                        cert.serial_number, cert.subject_dn, cert.thumbprint_alg, cert.thumbprint_value
                    )
                    target.append(("x509-certificate", sid))
                    sem = (
                        "x509-certificate",
                        f"{cert.serial_number or ''}|{cert.subject_dn or ''}|{cert.thumbprint_value or ''}",
                    )
                    semantic_to_id[sem] = sid
                    id_to_semantic.setdefault(sid, set()).add(sem)
            for sw in res.software:
                if sw.emitted:
                    sid, _ = project_software_stix(sw.name, sw.version, sw.linked_cve)
                    target.append(("software", sid))
                    sem = ("software", f"{sw.name.lower()}|{sw.version.lower()}")
                    semantic_to_id[sem] = sid
                    id_to_semantic.setdefault(sid, set()).add(sem)
            for tv in res.tool_versions:
                if tv.emitted:
                    sid, _ = project_tool_version_stix(tv.tool_name, tv.tool_version)
                    target.append(("tool", sid))
                    sem = ("tool", tv.tool_name.lower())
                    semantic_to_id[sem] = sid
                    id_to_semantic.setdefault(sid, set()).add(sem)

    _collect(pass_one, scenario_results)
    _collect(pass_two, scenario_results)
    pass_one_equals_two = pass_one == pass_two

    shuffled_results = list(scenario_results)
    rng = random.Random(seed)  # noqa: S311 — deterministic offline evaluation shuffle
    rng.shuffle(shuffled_results)
    pass_shuffled: list[tuple[str, str]] = []
    _collect(pass_shuffled, shuffled_results)

    shuffled_match = sorted(pass_one) == sorted(pass_shuffled)
    collisions = sum(1 for sems in id_to_semantic.values() if len(sems) > 1)
    unique_ids = sorted({sid for _, sid in pass_one})
    ids_stable = pass_one_equals_two and shuffled_match and collisions == 0

    return StixStabilityReport(
        object_count=len(pass_one),
        unique_id_count=len(unique_ids),
        pass_one_equals_pass_two=pass_one_equals_two,
        shuffled_ids_match=shuffled_match,
        deterministic_id_collisions=collisions,
        ids_stable=ids_stable,
        sample_ids=tuple(unique_ids[:8]),
    )


def evaluate_scenarios(
    scenarios: Sequence[ExtendedScoScenario],
    *,
    selected_type: str = "all",
    seed: int = DEFAULT_SEED,
    source: str = EVALUATION_SOURCE,
    repo_root: Path | None = None,
) -> ScoExtendedObjectsEvalResult:
    """Evaluate scenarios offline and compute precision, recall, F1, leakage, and stability."""
    if selected_type not in SUPPORTED_TYPES:
        raise ValueError(f"Unsupported type filter: {selected_type!r} (expected one of {SUPPORTED_TYPES})")

    include_email = selected_type in ("all", "email-message")
    include_cert = selected_type in ("all", "x509-certificate")
    include_software = selected_type in ("all", "software")
    include_tool = selected_type in ("all", "tool-version")

    baseline = inspect_pipeline_baseline(repo_root)
    counts: dict[str, list[int]] = {t: [0, 0, 0] for t in EVALUATION_PHASES}

    email_att_ok = 0
    email_att_tot = 0
    sw_cve_ok = 0
    sw_cve_tot = 0
    total_leakage = 0
    total_974_emitted = 0
    non_rfc2606_count = 0

    scenario_results: list[ScenarioEvaluationResult] = []

    for sc in scenarios:
        emails = extract_email_messages(sc.text) if include_email else ()
        known_thumbs = frozenset(
            c.thumbprint_value.lower()
            for c in sc.expected_certificates
            if c.thumbprint_value is not None
        )
        certificates, file_hashes = (
            extract_x509_and_file_hashes(sc.text, known_cert_thumbprints=known_thumbs)
            if include_cert
            else ((), ())
        )
        software = extract_software_objects(sc.text) if include_software else ()
        tool_versions = extract_tool_versions(sc.text) if include_tool else ()
        excluded_974 = scan_excluded_974_artifacts(sc.text)

        sc_leaks = sum(1 for fh in file_hashes if fh.is_cert_thumbprint_leak)
        total_leakage += sc_leaks

        # Verify no #974 artifact value leaked into emitted #1379 objects or file hashes.
        excluded_vals = {x.value.lower() for x in excluded_974}
        emitted_vals: set[str] = set()
        for fh in file_hashes:
            emitted_vals.add(fh.value.lower())
        for cert in certificates:
            if cert.thumbprint_value:
                emitted_vals.add(cert.thumbprint_value.lower())
        for sw in software:
            emitted_vals.add(sw.name.lower())
        sc_974_emitted = len(excluded_vals & emitted_vals)
        total_974_emitted += sc_974_emitted

        # Track non-RFC-2606 emitted emails.
        non_rfc2606_count += sum(1 for em in emails if em.emitted and not em.rfc2606_valid)

        # Verify exact verbatim spans on all extracted candidates.
        span_errors: list[str] = []
        for em in emails:
            if sc.text[em.span_start : em.span_end] != em.quote:
                span_errors.append(f"email span mismatch in {sc.scenario_id}")
        for cert in certificates:
            if sc.text[cert.span_start : cert.span_end] != cert.quote:
                span_errors.append(f"x509 span mismatch in {sc.scenario_id}")
        for fh in file_hashes:
            if sc.text[fh.span_start : fh.span_end] != fh.quote:
                span_errors.append(f"file_hash span mismatch in {sc.scenario_id}")
        for sw in software:
            if sc.text[sw.span_start : sw.span_end] != sw.quote:
                span_errors.append(f"software span mismatch in {sc.scenario_id}")
        for tv in tool_versions:
            if sc.text[tv.span_start : tv.span_end] != tv.quote:
                span_errors.append(f"tool_version span mismatch in {sc.scenario_id}")

        # Score email-message (only emitted expected records count toward TP/FN; suppressed must not emit).
        if include_email:
            exp_em_map = {
                _match_email_key(e): e for e in sc.expected_emails if e.emitted
            }
            got_em_map = {
                _match_email_key(e): e for e in emails if e.emitted
            }
            for k, exp_e in exp_em_map.items():
                if k in got_em_map:
                    counts["email-message"][0] += 1
                    email_att_tot += 1
                    exp_att = _norm_opt(exp_e.attachment_name)
                    got_att = _norm_opt(got_em_map[k].attachment_name)
                    if exp_att == got_att:
                        email_att_ok += 1
                else:
                    counts["email-message"][2] += 1
            for k in got_em_map:
                if k not in exp_em_map:
                    counts["email-message"][1] += 1

        # Score x509-certificate.
        if include_cert:
            exp_c_set = {_match_cert_key(c) for c in sc.expected_certificates}
            got_c_set = {_match_cert_key(c) for c in certificates if c.emitted}
            counts["x509-certificate"][0] += len(exp_c_set & got_c_set)
            counts["x509-certificate"][1] += len(got_c_set - exp_c_set)
            counts["x509-certificate"][2] += len(exp_c_set - got_c_set)

        # Score software and CVE link accuracy.
        if include_software:
            exp_s_map = {_match_sw_key(s): s for s in sc.expected_software}
            got_s_map = {_match_sw_key(s): s for s in software if s.emitted}
            for k, exp_s in exp_s_map.items():
                if k in got_s_map:
                    counts["software"][0] += 1
                    sw_cve_tot += 1
                    if _norm_opt(exp_s.linked_cve) == _norm_opt(got_s_map[k].linked_cve):
                        sw_cve_ok += 1
                else:
                    counts["software"][2] += 1
            for k in got_s_map:
                if k not in exp_s_map:
                    counts["software"][1] += 1

        # Score tool-version.
        if include_tool:
            exp_t_set = {_match_tool_key(t) for t in sc.expected_tool_versions}
            got_t_set = {_match_tool_key(t) for t in tool_versions if t.emitted}
            counts["tool-version"][0] += len(exp_t_set & got_t_set)
            counts["tool-version"][1] += len(got_t_set - exp_t_set)
            counts["tool-version"][2] += len(exp_t_set - got_t_set)

        scenario_results.append(
            ScenarioEvaluationResult(
                scenario_id=sc.scenario_id,
                description=sc.description,
                tags=sc.tags,
                emails=emails,
                certificates=certificates,
                file_hashes=file_hashes,
                software=software,
                tool_versions=tool_versions,
                excluded_974=excluded_974,
                cert_thumbprint_as_file_hash_leaks=sc_leaks,
                out_of_scope_974_emitted=sc_974_emitted,
                errors=tuple(span_errors),
            )
        )

    type_metrics: dict[str, TypeMetrics] = {}
    for t in EVALUATION_PHASES:
        if selected_type != "all" and t != selected_type:
            continue
        tp, fp, fn = counts[t]
        p, r, f1 = _precision_recall_f1(tp, fp, fn)
        type_metrics[t] = TypeMetrics(
            object_type=t,
            tp=tp,
            fp=fp,
            fn=fn,
            precision=p,
            recall=r,
            f1=f1,
        )

    comb_ok = email_att_ok + sw_cve_ok
    comb_tot = email_att_tot + sw_cve_tot
    link_metrics = LinkMetrics(
        email_attachment_correct=email_att_ok,
        email_attachment_total=email_att_tot,
        email_attachment_accuracy=round(email_att_ok / email_att_tot, 4) if email_att_tot > 0 else 1.0,
        software_cve_correct=sw_cve_ok,
        software_cve_total=sw_cve_tot,
        software_cve_accuracy=round(sw_cve_ok / sw_cve_tot, 4) if sw_cve_tot > 0 else 1.0,
        combined_correct=comb_ok,
        combined_total=comb_tot,
        combined_accuracy=round(comb_ok / comb_tot, 4) if comb_tot > 0 else 1.0,
    )

    stability = _verify_stix_stability(scenario_results, seed=seed)
    all_span_ok = all(not sr.errors for sr in scenario_results)
    all_invariants_ok = (
        total_leakage == 0
        and total_974_emitted == 0
        and non_rfc2606_count == 0
        and stability.ids_stable
        and all_span_ok
        and not any(DEFAULT_FEATURE_FLAGS.values())
    )

    return ScoExtendedObjectsEvalResult(
        schema_version=SCHEMA_VERSION,
        source=source,
        seed=seed,
        selected_type=selected_type,
        network_calls_made=0,
        real_llm_executed=False,
        feature_flags=dict(DEFAULT_FEATURE_FLAGS),
        evaluation_phases=EVALUATION_PHASES,
        baseline_inspection=baseline,
        scenario_count=len(scenario_results),
        type_metrics=type_metrics,
        link_metrics=link_metrics,
        cert_thumbprint_as_file_hash_leakage=total_leakage,
        out_of_scope_974_emitted=total_974_emitted,
        non_rfc2606_email_count=non_rfc2606_count,
        stix_stability=stability,
        scenarios=tuple(scenario_results),
        all_invariants_ok=all_invariants_ok,
    )


def _require_str(obj: dict[str, Any], key: str, ctx: str) -> str:
    """Validate and return a required string field from a replay JSON object."""
    val = obj.get(key)
    if not isinstance(val, str):
        raise ValueError(f"{ctx}: field {key!r} must be a string")
    return val


def _opt_str(obj: dict[str, Any], key: str, ctx: str) -> str | None:
    """Validate and return an optional string field from a replay JSON object."""
    val = obj.get(key)
    if val is None:
        return None
    if not isinstance(val, str):
        raise ValueError(f"{ctx}: field {key!r} must be a string or null")
    return val


def load_eval_input(path: Path) -> tuple[tuple[ExtendedScoScenario, ...], str]:
    """Load and validate an optional JSON replay file of scenarios."""
    if not path.is_file():
        raise ValueError(f"Input file not found: {path}")
    raw_bytes = path.read_bytes()
    if len(raw_bytes) > MAX_INPUT_BYTES:
        raise ValueError(f"Input file exceeds {MAX_INPUT_BYTES} bytes: {path}")
    try:
        payload = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"Invalid JSON input: {exc}") from exc

    if isinstance(payload, dict):
        items = payload.get("scenarios")
        source = payload.get("source", str(path.name))
        if not isinstance(source, str):
            raise ValueError("Top-level 'source' must be a string")
    else:
        raise ValueError("Input JSON root must be an object containing a 'scenarios' list")

    if not isinstance(items, list) or not items:
        raise ValueError("'scenarios' must be a non-empty list")

    scenarios: list[ExtendedScoScenario] = []
    for idx, item in enumerate(items):
        ctx = f"scenarios[{idx}]"
        if not isinstance(item, dict):
            raise ValueError(f"{ctx} must be an object")
        scenario_id = _require_str(item, "scenario_id", ctx)
        description = _opt_str(item, "description", ctx) or scenario_id
        text = _require_str(item, "text", ctx)
        raw_tags = item.get("tags", [])
        if not isinstance(raw_tags, list) or not all(isinstance(t, str) for t in raw_tags):
            raise ValueError(f"{ctx}: 'tags' must be a list of strings")

        exp_emails: list[ExpectedEmailMessage] = []
        raw_emails = item.get("expected_emails", [])
        if not isinstance(raw_emails, list):
            raise ValueError(f"{ctx}: 'expected_emails' must be a list")
        for ei, em in enumerate(raw_emails):
            ectx = f"{ctx}.expected_emails[{ei}]"
            if not isinstance(em, dict):
                raise ValueError(f"{ectx} must be an object")
            emitted = em.get("emitted", True)
            if not isinstance(emitted, bool):
                raise ValueError(f"{ectx}: 'emitted' must be a boolean")
            exp_emails.append(
                ExpectedEmailMessage(
                    subject=_require_str(em, "subject", ectx),
                    from_ref=_require_str(em, "from_ref", ectx),
                    attachment_name=_opt_str(em, "attachment_name", ectx),
                    emitted=emitted,
                )
            )

        exp_certs: list[ExpectedX509Certificate] = []
        raw_certs = item.get("expected_certificates", [])
        if not isinstance(raw_certs, list):
            raise ValueError(f"{ctx}: 'expected_certificates' must be a list")
        for ci, cert in enumerate(raw_certs):
            cctx = f"{ctx}.expected_certificates[{ci}]"
            if not isinstance(cert, dict):
                raise ValueError(f"{cctx} must be an object")
            exp_certs.append(
                ExpectedX509Certificate(
                    serial_number=_opt_str(cert, "serial_number", cctx),
                    subject_dn=_opt_str(cert, "subject_dn", cctx),
                    thumbprint_alg=_opt_str(cert, "thumbprint_alg", cctx),
                    thumbprint_value=_opt_str(cert, "thumbprint_value", cctx),
                )
            )

        exp_sw: list[ExpectedSoftware] = []
        raw_sw = item.get("expected_software", [])
        if not isinstance(raw_sw, list):
            raise ValueError(f"{ctx}: 'expected_software' must be a list")
        for si, sw in enumerate(raw_sw):
            sctx = f"{ctx}.expected_software[{si}]"
            if not isinstance(sw, dict):
                raise ValueError(f"{sctx} must be an object")
            exp_sw.append(
                ExpectedSoftware(
                    name=_require_str(sw, "name", sctx),
                    version=_require_str(sw, "version", sctx),
                    linked_cve=_opt_str(sw, "linked_cve", sctx),
                )
            )

        exp_tools: list[ExpectedToolVersion] = []
        raw_tools = item.get("expected_tool_versions", [])
        if not isinstance(raw_tools, list):
            raise ValueError(f"{ctx}: 'expected_tool_versions' must be a list")
        for ti, tv in enumerate(raw_tools):
            tctx = f"{ctx}.expected_tool_versions[{ti}]"
            if not isinstance(tv, dict):
                raise ValueError(f"{tctx} must be an object")
            exp_tools.append(
                ExpectedToolVersion(
                    tool_name=_require_str(tv, "tool_name", tctx),
                    tool_version=_require_str(tv, "tool_version", tctx),
                )
            )

        exp_hashes: list[ExpectedFileHash] = []
        raw_hashes = item.get("expected_file_hashes", [])
        if not isinstance(raw_hashes, list):
            raise ValueError(f"{ctx}: 'expected_file_hashes' must be a list")
        for hi, fh in enumerate(raw_hashes):
            hctx = f"{ctx}.expected_file_hashes[{hi}]"
            if not isinstance(fh, dict):
                raise ValueError(f"{hctx} must be an object")
            exp_hashes.append(
                ExpectedFileHash(
                    algorithm=_require_str(fh, "algorithm", hctx),
                    value=_require_str(fh, "value", hctx),
                )
            )

        exp_excl: list[ExpectedExcludedArtifact] = []
        raw_excl = item.get("expected_excluded_974", [])
        if not isinstance(raw_excl, list):
            raise ValueError(f"{ctx}: 'expected_excluded_974' must be a list")
        for xi, ex in enumerate(raw_excl):
            xctx = f"{ctx}.expected_excluded_974[{xi}]"
            if not isinstance(ex, dict):
                raise ValueError(f"{xctx} must be an object")
            exp_excl.append(
                ExpectedExcludedArtifact(
                    artifact_type=_require_str(ex, "artifact_type", xctx),
                    value=_require_str(ex, "value", xctx),
                )
            )

        scenarios.append(
            ExtendedScoScenario(
                scenario_id=scenario_id,
                description=description,
                text=text,
                tags=tuple(raw_tags),
                expected_emails=tuple(exp_emails),
                expected_certificates=tuple(exp_certs),
                expected_software=tuple(exp_sw),
                expected_tool_versions=tuple(exp_tools),
                expected_file_hashes=tuple(exp_hashes),
                expected_excluded_974=tuple(exp_excl),
                notes=_opt_str(item, "notes", ctx) or "",
            )
        )

    return tuple(scenarios), source


def render_markdown_report(result: ScoExtendedObjectsEvalResult) -> str:
    """Render an offline evaluation result as a concise Markdown report."""
    lines: list[str] = [
        "# Extended SCO Objects Offline Evaluation Report (#1379)",
        "",
        f"- **Schema:** `{result.schema_version}`",
        f"- **Source:** `{result.source}`",
        f"- **Selected type:** `{result.selected_type}`",
        f"- **Seed:** `{result.seed}`",
        f"- **Scenarios:** `{result.scenario_count}`",
        f"- **Network calls made:** `{result.network_calls_made}`",
        f"- **Real LLM executed:** `{result.real_llm_executed}`",
        f"- **All invariants OK:** `{result.all_invariants_ok}`",
        "",
        "## Per-type metrics",
        "",
        "| Type | TP | FP | FN | Precision | Recall | F1 |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for obj_type, tm in result.type_metrics.items():
        lines.append(
            f"| `{obj_type}` | {tm.tp} | {tm.fp} | {tm.fn} | "
            f"{tm.precision:.4f} | {tm.recall:.4f} | {tm.f1:.4f} |"
        )

    lm = result.link_metrics
    st = result.stix_stability
    lines.extend(
        [
            "",
            "## Separation, links, and STIX stability",
            "",
            f"- **Cert-thumbprint-as-file-hash leakage:** `{result.cert_thumbprint_as_file_hash_leakage}` (must be 0)",
            f"- **Out-of-scope #974 artifacts emitted:** `{result.out_of_scope_974_emitted}` (must be 0)",
            f"- **Non-RFC-2606 emitted emails:** `{result.non_rfc2606_email_count}` (must be 0)",
            (
                f"- **Email-attachment link accuracy:** "
                f"{lm.email_attachment_correct}/{lm.email_attachment_total} "
                f"({lm.email_attachment_accuracy:.4f})"
            ),
            (
                f"- **Software-CVE link accuracy:** "
                f"{lm.software_cve_correct}/{lm.software_cve_total} "
                f"({lm.software_cve_accuracy:.4f})"
            ),
            f"- **Combined link accuracy:** {lm.combined_correct}/{lm.combined_total} ({lm.combined_accuracy:.4f})",
            (
                f"- **STIX IDs stable:** `{st.ids_stable}` "
                f"(objects={st.object_count}, unique={st.unique_id_count}, "
                f"collisions={st.deterministic_id_collisions})"
            ),
            "",
            "## Scenarios",
            "",
            "| Scenario ID | Emails | Certs | File Hashes | Software | Tool Versions | Excluded #974 | Leaks |",
            "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
        ]
    )
    for sc in result.scenarios:
        emitted_emails = sum(1 for e in sc.emails if e.emitted)
        lines.append(
            f"| `{sc.scenario_id}` | {emitted_emails} | {len(sc.certificates)} | "
            f"{len(sc.file_hashes)} | {len(sc.software)} | {len(sc.tool_versions)} | "
            f"{len(sc.excluded_974)} | {sc.cert_thumbprint_as_file_hash_leaks} |"
        )
    lines.append("")
    return "\n".join(lines)
