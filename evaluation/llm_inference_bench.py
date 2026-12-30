"""Bounded OFAT comparison harness for LLM inference settings (#1435).

Compares already-supported inference parameters on annotated evaluation splits
while separating extraction quality (via ``evaluation.metrics``) from latency,
throughput, token usage, and reliability metrics.  Enforces:

* **OFAT discipline:** each variant changes at most one factor relative to the
  baseline unless explicitly flagged ``allow_multi_factor=True``.
* **No silent default changes:** application defaults are never modified; every
  plan and report records ``defaults_modified: False``.
* **ADR-0060 split discipline:** parameter selection is allowed only on
  ``dev`` and ``train`` splits.  ``test`` and ``inhouse`` are refused unless
  ``allow_diagnostic_only=True`` (marking results ``selectable: False``).
* **TLP egress policy (ADR-0097):** ``AMBER``, ``AMBER+STRICT``, ``RED``, and
  unset markings may only target local providers (``ollama``, ``vllm``,
  ``lmstudio``) on loopback or RFC 1918 / IPv6 ULA hosts without an external
  proxy.
* **Bounded budgets:** enforces hard caps on variants, passes, total tokens,
  and wall-clock duration.
* **Privacy and provenance:** raw report text and provider output bodies are
  never persisted; secret-like strings are redacted before recording.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import math
import os
import re
import statistics
import time
from collections.abc import Callable, Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from evaluation.metrics import Counts, micro, set_counts

SCHEMA_VERSION = "1.0"

#: Supported OFAT inference parameters (no silent default changes).
ALLOWED_PARAMETERS: frozenset[str] = frozenset({
    "temperature",
    "seed",
    "concurrency",
    "max_output_tokens",
    "max_chars",
    # vLLM only (#1436).
    "top_p",
    "top_k",
    "thinking_token_budget",
})

ALLOWED_MODALITIES: frozenset[str] = frozenset({"text", "vision"})
ALLOWED_SPLITS: frozenset[str] = frozenset({"dev", "train", "test", "inhouse"})
SELECTABLE_SPLITS: frozenset[str] = frozenset({"dev", "train"})

LOCAL_PROVIDERS: frozenset[str] = frozenset({"ollama", "vllm", "lmstudio"})
HOSTED_PROVIDERS: frozenset[str] = frozenset({"anthropic", "gemini", "mistral"})
ALL_PROVIDERS: frozenset[str] = LOCAL_PROVIDERS | HOSTED_PROVIDERS

_HOSTED_DEFAULT_HOSTS: dict[str, str] = {
    "anthropic": "api.anthropic.com",
    "gemini": "generativelanguage.googleapis.com",
    "mistral": "api.mistral.ai",
}

OPEN_TLP_LEVELS: frozenset[str] = frozenset({"CLEAR", "GREEN"})
TLP_RANK: dict[str, int] = {
    "CLEAR": 0,
    "GREEN": 1,
    "AMBER": 2,
    "AMBER+STRICT": 3,
    "RED": 4,
}
DEFAULT_TLP = "AMBER"

_PROXY_VARS: tuple[str, ...] = ("HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY")

_RFC1918_NETWORKS: tuple[ipaddress.IPv4Network, ...] = (
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
)
_IPV6_ULA_NETWORK = ipaddress.IPv6Network("fc00::/7")

_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")

_SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"sk-ant-[A-Za-z0-9_\-]{6,}"), "sk-ant-[REDACTED]"),
    (re.compile(r"\bsk-[A-Za-z0-9_\-]{10,}"), "sk-[REDACTED]"),
    (re.compile(r"\bAIza[0-9A-Za-z\-_]{16,}"), "AIza[REDACTED]"),
    (re.compile(r"(?i)(Bearer\s+)[A-Za-z0-9\-._~+/]+=*"), r"\1[REDACTED]"),
    (
        re.compile(r"(?i)((?:api[_-]?key|access[_-]?token|auth[_-]?token|secret|password)\s*[=:]\s*[\"']?)[^\s\"',;}{]+"),
        r"\1[REDACTED]",
    ),
)

_QUALITY_EPS = 1e-6


# ── Exceptions ───────────────────────────────────────────────────────────────


class BenchError(ValueError):
    """Base error for LLM inference comparison validation and safety checks."""


class MatrixValidationError(BenchError):
    """Raised for invalid matrix specs, unknown parameters, mixed modalities, or non-OFAT variants."""


class EvaluationSplitError(BenchError):
    """Raised when attempting parameter selection on ``test`` or ``inhouse`` (ADR-0060)."""


class TlpEgressError(BenchError):
    """Raised when the configured provider/endpoint violates TLP egress policy (ADR-0097)."""


class BudgetExceededError(BenchError):
    """Raised when the matrix or run exceeds hard variant, pass, token, or wall-time caps."""


# ── Data model ───────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class BudgetCaps:
    """Hard bounds preventing accidental runaway benchmark sweeps."""

    max_variants: int = 12
    max_passes: int = 60
    max_total_tokens: int = 200_000
    max_wall_seconds: float = 1800.0

    def as_dict(self) -> dict[str, int | float]:
        return {
            "max_variants": self.max_variants,
            "max_passes": self.max_passes,
            "max_total_tokens": self.max_total_tokens,
            "max_wall_seconds": self.max_wall_seconds,
        }


@dataclass(frozen=True)
class VariantSpec:
    """One candidate configuration evaluated against ``MatrixSpec.baseline_params``."""

    variant_id: str
    params: dict[str, Any] = field(default_factory=dict)
    allow_multi_factor: bool = False
    label: str = ""
    description: str = ""


@dataclass(frozen=True)
class CorpusDoc:
    """One evaluation document reference with its annotated gold layers.

    ``text`` is held in memory only for handing to ``provider_fn`` if a caller
    supplies it; it is never written to reports, JSON artifacts, or Markdown.
    """

    doc_id: str
    modality: str = "text"
    split: str | None = None
    tlp: str | None = None
    gold_layers: dict[str, list[str]] = field(default_factory=dict)
    input_ref: str = ""
    text: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class MatrixSpec:
    """Declarative specification of one bounded LLM inference comparison matrix."""

    name: str
    modality: str
    split: str
    provider: str
    endpoint: str
    model: str
    tlp: str = ""
    baseline_params: dict[str, Any] = field(default_factory=dict)
    variants: list[VariantSpec] = field(default_factory=list)
    baseline_repeats: int = 2
    baseline_id: str = "baseline"
    server_version: str | None = None
    quantization: str | None = None
    hardware: str | None = None
    cache_state: str | None = None
    description: str = ""


@dataclass
class ProviderResponse:
    """Structured outcome of one provider call for one document and repeat.

    ``raw_text`` is accepted for caller convenience during parsing and is never
    persisted in any report or artifact.
    """

    predictions: dict[str, list[str]] | None = None
    duration_s: float | None = None
    prompt_tokens: int | None = None
    completion_tokens: int | None = None
    retries: int = 0
    truncated: bool = False
    json_error: bool = False
    timeout: bool = False
    error: str | None = None
    raw_text: str | None = None
    server_version: str | None = None
    quantization: str | None = None
    hardware: str | None = None
    cache_state: str | None = None


ProviderFn = Callable[
    [CorpusDoc, dict[str, Any], MatrixSpec, str, int],
    ProviderResponse | Mapping[str, Any],
]


# ── Redaction & TLP helpers ──────────────────────────────────────────────────


def redact_secrets(value: str) -> str:
    """Redact common API keys, bearer tokens, and secret assignments from text."""
    out = value
    for pattern, replacement in _SECRET_PATTERNS:
        out = pattern.sub(replacement, out)
    return out


def _clean_optional_str(value: str | None) -> str | None:
    if value is None:
        return None
    stripped = value.strip()
    return redact_secrets(stripped) if stripped else None


def normalise_tlp(raw: str | None) -> str:
    """Normalise a TLP marking; empty/unset defaults to ``AMBER``."""
    if raw is None or not raw.strip():
        return DEFAULT_TLP
    text = raw.strip().upper()
    if text.startswith("TLP:"):
        text = text[4:].strip()
    if text not in TLP_RANK:
        raise MatrixValidationError(
            f"Unknown TLP marking {raw!r}; expected one of {sorted(TLP_RANK)} or unset (defaults to {DEFAULT_TLP})"
        )
    return text


def _effective_tlp(spec: MatrixSpec, docs: Sequence[CorpusDoc]) -> str:
    """Return the strictest TLP marking across the matrix and its documents."""
    strictest = normalise_tlp(spec.tlp)
    for doc in docs:
        if doc.tlp is not None and doc.tlp.strip():
            doc_tlp = normalise_tlp(doc.tlp)
            if TLP_RANK[doc_tlp] > TLP_RANK[strictest]:
                strictest = doc_tlp
    return strictest


def _host_of(endpoint: str) -> str | None:
    """Extract lowercase host from a URL or host[:port], without credentials or path."""
    raw = endpoint.strip()
    if not raw or any(c == "\\" or c.isspace() or ord(c) < 32 or ord(c) == 127 for c in raw):
        return None
    candidate = raw if "://" in raw else f"//{raw}"
    try:
        host = urlsplit(candidate).hostname
    except ValueError:
        return None
    return host.lower().rstrip(".") if host else None


def _no_proxy_covers(host: str) -> bool:
    """Mirror ``pipeline.egress._no_proxy_covers`` without importing pipeline modules."""
    try:
        addr: ipaddress.IPv4Address | ipaddress.IPv6Address | None = ipaddress.ip_address(host)
    except ValueError:
        addr = None
    raw_no_proxy = os.environ.get("NO_PROXY") or os.environ.get("no_proxy") or ""
    for entry in raw_no_proxy.split(","):
        item = entry.strip().lower().rstrip(".")
        if not item:
            continue
        if item == "*":
            return True
        if item.startswith("["):
            item = item[1:].split("]", 1)[0]
        elif item.count(":") == 1:
            item = item.split(":", 1)[0]
        if addr is not None:
            try:
                if addr in ipaddress.ip_network(item, strict=False):
                    return True
            except ValueError:
                pass
        suffix = item.lstrip("*.")
        if host == suffix or host.endswith("." + suffix):
            return True
    return False


def _is_proxied(host: str | None) -> bool:
    if not host:
        return False
    has_proxy = any((os.environ.get(var) or os.environ.get(var.lower()) or "").strip() for var in _PROXY_VARS)
    if not has_proxy:
        return False
    return not _no_proxy_covers(host)


def is_local_host(host: str | None) -> bool:
    """Return True only for ``localhost``, loopback IPs, RFC 1918 IPv4, or IPv6 ULA."""
    if not host:
        return False
    name = host.strip().strip("[]").lower().rstrip(".")
    if not name:
        return False
    try:
        addr = ipaddress.ip_address(name.split("%", 1)[0])
    except ValueError:
        return name == "localhost"
    if addr.is_link_local or addr.is_unspecified:
        return False
    if addr.is_loopback:
        return True
    if isinstance(addr, ipaddress.IPv4Address):
        return any(addr in net for net in _RFC1918_NETWORKS)
    return addr in _IPV6_ULA_NETWORK


def check_tlp_egress(spec: MatrixSpec, docs: Sequence[CorpusDoc] = ()) -> dict[str, Any]:
    """Validate provider and endpoint against the TLP egress policy (ADR-0097)."""
    tlp = _effective_tlp(spec, docs)
    provider = spec.provider.strip().lower()
    if provider not in ALL_PROVIDERS:
        raise MatrixValidationError(
            f"Unknown provider {spec.provider!r}; expected one of {sorted(ALL_PROVIDERS)}"
        )

    raw_endpoint = spec.endpoint.strip()
    if provider in HOSTED_PROVIDERS:
        host = _host_of(raw_endpoint) if raw_endpoint else _HOSTED_DEFAULT_HOSTS[provider]
        local = False
    else:
        host = _host_of(raw_endpoint) if raw_endpoint else None
        local = bool(host is not None and is_local_host(host) and not _is_proxied(host))

    if tlp in OPEN_TLP_LEVELS or local:
        return {
            "allowed": True,
            "local": local,
            "tlp": tlp,
            "provider": provider,
            "host": host,
            "reason": "",
        }

    where = f" ({host})" if host else ""
    if provider in HOSTED_PROVIDERS:
        why = "hosted providers are always external; "
    elif host is None:
        why = "endpoint host is missing or invalid; "
    elif is_local_host(host) and _is_proxied(host):
        why = f"a proxy is configured for {host}; "
    else:
        why = f"host {host} is neither loopback nor RFC 1918 / IPv6 ULA private; "

    reason = (
        f"TLP:{tlp} forbids sending evaluation content to {provider}{where}: "
        f"{why}only a local provider (ollama, vllm, lmstudio) on a loopback or private host is allowed (ADR-0097)."
    )
    raise TlpEgressError(reason)


# ── Split & matrix validation ────────────────────────────────────────────────


def check_split_policy(split: str, allow_diagnostic_only: bool = False) -> dict[str, Any]:
    """Enforce ADR-0060: parameter selection is allowed only on ``dev`` or ``train``."""
    norm = split.strip().lower()
    if norm not in ALLOWED_SPLITS:
        raise MatrixValidationError(
            f"Unknown split {split!r}; expected one of {sorted(ALLOWED_SPLITS)}"
        )
    if norm in SELECTABLE_SPLITS:
        return {
            "split": norm,
            "selectable": True,
            "diagnostic_only": False,
            "reason": f"Split {norm!r} is approved for parameter selection (ADR-0060).",
        }
    if not allow_diagnostic_only:
        raise EvaluationSplitError(
            f"Parameter selection on split {norm!r} is refused per ADR-0060. "
            "Use 'dev' or 'train' for tuning, or pass allow_diagnostic_only=True "
            "to run a read-only diagnostic comparison (marked selectable: false)."
        )
    return {
        "split": norm,
        "selectable": False,
        "diagnostic_only": True,
        "reason": f"Split {norm!r} is diagnostic-only and not selectable for parameter tuning (ADR-0060).",
    }


def _validate_safe_id(identifier: str, kind: str) -> str:
    value = identifier.strip()
    if not _SAFE_ID_RE.fullmatch(value):
        raise MatrixValidationError(
            f"Invalid {kind} {identifier!r}: use 1-64 ASCII characters matching [A-Za-z0-9][A-Za-z0-9._-]*."
        )
    return value


def _validate_params(params: Mapping[str, Any], label: str) -> dict[str, Any]:
    unknown = sorted(set(params) - ALLOWED_PARAMETERS)
    if unknown:
        raise MatrixValidationError(
            f"Unsupported parameter(s) in {label}: {unknown}. Allowed: {sorted(ALLOWED_PARAMETERS)}."
        )
    return {k: params[k] for k in sorted(params)}


def _validate_caps(caps: BudgetCaps) -> None:
    if caps.max_variants < 1:
        raise MatrixValidationError(f"BudgetCaps.max_variants must be >= 1, got {caps.max_variants}.")
    if caps.max_passes < 1:
        raise MatrixValidationError(f"BudgetCaps.max_passes must be >= 1, got {caps.max_passes}.")
    if caps.max_total_tokens < 1:
        raise MatrixValidationError(f"BudgetCaps.max_total_tokens must be >= 1, got {caps.max_total_tokens}.")
    if caps.max_wall_seconds <= 0:
        raise MatrixValidationError(f"BudgetCaps.max_wall_seconds must be > 0, got {caps.max_wall_seconds}.")


def _changed_factors(baseline: Mapping[str, Any], effective: Mapping[str, Any]) -> list[str]:
    changed: list[str] = []
    for key in sorted(set(baseline) | set(effective)):
        in_base = key in baseline
        in_eff = key in effective
        if in_base != in_eff or baseline.get(key) != effective.get(key):
            changed.append(key)
    return changed


def _validate_matrix_and_docs(
    spec: MatrixSpec,
    docs: Sequence[CorpusDoc],
    caps: BudgetCaps,
    allow_diagnostic_only: bool,
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any], list[dict[str, Any]], str]:
    """Validate spec, docs, split policy, TLP egress, OFAT rules, and static budget caps."""
    _validate_caps(caps)
    if not spec.name.strip():
        raise MatrixValidationError("MatrixSpec.name must not be empty.")
    if not spec.model.strip():
        raise MatrixValidationError("MatrixSpec.model must not be empty.")

    modality = spec.modality.strip().lower()
    if modality not in ALLOWED_MODALITIES:
        raise MatrixValidationError(
            f"Unsupported modality {spec.modality!r}; expected one of {sorted(ALLOWED_MODALITIES)}."
        )

    if not docs:
        raise MatrixValidationError("Corpus must contain at least one document.")

    seen_doc_ids: set[str] = set()
    for doc in docs:
        if not doc.doc_id.strip():
            raise MatrixValidationError("CorpusDoc.doc_id must not be empty.")
        if doc.doc_id in seen_doc_ids:
            raise MatrixValidationError(f"Duplicate doc_id in corpus: {doc.doc_id!r}.")
        seen_doc_ids.add(doc.doc_id)
        doc_mod = doc.modality.strip().lower()
        if doc_mod not in ALLOWED_MODALITIES:
            raise MatrixValidationError(
                f"Document {doc.doc_id!r} has unsupported modality {doc.modality!r}."
            )
        if doc_mod != modality:
            raise MatrixValidationError(
                f"Mixed modalities are forbidden: matrix is {modality!r} but document "
                f"{doc.doc_id!r} is {doc_mod!r}."
            )
        if doc.split is not None and doc.split.strip().lower() != spec.split.strip().lower():
            raise MatrixValidationError(
                f"Document {doc.doc_id!r} belongs to split {doc.split!r}, "
                f"which does not match matrix split {spec.split!r}."
            )

    if spec.baseline_repeats < 1:
        raise MatrixValidationError(
            f"MatrixSpec.baseline_repeats must be >= 1, got {spec.baseline_repeats}."
        )

    split_decision = check_split_policy(spec.split, allow_diagnostic_only=allow_diagnostic_only)
    egress_decision = check_tlp_egress(spec, docs)

    baseline_id = _validate_safe_id(spec.baseline_id, "baseline_id")
    baseline_params = _validate_params(spec.baseline_params, f"baseline ({baseline_id})")

    seen_variant_ids: set[str] = {baseline_id}
    planned_variants: list[dict[str, Any]] = []
    for variant in spec.variants:
        vid = _validate_safe_id(variant.variant_id, "variant_id")
        if vid in seen_variant_ids:
            raise MatrixValidationError(f"Duplicate variant_id: {vid!r}.")
        seen_variant_ids.add(vid)
        raw_params = _validate_params(variant.params, f"variant {vid!r}")
        effective = {k: v for k, v in sorted({**baseline_params, **raw_params}.items())}
        changed = _changed_factors(baseline_params, effective)
        if len(changed) > 1 and not variant.allow_multi_factor:
            raise MatrixValidationError(
                f"Variant {vid!r} changes multiple factors {changed} relative to baseline. "
                "Keep OFAT (one factor per variant) or set allow_multi_factor=True explicitly."
            )
        planned_variants.append({
            "variant_id": vid,
            "label": variant.label or vid,
            "description": redact_secrets(variant.description) if variant.description else "",
            "params": effective,
            "changed_factors": changed,
            "allow_multi_factor": variant.allow_multi_factor,
            "repeats": 1,
        })

    variant_count = 1 + len(planned_variants)
    total_passes = (spec.baseline_repeats + len(planned_variants)) * len(docs)
    if variant_count > caps.max_variants:
        raise BudgetExceededError(
            f"Matrix has {variant_count} variants (baseline + {len(planned_variants)} candidates), "
            f"exceeding max_variants={caps.max_variants}."
        )
    if total_passes > caps.max_passes:
        raise BudgetExceededError(
            f"Matrix requires {total_passes} passes across {len(docs)} doc(s), "
            f"exceeding max_passes={caps.max_passes}."
        )

    baseline_entry: dict[str, Any] = {
        "variant_id": baseline_id,
        "label": "baseline",
        "description": "Unmodified reference configuration (repeat control).",
        "params": baseline_params,
        "changed_factors": [],
        "allow_multi_factor": False,
        "repeats": spec.baseline_repeats,
    }

    fingerprint_payload = {
        "schema_version": SCHEMA_VERSION,
        "name": spec.name,
        "modality": modality,
        "split": split_decision["split"],
        "provider": egress_decision["provider"],
        "host": egress_decision["host"],
        "model": redact_secrets(spec.model),
        "tlp": egress_decision["tlp"],
        "baseline": {
            "variant_id": baseline_id,
            "params": baseline_params,
            "repeats": spec.baseline_repeats,
        },
        "variants": [
            {
                "variant_id": v["variant_id"],
                "params": v["params"],
                "changed_factors": v["changed_factors"],
                "allow_multi_factor": v["allow_multi_factor"],
            }
            for v in planned_variants
        ],
        "doc_ids": [d.doc_id for d in docs],
        "caps": caps.as_dict(),
        "server_version": _clean_optional_str(spec.server_version),
        "quantization": _clean_optional_str(spec.quantization),
        "hardware": _clean_optional_str(spec.hardware),
        "cache_state": _clean_optional_str(spec.cache_state),
    }
    canonical = json.dumps(fingerprint_payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    fingerprint = hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    return split_decision, egress_decision, baseline_entry, planned_variants, fingerprint


# ── Planner ──────────────────────────────────────────────────────────────────


def plan_matrix(
    spec: MatrixSpec,
    docs: Sequence[CorpusDoc],
    caps: BudgetCaps | None = None,
    *,
    allow_diagnostic_only: bool = False,
) -> dict[str, Any]:
    """Validate and build a dry-run execution plan without making any provider calls."""
    active_caps = caps if caps is not None else BudgetCaps()
    split_decision, egress_decision, baseline_entry, planned_variants, fingerprint = (
        _validate_matrix_and_docs(spec, docs, active_caps, allow_diagnostic_only)
    )
    variant_count = 1 + len(planned_variants)
    total_passes = (spec.baseline_repeats + len(planned_variants)) * len(docs)

    return {
        "schema_version": SCHEMA_VERSION,
        "matrix_name": redact_secrets(spec.name),
        "description": redact_secrets(spec.description) if spec.description else "",
        "modality": spec.modality.strip().lower(),
        "split": split_decision["split"],
        "selectable": split_decision["selectable"],
        "diagnostic_only": split_decision["diagnostic_only"],
        "split_decision": split_decision,
        "egress_decision": egress_decision,
        "provider": egress_decision["provider"],
        "host": egress_decision["host"],
        "model": redact_secrets(spec.model),
        "server_version": _clean_optional_str(spec.server_version),
        "quantization": _clean_optional_str(spec.quantization),
        "hardware": _clean_optional_str(spec.hardware),
        "cache_state": _clean_optional_str(spec.cache_state),
        "config_fingerprint": fingerprint,
        "defaults_modified": False,
        "doc_count": len(docs),
        "doc_ids": [d.doc_id for d in docs],
        "baseline": baseline_entry,
        "variants": planned_variants,
        "variant_count": variant_count,
        "total_passes": total_passes,
        "budget_caps": active_caps.as_dict(),
        "provider_calls": 0,
    }


# ── Execution & scoring helpers ──────────────────────────────────────────────


def _normalise_items(values: Iterable[str]) -> set[str]:
    return {" ".join(str(v).strip().lower().split()) for v in values if str(v).strip()}


def _coerce_response(raw: ProviderResponse | Mapping[str, Any]) -> ProviderResponse:
    if isinstance(raw, ProviderResponse):
        return raw
    preds = raw.get("predictions")
    if preds is not None and not isinstance(preds, Mapping):
        return ProviderResponse(
            predictions=None,
            duration_s=raw.get("duration_s"),
            prompt_tokens=raw.get("prompt_tokens"),
            completion_tokens=raw.get("completion_tokens"),
            retries=int(raw.get("retries", 0) or 0),
            truncated=bool(raw.get("truncated", False)),
            json_error=True,
            timeout=bool(raw.get("timeout", False)),
            error="Provider returned non-mapping predictions payload.",
            server_version=raw.get("server_version"),
            quantization=raw.get("quantization"),
            hardware=raw.get("hardware"),
            cache_state=raw.get("cache_state"),
        )
    coerced_preds: dict[str, list[str]] | None = None
    if preds is not None:
        coerced_preds = {str(k): [str(x) for x in v] for k, v in preds.items()}
    return ProviderResponse(
        predictions=coerced_preds,
        duration_s=float(raw["duration_s"]) if raw.get("duration_s") is not None else None,
        prompt_tokens=int(raw["prompt_tokens"]) if raw.get("prompt_tokens") is not None else None,
        completion_tokens=int(raw["completion_tokens"]) if raw.get("completion_tokens") is not None else None,
        retries=int(raw.get("retries", 0) or 0),
        truncated=bool(raw.get("truncated", False)),
        json_error=bool(raw.get("json_error", False)),
        timeout=bool(raw.get("timeout", False)),
        error=str(raw["error"]) if raw.get("error") is not None else None,
        server_version=raw.get("server_version"),
        quantization=raw.get("quantization"),
        hardware=raw.get("hardware"),
        cache_state=raw.get("cache_state"),
    )


def _score_doc_layers(
    gold_layers: Mapping[str, Sequence[str]],
    predictions: Mapping[str, Sequence[str]],
) -> tuple[Counts, dict[str, dict[str, Any]]]:
    """Score only annotated layers present in ``gold_layers`` (ADR-0060)."""
    per_layer: dict[str, dict[str, Any]] = {}
    counts_list: list[Counts] = []
    for layer in sorted(gold_layers):
        gold_set = _normalise_items(gold_layers[layer])
        pred_set = _normalise_items(predictions.get(layer, ()))
        counts = set_counts(pred_set, gold_set)
        counts_list.append(counts)
        per_layer[layer] = {
            **counts.as_dict(),
            "residual_errors": counts.fp + counts.fn,
            "false_positives": counts.fp,
        }
    return micro(counts_list), per_layer


def _percentile(values: Sequence[float], pct: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    rank = max(0, min(len(ordered) - 1, math.ceil(pct / 100.0 * len(ordered)) - 1))
    return round(ordered[rank], 4)


def _aggregate_variant_quality(records: Sequence[dict[str, Any]]) -> dict[str, Any]:
    scored = [r for r in records if r["status"] == "ok" and r["counts"] is not None]
    per_doc: list[dict[str, Any]] = []
    for rec in records:
        counts: Counts | None = rec["counts"]
        if counts is None:
            per_doc.append({
                "doc_id": rec["doc_id"],
                "repeat": rec["repeat"],
                "status": rec["status"],
                "tp": None,
                "fp": None,
                "fn": None,
                "precision": None,
                "recall": None,
                "f1": None,
                "residual_errors": None,
                "false_positives": None,
                "layers": None,
            })
        else:
            per_doc.append({
                "doc_id": rec["doc_id"],
                "repeat": rec["repeat"],
                "status": rec["status"],
                **counts.as_dict(),
                "residual_errors": counts.fp + counts.fn,
                "false_positives": counts.fp,
                "layers": rec["layers"],
            })

    if not scored:
        return {
            "tp": None,
            "fp": None,
            "fn": None,
            "precision": None,
            "recall": None,
            "f1": None,
            "residual_errors": None,
            "false_positives": None,
            "scored_passes": 0,
            "total_passes": len(records),
            "repeat_f1_spread": None,
            "repeats": [],
            "per_doc": per_doc,
        }

    total_counts = micro(r["counts"] for r in scored)

    by_repeat: dict[int, list[Counts]] = {}
    for rec in scored:
        by_repeat.setdefault(rec["repeat"], []).append(rec["counts"])
    repeat_summaries: list[dict[str, Any]] = []
    repeat_f1s: list[float] = []
    for rep_idx in sorted(by_repeat):
        rep_c = micro(by_repeat[rep_idx])
        repeat_f1s.append(rep_c.f1)
        repeat_summaries.append({
            "repeat": rep_idx,
            **rep_c.as_dict(),
            "residual_errors": rep_c.fp + rep_c.fn,
            "false_positives": rep_c.fp,
            "scored_docs": len(by_repeat[rep_idx]),
        })
    spread = round(max(repeat_f1s) - min(repeat_f1s), 4) if len(repeat_f1s) >= 2 else None

    return {
        **total_counts.as_dict(),
        "residual_errors": total_counts.fp + total_counts.fn,
        "false_positives": total_counts.fp,
        "scored_passes": len(scored),
        "total_passes": len(records),
        "repeat_f1_spread": spread,
        "repeats": repeat_summaries,
        "per_doc": per_doc,
    }


def _aggregate_variant_performance(records: Sequence[dict[str, Any]]) -> dict[str, Any]:
    durations = [r["duration_s"] for r in records if r["duration_s"] is not None]
    total_duration_s = round(sum(durations), 4) if durations else None
    mean_latency_s = round(sum(durations) / len(durations), 4) if durations else None
    p95_latency_s = _percentile(durations, 95.0)

    prompt_vals = [r["prompt_tokens"] for r in records if r["prompt_tokens"] is not None]
    comp_vals = [r["completion_tokens"] for r in records if r["completion_tokens"] is not None]
    expected = len(records)

    prompt_tokens: int | None = sum(prompt_vals) if expected and len(prompt_vals) == expected else None
    completion_tokens: int | None = sum(comp_vals) if expected and len(comp_vals) == expected else None
    total_tokens: int | None = (
        prompt_tokens + completion_tokens
        if prompt_tokens is not None and completion_tokens is not None
        else None
    )
    tokens_per_s: float | None = (
        round(completion_tokens / total_duration_s, 2)
        if completion_tokens is not None and total_duration_s is not None and total_duration_s > 0
        else None
    )

    return {
        "total_duration_s": total_duration_s,
        "mean_latency_s": mean_latency_s,
        "p95_latency_s": p95_latency_s,
        "tokens_per_s": tokens_per_s,
        "prompt_tokens": prompt_tokens,
        "completion_tokens": completion_tokens,
        "total_tokens": total_tokens,
        "prompt_tokens_available_passes": len(prompt_vals),
        "completion_tokens_available_passes": len(comp_vals),
        "expected_passes": expected,
        "retries": sum(int(r["retries"]) for r in records),
        "json_errors": sum(1 for r in records if r["json_error"]),
        "truncated_count": sum(1 for r in records if r["truncated"]),
        "timeout_count": sum(1 for r in records if r["timeout"]),
        "failure_count": sum(1 for r in records if r["status"] != "ok"),
    }


def _scale_per_corpus(value: int | float | None, passes: int, doc_count: int) -> float | None:
    if value is None or passes <= 0 or doc_count <= 0:
        return None
    return float(value) * (doc_count / passes)


def _classify_delta(
    f1_delta: float | None,
    fp_delta: float | None,
    speed_gain_pct: float | None,
) -> str:
    if f1_delta is None:
        return "insufficient_data"
    if f1_delta > _QUALITY_EPS:
        return "quality_gain"
    if f1_delta < -_QUALITY_EPS:
        return "quality_regression"
    if fp_delta is not None and fp_delta < -_QUALITY_EPS:
        return "quality_gain"
    if speed_gain_pct is not None and speed_gain_pct > 0:
        return "speed_only"
    return "quality_neutral"


def _counts_by_doc(quality: Mapping[str, Any]) -> dict[str, tuple[float, float, float]]:
    """The mean tp / fp / fn of each document over its scored passes."""
    passes: dict[str, list[tuple[int, int, int]]] = {}
    for row in quality["per_doc"]:
        if row["status"] == "ok" and row["tp"] is not None:
            passes.setdefault(row["doc_id"], []).append((row["tp"], row["fp"], row["fn"]))
    return {doc: (statistics.fmean(p[0] for p in rows), statistics.fmean(p[1] for p in rows),
                  statistics.fmean(p[2] for p in rows)) for doc, rows in passes.items()}


def _pooled(by_doc: Mapping[str, tuple[float, float, float]], docs: Collection[str]) -> dict[str, float]:
    """The pooled scores of `docs`, each document counted once whatever its number of passes."""
    tp, fp, fn = (sum(by_doc[d][i] for d in docs) for i in range(3))
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {"precision": precision, "recall": recall, "f1": f1, "fp": fp, "errors": fp + fn}


def _compute_deltas(
    baseline_id: str,
    baseline_quality: Mapping[str, Any],
    baseline_perf: Mapping[str, Any],
    variants: Sequence[dict[str, Any]],
    quality_by_id: Mapping[str, dict[str, Any]],
    perf_by_id: Mapping[str, dict[str, Any]],
    selectable: bool,
    doc_count: int,
) -> dict[str, dict[str, Any]]:
    """The gaps of each variant to the baseline.  Quality is compared on the documents both
    scored: a variant that fails on the hard ones would otherwise look better (#1590)."""
    base_docs = _counts_by_doc(baseline_quality)
    base_spread: float | None = baseline_quality["repeat_f1_spread"]
    base_lat: float | None = baseline_perf["mean_latency_s"]
    base_dur = _scale_per_corpus(
        baseline_perf["total_duration_s"], int(baseline_perf["expected_passes"]), doc_count
    )
    base_tok = _scale_per_corpus(
        baseline_perf["total_tokens"], int(baseline_perf["expected_passes"]), doc_count
    )

    deltas: dict[str, dict[str, Any]] = {}
    for var in variants:
        vid = var["variant_id"]
        vq = quality_by_id[vid]
        vp = perf_by_id[vid]

        var_docs = _counts_by_doc(vq)
        common = sorted(base_docs.keys() & var_docs.keys())
        gaps: dict[str, float | None] = dict.fromkeys(("precision", "recall", "f1", "fp", "errors"))
        if common:
            base_c, var_c = _pooled(base_docs, common), _pooled(var_docs, common)
            for key in ("precision", "recall", "f1"):
                gaps[key] = round(var_c[key] - base_c[key], 4)
            for key in ("fp", "errors"):        # brought to the size of the corpus, as the tokens are
                gaps[key] = round((var_c[key] - base_c[key]) * doc_count / len(common), 4)
        var_lat: float | None = vp["mean_latency_s"]
        var_dur = _scale_per_corpus(vp["total_duration_s"], int(vp["expected_passes"]), doc_count)
        var_tok = _scale_per_corpus(vp["total_tokens"], int(vp["expected_passes"]), doc_count)

        f1_delta, fp_delta = gaps["f1"], gaps["fp"]
        lat_delta = round(var_lat - base_lat, 4) if var_lat is not None and base_lat is not None else None
        dur_delta = round(var_dur - base_dur, 4) if var_dur is not None and base_dur is not None else None
        tok_delta = round(var_tok - base_tok, 4) if var_tok is not None and base_tok is not None else None
        speed_gain_pct = (
            round((base_lat - var_lat) / base_lat * 100.0, 2)
            if var_lat is not None and base_lat is not None and base_lat > 0
            else None
        )
        exceeds_repeat_noise: bool | None = (
            abs(f1_delta) > base_spread if f1_delta is not None and base_spread is not None else None
        )
        classification = _classify_delta(f1_delta, fp_delta, speed_gain_pct)
        if len(common) < doc_count and classification != "quality_regression":
            classification = "insufficient_data"        # nothing is known of the other documents

        deltas[vid] = {
            "baseline_id": baseline_id,
            "changed_factors": list(var["changed_factors"]),
            "speed_gain_pct": speed_gain_pct,
            "latency_delta_s": lat_delta,
            "total_duration_delta_s": dur_delta,
            "tokens_delta": tok_delta,
            "f1_delta": f1_delta,
            "precision_delta": gaps["precision"],
            "recall_delta": gaps["recall"],
            "fp_delta": fp_delta,
            "residual_errors_delta": gaps["errors"],
            "compared_docs": len(common),
            "corpus_docs": doc_count,
            "exceeds_baseline_repeat_spread": exceeds_repeat_noise,
            "quality_classification": classification,
            "selectable": selectable,
            "defaults_modified": False,
        }
    return deltas


def _write_json(path: Path, payload: Mapping[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")


# ── Runner ───────────────────────────────────────────────────────────────────


def run_comparison(
    spec: MatrixSpec,
    docs: Sequence[CorpusDoc],
    provider_fn: ProviderFn,
    out_dir: Path | str | None = None,
    caps: BudgetCaps | None = None,
    *,
    allow_diagnostic_only: bool = False,
) -> dict[str, Any]:
    """Run a validated comparison matrix using ``provider_fn``.

    Returns a structured report with three separated sections (``quality``,
    ``performance``, ``deltas_vs_baseline``) plus ``provenance`` and ``plan``.
    When ``out_dir`` is provided, writes each variant's result into its own
    isolated subdirectory ``<out_dir>/<variant_id>/result.json`` and the
    consolidated report to ``<out_dir>/report.json``.
    """
    active_caps = caps if caps is not None else BudgetCaps()
    plan = plan_matrix(spec, docs, active_caps, allow_diagnostic_only=allow_diagnostic_only)

    baseline_entry: dict[str, Any] = plan["baseline"]
    variant_entries: list[dict[str, Any]] = plan["variants"]
    all_entries: list[dict[str, Any]] = [baseline_entry, *variant_entries]

    output_root = Path(out_dir) if out_dir is not None else None
    run_start = time.monotonic()
    cumulative_tokens = 0
    observed_server_version = _clean_optional_str(spec.server_version)
    observed_quantization = _clean_optional_str(spec.quantization)
    observed_hardware = _clean_optional_str(spec.hardware)
    observed_cache_state = _clean_optional_str(spec.cache_state)

    quality_section: dict[str, dict[str, Any]] = {}
    performance_section: dict[str, dict[str, Any]] = {}
    variant_provenance: dict[str, dict[str, Any]] = {}

    for entry in all_entries:
        vid = entry["variant_id"]
        sent_params: dict[str, Any] = dict(entry["params"])
        repeats = int(entry["repeats"])
        records: list[dict[str, Any]] = []

        for rep in range(1, repeats + 1):
            for doc in docs:
                elapsed_wall = time.monotonic() - run_start
                if elapsed_wall > active_caps.max_wall_seconds:
                    raise BudgetExceededError(
                        f"Wall-time budget exceeded before {vid} repeat {rep} doc {doc.doc_id}: "
                        f"{elapsed_wall:.2f}s > {active_caps.max_wall_seconds:.2f}s."
                    )

                call_start = time.monotonic()
                status = "ok"
                timeout_flag = False
                json_error_flag = False
                truncated_flag = False
                retries = 0
                error_msg: str | None = None
                duration_s: float | None = None
                prompt_tokens: int | None = None
                completion_tokens: int | None = None
                counts: Counts | None = None
                layer_scores: dict[str, dict[str, Any]] | None = None

                try:
                    raw_resp = provider_fn(doc, dict(sent_params), spec, vid, rep)
                    resp = _coerce_response(raw_resp)
                    measured_s = time.monotonic() - call_start
                    duration_s = resp.duration_s if resp.duration_s is not None else round(measured_s, 4)
                    prompt_tokens = resp.prompt_tokens
                    completion_tokens = resp.completion_tokens
                    retries = max(0, int(resp.retries))
                    truncated_flag = bool(resp.truncated)
                    json_error_flag = bool(resp.json_error)
                    timeout_flag = bool(resp.timeout)
                    if resp.error:
                        error_msg = redact_secrets(resp.error)

                    if observed_server_version is None and resp.server_version:
                        observed_server_version = _clean_optional_str(resp.server_version)
                    if observed_quantization is None and resp.quantization:
                        observed_quantization = _clean_optional_str(resp.quantization)
                    if observed_hardware is None and resp.hardware:
                        observed_hardware = _clean_optional_str(resp.hardware)
                    if observed_cache_state is None and resp.cache_state:
                        observed_cache_state = _clean_optional_str(resp.cache_state)

                    if timeout_flag:
                        status = "timeout"
                    elif json_error_flag:
                        status = "json_error"
                    elif error_msg is not None or resp.predictions is None:
                        status = "failed"
                    else:
                        counts, layer_scores = _score_doc_layers(doc.gold_layers, resp.predictions)
                except TimeoutError as exc:
                    duration_s = round(time.monotonic() - call_start, 4)
                    timeout_flag = True
                    status = "timeout"
                    error_msg = redact_secrets(str(exc) or "Provider call timed out.")
                except json.JSONDecodeError as exc:
                    duration_s = round(time.monotonic() - call_start, 4)
                    json_error_flag = True
                    status = "json_error"
                    error_msg = redact_secrets(f"Invalid JSON: {exc.msg}")
                except Exception as exc:  # noqa: BLE001 — isolate per-call provider failures cleanly
                    duration_s = round(time.monotonic() - call_start, 4)
                    status = "failed"
                    error_msg = redact_secrets(f"{type(exc).__name__}: {exc}")

                if prompt_tokens is not None:
                    cumulative_tokens += prompt_tokens
                if completion_tokens is not None:
                    cumulative_tokens += completion_tokens
                if cumulative_tokens > active_caps.max_total_tokens:
                    raise BudgetExceededError(
                        f"Token budget exceeded after {vid} repeat {rep} doc {doc.doc_id}: "
                        f"{cumulative_tokens} > {active_caps.max_total_tokens}."
                    )

                records.append({
                    "doc_id": doc.doc_id,
                    "repeat": rep,
                    "status": status,
                    "duration_s": duration_s,
                    "prompt_tokens": prompt_tokens,
                    "completion_tokens": completion_tokens,
                    "retries": retries,
                    "truncated": truncated_flag,
                    "json_error": json_error_flag,
                    "timeout": timeout_flag,
                    "error": error_msg,
                    "counts": counts,
                    "layers": layer_scores,
                })

        quality_summary = _aggregate_variant_quality(records)
        perf_summary = _aggregate_variant_performance(records)
        quality_section[vid] = quality_summary
        performance_section[vid] = perf_summary

        v_prov = {
            "variant_id": vid,
            "label": entry["label"],
            "changed_factors": list(entry["changed_factors"]),
            "allow_multi_factor": bool(entry["allow_multi_factor"]),
            "repeats": repeats,
            "sent_params": sent_params,
            "model": plan["model"],
            "provider": plan["provider"],
            "host": plan["host"],
            "tlp": plan["egress_decision"]["tlp"],
            "split": plan["split"],
            "selectable": plan["selectable"],
            "server_version": observed_server_version,
            "quantization": observed_quantization,
            "hardware": observed_hardware,
            "cache_state": observed_cache_state,
            "config_fingerprint": plan["config_fingerprint"],
            "defaults_modified": False,
        }
        variant_provenance[vid] = v_prov

        if output_root is not None:
            sanitized_records = [
                {
                    "doc_id": r["doc_id"],
                    "repeat": r["repeat"],
                    "status": r["status"],
                    "duration_s": r["duration_s"],
                    "prompt_tokens": r["prompt_tokens"],
                    "completion_tokens": r["completion_tokens"],
                    "retries": r["retries"],
                    "truncated": r["truncated"],
                    "json_error": r["json_error"],
                    "timeout": r["timeout"],
                    "error": r["error"],
                }
                for r in records
            ]
            _write_json(
                output_root / vid / "result.json",
                {
                    "schema_version": SCHEMA_VERSION,
                    "provenance": v_prov,
                    "quality": quality_summary,
                    "performance": perf_summary,
                    "passes": sanitized_records,
                },
            )

    baseline_id = baseline_entry["variant_id"]
    deltas = _compute_deltas(
        baseline_id=baseline_id,
        baseline_quality=quality_section[baseline_id],
        baseline_perf=performance_section[baseline_id],
        variants=variant_entries,
        quality_by_id=quality_section,
        perf_by_id=performance_section,
        selectable=bool(plan["selectable"]),
        doc_count=len(docs),
    )

    provenance: dict[str, Any] = {
        "matrix_name": plan["matrix_name"],
        "modality": plan["modality"],
        "split": plan["split"],
        "selectable": plan["selectable"],
        "diagnostic_only": plan["diagnostic_only"],
        "tlp": plan["egress_decision"]["tlp"],
        "provider": plan["provider"],
        "host": plan["host"],
        "model": plan["model"],
        "server_version": observed_server_version,
        "quantization": observed_quantization,
        "hardware": observed_hardware,
        "cache_state": observed_cache_state,
        "config_fingerprint": plan["config_fingerprint"],
        "defaults_modified": False,
        "budget_caps": active_caps.as_dict(),
        "total_tokens_observed": cumulative_tokens,
        "wall_seconds": round(time.monotonic() - run_start, 4),
        "variants": variant_provenance,
    }

    report: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "provenance": provenance,
        "plan": plan,
        "quality": quality_section,
        "performance": performance_section,
        "deltas_vs_baseline": deltas,
    }

    if output_root is not None:
        _write_json(output_root / "report.json", report)

    return report


# ── Loaders ──────────────────────────────────────────────────────────────────


def load_matrix_spec(source: Path | str | Mapping[str, Any]) -> MatrixSpec:
    """Load a ``MatrixSpec`` from a JSON file path or mapping."""
    if isinstance(source, Mapping):
        data = dict(source)
    else:
        data = json.loads(Path(source).read_text(encoding="utf-8"))
    if not isinstance(data, Mapping):
        raise MatrixValidationError("Matrix specification must be a JSON object.")

    raw_variants = data.get("variants", [])
    if not isinstance(raw_variants, list):
        raise MatrixValidationError("Matrix 'variants' must be a list.")
    variants: list[VariantSpec] = []
    for item in raw_variants:
        if not isinstance(item, Mapping):
            raise MatrixValidationError("Each variant must be a JSON object.")
        variants.append(
            VariantSpec(
                variant_id=str(item.get("variant_id", "")),
                params=dict(item.get("params") or {}),
                allow_multi_factor=bool(item.get("allow_multi_factor", False)),
                label=str(item.get("label", "")),
                description=str(item.get("description", "")),
            )
        )

    return MatrixSpec(
        name=str(data.get("name", "")),
        modality=str(data.get("modality", "")),
        split=str(data.get("split", "")),
        provider=str(data.get("provider", "")),
        endpoint=str(data.get("endpoint", "")),
        model=str(data.get("model", "")),
        tlp=str(data.get("tlp", "")),
        baseline_params=dict(data.get("baseline_params") or {}),
        variants=variants,
        baseline_repeats=int(data.get("baseline_repeats", 2)),
        baseline_id=str(data.get("baseline_id", "baseline")),
        server_version=data.get("server_version"),
        quantization=data.get("quantization"),
        hardware=data.get("hardware"),
        cache_state=data.get("cache_state"),
        description=str(data.get("description", "")),
    )


def load_corpus_docs(source: Path | str | Sequence[Mapping[str, Any]]) -> list[CorpusDoc]:
    """Load evaluation corpus documents from a JSON file path or sequence of mappings."""
    if isinstance(source, (str, Path)):
        raw = json.loads(Path(source).read_text(encoding="utf-8"))
    else:
        raw = list(source)
    if isinstance(raw, Mapping):
        raw = raw.get("docs", [])
    if not isinstance(raw, list):
        raise MatrixValidationError("Corpus must be a JSON list or an object with a 'docs' list.")

    docs: list[CorpusDoc] = []
    for item in raw:
        if not isinstance(item, Mapping):
            raise MatrixValidationError("Each corpus document must be a JSON object.")
        raw_gold = item.get("gold_layers") or {}
        if not isinstance(raw_gold, Mapping):
            raise MatrixValidationError(f"Document {item.get('doc_id')!r}: 'gold_layers' must be an object.")
        gold_layers = {str(k): [str(v) for v in vals] for k, vals in raw_gold.items()}
        docs.append(
            CorpusDoc(
                doc_id=str(item.get("doc_id", "")),
                modality=str(item.get("modality", "text")),
                split=item.get("split"),
                tlp=item.get("tlp"),
                gold_layers=gold_layers,
                input_ref=str(item.get("input_ref", "")),
                text=item.get("text"),
                metadata=dict(item.get("metadata") or {}),
            )
        )
    return docs


# ── Markdown formatters ──────────────────────────────────────────────────────


def _fmt(value: Any, *, suffix: str = "") -> str:
    if value is None:
        return "unavailable"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, float):
        return f"{value:.4f}{suffix}"
    return f"{value}{suffix}"


def _fmt_signed(value: int | float | None, *, suffix: str = "") -> str:
    if value is None:
        return "unavailable"
    if isinstance(value, float):
        return f"{value:+.4f}{suffix}"
    return f"{value:+d}{suffix}"


def format_plan_markdown(plan: Mapping[str, Any]) -> str:
    """Render a dry-run comparison plan as Markdown."""
    caps = plan["budget_caps"]
    egress = plan["egress_decision"]
    baseline = plan["baseline"]
    lines = [
        f"# LLM Inference Comparison Plan — {plan['matrix_name']}",
        "",
        f"- **Config fingerprint:** `{plan['config_fingerprint']}`",
        f"- **Modality:** `{plan['modality']}`",
        f"- **Split:** `{plan['split']}` (`selectable: {_fmt(plan['selectable'])}`)",
        f"- **TLP egress:** `TLP:{egress['tlp']}` -> `{egress['provider']}` "
        f"(host: `{_fmt(egress['host'])}`, local: `{_fmt(egress['local'])}`, allowed: `{_fmt(egress['allowed'])}`)",
        f"- **Model:** `{plan['model']}`",
        f"- **Server version:** {_fmt(plan['server_version'])}",
        f"- **Quantization:** {_fmt(plan['quantization'])}",
        f"- **Hardware:** {_fmt(plan['hardware'])}",
        f"- **Cache state:** {_fmt(plan['cache_state'])}",
        f"- **Documents:** {plan['doc_count']}",
        f"- **Variants:** {plan['variant_count']} (budget max: {caps['max_variants']})",
        f"- **Total passes:** {plan['total_passes']} (budget max: {caps['max_passes']})",
        f"- **Token budget:** {caps['max_total_tokens']}",
        f"- **Wall-time budget (s):** {caps['max_wall_seconds']}",
        f"- **Provider calls:** {plan['provider_calls']}",
        f"- **Defaults modified:** `{_fmt(plan['defaults_modified'])}`",
        "",
        "## Planned Variants",
        "",
        "| Variant | Role | Changed factors | Repeats | Parameters |",
        "|---|---|---|---|---|",
        f"| `{baseline['variant_id']}` | baseline | (none) | {baseline['repeats']} | "
        f"`{json.dumps(baseline['params'], sort_keys=True)}` |",
    ]
    for var in plan["variants"]:
        changed = ", ".join(var["changed_factors"]) if var["changed_factors"] else "(none)"
        role = "multi-factor" if var["allow_multi_factor"] and len(var["changed_factors"]) > 1 else "OFAT"
        lines.append(
            f"| `{var['variant_id']}` | {role} | {changed} | {var['repeats']} | "
            f"`{json.dumps(var['params'], sort_keys=True)}` |"
        )
    return "\n".join(lines) + "\n"


def format_report_markdown(report: Mapping[str, Any]) -> str:
    """Render a comparison report as Markdown with separated quality, performance, and delta tables."""
    prov = report["provenance"]
    quality: Mapping[str, Mapping[str, Any]] = report["quality"]
    perf: Mapping[str, Mapping[str, Any]] = report["performance"]
    deltas: Mapping[str, Mapping[str, Any]] = report["deltas_vs_baseline"]

    lines = [
        f"# LLM Inference Comparison Report — {prov['matrix_name']}",
        "",
        "## Provenance",
        "",
        f"- **Config fingerprint:** `{prov['config_fingerprint']}`",
        f"- **Modality:** `{prov['modality']}`",
        f"- **Split:** `{prov['split']}` (`selectable: {_fmt(prov['selectable'])}`)",
        f"- **TLP:** `TLP:{prov['tlp']}`",
        f"- **Provider:** `{prov['provider']}` (host: `{_fmt(prov['host'])}`)",
        f"- **Model:** `{prov['model']}`",
        f"- **Server version:** {_fmt(prov['server_version'])}",
        f"- **Quantization:** {_fmt(prov['quantization'])}",
        f"- **Hardware:** {_fmt(prov['hardware'])}",
        f"- **Cache state:** {_fmt(prov['cache_state'])}",
        f"- **Defaults modified:** `{_fmt(prov['defaults_modified'])}`",
        "",
        "## Quality",
        "",
        "| Variant | Precision | Recall | F1 | TP | FP | FN | Residual Errors | False Positives | Scored / Total |",
        "|---|---|---|---|---|---|---|---|---|---|",
    ]
    for vid, q in quality.items():
        lines.append(
            f"| `{vid}` | {_fmt(q['precision'])} | {_fmt(q['recall'])} | {_fmt(q['f1'])} | "
            f"{_fmt(q['tp'])} | {_fmt(q['fp'])} | {_fmt(q['fn'])} | "
            f"{_fmt(q['residual_errors'])} | {_fmt(q['false_positives'])} | "
            f"{q['scored_passes']} / {q['total_passes']} |"
        )

    lines.extend([
        "",
        "## Performance",
        "",
        "| Variant | Total (s) | Mean (s) | P95 (s) | Tok/s | Prompt Tok | Comp Tok | Total Tok | "
        "Retries | JSON Err | Truncated | Timeouts | Failures |",
        "|---|---|---|---|---|---|---|---|---|---|---|---|---|",
    ])
    for vid, p in perf.items():
        lines.append(
            f"| `{vid}` | {_fmt(p['total_duration_s'])} | {_fmt(p['mean_latency_s'])} | "
            f"{_fmt(p['p95_latency_s'])} | {_fmt(p['tokens_per_s'])} | "
            f"{_fmt(p['prompt_tokens'])} | {_fmt(p['completion_tokens'])} | {_fmt(p['total_tokens'])} | "
            f"{p['retries']} | {p['json_errors']} | {p['truncated_count']} | "
            f"{p['timeout_count']} | {p['failure_count']} |"
        )

    lines.extend([
        "",
        "## Deltas vs Baseline",
        "",
        "Speed and quality deltas are reported separately; application defaults are not modified.",
        "Quality deltas cover only the documents that both the baseline and the variant scored.",
        "",
        "| Variant | Changed factors | Speed gain (%) | Latency delta (s) | Tokens delta | "
        "F1 delta | FP delta | Docs compared | Classification |",
        "|---|---|---|---|---|---|---|---|---|",
    ])
    if not deltas:
        lines.append("| (none) | — | — | — | — | — | — | — | — |")
    else:
        for vid, d in deltas.items():
            factors = ", ".join(d["changed_factors"]) if d["changed_factors"] else "(none)"
            speed_str = _fmt_signed(d["speed_gain_pct"], suffix="%")
            lines.append(
                f"| `{vid}` | {factors} | {speed_str} | {_fmt_signed(d['latency_delta_s'])} | "
                f"{_fmt_signed(d['tokens_delta'])} | {_fmt_signed(d['f1_delta'])} | "
                f"{_fmt_signed(d['fp_delta'])} | {d.get('compared_docs', '?')} / {d.get('corpus_docs', '?')} | "
                f"`{d['quality_classification']}` |"
            )

    return "\n".join(lines) + "\n"
