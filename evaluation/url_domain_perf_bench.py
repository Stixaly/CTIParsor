# SPDX-FileCopyrightText: CTIParsor contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""URL and domain scan growth benchmark and functional parity harness (#1413).

Evaluates three pure-Python candidate strategies mirroring the domain-with-path
scan in ``pipeline/stage2_extraction.py`` without modifying Stage 2:

* ``baseline_linear_scan``: linear URL-interval scan plus full suffix slicing
  before checking whether ``:`` or ``/`` follows a domain, and per-match quote
  rescanning from offset 0.
* ``interval_bisect_search``: replaces the linear URL-interval check with
  ``bisect_right`` over sorted disjoint spans while retaining suffix slicing and
  per-match quote rescanning.
* ``next_char_guard_before_copy``: combines ``bisect_right`` span checks with a
  next-character delimiter guard before copying a bounded suffix, and reuses
  precomputed sentence-break offsets for citation quotes.

The harness also generates deterministic synthetic corpora covering full URLs
(including mixed path casing, #1390), plain domains, schemeless paths,
same-host emails (#1391), defanged domains and technology names (#1392), and
presentation variants (#1393).  It reports CPU timing (median, IQR, min, max),
peak ``tracemalloc`` allocations, ``T(4N) / T(N)`` growth ratios, entity counts,
strict tuple-level parity across all three strategies, and an optional
read-only live parity check against ``pipeline.stage2_extraction``.
"""
from __future__ import annotations

import math
import random
import re
import sys
import time
import tracemalloc
from bisect import bisect_right
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse, urlsplit

SCHEMA_VERSION = "1.0"

STRATEGY_NAMES: tuple[str, ...] = (
    "baseline_linear_scan",
    "interval_bisect_search",
    "next_char_guard_before_copy",
)
VALID_MODES: tuple[str, ...] = ("direct", "chunked")
VALID_ORDERS: tuple[str, ...] = ("interleaved", "clustered", "reversed", "shuffled")

DEFAULT_SIZES: tuple[int, ...] = (50, 200)
DEFAULT_REPEATS = 3
DEFAULT_SEED = 13
DEFAULT_CHUNK_MAX_CHARS = 3000
DEFAULT_CHUNK_OVERLAP = 400

_TECH_NAMES: frozenset[str] = frozenset({
    "asp.net",
    "vb.net",
    "ado.net",
    "node.js",
    "vue.js",
    "next.js",
    "nuxt.js",
    "react.js",
    "express.js",
    "three.js",
    "d3.js",
    "chart.js",
    "socket.io",
    "angular.js",
    "backbone.js",
    "ember.js",
})

_KNOWN_TLDS: frozenset[str] = frozenset({
    "com",
    "net",
    "org",
    "io",
    "land",
    "dev",
    "info",
    "biz",
    "test",
    "example",
})

_DEFANG_PATTERN = re.compile(
    r"hxxps?(?:://|\[:]//|\[://\]|\[\.\]//)|h\[tt\]ps?(?:://|\[:]//|\[://\])|"
    r"https?\[s\]://|https?\[:]://|meow://|fxx?ps?(?:://|\[:]//)|"
    r"[ \t]{1,16}\[\.\][ \t]+|[ \t]{1,16}\(\.\)[ \t]+|"
    r"\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)|\{dot\}|"
    r"\[:\]|\(:\)|"
    r"\[//\]|\[/\]|"
    r"\[@\]|\(@\)|\{@\}|\[at\]|\(at\)|\{at\}",
    re.IGNORECASE,
)
_URL_PATTERN = re.compile(
    r"(?:https?|ftp)://[a-zA-Z0-9\-._~:/?#\[\]@!$&'()*+,;=%]+",
    re.IGNORECASE,
)
_EMAIL_PATTERN = re.compile(
    r"\b[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}\b",
    re.ASCII,
)
_URL_USERINFO_PATTERN = re.compile(r"://[^/?#\s]*@")
_DOMAIN_PATTERN = re.compile(
    r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.){1,30}"
    r"(?=[a-zA-Z]{2})[a-zA-Z]{2,12}\b",
    re.IGNORECASE,
)
_DOMAIN_PORT_PATTERN = re.compile(r":([0-9]{1,5})")
_DOMAIN_PATH_PATTERN = re.compile(r"/[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%\-]+")
_QUOTE_BREAK = re.compile(r"(?<=[.!?]) |\n")
_WS_PATTERN = re.compile(r"\s")

_PATH_TRAILING = "\".),;}\\'"
_QUOTE_MAX = 300
_DOMAIN_MAX_LENGTH = 253

_PRESENTATION_PREFIXES: tuple[str, ...] = ("", "- ", "  * ", "    ")


@dataclass(frozen=True)
class CorpusProportions:
    """Relative category weights for synthetic URL/domain corpus generation."""

    full_urls: float = 0.25
    plain_domains: float = 0.30
    schemeless_paths: float = 0.20
    same_host_emails: float = 0.10
    defanged_domains: float = 0.10
    tech_names: float = 0.05

    def __post_init__(self) -> None:
        """Validate that weights are finite, non-negative, and sum above zero."""
        weights = (
            self.full_urls,
            self.plain_domains,
            self.schemeless_paths,
            self.same_host_emails,
            self.defanged_domains,
            self.tech_names,
        )
        if any(not math.isfinite(w) or w < 0 for w in weights):
            raise ValueError("CorpusProportions weights must be finite and non-negative")
        if sum(weights) <= 0:
            raise ValueError("CorpusProportions weights must sum to a positive number")

    def as_dict(self) -> dict[str, float]:
        """Return category weights keyed by canonical category name."""
        return {
            "full_urls": self.full_urls,
            "plain_domains": self.plain_domains,
            "schemeless_paths": self.schemeless_paths,
            "same_host_emails": self.same_host_emails,
            "defanged_domains": self.defanged_domains,
            "tech_names": self.tech_names,
        }

    def to_dict(self) -> dict[str, float]:
        """Serialize category weights to a JSON-compatible dictionary."""
        return self.as_dict()


DEFAULT_PROPORTIONS = CorpusProportions()


@dataclass(frozen=True)
class BenchEntity:
    """Single accepted or rejected candidate emitted by a scan strategy."""

    kind: str
    value: str
    start: int
    end: int
    quote: str
    rejected_reason: str = ""

    def as_tuple(self) -> tuple[str, str, int, int, str, str]:
        """Return the canonical tuple used for strict parity comparisons."""
        return (self.kind, self.value, self.start, self.end, self.quote, self.rejected_reason)

    def to_dict(self) -> dict[str, Any]:
        """Serialize this entity record to a JSON-compatible dictionary."""
        return {
            "kind": self.kind,
            "value": self.value,
            "start": self.start,
            "end": self.end,
            "quote": self.quote,
            "rejected_reason": self.rejected_reason,
        }


@dataclass(frozen=True)
class BenchCorpus:
    """Generated synthetic benchmark corpus in both direct and chunked layouts."""

    size: int
    order: str
    seed: int
    text: str
    passages: tuple[str, ...]
    counts_by_category: dict[str, int]

    def to_dict(self) -> dict[str, Any]:
        """Serialize corpus metadata (excluding raw text) to a dictionary."""
        return {
            "size": self.size,
            "order": self.order,
            "seed": self.seed,
            "text_length": len(self.text),
            "passage_count": len(self.passages),
            "counts_by_category": dict(self.counts_by_category),
        }


@dataclass(frozen=True)
class StrategyMetrics:
    """Timing, allocation, count, and parity metrics for one strategy run."""

    strategy: str
    size: int
    mode: str
    repeats: int
    median_seconds: float
    iqr_seconds: float
    min_seconds: float
    max_seconds: float
    peak_bytes: int
    entity_count: int
    rejected_count: int
    parity_ok: bool
    parity_mismatch_count: int
    samples_seconds: tuple[float, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize timing, memory, and parity metrics to a dictionary."""
        return {
            "strategy": self.strategy,
            "size": self.size,
            "mode": self.mode,
            "repeats": self.repeats,
            "median_seconds": round(self.median_seconds, 6),
            "iqr_seconds": round(self.iqr_seconds, 6),
            "min_seconds": round(self.min_seconds, 6),
            "max_seconds": round(self.max_seconds, 6),
            "peak_bytes": self.peak_bytes,
            "entity_count": self.entity_count,
            "rejected_count": self.rejected_count,
            "parity_ok": self.parity_ok,
            "parity_mismatch_count": self.parity_mismatch_count,
            "samples_seconds": [round(s, 6) for s in self.samples_seconds],
        }


@dataclass(frozen=True)
class GrowthSummary:
    """``T(4N) / T(N)`` time and peak-memory growth ratios for one strategy and mode."""

    strategy: str
    mode: str
    base_size: int | None
    scaled_size: int | None
    base_median_seconds: float | None
    scaled_median_seconds: float | None
    time_growth_ratio: float | None
    base_peak_bytes: int | None
    scaled_peak_bytes: int | None
    memory_growth_ratio: float | None

    def to_dict(self) -> dict[str, Any]:
        """Serialize growth ratio summary metrics to a JSON-compatible dictionary."""
        return {
            "strategy": self.strategy,
            "mode": self.mode,
            "base_size": self.base_size,
            "scaled_size": self.scaled_size,
            "base_median_seconds": (
                round(self.base_median_seconds, 6)
                if self.base_median_seconds is not None
                else None
            ),
            "scaled_median_seconds": (
                round(self.scaled_median_seconds, 6)
                if self.scaled_median_seconds is not None
                else None
            ),
            "time_growth_ratio": (
                round(self.time_growth_ratio, 3) if self.time_growth_ratio is not None else None
            ),
            "base_peak_bytes": self.base_peak_bytes,
            "scaled_peak_bytes": self.scaled_peak_bytes,
            "memory_growth_ratio": (
                round(self.memory_growth_ratio, 3)
                if self.memory_growth_ratio is not None
                else None
            ),
        }


@dataclass(frozen=True)
class LiveParityCaseResult:
    """Outcome of a single read-only live ``pipeline.stage2_extraction`` check."""

    case_id: str
    issue_ref: str
    passed: bool
    expected: str
    actual: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize this live parity case result to a dictionary."""
        return {
            "case_id": self.case_id,
            "issue_ref": self.issue_ref,
            "passed": self.passed,
            "expected": self.expected,
            "actual": self.actual,
        }


@dataclass(frozen=True)
class LiveParityReport:
    """Aggregate result of the read-only live Stage 2 parity checks."""

    passed: bool
    stage2_loaded: bool
    cases: tuple[LiveParityCaseResult, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize the aggregate live parity report to a dictionary."""
        return {
            "passed": self.passed,
            "stage2_loaded": self.stage2_loaded,
            "cases": [case.to_dict() for case in self.cases],
        }


@dataclass(frozen=True)
class BenchmarkResult:
    """Complete output of ``run_url_domain_benchmark``."""

    schema_version: str
    sizes: tuple[int, ...]
    repeats: int
    modes: tuple[str, ...]
    strategies: tuple[str, ...]
    order: str
    seed: int
    proportions: CorpusProportions
    measurements: tuple[StrategyMetrics, ...]
    growth: tuple[GrowthSummary, ...]
    live_parity: LiveParityReport | None
    all_parity_ok: bool
    pipeline_modified: bool = False
    real_llm_executed: bool = False

    def to_dict(self) -> dict[str, Any]:
        """Serialize the full benchmark report to a JSON-compatible dictionary."""
        return {
            "schema_version": self.schema_version,
            "sizes": list(self.sizes),
            "repeats": self.repeats,
            "modes": list(self.modes),
            "strategies": list(self.strategies),
            "order": self.order,
            "seed": self.seed,
            "proportions": self.proportions.to_dict(),
            "measurements": [m.to_dict() for m in self.measurements],
            "growth": [g.to_dict() for g in self.growth],
            "live_parity": self.live_parity.to_dict() if self.live_parity is not None else None,
            "all_parity_ok": self.all_parity_ok,
            "pipeline_modified": self.pipeline_modified,
            "real_llm_executed": self.real_llm_executed,
        }


@dataclass(frozen=True)
class _PreparedPassage:
    """Pre-refanged passage and pre-extracted anchor spans shared across strategies."""

    raw_text: str
    text: str
    offsets: tuple[int, ...]
    url_spans: tuple[tuple[int, int], ...]
    email_spans: tuple[tuple[int, int], ...]
    url_hostnames: frozenset[str]
    url_host_paths: frozenset[str]
    domain_matches: tuple[tuple[int, int, str], ...]
    base_entities: tuple[BenchEntity, ...]


def _defang_repl(match: re.Match[str]) -> str:
    """Return the refanged equivalent for a matched defang token."""
    token = match.group(0).lower()
    if token.startswith("meow"):
        return "http://"
    if token.startswith("f"):
        return "ftp://"
    if token.startswith("h"):
        if "s" in token and token not in ("http[:]//", "hxxp://", "h[tt]p://"):
            return "https://"
        return "http://"
    if "at" in token or "@" in token:
        return "@"
    if "dot" in token or "." in token or "{" in token:
        return "."
    if "//" in token:
        return "//"
    if "/" in token:
        return "/"
    if ":" in token:
        return ":"
    return token


def _refang_with_offsets(text: str) -> tuple[str, tuple[int, ...]]:
    """Refang defanged tokens while tracking each output char's original offset."""
    if not text:
        return "", ()
    out: list[str] = []
    out_offsets: list[int] = []
    pos = 0
    for match in _DEFANG_PATTERN.finditer(text):
        start, end = match.span()
        out.append(text[pos:start])
        out_offsets.extend(range(pos, start))
        repl = _defang_repl(match)
        out.append(repl)
        out_offsets.extend([start] * len(repl))
        pos = end
    out.append(text[pos:])
    out_offsets.extend(range(pos, len(text)))
    return "".join(out), tuple(out_offsets)


def _written_defanged(
    original: str,
    offsets: tuple[int, ...],
    start: int,
    end: int,
    value: str,
) -> bool:
    """Return True when ``refanged[start:end]`` was written defanged in ``original``."""
    return original[offsets[start] : offsets[end - 1] + 1].lower() != value.lower()


def _url_key(url: str) -> str:
    """Normalize scheme and host while preserving path, query, and fragment case (#1390)."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return url
    if not parts.scheme or not parts.netloc:
        return url
    netloc = parts.netloc.lower()
    tail = parts.path
    if parts.query:
        tail += "?" + parts.query
    if parts.fragment:
        tail += "#" + parts.fragment
    return f"{parts.scheme.lower()}://{netloc}{tail}"


def _url_host(url: str) -> str:
    """Extract a lower-cased hostname from ``url`` without raising on bracketed hosts."""
    try:
        netloc = urlparse(url).netloc
    except ValueError:
        rest = url.split("://", 1)[-1]
        netloc = rest.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    netloc = netloc.rsplit("@", 1)[-1].strip()
    if netloc.startswith("["):
        end = netloc.find("]")
        return (netloc[1:end] if end != -1 else netloc[1:]).lower().rstrip(".")
    return netloc.lower().split(":")[0].rstrip(".")


def _url_host_path(url: str) -> str:
    """Return ``host[:port]/path?query#fragment`` with lower-cased host for dedup."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return ""
    if not parts.scheme or not parts.netloc:
        return ""
    host = parts.netloc.rsplit("@", 1)[-1].lower().rstrip(".")
    return (
        host
        + parts.path
        + (("?" + parts.query) if parts.query else "")
        + (("#" + parts.fragment) if parts.fragment else "")
    )


def _in_spans_linear(pos: int, spans: tuple[tuple[int, int], ...]) -> bool:
    """Return True if ``pos`` falls inside any span using a linear scan."""
    return any(s <= pos < e for s, e in spans)


def _in_spans_bisect(pos: int, spans: tuple[tuple[int, int], ...]) -> bool:
    """Return True if ``pos`` falls inside any sorted disjoint span via ``bisect_right``."""
    idx = bisect_right(spans, (pos, sys.maxsize)) - 1
    return idx >= 0 and pos < spans[idx][1]


def _citation_from_bounds(text: str, left: int, right: int, start: int, end: int) -> str:
    """Slice and normalize a bounded quote around ``[start, end)`` within ``[left, right)``."""
    budget = max(0, _QUOTE_MAX - (end - start))
    before = budget // 2
    lo = max(left, start - before)
    hi = min(right, end + budget - before, lo + _QUOTE_MAX)
    return " ".join(text[lo:hi].split())


def _citation_scan(text: str, start: int, end: int) -> str:
    """Find the enclosing sentence quote by rescanning from offset 0 (Stage 2 style)."""
    left = 0
    for brk in _QUOTE_BREAK.finditer(text, 0, start):
        left = brk.end()
    right = len(text)
    after = _QUOTE_BREAK.search(text, end)
    if after is not None:
        right = after.start()
    return _citation_from_bounds(text, left, right, start, end)


def _build_sentence_breaks(text: str) -> tuple[tuple[int, ...], tuple[int, ...]]:
    """Precompute sorted sentence-break ``(starts, ends)`` arrays for one passage."""
    starts: list[int] = []
    ends: list[int] = []
    for brk in _QUOTE_BREAK.finditer(text):
        starts.append(brk.start())
        ends.append(brk.end())
    return tuple(starts), tuple(ends)


def _citation_precomputed(
    text: str,
    break_starts: tuple[int, ...],
    break_ends: tuple[int, ...],
    start: int,
    end: int,
) -> str:
    """Find the enclosing sentence quote via ``bisect`` on precomputed break offsets."""
    left_idx = bisect_right(break_ends, start) - 1
    left = break_ends[left_idx] if left_idx >= 0 else 0
    right_idx = bisect_right(break_starts, end - 1)
    right = break_starts[right_idx] if right_idx < len(break_starts) else len(text)
    return _citation_from_bounds(text, left, right, start, end)


def _allocate_counts(size: int, proportions: CorpusProportions) -> dict[str, int]:
    """Allocate integer counts summing exactly to ``size`` using largest remainder."""
    raw = proportions.as_dict()
    total = sum(raw.values())
    exact = {key: (weight / total) * size for key, weight in raw.items()}
    counts = {key: int(math.floor(val)) for key, val in exact.items()}
    remainder = size - sum(counts.values())
    ordered = sorted(exact.keys(), key=lambda key: (-(exact[key] - counts[key]), key))
    for idx in range(remainder):
        counts[ordered[idx % len(ordered)]] += 1
    return counts


def chunk_text_for_bench(
    text: str,
    max_chars: int = DEFAULT_CHUNK_MAX_CHARS,
    overlap: int = DEFAULT_CHUNK_OVERLAP,
) -> list[str]:
    """Split ``text`` into overlapping chunks matching pipeline Stage 1 chunking."""
    if max_chars <= 0:
        raise ValueError("max_chars must be a positive integer")
    if overlap < 0 or overlap >= max_chars:
        raise ValueError("overlap must satisfy 0 <= overlap < max_chars")
    try:
        from pipeline.stage1_ingestion import chunk_text as stage1_chunk_text

        return stage1_chunk_text(text, max_chars=max_chars, overlap=overlap)
    except Exception:
        if len(text) <= max_chars:
            return [text]
        chunks: list[str] = []
        step = max_chars - overlap
        pos = 0
        while pos < len(text):
            chunks.append(text[pos : pos + max_chars])
            if pos + max_chars >= len(text):
                break
            pos += step
        return chunks


def _build_category_entries(counts: Mapping[str, int]) -> list[tuple[str, str]]:
    """Build deterministic ``(category, line)`` entries covering #1390-#1393 shapes."""
    entries: list[tuple[str, str]] = []
    for idx in range(counts["full_urls"]):
        prefix = _PRESENTATION_PREFIXES[idx % len(_PRESENTATION_PREFIXES)]
        suffix = "/Path/Alpha" if idx % 2 == 0 else "/path/alpha"
        scheme = "https" if idx % 3 else "http"
        host_idx = idx // 2
        line = f"{prefix}Beacon URL {scheme}://u{host_idx}.example.com{suffix}"
        entries.append(("full_urls", line))

    for idx in range(counts["plain_domains"]):
        prefix = _PRESENTATION_PREFIXES[(idx + 1) % len(_PRESENTATION_PREFIXES)]
        line = f"{prefix}Observed relay host p{idx}.example.com in DNS telemetry."
        entries.append(("plain_domains", line))

    for idx in range(counts["schemeless_paths"]):
        prefix = _PRESENTATION_PREFIXES[(idx + 2) % len(_PRESENTATION_PREFIXES)]
        port = ":8080" if idx % 4 == 0 else ""
        casing = f"Gate{idx % 3}" if idx % 2 == 0 else f"gate{idx % 3}"
        line = f"{prefix}C2 callback s{idx}.example.com{port}/{casing}/check.php"
        entries.append(("schemeless_paths", line))

    for idx in range(counts["same_host_emails"]):
        prefix = _PRESENTATION_PREFIXES[(idx + 3) % len(_PRESENTATION_PREFIXES)]
        host = f"mail{idx}.example.com"
        if idx % 2 == 0:
            line = f"{prefix}Contact analyst{idx}@{host} or fetch {host}/login"
        else:
            line = f"{prefix}Fetch {host}/status before emailing ops{idx}@{host}"
        entries.append(("same_host_emails", line))

    for idx in range(counts["defanged_domains"]):
        prefix = _PRESENTATION_PREFIXES[idx % len(_PRESENTATION_PREFIXES)]
        form = "[.]" if idx % 2 == 0 else "(.)"
        line = f"{prefix}Defanged indicator d{idx}{form}example{form}com observed."
        entries.append(("defanged_domains", line))

    for idx in range(counts["tech_names"]):
        prefix = _PRESENTATION_PREFIXES[(idx + 1) % len(_PRESENTATION_PREFIXES)]
        if idx % 2 == 0:
            line = f"{prefix}Panel built with ASP.NET and Node.js frameworks."
        else:
            line = f"{prefix}Beacon targets asp[.]net and node[.]js endpoints."
        entries.append(("tech_names", line))

    return entries


def _order_entries(
    entries: list[tuple[str, str]],
    order: str,
    seed: int,
) -> list[tuple[str, str]]:
    """Reorder synthetic corpus entries according to ``order`` and ``seed``."""
    if order == "clustered":
        return list(entries)
    if order == "reversed":
        return list(reversed(entries))
    if order == "shuffled":
        rng = random.Random(seed)  # noqa: S311 - deterministic benchmark corpus shuffle
        shuffled = list(entries)
        rng.shuffle(shuffled)
        return shuffled
    if order == "interleaved":
        buckets: dict[str, list[tuple[str, str]]] = {}
        for cat, line in entries:
            buckets.setdefault(cat, []).append((cat, line))
        interleaved: list[tuple[str, str]] = []
        max_len = max((len(v) for v in buckets.values()), default=0)
        cat_keys = list(buckets.keys())
        for pos in range(max_len):
            for key in cat_keys:
                if pos < len(buckets[key]):
                    interleaved.append(buckets[key][pos])
        return interleaved
    raise ValueError(f"Unsupported order {order!r}; expected one of {VALID_ORDERS}")


def generate_url_domain_corpus(
    size: int,
    *,
    proportions: CorpusProportions = DEFAULT_PROPORTIONS,
    order: str = "interleaved",
    seed: int = DEFAULT_SEED,
    max_chars: int = DEFAULT_CHUNK_MAX_CHARS,
    overlap: int = DEFAULT_CHUNK_OVERLAP,
) -> BenchCorpus:
    """Generate a deterministic synthetic URL/domain benchmark corpus.

    Parameters:
        size: Total number of synthetic indicator entries (must be ``>= 1``).
        proportions: Relative weights across the six indicator categories.
        order: Entry arrangement (``interleaved``, ``clustered``, ``reversed``,
            or ``shuffled``).
        seed: Deterministic RNG seed used when ``order == "shuffled"``.
        max_chars: Chunk length used for ``passages``.
        overlap: Overlap length used for ``passages``.

    Returns:
        A ``BenchCorpus`` containing both the full text and chunked passages.
    """
    if size < 1:
        raise ValueError("size must be >= 1")
    if order not in VALID_ORDERS:
        raise ValueError(f"Unsupported order {order!r}; expected one of {VALID_ORDERS}")
    counts = _allocate_counts(size, proportions)
    entries = _order_entries(_build_category_entries(counts), order, seed)
    lines: list[str] = []
    for idx, (_cat, line) in enumerate(entries):
        sep = "\n\n" if idx % 7 == 6 else "\n"
        lines.append(line + sep)
    text = "".join(lines).rstrip()
    passages = tuple(chunk_text_for_bench(text, max_chars=max_chars, overlap=overlap))
    return BenchCorpus(
        size=size,
        order=order,
        seed=seed,
        text=text,
        passages=passages,
        counts_by_category=counts,
    )


def _strip_trailing(value: str, trailing: str) -> str:
    """Strip unmatched trailing punctuation while preserving balanced parentheses."""
    while value and value[-1] in trailing and not (
        value[-1] == ")" and value.count(")") <= value.count("(")
    ):
        value = value[:-1]
    return value


def _prepare_passage(raw_text: str) -> _PreparedPassage:
    """Refang ``raw_text`` and pre-extract shared URL/email/domain spans."""
    text, offsets = _refang_with_offsets(raw_text)
    url_spans_list: list[tuple[int, int]] = []
    url_hostnames: set[str] = set()
    url_host_paths: set[str] = set()
    base_entities: list[BenchEntity] = []
    seen_urls: set[str] = set()

    for match in _URL_PATTERN.finditer(text):
        url_spans_list.append(match.span())
        quoted = (
            match.start() > 0
            and text[match.start() - 1] == '"'
            and match.end() < len(text)
            and text[match.end()] == '"'
        )
        trailing = ")" if quoted else _PATH_TRAILING
        url = _strip_trailing(match.group(), trailing)
        host = _url_host(url)
        if host:
            url_hostnames.add(host)
        host_path = _url_host_path(url)
        if host_path:
            url_host_paths.add(host_path)
        key = _url_key(url)
        if key not in seen_urls:
            seen_urls.add(key)
            base_entities.append(
                BenchEntity(
                    kind="url",
                    value=url,
                    start=offsets[match.start()],
                    end=offsets[match.end() - 1] + 1,
                    quote="",
                    rejected_reason="",
                )
            )

    email_spans_list: list[tuple[int, int]] = []
    userinfo_at = {m.end() - 1 for m in _URL_USERINFO_PATTERN.finditer(text)}
    seen_emails: set[str] = set()
    for match in _EMAIL_PATTERN.finditer(text):
        if text.index("@", match.start(), match.end()) in userinfo_at:
            continue
        email = match.group().lower()
        email_spans_list.append(match.span())
        parts = email.split("@")
        if len(parts) == 2:
            url_hostnames.add(parts[1])
        if email not in seen_emails:
            seen_emails.add(email)
            base_entities.append(
                BenchEntity(
                    kind="email",
                    value=email,
                    start=offsets[match.start()],
                    end=offsets[match.end() - 1] + 1,
                    quote="",
                    rejected_reason="",
                )
            )

    domain_matches = tuple(
        (m.start(), m.end(), m.group()) for m in _DOMAIN_PATTERN.finditer(text)
    )
    url_spans = tuple(url_spans_list)
    email_spans = tuple(email_spans_list)
    seen_domains: set[str] = set()

    for start, end, raw_domain in domain_matches:
        domain = raw_domain.lower()
        if len(domain) > _DOMAIN_MAX_LENGTH:
            continue
        if text[end : end + 1] == "." and text[end + 1 : end + 2].isalnum():
            continue
        defanged = _written_defanged(raw_text, offsets, start, end, domain)
        if domain in _TECH_NAMES and not defanged:
            base_entities.append(
                BenchEntity(
                    kind="domain",
                    value=domain,
                    start=offsets[start],
                    end=offsets[end - 1] + 1,
                    quote="",
                    rejected_reason="technology_name",
                )
            )
            continue
        tld = domain.rsplit(".", 1)[-1]
        if tld not in _KNOWN_TLDS and not defanged:
            continue
        if domain in url_hostnames and (
            _in_spans_bisect(start, url_spans) or _in_spans_bisect(start, email_spans)
        ):
            continue
        if domain not in seen_domains:
            seen_domains.add(domain)
            base_entities.append(
                BenchEntity(
                    kind="domain",
                    value=domain,
                    start=offsets[start],
                    end=offsets[end - 1] + 1,
                    quote="",
                    rejected_reason="",
                )
            )

    return _PreparedPassage(
        raw_text=raw_text,
        text=text,
        offsets=offsets,
        url_spans=url_spans,
        email_spans=email_spans,
        url_hostnames=frozenset(url_hostnames),
        url_host_paths=frozenset(url_host_paths),
        domain_matches=domain_matches,
        base_entities=tuple(base_entities),
    )


def _scan_domain_paths(
    passage: _PreparedPassage,
    *,
    use_bisect: bool,
    guard_before_copy: bool,
    precompute_breaks: bool,
) -> list[BenchEntity]:
    """Run one configured domain-with-path scan strategy over ``passage``."""
    raw_text = passage.raw_text
    text = passage.text
    offsets = passage.offsets
    url_spans = passage.url_spans
    email_spans = passage.email_spans
    url_host_paths = passage.url_host_paths
    results = list(passage.base_entities)

    break_starts: tuple[int, ...] = ()
    break_ends: tuple[int, ...] = ()
    if precompute_breaks:
        break_starts, break_ends = _build_sentence_breaks(raw_text)

    for start, end, raw_domain in passage.domain_matches:
        domain = raw_domain.lower()
        if len(domain) > _DOMAIN_MAX_LENGTH:
            continue
        if text[end : end + 1] == "." and text[end + 1 : end + 2].isalnum():
            continue
        defanged = _written_defanged(raw_text, offsets, start, end, domain)
        if domain in _TECH_NAMES and not defanged:
            continue
        if domain.rsplit(".", 1)[-1] not in _KNOWN_TLDS and not defanged:
            continue
        if _in_spans_bisect(start, email_spans):
            continue
        in_url = (
            _in_spans_bisect(start, url_spans)
            if use_bisect
            else _in_spans_linear(start, url_spans)
        )
        if in_url:
            continue
        if start > 0 and text[start - 1] == "\\":
            continue

        if guard_before_copy:
            next_ch = text[end : end + 1]
            if next_ch not in (":", "/"):
                continue
            ws_match = _WS_PATTERN.search(text, end)
            ws_end = ws_match.start() if ws_match is not None else len(text)
            tail = text[end:ws_end]
        else:
            tail = text[end:]

        port = ""
        if tail.startswith(":"):
            pnum = _DOMAIN_PORT_PATTERN.match(tail)
            if pnum is None or int(pnum.group(1)) > 65535:
                continue
            port = pnum.group()
            tail = tail[len(port) :]
        if not tail.startswith("/"):
            continue
        pm = _DOMAIN_PATH_PATTERN.match(tail)
        if pm is None:
            continue
        raw_path = pm.group()
        path = _strip_trailing(raw_path, _PATH_TRAILING)
        if not path.strip("/"):
            continue
        value = domain + port + path
        pend = end + len(port) + pm.end() - (len(raw_path) - len(path))
        ostart = offsets[start]
        oend = offsets[pend - 1] + 1
        if precompute_breaks:
            quote = _citation_precomputed(raw_text, break_starts, break_ends, ostart, oend)
        else:
            quote = _citation_scan(raw_text, ostart, oend)
        rejected_reason = "duplicate_schemed_url" if value in url_host_paths else ""
        results.append(
            BenchEntity(
                kind="url_schemeless",
                value=value,
                start=ostart,
                end=oend,
                quote=quote,
                rejected_reason=rejected_reason,
            )
        )

    return results


def run_strategy_on_passage(strategy: str, raw_text: str) -> list[BenchEntity]:
    """Run a single named scan strategy directly on ``raw_text``."""
    passage = _prepare_passage(raw_text)
    return _run_strategy_prepared(strategy, passage)


def _run_strategy_prepared(strategy: str, passage: _PreparedPassage) -> list[BenchEntity]:
    """Dispatch a prepared passage to one of the three benchmark strategies."""
    if strategy == "baseline_linear_scan":
        return _scan_domain_paths(
            passage,
            use_bisect=False,
            guard_before_copy=False,
            precompute_breaks=False,
        )
    if strategy == "interval_bisect_search":
        return _scan_domain_paths(
            passage,
            use_bisect=True,
            guard_before_copy=False,
            precompute_breaks=False,
        )
    if strategy == "next_char_guard_before_copy":
        return _scan_domain_paths(
            passage,
            use_bisect=True,
            guard_before_copy=True,
            precompute_breaks=True,
        )
    raise ValueError(f"Unknown strategy {strategy!r}; expected one of {STRATEGY_NAMES}")


def _percentile(sorted_values: Sequence[float], fraction: float) -> float:
    """Compute a linear-interpolated percentile from a non-empty sorted sequence."""
    if len(sorted_values) == 1:
        return sorted_values[0]
    rank = (len(sorted_values) - 1) * fraction
    lo = int(math.floor(rank))
    hi = int(math.ceil(rank))
    weight = rank - lo
    return sorted_values[lo] * (1.0 - weight) + sorted_values[hi] * weight


def _compute_stats(samples: Sequence[float]) -> tuple[float, float, float, float]:
    """Return ``(median, iqr, min, max)`` for a non-empty list of timing samples."""
    ordered = sorted(samples)
    median = _percentile(ordered, 0.5)
    iqr = _percentile(ordered, 0.75) - _percentile(ordered, 0.25)
    return median, iqr, ordered[0], ordered[-1]


def _compute_growth(
    measurements: Sequence[StrategyMetrics],
    strategies: Sequence[str],
    modes: Sequence[str],
) -> list[GrowthSummary]:
    """Compute ``T(4N) / T(N)`` growth ratios for each ``(strategy, mode)`` pair."""
    by_key: dict[tuple[str, str, int], StrategyMetrics] = {
        (m.strategy, m.mode, m.size): m for m in measurements
    }
    summaries: list[GrowthSummary] = []
    for mode in modes:
        mode_sizes = sorted({m.size for m in measurements if m.mode == mode})
        base_size: int | None = None
        scaled_size: int | None = None
        for candidate in mode_sizes:
            if candidate * 4 in mode_sizes:
                base_size = candidate
                scaled_size = candidate * 4
                break
        for strategy in strategies:
            if base_size is None or scaled_size is None:
                summaries.append(
                    GrowthSummary(
                        strategy=strategy,
                        mode=mode,
                        base_size=mode_sizes[0] if mode_sizes else None,
                        scaled_size=None,
                        base_median_seconds=(
                            by_key[(strategy, mode, mode_sizes[0])].median_seconds
                            if mode_sizes
                            else None
                        ),
                        scaled_median_seconds=None,
                        time_growth_ratio=None,
                        base_peak_bytes=(
                            by_key[(strategy, mode, mode_sizes[0])].peak_bytes
                            if mode_sizes
                            else None
                        ),
                        scaled_peak_bytes=None,
                        memory_growth_ratio=None,
                    )
                )
                continue
            base = by_key[(strategy, mode, base_size)]
            scaled = by_key[(strategy, mode, scaled_size)]
            time_ratio = (
                scaled.median_seconds / base.median_seconds if base.median_seconds > 0 else None
            )
            mem_ratio = scaled.peak_bytes / base.peak_bytes if base.peak_bytes > 0 else None
            summaries.append(
                GrowthSummary(
                    strategy=strategy,
                    mode=mode,
                    base_size=base_size,
                    scaled_size=scaled_size,
                    base_median_seconds=base.median_seconds,
                    scaled_median_seconds=scaled.median_seconds,
                    time_growth_ratio=time_ratio,
                    base_peak_bytes=base.peak_bytes,
                    scaled_peak_bytes=scaled.peak_bytes,
                    memory_growth_ratio=mem_ratio,
                )
            )
    return summaries


def run_live_stage2_parity_check() -> LiveParityReport:
    """Run read-only parity smoke checks against ``pipeline.stage2_extraction``.

    Verifies representative #1390, #1391, #1392, and #1393 cases without
    modifying ``pipeline/stage2_extraction.py``, calling an LLM, or touching a
    database.
    """
    try:
        from models.schemas import EntityType
        from pipeline.stage2_extraction import extract_entities
    except Exception as exc:
        return LiveParityReport(
            passed=False,
            stage2_loaded=False,
            cases=(
                LiveParityCaseResult(
                    case_id="stage2-import",
                    issue_ref="#1413",
                    passed=False,
                    expected="pipeline.stage2_extraction importable",
                    actual=f"{type(exc).__name__}: {exc}",
                ),
            ),
        )

    cases: list[LiveParityCaseResult] = []

    # #1390: mixed path casing survives Stage 2 deduplication.
    url_upper = "https://demo.example.com/Alpha"
    url_lower = "https://demo.example.com/alpha"
    ents_1390 = extract_entities(f"{url_upper}\n{url_lower}\n", host_artifacts=False)
    urls_1390 = sorted(e.value for e in ents_1390 if e.entity_type == EntityType.URL)
    cases.append(
        LiveParityCaseResult(
            case_id="url_path_case_1390",
            issue_ref="#1390",
            passed=url_upper in urls_1390 and url_lower in urls_1390,
            expected=f"contains {url_upper} and {url_lower}",
            actual=str(urls_1390),
        )
    )

    # #1391: same-host email does not suppress schemeless host+path elsewhere.
    text_1391 = "Contact info@demo.example.com or visit demo.example.com/login."
    ents_1391 = extract_entities(text_1391, host_artifacts=False)
    emails_1391 = {e.value for e in ents_1391 if e.entity_type == EntityType.EMAIL}
    urls_1391 = {e.value for e in ents_1391 if e.entity_type == EntityType.URL}
    cases.append(
        LiveParityCaseResult(
            case_id="same_host_email_1391",
            issue_ref="#1391",
            passed="info@demo.example.com" in emails_1391
            and "demo.example.com/login" in urls_1391,
            expected="email info@demo.example.com and url demo.example.com/login",
            actual=f"emails={sorted(emails_1391)}, urls={sorted(urls_1391)}",
        )
    )

    # #1392: defanged technology name extracted; prose spelling ignored.
    ents_1392_defanged = extract_entities(
        "Built with ASP.NET; beacons to asp[.]net.", host_artifacts=False
    )
    ents_1392_prose = extract_entities("Built with ASP.NET frameworks.", host_artifacts=False)
    doms_defanged = sorted(e.value for e in ents_1392_defanged if e.entity_type == EntityType.DOMAIN)
    doms_prose = sorted(e.value for e in ents_1392_prose if e.entity_type == EntityType.DOMAIN)
    cases.append(
        LiveParityCaseResult(
            case_id="defanged_tech_1392",
            issue_ref="#1392",
            passed=any(d == "asp.net" for d in doms_defanged)
            and all(d != "asp.net" for d in doms_prose),
            expected="defanged yields asp.net; prose yields none",
            actual=f"defanged={doms_defanged}, prose={doms_prose}",
        )
    )

    # #1393: plain vs bulleted/spaced presentation yields identical observable sets.
    plain_1393 = (
        "https://demo.example.com/A\n"
        "https://demo.example.com/a\n"
        "relay.example.com/gate.php\n"
    )
    bulleted_1393 = (
        "- https://demo.example.com/A\n\n"
        "  * https://demo.example.com/a\n\n"
        "    relay.example.com/gate.php\n"
    )
    set_plain = sorted(
        (e.entity_type.value, e.value)
        for e in extract_entities(plain_1393, host_artifacts=False)
    )
    set_bulleted = sorted(
        (e.entity_type.value, e.value)
        for e in extract_entities(bulleted_1393, host_artifacts=False)
    )
    cases.append(
        LiveParityCaseResult(
            case_id="presentation_variants_1393",
            issue_ref="#1393",
            passed=set_plain == set_bulleted and len(set_plain) >= 3,
            expected="identical observable sets across presentations",
            actual=f"plain={set_plain}, bulleted={set_bulleted}",
        )
    )

    return LiveParityReport(
        passed=all(case.passed for case in cases),
        stage2_loaded=True,
        cases=tuple(cases),
    )


def _count_mismatches(
    reference: Sequence[tuple[str, str, int, int, str, str]],
    candidate: Sequence[tuple[str, str, int, int, str, str]],
) -> int:
    """Count tuple-level mismatches between reference and candidate entity lists."""
    if reference == candidate:
        return 0
    common = min(len(reference), len(candidate))
    mismatches = sum(1 for i in range(common) if reference[i] != candidate[i])
    return mismatches + abs(len(reference) - len(candidate))


def _validate_benchmark_args(
    sizes: Sequence[int],
    repeats: int,
    modes: Sequence[str],
    strategies: Sequence[str],
    order: str,
) -> tuple[tuple[int, ...], tuple[str, ...], tuple[str, ...]]:
    """Validate and normalize benchmark parameters, raising ``ValueError`` on bad input."""
    if not sizes:
        raise ValueError("sizes must contain at least one positive integer")
    norm_sizes: list[int] = []
    for size in sizes:
        if isinstance(size, bool) or not isinstance(size, int) or size < 1:
            raise ValueError(f"size must be a positive integer, got {size!r}")
        if size not in norm_sizes:
            norm_sizes.append(size)
    norm_sizes.sort()

    if isinstance(repeats, bool) or not isinstance(repeats, int) or repeats < 1:
        raise ValueError(f"repeats must be an integer >= 1, got {repeats!r}")

    if not modes:
        raise ValueError("modes must contain at least one mode")
    for mode in modes:
        if mode not in VALID_MODES:
            raise ValueError(f"Unsupported mode {mode!r}; expected one of {VALID_MODES}")

    if not strategies:
        raise ValueError("strategies must contain at least one strategy")
    for strategy in strategies:
        if strategy not in STRATEGY_NAMES:
            raise ValueError(
                f"Unknown strategy {strategy!r}; expected one of {STRATEGY_NAMES}"
            )

    if order not in VALID_ORDERS:
        raise ValueError(f"Unsupported order {order!r}; expected one of {VALID_ORDERS}")

    return tuple(norm_sizes), tuple(modes), tuple(strategies)


def run_url_domain_benchmark(
    sizes: Sequence[int] = DEFAULT_SIZES,
    *,
    repeats: int = DEFAULT_REPEATS,
    modes: Sequence[str] = VALID_MODES,
    strategies: Sequence[str] = STRATEGY_NAMES,
    proportions: CorpusProportions = DEFAULT_PROPORTIONS,
    order: str = "interleaved",
    seed: int = DEFAULT_SEED,
    include_live_parity: bool = True,
) -> BenchmarkResult:
    """Execute the URL/domain scan benchmark and strict parity checks.

    Parameters:
        sizes: Corpus sizes to evaluate (e.g. ``(50, 200)`` for ``N`` vs ``4N``).
        repeats: Number of timed repetitions per ``(strategy, size, mode)``.
        modes: Layout modes to benchmark (``direct``, ``chunked``).
        strategies: Candidate strategies to compare side by side.
        proportions: Category weights for synthetic corpus generation.
        order: Entry arrangement passed to ``generate_url_domain_corpus``.
        seed: Deterministic RNG seed for corpus shuffling.
        include_live_parity: When True, run read-only live checks against
            ``pipeline.stage2_extraction``.

    Returns:
        A frozen ``BenchmarkResult`` ready for JSON or Markdown rendering.
    """
    norm_sizes, norm_modes, norm_strategies = _validate_benchmark_args(
        sizes, repeats, modes, strategies, order
    )
    measurements: list[StrategyMetrics] = []
    all_parity_ok = True

    for size in norm_sizes:
        corpus = generate_url_domain_corpus(
            size,
            proportions=proportions,
            order=order,
            seed=seed,
        )
        for mode in norm_modes:
            raw_passages = (corpus.text,) if mode == "direct" else corpus.passages
            prepared = [_prepare_passage(p) for p in raw_passages]
            reference_tuples: list[tuple[str, str, int, int, str, str]] | None = None

            for strategy in norm_strategies:
                # Warm up once before timing.
                warmup_entities: list[BenchEntity] = []
                for passage in prepared:
                    warmup_entities.extend(_run_strategy_prepared(strategy, passage))

                samples: list[float] = []
                for _ in range(repeats):
                    t0 = time.perf_counter()
                    for passage in prepared:
                        _run_strategy_prepared(strategy, passage)
                    samples.append(time.perf_counter() - t0)

                # Separate tracemalloc pass keeps allocation overhead out of CPU timings.
                tracemalloc.start()
                try:
                    mem_entities: list[BenchEntity] = []
                    for passage in prepared:
                        mem_entities.extend(_run_strategy_prepared(strategy, passage))
                    _current_bytes, peak_bytes = tracemalloc.get_traced_memory()
                finally:
                    tracemalloc.stop()

                tuples = [e.as_tuple() for e in mem_entities]
                if reference_tuples is None:
                    reference_tuples = tuples
                mismatch_count = _count_mismatches(reference_tuples, tuples)
                parity_ok = mismatch_count == 0
                if not parity_ok:
                    all_parity_ok = False

                median_s, iqr_s, min_s, max_s = _compute_stats(samples)
                rejected_count = sum(1 for e in mem_entities if e.rejected_reason)
                kept_count = len(mem_entities) - rejected_count
                measurements.append(
                    StrategyMetrics(
                        strategy=strategy,
                        size=size,
                        mode=mode,
                        repeats=repeats,
                        median_seconds=median_s,
                        iqr_seconds=iqr_s,
                        min_seconds=min_s,
                        max_seconds=max_s,
                        peak_bytes=peak_bytes,
                        entity_count=kept_count,
                        rejected_count=rejected_count,
                        parity_ok=parity_ok,
                        parity_mismatch_count=mismatch_count,
                        samples_seconds=tuple(samples),
                    )
                )

    growth = tuple(_compute_growth(measurements, norm_strategies, norm_modes))
    live_parity = run_live_stage2_parity_check() if include_live_parity else None

    return BenchmarkResult(
        schema_version=SCHEMA_VERSION,
        sizes=norm_sizes,
        repeats=repeats,
        modes=norm_modes,
        strategies=norm_strategies,
        order=order,
        seed=seed,
        proportions=proportions,
        measurements=tuple(measurements),
        growth=growth,
        live_parity=live_parity,
        all_parity_ok=all_parity_ok,
        pipeline_modified=False,
        real_llm_executed=False,
    )


def render_markdown_report(result: BenchmarkResult) -> str:
    """Render a ``BenchmarkResult`` as a GitHub-flavored Markdown report."""
    lines: list[str] = [
        "# URL and Domain Scan Growth Benchmark (#1413)",
        "",
        f"- Schema version: `{result.schema_version}`",
        f"- Sizes: `{', '.join(str(s) for s in result.sizes)}`",
        f"- Repeats: `{result.repeats}`",
        f"- Modes: `{', '.join(result.modes)}`",
        f"- Order: `{result.order}` (seed `{result.seed}`)",
        f"- Strategy parity ok: `{result.all_parity_ok}`",
        f"- Pipeline modified: `{result.pipeline_modified}`",
        f"- Real LLM executed: `{result.real_llm_executed}`",
        "",
        "## Measurements",
        "",
        (
            "| Strategy | Mode | Size | Median (ms) | IQR (ms) | Peak (KB) | "
            "Kept | Rejected | Parity |"
        ),
        "| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |",
    ]
    for m in result.measurements:
        lines.append(
            f"| `{m.strategy}` | `{m.mode}` | {m.size} | "
            f"{m.median_seconds * 1000.0:.3f} | {m.iqr_seconds * 1000.0:.3f} | "
            f"{m.peak_bytes / 1024.0:.1f} | {m.entity_count} | {m.rejected_count} | "
            f"{'ok' if m.parity_ok else f'MISMATCH ({m.parity_mismatch_count})'} |"
        )

    lines.extend([
        "",
        "## Growth Ratios (`T(4N) / T(N)`)",
        "",
        "| Strategy | Mode | Base N | Scaled 4N | Time Ratio | Memory Ratio |",
        "| --- | --- | ---: | ---: | ---: | ---: |",
    ])
    for g in result.growth:
        scaled = str(g.scaled_size) if g.scaled_size is not None else "n/a"
        base = str(g.base_size) if g.base_size is not None else "n/a"
        t_ratio = f"{g.time_growth_ratio:.2f}x" if g.time_growth_ratio is not None else "n/a"
        m_ratio = f"{g.memory_growth_ratio:.2f}x" if g.memory_growth_ratio is not None else "n/a"
        lines.append(f"| `{g.strategy}` | `{g.mode}` | {base} | {scaled} | {t_ratio} | {m_ratio} |")

    if result.live_parity is not None:
        lines.extend([
            "",
            "## Read-Only Live Stage 2 Parity Check",
            "",
            f"- Stage 2 loaded: `{result.live_parity.stage2_loaded}`",
            f"- Overall passed: `{result.live_parity.passed}`",
            "",
            "| Case | Issue | Passed | Expected | Actual |",
            "| --- | --- | --- | --- | --- |",
        ])
        for case in result.live_parity.cases:
            lines.append(
                f"| `{case.case_id}` | {case.issue_ref} | "
                f"{'pass' if case.passed else 'FAIL'} | {case.expected} | {case.actual} |"
            )

    return "\n".join(lines) + "\n"
