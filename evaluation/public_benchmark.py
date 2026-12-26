"""Clean-room public benchmark scoring, converters, and paired comparisons (#1156).

This module provides a standalone, standard-library-only harness for evaluating
CTI report extraction outputs against public benchmark schemas without bundling
external datasets or executing live LLM calls.

Design boundaries:
- Clean-room implementation: no code is copied from XTM One (whose aligned
  scoring helpers are Enterprise-licensed).
- Protocol-first (ADR-0060): reports per-report mean F1 with deterministic
  seeded 95% report-level bootstrap confidence intervals alongside pooled
  micro-F1 so the two aggregation conventions are never conflated.
- Zero external dependencies and zero top-level ``*Error``/``*Exception``
  classes; invalid inputs raise ``ValueError``.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import random
import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

BENCHMARK_SCHEMA_VERSION = "ctiparsor-public-bench/1"
DEFAULT_TLP = "TLP:CLEAR"
EVALUATION_SOURCE = "synthetic_offline_fixture"
ADR_0060_NOTE = (
    "ADR-0060 protocol-first: synthetic offline fixture only; no paid or live "
    "LLM calls executed and no external datasets bundled or downloaded."
)

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_ATTACK_ID_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$", re.IGNORECASE)
_WS_RE = re.compile(r"\s+")


@dataclass(frozen=True)
class DatasetManifest:
    """Metadata and integrity pin for a benchmark dataset split."""

    dataset_id: str
    version_pin: str
    split: str
    sha256_expected: str
    tlp: str
    license_note: str
    training_contamination_note: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize the dataset manifest to a JSON-compatible dictionary."""
        return {
            "dataset_id": self.dataset_id,
            "version_pin": self.version_pin,
            "split": self.split,
            "sha256_expected": self.sha256_expected,
            "tlp": self.tlp,
            "license_note": self.license_note,
            "training_contamination_note": self.training_contamination_note,
        }


@dataclass(frozen=True)
class ReportPredictionSet:
    """Normalized gold and predicted item sets for a single report."""

    report_id: str
    gold_items: tuple[str, ...]
    predicted_items: tuple[str, ...]

    def __post_init__(self) -> None:
        """Canonicalize report ID and deduplicate/sort item tuples."""
        rid = self.report_id.strip()
        if not rid:
            raise ValueError("report_id must be a non-empty string")
        object.__setattr__(self, "report_id", rid)
        object.__setattr__(self, "gold_items", tuple(sorted(set(self.gold_items))))
        object.__setattr__(self, "predicted_items", tuple(sorted(set(self.predicted_items))))

    def to_dict(self) -> dict[str, Any]:
        """Serialize the report prediction set to a JSON-compatible dictionary."""
        return {
            "report_id": self.report_id,
            "gold_items": list(self.gold_items),
            "predicted_items": list(self.predicted_items),
        }


@dataclass(frozen=True)
class ScoreInterval:
    """Point estimate and deterministic percentile bootstrap confidence interval."""

    mean: float
    low: float
    high: float
    iterations: int
    seed: int

    def to_dict(self) -> dict[str, Any]:
        """Serialize the score interval to a JSON-compatible dictionary."""
        return {
            "mean": self.mean,
            "low": self.low,
            "high": self.high,
            "iterations": self.iterations,
            "seed": self.seed,
        }


@dataclass(frozen=True)
class BenchmarkScoreSummary:
    """Side-by-side per-report mean F1 and pooled micro-F1 benchmark summary."""

    dataset_id: str
    split: str
    system_id: str
    model_id: str
    per_report_f1: ScoreInterval
    pooled_micro_f1: float
    report_count: int
    zero_prediction_reports: int
    protocol_version: str
    adr_0060_note: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize the benchmark score summary to a JSON-compatible dictionary."""
        return {
            "dataset_id": self.dataset_id,
            "split": self.split,
            "system_id": self.system_id,
            "model_id": self.model_id,
            "per_report_f1": self.per_report_f1.to_dict(),
            "pooled_micro_f1": self.pooled_micro_f1,
            "report_count": self.report_count,
            "zero_prediction_reports": self.zero_prediction_reports,
            "protocol_version": self.protocol_version,
            "adr_0060_note": self.adr_0060_note,
        }


@dataclass(frozen=True)
class PairedSystemComparison:
    """Paired per-report F1 delta between pipeline and single-call baseline."""

    dataset_id: str
    model_id: str
    pipeline_system: str
    single_call_system: str
    delta_per_report_f1: ScoreInterval
    paired_report_count: int
    is_paired: bool

    def to_dict(self) -> dict[str, Any]:
        """Serialize the paired comparison to a JSON-compatible dictionary."""
        return {
            "dataset_id": self.dataset_id,
            "model_id": self.model_id,
            "pipeline_system": self.pipeline_system,
            "single_call_system": self.single_call_system,
            "delta_per_report_f1": self.delta_per_report_f1.to_dict(),
            "paired_report_count": self.paired_report_count,
            "is_paired": self.is_paired,
        }


@dataclass(frozen=True)
class ExternalComparabilityRow:
    """Attribution row for externally published scores that are not paired runs."""

    system_name: str
    published_f1: float
    model_name: str
    paired: bool
    directly_comparable: bool
    reason: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize the external comparability row to a JSON-compatible dictionary."""
        return {
            "system_name": self.system_name,
            "published_f1": self.published_f1,
            "model_name": self.model_name,
            "paired": self.paired,
            "directly_comparable": self.directly_comparable,
            "reason": self.reason,
        }


#: Published reference figures cited by issue #1156 and repo comparative docs.
#: Every row is explicitly flagged non-paired and not directly comparable.
REFERENCE_PUBLISHED_SCORES: tuple[ExternalComparabilityRow, ...] = (
    ExternalComparabilityRow(
        system_name="XTM One (AnnoCTR test, parent, per-report)",
        published_f1=0.650,
        model_name="Claude Sonnet 5.5",
        paired=False,
        directly_comparable=False,
        reason="Different model and non-paired published figure; byte-for-byte split equality unverified.",
    ),
    ExternalComparabilityRow(
        system_name="GPT-5.5 single-call (cited by XTM One, AnnoCTR test, parent)",
        published_f1=0.635,
        model_name="GPT-5.5",
        paired=False,
        directly_comparable=False,
        reason="Different model and non-paired external figure cited without confidence interval.",
    ),
    ExternalComparabilityRow(
        system_name="CTIParsor sel-test-dcd685e (AnnoCTR test, parent, per-report)",
        published_f1=0.565,
        model_name="Qwen3.8 27B local",
        paired=False,
        directly_comparable=False,
        reason="Historical run on a different model (pooled micro-F1 was 0.690; per-report 95% CI 0.468-0.653).",
    ),
    ExternalComparabilityRow(
        system_name="ARBITRA (cited by XTM One, AnnoCTR test, parent)",
        published_f1=0.554,
        model_name="fine-tuned supervised model",
        paired=False,
        directly_comparable=False,
        reason="Different model family (supervised fine-tune) and non-paired published figure.",
    ),
    ExternalComparabilityRow(
        system_name="XTM One (TRAM2 SoK, exact IDs)",
        published_f1=0.341,
        model_name="XTM One published benchmark",
        paired=False,
        directly_comparable=False,
        reason="Different model and non-paired published figure; clean-room converter scores exact IDs only.",
    ),
    ExternalComparabilityRow(
        system_name="SoK TTP USENIX Security 2025 (TRAM2)",
        published_f1=0.7055,
        model_name="RoBERTa (fine-tuned)",
        paired=False,
        directly_comparable=False,
        reason="Supervised fine-tuned model; not paired with a general-purpose LLM pipeline.",
    ),
    ExternalComparabilityRow(
        system_name="SoK TTP USENIX Security 2025 (AnnoCTR)",
        published_f1=0.6275,
        model_name="CySecBERT (fine-tuned)",
        paired=False,
        directly_comparable=False,
        reason="Supervised fine-tuned model; not paired with a general-purpose LLM pipeline.",
    ),
    ExternalComparabilityRow(
        system_name="AZERG RAID 2025 T4 verb classification (arXiv:2507.16576)",
        published_f1=0.846,
        model_name="fine-tuned subtask model",
        paired=False,
        directly_comparable=False,
        reason="Isolated supervised subtask F1, not end-to-end bundle F1, and non-paired.",
    ),
)


def _normalize_text(value: str) -> str:
    """Lowercase and collapse internal whitespace for exact normalized matching."""
    return _WS_RE.sub(" ", value.strip().lower())


def _canonical_attack_id(raw_id: str) -> str:
    """Normalize and validate an exact ATT&CK ID (``T####`` or ``T####.###``)."""
    candidate = raw_id.strip().upper()
    if not _ATTACK_ID_RE.fullmatch(candidate):
        raise ValueError(f"Invalid ATT&CK technique ID: {raw_id!r}")
    return candidate


def _counts_for_sets(gold: set[str], predicted: set[str]) -> tuple[int, int, int]:
    """Return ``(tp, fp, fn)`` counts for two item sets."""
    return (len(gold & predicted), len(predicted - gold), len(gold - predicted))


def _f1_from_counts(tp: int, fp: int, fn: int) -> float:
    """Compute F1 score from ``(tp, fp, fn)`` counts, returning 0.0 when empty."""
    denom = 2 * tp + fp + fn
    return (2.0 * tp / denom) if denom else 0.0


def _bootstrap_interval(values: Sequence[float], *, seed: int, iterations: int) -> ScoreInterval:
    """Compute mean and deterministic 95% percentile bootstrap interval."""
    if iterations < 1:
        raise ValueError("iterations must be >= 1")
    if not values:
        return ScoreInterval(mean=0.0, low=0.0, high=0.0, iterations=iterations, seed=seed)
    observed = sum(values) / len(values)
    rng = random.Random(seed)  # noqa: S311 — deterministic evaluation resampling, not cryptographic
    n = len(values)
    means = [sum(values[rng.randrange(n)] for _ in range(n)) / n for _ in range(iterations)]
    means.sort()
    lo_idx = int(0.025 * iterations)
    hi_idx = max(0, int(0.975 * iterations) - 1)
    return ScoreInterval(
        mean=round(observed, 4),
        low=round(means[lo_idx], 4),
        high=round(means[hi_idx], 4),
        iterations=iterations,
        seed=seed,
    )


def verify_dataset_sha256(payload_bytes: bytes, expected_sha256: str) -> str:
    """Verify raw dataset payload bytes against a pinned SHA-256 hex digest.

    Raises ``ValueError`` when ``expected_sha256`` is malformed or does not
    match the computed digest. External dataset archives are never embedded in
    the repository.
    """
    expected = expected_sha256.strip().lower()
    if not _SHA256_RE.fullmatch(expected):
        raise ValueError(f"Invalid expected SHA-256 digest: {expected_sha256!r}")
    actual = hashlib.sha256(payload_bytes).hexdigest()
    if not hmac.compare_digest(actual, expected):
        raise ValueError(f"Dataset SHA-256 mismatch: expected {expected}, got {actual}")
    return actual


def score_per_report_and_pooled(
    reports: Sequence[ReportPredictionSet],
    *,
    dataset_id: str,
    split: str,
    system_id: str,
    model_id: str,
    seed: int = 1156,
    iterations: int = 2000,
) -> BenchmarkScoreSummary:
    """Compute both per-report mean F1 (with 95% CI) and pooled micro-F1.

    Reports with neither gold nor predicted items are excluded from the
    per-report mean (matching ``evaluation/metrics.py``). Reports with zero
    predicted items are counted explicitly in ``zero_prediction_reports``.
    """
    per_report_values: list[float] = []
    total_tp = 0
    total_fp = 0
    total_fn = 0
    zero_prediction_reports = 0
    seen_ids: set[str] = set()

    for report in reports:
        if report.report_id in seen_ids:
            raise ValueError(f"Duplicate report_id in evaluation set: {report.report_id!r}")
        seen_ids.add(report.report_id)
        gold = set(report.gold_items)
        pred = set(report.predicted_items)
        if not pred:
            zero_prediction_reports += 1
        tp, fp, fn = _counts_for_sets(gold, pred)
        total_tp += tp
        total_fp += fp
        total_fn += fn
        if tp + fp + fn:
            per_report_values.append(_f1_from_counts(tp, fp, fn))

    interval = _bootstrap_interval(per_report_values, seed=seed, iterations=iterations)
    pooled_micro = round(_f1_from_counts(total_tp, total_fp, total_fn), 4)
    return BenchmarkScoreSummary(
        dataset_id=dataset_id,
        split=split,
        system_id=system_id,
        model_id=model_id,
        per_report_f1=interval,
        pooled_micro_f1=pooled_micro,
        report_count=len(reports),
        zero_prediction_reports=zero_prediction_reports,
        protocol_version=BENCHMARK_SCHEMA_VERSION,
        adr_0060_note=ADR_0060_NOTE,
    )


def convert_tram2_sok_records(records: Iterable[Mapping[str, Any]]) -> list[ReportPredictionSet]:
    """Convert TRAM2 SoK records using exact case-normalized ATT&CK IDs.

    Preserves sub-technique granularity (``T####.###``) and never truncates to
    parent IDs. Each record requires ``report_id`` plus ``gold_ids`` (or
    ``gold_techniques``), with optional ``predicted_ids`` (or
    ``predicted_techniques``).
    """
    converted: list[ReportPredictionSet] = []
    for index, record in enumerate(records):
        report_id = str(record.get("report_id", "")).strip()
        if not report_id:
            raise ValueError(f"TRAM2 SoK record at index {index} is missing report_id")
        if "gold_ids" in record:
            raw_gold = record["gold_ids"]
        elif "gold_techniques" in record:
            raw_gold = record["gold_techniques"]
        else:
            raise ValueError(f"TRAM2 SoK record {report_id!r} is missing gold_ids")
        if "predicted_ids" in record:
            raw_pred = record["predicted_ids"]
        elif "predicted_techniques" in record:
            raw_pred = record["predicted_techniques"]
        else:
            raw_pred = ()
        gold = tuple(_canonical_attack_id(str(item)) for item in raw_gold)
        pred = tuple(_canonical_attack_id(str(item)) for item in raw_pred)
        converted.append(ReportPredictionSet(report_id=report_id, gold_items=gold, predicted_items=pred))
    return converted


def _normalize_azerg_entity(item: Any) -> str:
    """Normalize an AZERG entity entry into a deterministic exact-match token."""
    if isinstance(item, Mapping):
        etype = _normalize_text(str(item.get("type") or item.get("label") or "unknown"))
        name = _normalize_text(str(item.get("name") or item.get("value") or ""))
        if not name:
            raise ValueError(f"AZERG entity mapping is missing name/value: {item!r}")
        return f"ent:{etype}:{name}"
    text = _normalize_text(str(item))
    if not text:
        raise ValueError(f"AZERG entity string must be non-empty: {item!r}")
    return f"ent:unknown:{text}"


def _normalize_azerg_relation(item: Any) -> str:
    """Normalize an AZERG ``(source, rel_type, target)`` triple for exact matching."""
    if isinstance(item, Mapping):
        source = _normalize_text(str(item.get("source") or ""))
        rel_type = _normalize_text(str(item.get("rel_type") or item.get("type") or ""))
        target = _normalize_text(str(item.get("target") or ""))
    elif isinstance(item, Sequence) and not isinstance(item, (str, bytes)) and len(item) == 3:
        source = _normalize_text(str(item[0]))
        rel_type = _normalize_text(str(item[1]))
        target = _normalize_text(str(item[2]))
    else:
        raise ValueError(f"AZERG relation must be a 3-tuple or mapping: {item!r}")
    if not source or not rel_type or not target:
        raise ValueError(f"AZERG relation triple has empty field: {item!r}")
    return f"rel:{source}|{rel_type}|{target}"


def convert_azerg_records(
    records: Iterable[Mapping[str, Any]],
    *,
    version_pin: str,
) -> list[ReportPredictionSet]:
    """Convert pinned-version AZERG entities and relations to exact-match tokens.

    Requires an explicit non-empty ``version_pin`` so upstream dataset updates
    cannot silently shift benchmark scores. Entities normalize to
    ``ent:<type>:<name>`` and relations normalize to
    ``rel:<source>|<rel_type>|<target>`` using lowercased collapsed whitespace.
    """
    pin = version_pin.strip()
    if not pin:
        raise ValueError("AZERG version_pin must be a non-empty string")
    converted: list[ReportPredictionSet] = []
    for index, record in enumerate(records):
        report_id = str(record.get("report_id", "")).strip()
        if not report_id:
            raise ValueError(f"AZERG record at index {index} ({pin}) is missing report_id")
        gold_tokens = [
            *(_normalize_azerg_entity(e) for e in record.get("gold_entities", ())),
            *(_normalize_azerg_relation(r) for r in record.get("gold_relations", ())),
        ]
        pred_tokens = [
            *(_normalize_azerg_entity(e) for e in record.get("predicted_entities", ())),
            *(_normalize_azerg_relation(r) for r in record.get("predicted_relations", ())),
        ]
        converted.append(
            ReportPredictionSet(
                report_id=report_id,
                gold_items=tuple(gold_tokens),
                predicted_items=tuple(pred_tokens),
            )
        )
    return converted


def _index_reports(reports: Sequence[ReportPredictionSet], label: str) -> dict[str, ReportPredictionSet]:
    """Index reports by unique ``report_id``."""
    indexed: dict[str, ReportPredictionSet] = {}
    for report in reports:
        if report.report_id in indexed:
            raise ValueError(f"Duplicate report_id in {label}: {report.report_id!r}")
        indexed[report.report_id] = report
    return indexed


def compare_pipeline_vs_single_call(
    pipeline_reports: Sequence[ReportPredictionSet],
    single_call_reports: Sequence[ReportPredictionSet],
    *,
    dataset_id: str,
    model_id: str,
    seed: int = 1156,
    iterations: int = 2000,
    pipeline_system: str = "ctiparsor-pipeline",
    single_call_system: str = "single-call-baseline",
    pipeline_model_id: str | None = None,
    single_call_model_id: str | None = None,
) -> PairedSystemComparison:
    """Compute paired per-report delta (``pipeline - single_call``) with 95% CI.

    Sets ``is_paired=True`` only when report IDs overlap and both systems share
    the same ``model_id``.
    """
    pipe_by_id = _index_reports(pipeline_reports, "pipeline_reports")
    single_by_id = _index_reports(single_call_reports, "single_call_reports")
    common_ids = sorted(set(pipe_by_id) & set(single_by_id))

    eff_pipe_model = model_id if pipeline_model_id is None else pipeline_model_id
    eff_single_model = model_id if single_call_model_id is None else single_call_model_id
    same_model = eff_pipe_model == eff_single_model == model_id
    is_paired = bool(common_ids) and same_model

    deltas: list[float] = []
    if is_paired:
        for rid in common_ids:
            pr = pipe_by_id[rid]
            sr = single_by_id[rid]
            p_f1 = _f1_from_counts(*_counts_for_sets(set(pr.gold_items), set(pr.predicted_items)))
            s_f1 = _f1_from_counts(*_counts_for_sets(set(sr.gold_items), set(sr.predicted_items)))
            if pr.gold_items or pr.predicted_items or sr.gold_items or sr.predicted_items:
                deltas.append(p_f1 - s_f1)

    interval = _bootstrap_interval(deltas, seed=seed, iterations=iterations)
    return PairedSystemComparison(
        dataset_id=dataset_id,
        model_id=model_id,
        pipeline_system=pipeline_system,
        single_call_system=single_call_system,
        delta_per_report_f1=interval,
        paired_report_count=len(common_ids) if is_paired else 0,
        is_paired=is_paired,
    )


def _canonical_json_bytes(obj: Any) -> bytes:
    """Serialize a Python structure deterministically as canonical UTF-8 JSON bytes."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def default_synthetic_benchmark_fixture() -> dict[str, Any]:
    """Build deterministic offline synthetic fixtures for #1156 verification.

    No real external datasets are downloaded or bundled and no LLM calls are
    executed (``real_llm_executed=False``, ``datasets_downloaded=False``).
    SHA-256 digests in the returned manifests pin the serialized synthetic
    fixture payloads so the integrity verifier executes against real bytes.
    """
    annoctr_pipe = [
        ReportPredictionSet("ann-syn-1", ("T1059", "T1566", "T1071"), ("T1059", "T1566", "T1082")),
        ReportPredictionSet("ann-syn-2", ("T1027", "T1055"), ("T1027", "T1055")),
        ReportPredictionSet("ann-syn-3", ("T1190", "T1053", "T1078"), ()),
        ReportPredictionSet("ann-syn-4", ("T1547", "T1105", "T1003", "T1021"), ("T1547", "T1105", "T1003", "T1021")),
    ]
    annoctr_single = [
        ReportPredictionSet("ann-syn-1", ("T1059", "T1566", "T1071"), ("T1059", "T1082")),
        ReportPredictionSet("ann-syn-2", ("T1027", "T1055"), ("T1027",)),
        ReportPredictionSet("ann-syn-3", ("T1190", "T1053", "T1078"), ("T1190",)),
        ReportPredictionSet("ann-syn-4", ("T1547", "T1105", "T1003", "T1021"), ("T1547", "T1105", "T1003")),
    ]

    tram2_raw_pipe = [
        {
            "report_id": "tram-syn-1",
            "gold_ids": ["T1059.001", "T1566.002"],
            "predicted_ids": [" t1059.001 ", "T1566.001"],
        },
        {
            "report_id": "tram-syn-2",
            "gold_ids": ["T1071.001", "T1027"],
            "predicted_ids": ["T1071.001", "t1027"],
        },
        {
            "report_id": "tram-syn-3",
            "gold_ids": ["T1190", "T1053.005"],
            "predicted_ids": [],
        },
    ]
    tram2_raw_single = [
        {
            "report_id": "tram-syn-1",
            "gold_ids": ["T1059.001", "T1566.002"],
            "predicted_ids": ["T1059.001"],
        },
        {
            "report_id": "tram-syn-2",
            "gold_ids": ["T1071.001", "T1027"],
            "predicted_ids": ["T1071.001"],
        },
        {
            "report_id": "tram-syn-3",
            "gold_ids": ["T1190", "T1053.005"],
            "predicted_ids": ["T1190"],
        },
    ]

    azerg_pin = "azerg-raid2025-v1"
    azerg_raw_pipe = [
        {
            "report_id": "az-syn-1",
            "gold_entities": [
                {"type": "threat-actor", "name": "APT29"},
                {"type": "malware", "name": "WellMess"},
            ],
            "predicted_entities": [
                {"type": "threat-actor", "name": "  apt29 "},
                {"type": "malware", "name": "WellMess"},
            ],
            "gold_relations": [("APT29", "uses", "WellMess")],
            "predicted_relations": [("apt29", "USES", "wellmess")],
        },
        {
            "report_id": "az-syn-2",
            "gold_entities": [
                {"type": "threat-actor", "name": "Lazarus"},
                {"type": "tool", "name": "Mimikatz"},
            ],
            "predicted_entities": [
                {"type": "threat-actor", "name": "Lazarus"},
            ],
            "gold_relations": [("Lazarus", "uses", "Mimikatz")],
            "predicted_relations": [],
        },
    ]
    azerg_raw_single = [
        {
            "report_id": "az-syn-1",
            "gold_entities": [
                {"type": "threat-actor", "name": "APT29"},
                {"type": "malware", "name": "WellMess"},
            ],
            "predicted_entities": [
                {"type": "threat-actor", "name": "APT29"},
            ],
            "gold_relations": [("APT29", "uses", "WellMess")],
            "predicted_relations": [],
        },
        {
            "report_id": "az-syn-2",
            "gold_entities": [
                {"type": "threat-actor", "name": "Lazarus"},
                {"type": "tool", "name": "Mimikatz"},
            ],
            "predicted_entities": [
                {"type": "threat-actor", "name": "Lazarus"},
            ],
            "gold_relations": [("Lazarus", "uses", "Mimikatz")],
            "predicted_relations": [],
        },
    ]

    tram2_pipe = convert_tram2_sok_records(tram2_raw_pipe)
    tram2_single = convert_tram2_sok_records(tram2_raw_single)
    azerg_pipe = convert_azerg_records(azerg_raw_pipe, version_pin=azerg_pin)
    azerg_single = convert_azerg_records(azerg_raw_single, version_pin=azerg_pin)

    contamination_note = (
        "Public CTI reports and benchmark splits may appear in LLM pretraining corpora; "
        "treat absolute scores as upper-bound regression checks and prefer paired deltas."
    )

    entries: dict[str, dict[str, Any]] = {}
    specs = (
        (
            "annoctr",
            "annoctr-zenodo-16753555-synthetic",
            "test-synthetic",
            "External AnnoCTR corpus is CC-BY-SA 4.0 (Zenodo 16753555); not bundled in repo.",
            annoctr_pipe,
            annoctr_single,
        ),
        (
            "tram2_sok",
            "tram2-sok-synthetic",
            "test-synthetic",
            "External TRAM2 source is Apache-2.0 and SoK split is CC-BY-SA 4.0; not bundled in repo.",
            tram2_pipe,
            tram2_single,
        ),
        (
            "azerg",
            azerg_pin,
            "test-synthetic",
            "External AZERG dataset (arXiv:2507.16576) is Apache-2.0; not bundled in repo.",
            azerg_pipe,
            azerg_single,
        ),
    )
    for dataset_id, version_pin, split, license_note, pipe_reports, single_reports in specs:
        payload_bytes = _canonical_json_bytes(
            {
                "pipeline": [r.to_dict() for r in pipe_reports],
                "single_call": [r.to_dict() for r in single_reports],
            }
        )
        digest = hashlib.sha256(payload_bytes).hexdigest()
        manifest = DatasetManifest(
            dataset_id=dataset_id,
            version_pin=version_pin,
            split=split,
            sha256_expected=digest,
            tlp=DEFAULT_TLP,
            license_note=license_note,
            training_contamination_note=contamination_note,
        )
        entries[dataset_id] = {
            "manifest": manifest,
            "payload_bytes": payload_bytes,
            "payload_sha256": digest,
            "pipeline_reports": pipe_reports,
            "single_call_reports": single_reports,
        }

    return {
        "schema_version": BENCHMARK_SCHEMA_VERSION,
        "evaluation_source": EVALUATION_SOURCE,
        "tlp": DEFAULT_TLP,
        "adr_0060_note": ADR_0060_NOTE,
        "real_llm_executed": False,
        "datasets_downloaded": False,
        "datasets": entries,
        "external_comparability": list(REFERENCE_PUBLISHED_SCORES),
    }


def run_public_benchmark(*, seed: int = 1156, iterations: int = 2000) -> dict[str, Any]:
    """Run the offline synthetic benchmark suite and return a structured report."""
    fixture = default_synthetic_benchmark_fixture()
    model_id = "synthetic-offline-stub"
    summaries: list[dict[str, Any]] = []
    comparisons: list[dict[str, Any]] = []
    manifests: list[dict[str, Any]] = []

    for dataset_id in ("annoctr", "tram2_sok", "azerg"):
        entry = fixture["datasets"][dataset_id]
        manifest: DatasetManifest = entry["manifest"]
        verify_dataset_sha256(entry["payload_bytes"], manifest.sha256_expected)
        manifests.append(manifest.to_dict())

        pipe_summary = score_per_report_and_pooled(
            entry["pipeline_reports"],
            dataset_id=dataset_id,
            split=manifest.split,
            system_id="ctiparsor-pipeline",
            model_id=model_id,
            seed=seed,
            iterations=iterations,
        )
        single_summary = score_per_report_and_pooled(
            entry["single_call_reports"],
            dataset_id=dataset_id,
            split=manifest.split,
            system_id="single-call-baseline",
            model_id=model_id,
            seed=seed,
            iterations=iterations,
        )
        paired = compare_pipeline_vs_single_call(
            entry["pipeline_reports"],
            entry["single_call_reports"],
            dataset_id=dataset_id,
            model_id=model_id,
            seed=seed,
            iterations=iterations,
        )
        summaries.append(pipe_summary.to_dict())
        summaries.append(single_summary.to_dict())
        comparisons.append(paired.to_dict())

    return {
        "schema_version": BENCHMARK_SCHEMA_VERSION,
        "evaluation_source": EVALUATION_SOURCE,
        "tlp": DEFAULT_TLP,
        "adr_0060_note": ADR_0060_NOTE,
        "real_llm_executed": False,
        "datasets_downloaded": False,
        "seed": seed,
        "iterations": iterations,
        "manifests": manifests,
        "scores": summaries,
        "paired_comparisons": comparisons,
        "external_comparability": [row.to_dict() for row in fixture["external_comparability"]],
    }


def render_markdown_report(payload: Mapping[str, Any]) -> str:
    """Render a benchmark payload dictionary into readable Markdown tables."""
    lines = [
        "# Public Benchmark Harness Report (#1156)",
        "",
        f"- Schema: `{payload['schema_version']}`",
        f"- Evaluation source: `{payload['evaluation_source']}`",
        f"- TLP: `{payload['tlp']}`",
        f"- Real LLM executed: `{payload['real_llm_executed']}`",
        f"- External datasets downloaded: `{payload['datasets_downloaded']}`",
        f"- Bootstrap: `seed={payload['seed']}`, `iterations={payload['iterations']}`",
        f"- Protocol note: {payload['adr_0060_note']}",
        "",
        "## Per-Report Mean F1 vs Pooled Micro-F1 (Synthetic Offline Fixtures)",
        "",
        "| Dataset | Split | System | Model | Per-Report Mean F1 (95% CI) | Pooled Micro-F1 | Reports | Zero-Pred |",
        "|---|---|---|---|---|---:|---:|---:|",
    ]
    for row in payload["scores"]:
        ci = row["per_report_f1"]
        lines.append(
            f"| `{row['dataset_id']}` | `{row['split']}` | `{row['system_id']}` | "
            f"`{row['model_id']}` | {ci['mean']:.4f} [{ci['low']:.4f}, {ci['high']:.4f}] | "
            f"{row['pooled_micro_f1']:.4f} | {row['report_count']} | {row['zero_prediction_reports']} |"
        )

    lines.extend(
        [
            "",
            "## Paired Pipeline vs Single-Call Comparison",
            "",
            "| Dataset | Model | Paired | Paired Reports | Delta Per-Report F1 (95% CI) |",
            "|---|---|---|---:|---|",
        ]
    )
    for cmp_row in payload["paired_comparisons"]:
        ci = cmp_row["delta_per_report_f1"]
        lines.append(
            f"| `{cmp_row['dataset_id']}` | `{cmp_row['model_id']}` | `{cmp_row['is_paired']}` | "
            f"{cmp_row['paired_report_count']} | {ci['mean']:+.4f} [{ci['low']:+.4f}, {ci['high']:+.4f}] |"
        )

    lines.extend(
        [
            "",
            "## External Published Scores (Non-Paired, Reference Only)",
            "",
            "| System | Published F1 | Model | Paired | Directly Comparable | Reason |",
            "|---|---:|---|---|---|---|",
        ]
    )
    for ext in payload["external_comparability"]:
        lines.append(
            f"| {ext['system_name']} | {ext['published_f1']:.4f} | {ext['model_name']} | "
            f"`{ext['paired']}` | `{ext['directly_comparable']}` | {ext['reason']} |"
        )

    lines.extend(
        [
            "",
            "## Caveats",
            "",
            "- All synthetic scores above verify harness math only; they do not measure real model quality.",
            "- Possible pretraining contamination: public benchmarks may be present in LLM training corpora.",
            "- Clean-room license note: no XTM One Enterprise-licensed evaluation code is used.",
        ]
    )
    return "\n".join(lines) + "\n"
