"""Offline multilingual OCR qualification model and diagnostics (#679).

Provides pure-stdlib metrics, pack-footprint estimation, deterministic
configuration resolution diagnostics, and synthetic offline fixture scoring for
Tesseract language packs without altering runtime OCR defaults.

``pipeline/stage1_ingestion.py`` and its ``OCR_LANG_DEFAULT`` (``"auto"``) are
intentionally left unchanged by this module.  Explicit OCR configuration never
depends on ``pipeline.language.detect_language`` (#685); the read-only
``detect_language`` call is gated behind ``mode="auto"`` and
``allow_auto_language=True``.
"""
from __future__ import annotations

import unicodedata
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

QUALIFIED_DEFAULT_LANG = "eng"
AUTO_FALLBACK_LANG = "eng"
DEFAULT_AUTO_MIN_CONFIDENCE = 0.60
QUALIFICATION_SOURCE = "synthetic_offline_fixture"

CANDIDATE_PACK_CATALOG: dict[str, dict[str, Any]] = {
    "eng": {
        "footprint_mib": 3.92,
        "script": "Latin",
        "iso_639_1": "en",
        "label": "English",
        "apt_package": "tesseract-ocr",
        "footprint_source": "measured_local_tessdata",
    },
    "fra": {
        "footprint_mib": 1.08,
        "script": "Latin",
        "iso_639_1": "fr",
        "label": "French",
        "apt_package": "tesseract-ocr-fra",
        "footprint_source": "measured_local_tessdata",
    },
    "deu": {
        "footprint_mib": 1.46,
        "script": "Latin",
        "iso_639_1": "de",
        "label": "German",
        "apt_package": "tesseract-ocr-deu",
        "footprint_source": "estimated_tessdata_fast",
    },
    "spa": {
        "footprint_mib": 2.22,
        "script": "Latin",
        "iso_639_1": "es",
        "label": "Spanish",
        "apt_package": "tesseract-ocr-spa",
        "footprint_source": "estimated_tessdata_fast",
    },
    "ukr": {
        "footprint_mib": 3.65,
        "script": "Cyrillic",
        "iso_639_1": "uk",
        "label": "Ukrainian",
        "apt_package": "tesseract-ocr-ukr",
        "footprint_source": "measured_local_tessdata",
    },
    "rus": {
        "footprint_mib": 3.68,
        "script": "Cyrillic",
        "iso_639_1": "ru",
        "label": "Russian",
        "apt_package": "tesseract-ocr-rus",
        "footprint_source": "measured_local_tessdata",
    },
    "pol": {
        "footprint_mib": 4.54,
        "script": "Latin",
        "iso_639_1": "pl",
        "label": "Polish",
        "apt_package": "tesseract-ocr-pol",
        "footprint_source": "measured_local_tessdata",
    },
    "osd": {
        "footprint_mib": 10.07,
        "script": "OSD",
        "iso_639_1": None,
        "label": "Orientation and script detection",
        "apt_package": "tesseract-ocr-osd",
        "footprint_source": "measured_local_tessdata",
    },
}

_ISO_TO_TESSERACT: dict[str, str] = {
    str(meta["iso_639_1"]): pack
    for pack, meta in CANDIDATE_PACK_CATALOG.items()
    if meta.get("iso_639_1") is not None
}


@dataclass(frozen=True)
class OcrEngineMetadata:
    """Provenance and availability metadata for an OCR engine installation.

    Attributes:
        engine: Engine identifier (for example ``"tesseract"``).
        version: Detected engine version string, or ``"unknown"``.
        available: Whether the OCR engine binary is available to execute.
        installed_packs: Tuple of installed language pack codes.
        leptonica_version: Optional Leptonica version string.
        tessdata_path: Optional path to the ``tessdata`` directory.
        pack_versions: Optional mapping from pack code to version/provenance tag.
    """

    engine: str = "tesseract"
    version: str = "unknown"
    available: bool = False
    installed_packs: tuple[str, ...] = ()
    leptonica_version: str | None = None
    tessdata_path: str | None = None
    pack_versions: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary of engine provenance metadata."""
        return {
            "engine": self.engine,
            "version": self.version,
            "available": self.available,
            "installed_packs": list(self.installed_packs),
            "leptonica_version": self.leptonica_version,
            "tessdata_path": self.tessdata_path,
            "pack_versions": dict(self.pack_versions),
        }


@dataclass(frozen=True)
class OcrConfigRequest:
    """Requested OCR language configuration and resolution mode.

    Attributes:
        requested_langs: Tesseract ``+``-delimited language specification for
            explicit mode (for example ``"eng+fra"``).
        mode: Resolution mode: ``"explicit"`` (default) or ``"auto"``.
        allow_auto_language: Feature gate permitting a read-only call to
            ``pipeline.language.detect_language`` when ``mode == "auto"``.
        auto_min_confidence: Minimum language-detection confidence required
            before trusting an auto-detected language.
        fallback_lang: Deterministic fallback language specification used when
            auto detection is disabled, low-confidence, or lacks an installed pack.
    """

    requested_langs: str = QUALIFIED_DEFAULT_LANG
    mode: str = "explicit"
    allow_auto_language: bool = False
    auto_min_confidence: float = DEFAULT_AUTO_MIN_CONFIDENCE
    fallback_lang: str = AUTO_FALLBACK_LANG

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary of this configuration request."""
        return {
            "requested_langs": self.requested_langs,
            "mode": self.mode,
            "allow_auto_language": self.allow_auto_language,
            "auto_min_confidence": self.auto_min_confidence,
            "fallback_lang": self.fallback_lang,
        }


@dataclass(frozen=True)
class OcrResolutionDiagnostic:
    """Deterministic diagnostic emitted when resolving an OCR configuration.

    Attributes:
        status: Deterministic resolution status code (``"resolved"``,
            ``"partial_packs_missing"``, ``"all_packs_missing"``,
            ``"engine_missing"``, ``"auto_fallback_disabled"``,
            ``"auto_fallback_low_confidence"``, ``"auto_fallback_pack_missing"``,
            or ``"auto_resolved"``).
        requested_langs: Original requested language specification.
        resolved_langs: Effective ``+``-delimited pack string, or ``None`` if
            no usable engine/pack is available.
        mode: Resolution mode evaluated (``"explicit"`` or ``"auto"``).
        resolved_packs: Tuple of packs selected for execution.
        missing_packs: Tuple of requested or detected packs absent from the engine.
        detected_language: ISO language code from ``detect_language``, if invoked.
        detected_confidence: Confidence score from ``detect_language``, if invoked.
        auto_language_used: True only when ``detect_language`` was actually called.
        fallback_used: True when deterministic fallback logic supplied the config.
        fallback_reason: Human-readable reason when ``fallback_used`` is True.
        mixed_document: True when multiple scripts or languages were detected.
        detected_scripts: Ordered tuple of script families detected in ``sample_text``.
        warnings: Actionable English diagnostic warnings.
        footprint_mib: Estimated combined footprint of ``resolved_packs`` in MiB.
        engine_provenance: Engine metadata snapshot recorded with the diagnostic.
    """

    status: str
    requested_langs: str
    resolved_langs: str | None
    mode: str
    resolved_packs: tuple[str, ...]
    missing_packs: tuple[str, ...]
    detected_language: str | None = None
    detected_confidence: float | None = None
    auto_language_used: bool = False
    fallback_used: bool = False
    fallback_reason: str | None = None
    mixed_document: bool = False
    detected_scripts: tuple[str, ...] = ()
    warnings: tuple[str, ...] = ()
    footprint_mib: float = 0.0
    engine_provenance: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary of this resolution diagnostic."""
        return {
            "status": self.status,
            "requested_langs": self.requested_langs,
            "resolved_langs": self.resolved_langs,
            "mode": self.mode,
            "resolved_packs": list(self.resolved_packs),
            "missing_packs": list(self.missing_packs),
            "detected_language": self.detected_language,
            "detected_confidence": self.detected_confidence,
            "auto_language_used": self.auto_language_used,
            "fallback_used": self.fallback_used,
            "fallback_reason": self.fallback_reason,
            "mixed_document": self.mixed_document,
            "detected_scripts": list(self.detected_scripts),
            "warnings": list(self.warnings),
            "footprint_mib": self.footprint_mib,
            "engine_provenance": dict(self.engine_provenance),
        }


@dataclass(frozen=True)
class OcrPageSample:
    """Offline synthetic fixture representing a single OCR evaluation page.

    Attributes:
        sample_id: Stable fixture identifier.
        language: Primary ISO-639-1 language code (or ``"mixed"``).
        script: Dominant script label (for example ``"Latin"``, ``"Cyrillic"``, or ``"Mixed"``).
        reference_text: Ground-truth text expected from OCR.
        expected_iocs: Tuple of indicator strings expected to survive OCR.
        simulated_ocr_by_config: Pre-recorded synthetic OCR outputs keyed by
            Tesseract language specification.
        simulated_latency_ms_by_config: Synthetic per-page latency in milliseconds
            keyed by Tesseract language specification.
        is_mixed: True when the sample intentionally mixes languages or scripts.
        notes: Short description of what the fixture exercises.
        source: Provenance marker; always ``"synthetic_offline_fixture"`` for built-in samples.
    """

    sample_id: str
    language: str
    script: str
    reference_text: str
    expected_iocs: tuple[str, ...] = ()
    simulated_ocr_by_config: dict[str, str] = field(default_factory=dict)
    simulated_latency_ms_by_config: dict[str, float] = field(default_factory=dict)
    is_mixed: bool = False
    notes: str = ""
    source: str = QUALIFICATION_SOURCE

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary of this page sample."""
        return {
            "sample_id": self.sample_id,
            "language": self.language,
            "script": self.script,
            "reference_text": self.reference_text,
            "expected_iocs": list(self.expected_iocs),
            "simulated_ocr_by_config": dict(self.simulated_ocr_by_config),
            "simulated_latency_ms_by_config": dict(self.simulated_latency_ms_by_config),
            "is_mixed": self.is_mixed,
            "notes": self.notes,
            "source": self.source,
        }


@dataclass(frozen=True)
class OcrConfigScore:
    """Aggregated offline qualification metrics for one candidate OCR configuration.

    Attributes:
        config_langs: Candidate Tesseract language specification evaluated.
        status: Diagnostic resolution status for the candidate config.
        resolved_langs: Effective pack string used, or ``None`` if unavailable.
        missing_packs: Tuple of packs missing from the provided engine metadata.
        sample_count: Number of page samples scored.
        mean_cer: Mean character error rate across scored samples, or ``None``.
        mean_wer: Mean word error rate across scored samples, or ``None``.
        mean_ioc_recall: Mean case-insensitive IoC recall, or ``None``.
        mean_latency_ms: Mean simulated latency in milliseconds, or ``None``.
        pack_footprint_mib: Estimated combined footprint of ``resolved_packs`` (MiB).
        per_language_cer: Mean CER grouped by ``sample.language``.
        per_sample: Tuple of per-sample score dictionaries with provenance.
        warnings: Actionable English warnings aggregated from resolution/scoring.
        engine_provenance: Engine metadata snapshot recorded with the score.
        source: Provenance marker (``"synthetic_offline_fixture"``).
        real_scans_executed: Always ``False`` for the offline qualification harness.
    """

    config_langs: str
    status: str
    resolved_langs: str | None
    missing_packs: tuple[str, ...]
    sample_count: int
    mean_cer: float | None
    mean_wer: float | None
    mean_ioc_recall: float | None
    mean_latency_ms: float | None
    pack_footprint_mib: float
    per_language_cer: dict[str, float]
    per_sample: tuple[dict[str, Any], ...]
    warnings: tuple[str, ...]
    engine_provenance: dict[str, Any]
    source: str = QUALIFICATION_SOURCE
    real_scans_executed: bool = False

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary of this configuration score."""
        return {
            "config_langs": self.config_langs,
            "status": self.status,
            "resolved_langs": self.resolved_langs,
            "missing_packs": list(self.missing_packs),
            "sample_count": self.sample_count,
            "mean_cer": self.mean_cer,
            "mean_wer": self.mean_wer,
            "mean_ioc_recall": self.mean_ioc_recall,
            "mean_latency_ms": self.mean_latency_ms,
            "pack_footprint_mib": self.pack_footprint_mib,
            "per_language_cer": dict(self.per_language_cer),
            "per_sample": [dict(row) for row in self.per_sample],
            "warnings": list(self.warnings),
            "engine_provenance": dict(self.engine_provenance),
            "source": self.source,
            "real_scans_executed": self.real_scans_executed,
        }


def _levenshtein_distance(seq_a: Sequence[str] | str, seq_b: Sequence[str] | str) -> int:
    """Compute exact Levenshtein edit distance using two rolling DP rows."""
    len_a = len(seq_a)
    len_b = len(seq_b)
    if len_a == 0:
        return len_b
    if len_b == 0:
        return len_a

    prev = list(range(len_b + 1))
    for i in range(1, len_a + 1):
        curr = [i] + [0] * len_b
        item_a = seq_a[i - 1]
        for j in range(1, len_b + 1):
            cost = 0 if item_a == seq_b[j - 1] else 1
            curr[j] = min(
                prev[j] + 1,        # deletion
                curr[j - 1] + 1,    # insertion
                prev[j - 1] + cost, # substitution
            )
        prev = curr
    return prev[len_b]


def _parse_lang_spec(spec: str) -> tuple[str, ...]:
    """Parse a ``+``-delimited language string into deduplicated pack codes."""
    seen: list[str] = []
    for raw in spec.split("+"):
        token = raw.strip()
        if token and token not in seen:
            seen.append(token)
    return tuple(seen)


def _detect_scripts(text: str) -> tuple[str, ...]:
    """Identify ordered script families present in alphabetic characters of ``text``."""
    found: set[str] = set()
    for ch in text:
        if not ch.isalpha():
            continue
        code = ord(ch)
        if 0x0400 <= code <= 0x04FF:
            found.add("Cyrillic")
        elif 0x3040 <= code <= 0x30FF:
            found.add("Kana")
        elif 0x4E00 <= code <= 0x9FFF:
            found.add("Han")
        elif 0xAC00 <= code <= 0xD7AF:
            found.add("Hangul")
        elif 0x0600 <= code <= 0x06FF:
            found.add("Arabic")
        elif 0x0370 <= code <= 0x03FF:
            found.add("Greek")
        elif 0x0590 <= code <= 0x05FF:
            found.add("Hebrew")
        elif 0x0900 <= code <= 0x097F:
            found.add("Devanagari")
        elif 0x0E00 <= code <= 0x0E7F:
            found.add("Thai")
        elif "LATIN" in unicodedata.name(ch, ""):
            found.add("Latin")
    return tuple(sorted(found))


def _scripts_covered_by_packs(
    packs: Sequence[str],
    catalog: Mapping[str, Mapping[str, Any]] = CANDIDATE_PACK_CATALOG,
) -> set[str]:
    """Return the set of writing scripts covered by ``packs``."""
    covered: set[str] = set()
    for pack in packs:
        meta = catalog.get(pack)
        if meta is None:
            continue
        script = meta.get("script")
        if isinstance(script, str) and script != "OSD":
            covered.add(script)
    return covered


def compute_cer(reference: str, hypothesis: str) -> float:
    """Compute character error rate (CER) via Levenshtein distance.

    Returns ``0.0`` when both strings are empty and ``1.0`` when ``reference``
    is empty but ``hypothesis`` is non-empty.
    """
    if not reference:
        return 0.0 if not hypothesis else 1.0
    distance = _levenshtein_distance(reference, hypothesis)
    return distance / len(reference)


def compute_wer(reference: str, hypothesis: str) -> float:
    """Compute word error rate (WER) via whitespace-token Levenshtein distance.

    Returns ``0.0`` when both strings have no tokens and ``1.0`` when
    ``reference`` has no tokens but ``hypothesis`` is non-empty.
    """
    ref_tokens = reference.split()
    hyp_tokens = hypothesis.split()
    if not ref_tokens:
        return 0.0 if not hyp_tokens else 1.0
    distance = _levenshtein_distance(ref_tokens, hyp_tokens)
    return distance / len(ref_tokens)


def compute_ioc_recall(expected_iocs: Sequence[str], hypothesis: str) -> float:
    """Compute case-insensitive substring recall over ``expected_iocs``.

    Returns ``1.0`` when no non-empty expected IoCs are provided.
    """
    targets = [ioc.strip().lower() for ioc in expected_iocs if ioc and ioc.strip()]
    if not targets:
        return 1.0
    haystack = hypothesis.lower()
    hits = sum(1 for target in targets if target in haystack)
    return hits / len(targets)


def estimate_pack_footprint_mib(
    langs: str | Sequence[str],
    catalog: Mapping[str, Mapping[str, Any]] | None = None,
) -> float:
    """Estimate combined disk footprint in MiB for a set of Tesseract packs.

    Args:
        langs: Either a ``+``-delimited language string (e.g. ``"eng+fra"``) or
            a sequence of pack codes. Duplicate pack codes are counted once.
        catalog: Optional override mapping pack code to metadata containing
            ``"footprint_mib"``. Defaults to :data:`CANDIDATE_PACK_CATALOG`.

    Returns:
        Sum of ``footprint_mib`` across recognized packs, rounded to 2 decimals.
    """
    pack_catalog = CANDIDATE_PACK_CATALOG if catalog is None else catalog
    codes = _parse_lang_spec(langs) if isinstance(langs, str) else tuple(dict.fromkeys(langs))
    total = 0.0
    for code in codes:
        meta = pack_catalog.get(code.strip())
        if meta is not None:
            total += float(meta["footprint_mib"])
    return round(total, 2)


def _append_script_warnings(
    warnings: list[str],
    detected_scripts: tuple[str, ...],
    resolved_packs: tuple[str, ...],
    *,
    is_mixed: bool,
) -> None:
    """Append warnings for mixed-script content or uncovered scripts."""
    if is_mixed or len(detected_scripts) >= 2:
        script_list = ", ".join(detected_scripts) if detected_scripts else "multiple languages"
        warnings.append(
            f"Mixed-script or mixed-language content detected ({script_list}); "
            "a single-language OCR pack can drop diacritics or non-Latin text."
        )
    if detected_scripts and resolved_packs:
        covered = _scripts_covered_by_packs(resolved_packs)
        uncovered = [script for script in detected_scripts if script not in covered]
        if uncovered:
            warnings.append(
                f"Detected script(s) {', '.join(uncovered)} are not covered by "
                f"resolved pack(s) {'+'.join(resolved_packs)}."
            )


def _resolve_fallback_packs(
    fallback_lang: str,
    installed: set[str],
) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """Split ``fallback_lang`` into installed and missing pack tuples."""
    fallback_codes = _parse_lang_spec(fallback_lang)
    resolved = tuple(code for code in fallback_codes if code in installed)
    missing = tuple(code for code in fallback_codes if code not in installed)
    return resolved, missing


def resolve_ocr_configuration(
    request: OcrConfigRequest,
    engine_meta: OcrEngineMetadata,
    *,
    sample_text: str | None = None,
) -> OcrResolutionDiagnostic:
    """Resolve an OCR configuration request into deterministic diagnostics.

    Explicit mode (``request.mode == "explicit"``) never imports or calls
    ``pipeline.language.detect_language`` (#685). Read-only auto language
    detection runs only when ``request.mode == "auto"`` and
    ``request.allow_auto_language`` is ``True``.

    Raises:
        ValueError: If ``request.mode`` is not ``"explicit"`` or ``"auto"``,
            if ``request.auto_min_confidence`` is outside ``[0.0, 1.0]``, or
            if an explicit/fallback language specification is empty.
    """
    if request.mode not in ("explicit", "auto"):
        raise ValueError(f"Unsupported OCR config mode {request.mode!r}; expected 'explicit' or 'auto'.")
    if not (0.0 <= request.auto_min_confidence <= 1.0):
        raise ValueError(
            f"auto_min_confidence must be in [0.0, 1.0], got {request.auto_min_confidence!r}."
        )

    provenance = engine_meta.to_dict()
    detected_scripts = _detect_scripts(sample_text) if sample_text else ()
    is_mixed = len(detected_scripts) >= 2
    warnings: list[str] = []

    if not engine_meta.available:
        requested_codes = _parse_lang_spec(request.requested_langs)
        warnings.append(
            f"OCR engine '{engine_meta.engine}' is unavailable; scanned PDFs cannot be read."
        )
        _append_script_warnings(warnings, detected_scripts, (), is_mixed=is_mixed)
        return OcrResolutionDiagnostic(
            status="engine_missing",
            requested_langs=request.requested_langs,
            resolved_langs=None,
            mode=request.mode,
            resolved_packs=(),
            missing_packs=requested_codes,
            detected_scripts=detected_scripts,
            mixed_document=is_mixed,
            warnings=tuple(warnings),
            footprint_mib=0.0,
            engine_provenance=provenance,
        )

    installed = set(engine_meta.installed_packs)

    if request.mode == "explicit":
        requested_codes = _parse_lang_spec(request.requested_langs)
        if not requested_codes:
            raise ValueError("Explicit requested_langs must contain at least one Tesseract pack code.")
        resolved = tuple(code for code in requested_codes if code in installed)
        missing = tuple(code for code in requested_codes if code not in installed)

        if not missing:
            status = "resolved"
        elif resolved:
            status = "partial_packs_missing"
            warnings.append(
                f"Missing Tesseract pack(s): {', '.join(missing)}; "
                f"continuing with installed pack(s): {'+'.join(resolved)}."
            )
        else:
            status = "all_packs_missing"
            warnings.append(
                f"None of the requested Tesseract pack(s) are installed: {', '.join(missing)}."
            )

        _append_script_warnings(warnings, detected_scripts, resolved, is_mixed=is_mixed)
        resolved_langs = "+".join(resolved) if resolved else None
        return OcrResolutionDiagnostic(
            status=status,
            requested_langs=request.requested_langs,
            resolved_langs=resolved_langs,
            mode="explicit",
            resolved_packs=resolved,
            missing_packs=missing,
            mixed_document=is_mixed,
            detected_scripts=detected_scripts,
            warnings=tuple(warnings),
            footprint_mib=estimate_pack_footprint_mib(resolved),
            engine_provenance=provenance,
        )

    # Auto mode is gated behind request.allow_auto_language.
    fallback_codes = _parse_lang_spec(request.fallback_lang)
    if not fallback_codes:
        raise ValueError("fallback_lang must contain at least one Tesseract pack code.")

    if not request.allow_auto_language:
        resolved, missing = _resolve_fallback_packs(request.fallback_lang, installed)
        reason = "auto language detection disabled (allow_auto_language=False)"
        warnings.append(
            f"Auto OCR language selection is disabled; falling back deterministically "
            f"to '{request.fallback_lang}'."
        )
        if missing:
            warnings.append(f"Fallback pack(s) missing from engine: {', '.join(missing)}.")
        _append_script_warnings(warnings, detected_scripts, resolved, is_mixed=is_mixed)
        return OcrResolutionDiagnostic(
            status="auto_fallback_disabled",
            requested_langs=request.requested_langs,
            resolved_langs="+".join(resolved) if resolved else None,
            mode="auto",
            resolved_packs=resolved,
            missing_packs=missing,
            auto_language_used=False,
            fallback_used=True,
            fallback_reason=reason,
            mixed_document=is_mixed,
            detected_scripts=detected_scripts,
            warnings=tuple(warnings),
            footprint_mib=estimate_pack_footprint_mib(resolved),
            engine_provenance=provenance,
        )

    if not sample_text or not sample_text.strip():
        resolved, missing = _resolve_fallback_packs(request.fallback_lang, installed)
        reason = "no sample text provided for auto language detection"
        warnings.append(
            f"Auto OCR language detection had no sample text; falling back to '{request.fallback_lang}'."
        )
        if missing:
            warnings.append(f"Fallback pack(s) missing from engine: {', '.join(missing)}.")
        return OcrResolutionDiagnostic(
            status="auto_fallback_low_confidence",
            requested_langs=request.requested_langs,
            resolved_langs="+".join(resolved) if resolved else None,
            mode="auto",
            resolved_packs=resolved,
            missing_packs=missing,
            auto_language_used=False,
            fallback_used=True,
            fallback_reason=reason,
            mixed_document=False,
            detected_scripts=(),
            warnings=tuple(warnings),
            footprint_mib=estimate_pack_footprint_mib(resolved),
            engine_provenance=provenance,
        )

    # Read-only lazy import so explicit mode and disabled auto mode stay independent of #685.
    from pipeline.language import detect_language

    det = detect_language(sample_text)
    is_mixed = is_mixed or det.is_mixed or bool(det.secondary_languages)

    if det.language == "unknown" or det.confidence < request.auto_min_confidence:
        resolved, missing = _resolve_fallback_packs(request.fallback_lang, installed)
        reason = (
            f"detected language '{det.language}' with confidence {det.confidence:.4f} "
            f"below threshold {request.auto_min_confidence:.2f}"
        )
        warnings.append(
            f"Auto OCR detection uncertain ({reason}); falling back to '{request.fallback_lang}'."
        )
        if missing:
            warnings.append(f"Fallback pack(s) missing from engine: {', '.join(missing)}.")
        _append_script_warnings(warnings, detected_scripts, resolved, is_mixed=is_mixed)
        return OcrResolutionDiagnostic(
            status="auto_fallback_low_confidence",
            requested_langs=request.requested_langs,
            resolved_langs="+".join(resolved) if resolved else None,
            mode="auto",
            resolved_packs=resolved,
            missing_packs=missing,
            detected_language=det.language,
            detected_confidence=det.confidence,
            auto_language_used=True,
            fallback_used=True,
            fallback_reason=reason,
            mixed_document=is_mixed,
            detected_scripts=detected_scripts,
            warnings=tuple(warnings),
            footprint_mib=estimate_pack_footprint_mib(resolved),
            engine_provenance=provenance,
        )

    if det.is_mixed:
        candidate_iso_langs = list(det.secondary_languages)
        mapped_packs: list[str] = []
        missing_list: list[str] = []
        for iso_code in candidate_iso_langs:
            pack = _ISO_TO_TESSERACT.get(iso_code)
            if pack is None:
                continue
            if pack in installed:
                if pack not in mapped_packs:
                    mapped_packs.append(pack)
            elif pack not in missing_list:
                missing_list.append(pack)

        if mapped_packs:
            resolved = tuple(mapped_packs)
            missing = tuple(missing_list)
            if missing:
                warnings.append(
                    f"Missing pack(s) for detected mixed-document language(s): {', '.join(missing)}."
                )
            _append_script_warnings(warnings, detected_scripts, resolved, is_mixed=True)
            return OcrResolutionDiagnostic(
                status="partial_packs_missing" if missing else "auto_resolved",
                requested_langs=request.requested_langs,
                resolved_langs="+".join(resolved),
                mode="auto",
                resolved_packs=resolved,
                missing_packs=missing,
                detected_language=det.language,
                detected_confidence=det.confidence,
                auto_language_used=True,
                fallback_used=False,
                fallback_reason=None,
                mixed_document=True,
                detected_scripts=detected_scripts,
                warnings=tuple(warnings),
                footprint_mib=estimate_pack_footprint_mib(resolved),
                engine_provenance=provenance,
            )

        resolved, fb_missing = _resolve_fallback_packs(request.fallback_lang, installed)
        combined_missing = tuple(dict.fromkeys([*missing_list, *fb_missing]))
        reason = "no installed packs match detected mixed-document languages"
        warnings.append(
            f"Auto OCR could not satisfy detected mixed languages ({', '.join(candidate_iso_langs)}); "
            f"falling back to '{request.fallback_lang}'."
        )
        _append_script_warnings(warnings, detected_scripts, resolved, is_mixed=True)
        return OcrResolutionDiagnostic(
            status="auto_fallback_pack_missing",
            requested_langs=request.requested_langs,
            resolved_langs="+".join(resolved) if resolved else None,
            mode="auto",
            resolved_packs=resolved,
            missing_packs=combined_missing,
            detected_language=det.language,
            detected_confidence=det.confidence,
            auto_language_used=True,
            fallback_used=True,
            fallback_reason=reason,
            mixed_document=True,
            detected_scripts=detected_scripts,
            warnings=tuple(warnings),
            footprint_mib=estimate_pack_footprint_mib(resolved),
            engine_provenance=provenance,
        )

    mapped_pack = _ISO_TO_TESSERACT.get(det.language)
    if mapped_pack is None or mapped_pack not in installed:
        resolved, fb_missing = _resolve_fallback_packs(request.fallback_lang, installed)
        missing_codes: list[str] = []
        if mapped_pack is not None:
            missing_codes.append(mapped_pack)
        for code in fb_missing:
            if code not in missing_codes:
                missing_codes.append(code)
        reason = (
            f"no candidate pack mapping for detected language '{det.language}'"
            if mapped_pack is None
            else f"detected language pack '{mapped_pack}' is not installed"
        )
        warnings.append(
            f"Auto OCR detected '{det.language}' ({reason}); falling back to '{request.fallback_lang}'."
        )
        _append_script_warnings(warnings, detected_scripts, resolved, is_mixed=is_mixed)
        return OcrResolutionDiagnostic(
            status="auto_fallback_pack_missing",
            requested_langs=request.requested_langs,
            resolved_langs="+".join(resolved) if resolved else None,
            mode="auto",
            resolved_packs=resolved,
            missing_packs=tuple(missing_codes),
            detected_language=det.language,
            detected_confidence=det.confidence,
            auto_language_used=True,
            fallback_used=True,
            fallback_reason=reason,
            mixed_document=is_mixed,
            detected_scripts=detected_scripts,
            warnings=tuple(warnings),
            footprint_mib=estimate_pack_footprint_mib(resolved),
            engine_provenance=provenance,
        )

    resolved = (mapped_pack,)
    _append_script_warnings(warnings, detected_scripts, resolved, is_mixed=is_mixed)
    return OcrResolutionDiagnostic(
        status="auto_resolved",
        requested_langs=request.requested_langs,
        resolved_langs=mapped_pack,
        mode="auto",
        resolved_packs=resolved,
        missing_packs=(),
        detected_language=det.language,
        detected_confidence=det.confidence,
        auto_language_used=True,
        fallback_used=False,
        fallback_reason=None,
        mixed_document=is_mixed,
        detected_scripts=detected_scripts,
        warnings=tuple(warnings),
        footprint_mib=estimate_pack_footprint_mib(resolved),
        engine_provenance=provenance,
    )


def evaluate_ocr_qualification(
    configs: Sequence[str],
    samples: Sequence[OcrPageSample],
    engine_meta: OcrEngineMetadata,
) -> tuple[OcrConfigScore, ...]:
    """Evaluate candidate OCR language configs against offline synthetic fixtures.

    Always stamps results with ``source="synthetic_offline_fixture"`` and
    ``real_scans_executed=False`` to distinguish offline qualification checks
    from real scanned-PDF benchmarks.
    """
    scores: list[OcrConfigScore] = []
    provenance = engine_meta.to_dict()

    for config in configs:
        diag = resolve_ocr_configuration(
            OcrConfigRequest(requested_langs=config, mode="explicit"),
            engine_meta,
        )
        warnings = list(diag.warnings)

        if diag.status in ("engine_missing", "all_packs_missing") or diag.resolved_langs is None:
            scores.append(
                OcrConfigScore(
                    config_langs=config,
                    status=diag.status,
                    resolved_langs=diag.resolved_langs,
                    missing_packs=diag.missing_packs,
                    sample_count=len(samples),
                    mean_cer=None,
                    mean_wer=None,
                    mean_ioc_recall=None,
                    mean_latency_ms=None,
                    pack_footprint_mib=diag.footprint_mib,
                    per_language_cer={},
                    per_sample=(),
                    warnings=tuple(warnings),
                    engine_provenance=provenance,
                    source=QUALIFICATION_SOURCE,
                    real_scans_executed=False,
                )
            )
            continue

        if not samples:
            scores.append(
                OcrConfigScore(
                    config_langs=config,
                    status=diag.status,
                    resolved_langs=diag.resolved_langs,
                    missing_packs=diag.missing_packs,
                    sample_count=0,
                    mean_cer=None,
                    mean_wer=None,
                    mean_ioc_recall=None,
                    mean_latency_ms=None,
                    pack_footprint_mib=diag.footprint_mib,
                    per_language_cer={},
                    per_sample=(),
                    warnings=tuple(warnings),
                    engine_provenance=provenance,
                    source=QUALIFICATION_SOURCE,
                    real_scans_executed=False,
                )
            )
            continue

        cer_values: list[float] = []
        wer_values: list[float] = []
        ioc_values: list[float] = []
        latency_values: list[float] = []
        lang_cers: dict[str, list[float]] = {}
        per_sample_rows: list[dict[str, Any]] = []

        for sample in samples:
            if config in sample.simulated_ocr_by_config:
                hypothesis = sample.simulated_ocr_by_config[config]
                latency_key = config
                hypothesis_source = "exact_config"
            elif diag.resolved_langs in sample.simulated_ocr_by_config:
                hypothesis = sample.simulated_ocr_by_config[diag.resolved_langs]
                latency_key = diag.resolved_langs
                hypothesis_source = "resolved_config"
            else:
                hypothesis = sample.simulated_ocr_by_config.get(
                    QUALIFIED_DEFAULT_LANG, sample.reference_text
                )
                latency_key = QUALIFIED_DEFAULT_LANG
                hypothesis_source = "default_fallback"

            cer = compute_cer(sample.reference_text, hypothesis)
            wer = compute_wer(sample.reference_text, hypothesis)
            ioc_recall = compute_ioc_recall(sample.expected_iocs, hypothesis)
            latency_ms = float(sample.simulated_latency_ms_by_config.get(latency_key, 0.0))

            cer_values.append(cer)
            wer_values.append(wer)
            ioc_values.append(ioc_recall)
            latency_values.append(latency_ms)
            lang_cers.setdefault(sample.language, []).append(cer)

            per_sample_rows.append(
                {
                    "sample_id": sample.sample_id,
                    "language": sample.language,
                    "script": sample.script,
                    "is_mixed": sample.is_mixed,
                    "hypothesis_source": hypothesis_source,
                    "cer": round(cer, 6),
                    "wer": round(wer, 6),
                    "ioc_recall": round(ioc_recall, 6),
                    "latency_ms": round(latency_ms, 2),
                }
            )

        per_lang_mean = {
            lang: round(sum(vals) / len(vals), 6)
            for lang, vals in sorted(lang_cers.items())
        }
        scores.append(
            OcrConfigScore(
                config_langs=config,
                status=diag.status,
                resolved_langs=diag.resolved_langs,
                missing_packs=diag.missing_packs,
                sample_count=len(samples),
                mean_cer=round(sum(cer_values) / len(cer_values), 6),
                mean_wer=round(sum(wer_values) / len(wer_values), 6),
                mean_ioc_recall=round(sum(ioc_values) / len(ioc_values), 6),
                mean_latency_ms=round(sum(latency_values) / len(latency_values), 2),
                pack_footprint_mib=diag.footprint_mib,
                per_language_cer=per_lang_mean,
                per_sample=tuple(per_sample_rows),
                warnings=tuple(warnings),
                engine_provenance=provenance,
                source=QUALIFICATION_SOURCE,
                real_scans_executed=False,
            )
        )

    return tuple(scores)


DEFAULT_OCR_QUALIFICATION_SAMPLES: tuple[OcrPageSample, ...] = (
    OcrPageSample(
        sample_id="en_apt_report",
        language="en",
        script="Latin",
        reference_text=(
            "The threat actor exploited CVE-2025-10421 to deploy a PowerShell payload "
            "using T1059.001 and contacted hxxps://cdn.example-telemetry[.]net/update "
            "from 198.51.100.42 during the intrusion campaign."
        ),
        expected_iocs=(
            "CVE-2025-10421",
            "T1059.001",
            "hxxps://cdn.example-telemetry[.]net/update",
            "198.51.100.42",
        ),
        simulated_ocr_by_config={
            "eng": (
                "The threat actor exploited CVE-2025-10421 to deploy a PowerShell payload "
                "using T1059.001 and contacted hxxps://cdn.example-telemetry[.]net/update "
                "from 198.51.100.42 during the intrusion campaign."
            ),
            "eng+fra": (
                "The threat actor exploited CVE-2025-10421 to deploy a PowerShell payload "
                "using T1059.001 and contacted hxxps://cdn.example-telemetry[.]net/update "
                "from 198.51.100.42 during the intrusion campaign."
            ),
            "eng+fra+deu": (
                "The threat actor exploited CVE-2025-10421 to deploy a PowerShell payload "
                "using T1059.001 and contacted hxxps://cdn.example-telemetry[.]net/update "
                "from 198.51.100.42 during the intrusion campaign."
            ),
            "eng+fra+ukr+rus+pol": (
                "The threat actor exploited CVE-2025-10421 to deploy a PowerShell payload "
                "using T1059.001 and contacted hxxps://cdn.example-telemetry[.]net/update "
                "from 198.51.100.42 during the intrusion campaign."
            ),
        },
        simulated_latency_ms_by_config={
            "eng": 410.0,
            "eng+fra": 520.0,
            "eng+fra+deu": 610.0,
            "eng+fra+ukr+rus+pol": 980.0,
        },
        notes="Synthetic English CTI fixture with RFC 5737/2606 indicators.",
    ),
    OcrPageSample(
        sample_id="fr_ransomware_note",
        language="fr",
        script="Latin",
        reference_text=(
            "Le rapport décrit une campagne de sécurité ciblant le réseau et les données "
            "chiffrées après exploitation de CVE-2025-20814 via mail.exemple-securite[.]fr "
            "et le serveur 203.0.113.18."
        ),
        expected_iocs=(
            "CVE-2025-20814",
            "mail.exemple-securite[.]fr",
            "203.0.113.18",
        ),
        simulated_ocr_by_config={
            "eng": (
                "Le rapport decrit une campagne de securite ciblant le reseau et les donnees "
                "chiffrees apres exploitation de CVE-2025-20814 via mail.exemple-securite[.]fr "
                "et le serveur 203.0.113.18."
            ),
            "eng+fra": (
                "Le rapport décrit une campagne de sécurité ciblant le réseau et les données "
                "chiffrées après exploitation de CVE-2025-20814 via mail.exemple-securite[.]fr "
                "et le serveur 203.0.113.18."
            ),
            "eng+fra+deu": (
                "Le rapport décrit une campagne de sécurité ciblant le réseau et les données "
                "chiffrées après exploitation de CVE-2025-20814 via mail.exemple-securite[.]fr "
                "et le serveur 203.0.113.18."
            ),
            "eng+fra+ukr+rus+pol": (
                "Le rapport décrit une campagne de sécurité ciblant le réseau et les données "
                "chiffrées après exploitation de CVE-2025-20814 via mail.exemple-securite[.]fr "
                "et le serveur 203.0.113.18."
            ),
        },
        simulated_latency_ms_by_config={
            "eng": 430.0,
            "eng+fra": 540.0,
            "eng+fra+deu": 640.0,
            "eng+fra+ukr+rus+pol": 1020.0,
        },
        notes="Synthetic French CTI fixture testing acute/grave diacritics.",
    ),
    OcrPageSample(
        sample_id="de_phishing_advisory",
        language="de",
        script="Latin",
        reference_text=(
            "Die Schadsoftware nutzt T1566.001 für Phishing und überträgt größere "
            "Zugriffsdaten über portal.beispiel-sicherheit[.]de an 192.0.2.77."
        ),
        expected_iocs=(
            "T1566.001",
            "portal.beispiel-sicherheit[.]de",
            "192.0.2.77",
        ),
        simulated_ocr_by_config={
            "eng": (
                "Die Schadsoftware nutzt T1566.001 fur Phishing und ubertragt groBere "
                "Zugriffsdaten uber portal.beispiel-sicherheit[.]de an 192.0.2.77."
            ),
            "eng+fra": (
                "Die Schadsoftware nutzt T1566.001 fur Phishing und übertragt großere "
                "Zugriffsdaten über portal.beispiel-sicherheit[.]de an 192.0.2.77."
            ),
            "eng+fra+deu": (
                "Die Schadsoftware nutzt T1566.001 für Phishing und überträgt größere "
                "Zugriffsdaten über portal.beispiel-sicherheit[.]de an 192.0.2.77."
            ),
            "eng+fra+ukr+rus+pol": (
                "Die Schadsoftware nutzt T1566.001 für Phishing und uberträgt großere "
                "Zugriffsdaten über portal.beispiel-sicherheit[.]de an 192.0.2.77."
            ),
        },
        simulated_latency_ms_by_config={
            "eng": 420.0,
            "eng+fra": 530.0,
            "eng+fra+deu": 620.0,
            "eng+fra+ukr+rus+pol": 1000.0,
        },
        notes="Synthetic German CTI fixture testing umlauts and eszett.",
    ),
    OcrPageSample(
        sample_id="uk_ru_cyrillic_incident",
        language="uk",
        script="Cyrillic",
        reference_text=(
            "Зловмисники використали T1190 проти зовнішнього шлюзу та передали "
            "індикатори на update.example-cert[.]ua з адреси 198.51.100.90."
        ),
        expected_iocs=(
            "T1190",
            "update.example-cert[.]ua",
            "198.51.100.90",
        ),
        simulated_ocr_by_config={
            "eng": (
                "3noBMncHnKn BHKopncTanH T1190 npomH 3oBHwHboro wnro3y Ta nepegaJH "
                "iHgHKaTopH Ha update.example-cert[.]ua 3 agpecH 198.51.100.90."
            ),
            "eng+fra": (
                "3noBMncHnKn BHKopncTanH T1190 npomH 3oBHwHboro wnro3y Ta nepegaJH "
                "iHgHKaTopH Ha update.example-cert[.]ua 3 agpecH 198.51.100.90."
            ),
            "eng+fra+deu": (
                "3noBMncHnKn BHKopncTanH T1190 npomH 3oBHwHboro wnro3y Ta nepegaJH "
                "iHgHKaTopH Ha update.example-cert[.]ua 3 agpecH 198.51.100.90."
            ),
            "eng+fra+ukr+rus+pol": (
                "Зловмисники використали T1190 проти зовнішнього шлюзу та передали "
                "індикатори на update.example-cert[.]ua з адреси 198.51.100.90."
            ),
        },
        simulated_latency_ms_by_config={
            "eng": 460.0,
            "eng+fra": 580.0,
            "eng+fra+deu": 690.0,
            "eng+fra+ukr+rus+pol": 1060.0,
        },
        notes="Synthetic Ukrainian/Cyrillic CTI fixture demonstrating non-Latin OCR loss without ukr/rus.",
    ),
    OcrPageSample(
        sample_id="mixed_en_fr_uk_report",
        language="mixed",
        script="Mixed",
        reference_text=(
            "Observed CVE-2025-31102 targeting relay.example-cti[.]org. "
            "Résumé: données réseau compromises. "
            "Звіт: сервер 203.0.113.55 використовувався для керування."
        ),
        expected_iocs=(
            "CVE-2025-31102",
            "relay.example-cti[.]org",
            "203.0.113.55",
        ),
        simulated_ocr_by_config={
            "eng": (
                "Observed CVE-2025-31102 targeting relay.example-cti[.]org. "
                "Resume: donnees reseau compromises. "
                "3BiT: cepBep 203.0.113.55 BHKopncToByBaBcR gnr KepyBaHHr."
            ),
            "eng+fra": (
                "Observed CVE-2025-31102 targeting relay.example-cti[.]org. "
                "Résumé: données réseau compromises. "
                "3BiT: cepBep 203.0.113.55 BHKopncToByBaBcR gnr KepyBaHHr."
            ),
            "eng+fra+deu": (
                "Observed CVE-2025-31102 targeting relay.example-cti[.]org. "
                "Résumé: données réseau compromises. "
                "3BiT: cepBep 203.0.113.55 BHKopncToByBaBcR gnr KepyBaHHr."
            ),
            "eng+fra+ukr+rus+pol": (
                "Observed CVE-2025-31102 targeting relay.example-cti[.]org. "
                "Résumé: données réseau compromises. "
                "Звіт: сервер 203.0.113.55 використовувався для керування."
            ),
        },
        simulated_latency_ms_by_config={
            "eng": 490.0,
            "eng+fra": 600.0,
            "eng+fra+deu": 710.0,
            "eng+fra+ukr+rus+pol": 1120.0,
        },
        is_mixed=True,
        notes="Synthetic mixed-script CTI fixture combining English, French, and Ukrainian.",
    ),
)
