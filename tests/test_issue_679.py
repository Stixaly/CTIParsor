"""Tests for the offline multilingual OCR qualification model and CLI (#679)."""
from __future__ import annotations

import ast
import json
import subprocess
import sys
from dataclasses import FrozenInstanceError
from pathlib import Path

import pytest

from pipeline import ocr_qualification as oq

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "qualify_multilingual_ocr.py"


def _full_engine(**overrides: object) -> oq.OcrEngineMetadata:
    kwargs: dict[str, object] = {
        "engine": "tesseract",
        "version": "tesseract 5.5.0",
        "available": True,
        "installed_packs": tuple(oq.CANDIDATE_PACK_CATALOG.keys()),
        "leptonica_version": "leptonica-1.86.0",
        "tessdata_path": "/usr/share/tesseract-ocr/5/tessdata/",
        "pack_versions": {"eng": "measured_local_tessdata"},
    }
    kwargs.update(overrides)
    return oq.OcrEngineMetadata(**kwargs)  # type: ignore[arg-type]


# ── Module invariants ────────────────────────────────────────────────────────


def test_constants_and_no_top_level_error_classes() -> None:
    assert oq.QUALIFIED_DEFAULT_LANG == "eng"
    assert oq.AUTO_FALLBACK_LANG == "eng"
    assert set(oq.CANDIDATE_PACK_CATALOG) == {"eng", "fra", "deu", "spa", "ukr", "rus", "pol", "osd"}

    source = (ROOT / "pipeline" / "ocr_qualification.py").read_text(encoding="utf-8")
    tree = ast.parse(source)
    error_classes = [
        node.name
        for node in tree.body
        if isinstance(node, ast.ClassDef) and node.name.endswith(("Error", "Exception"))
    ]
    assert error_classes == []


def test_dataclasses_are_frozen_and_json_serializable() -> None:
    engine = _full_engine()
    req = oq.OcrConfigRequest(requested_langs="eng+fra")
    diag = oq.resolve_ocr_configuration(req, engine)
    scores = oq.evaluate_ocr_qualification(("eng",), oq.DEFAULT_OCR_QUALIFICATION_SAMPLES[:1], engine)

    with pytest.raises(FrozenInstanceError):
        engine.version = "other"  # type: ignore[misc]
    with pytest.raises(FrozenInstanceError):
        req.mode = "auto"  # type: ignore[misc]
    with pytest.raises(FrozenInstanceError):
        diag.status = "other"  # type: ignore[misc]
    with pytest.raises(FrozenInstanceError):
        scores[0].sample_count = 99  # type: ignore[misc]

    for obj in (engine, req, diag, oq.DEFAULT_OCR_QUALIFICATION_SAMPLES[0], scores[0]):
        payload = json.dumps(obj.to_dict())
        assert payload


# ── Core metrics ─────────────────────────────────────────────────────────────


def test_compute_cer() -> None:
    assert oq.compute_cer("", "") == 0.0
    assert oq.compute_cer("", "abc") == 1.0
    assert oq.compute_cer("alert", "alert") == 0.0
    assert oq.compute_cer("alert", "a1ert") == pytest.approx(0.2)
    assert oq.compute_cer("abcd", "ab") == pytest.approx(0.5)
    assert oq.compute_cer("ab", "abcd") == pytest.approx(1.0)


def test_compute_wer() -> None:
    assert oq.compute_wer("", "") == 0.0
    assert oq.compute_wer("", "token") == 1.0
    assert oq.compute_wer("one two three", "one   two three") == 0.0
    assert oq.compute_wer("one two three four", "one two X four") == pytest.approx(0.25)
    assert oq.compute_wer("one two", "one two three") == pytest.approx(0.5)


def test_compute_ioc_recall() -> None:
    assert oq.compute_ioc_recall((), "any text") == 1.0
    assert oq.compute_ioc_recall(("  ",), "any text") == 1.0
    assert oq.compute_ioc_recall(
        ("CVE-2025-10421", "198.51.100.42", "T1059.001"),
        "observed cve-2025-10421 from 198.51.100.42",
    ) == pytest.approx(2 / 3)
    assert oq.compute_ioc_recall(("198.51.100.42",), "nothing here") == 0.0


def test_estimate_pack_footprint_mib() -> None:
    expected = round(
        oq.CANDIDATE_PACK_CATALOG["eng"]["footprint_mib"]
        + oq.CANDIDATE_PACK_CATALOG["fra"]["footprint_mib"],
        2,
    )
    assert oq.estimate_pack_footprint_mib("eng+fra+eng") == expected
    assert oq.estimate_pack_footprint_mib(["eng", "fra", "unknown_pack"]) == expected
    assert oq.estimate_pack_footprint_mib("eng+fra", catalog={"eng": {"footprint_mib": 1.5}}) == 1.5


# ── Resolution diagnostics ───────────────────────────────────────────────────


def test_explicit_resolution_never_calls_detect_language(monkeypatch: pytest.MonkeyPatch) -> None:
    import pipeline.language as lang_mod

    def _boom(*args: object, **kwargs: object) -> None:
        raise AssertionError("explicit mode must not invoke pipeline.language.detect_language")

    monkeypatch.setattr(lang_mod, "detect_language", _boom)

    diag = oq.resolve_ocr_configuration(
        oq.OcrConfigRequest(requested_langs="eng+fra", mode="explicit"),
        _full_engine(),
        sample_text="Le rapport décrit une campagne de sécurité.",
    )
    assert diag.status == "resolved"
    assert diag.resolved_langs == "eng+fra"
    assert diag.resolved_packs == ("eng", "fra")
    assert diag.missing_packs == ()
    assert diag.auto_language_used is False
    assert diag.fallback_used is False


def test_missing_engine_diagnostic() -> None:
    diag = oq.resolve_ocr_configuration(
        oq.OcrConfigRequest(requested_langs="eng+fra", mode="explicit"),
        oq.OcrEngineMetadata(engine="tesseract", version="unavailable", available=False),
    )
    assert diag.status == "engine_missing"
    assert diag.resolved_langs is None
    assert diag.resolved_packs == ()
    assert diag.missing_packs == ("eng", "fra")
    assert diag.footprint_mib == 0.0
    assert any("unavailable" in w for w in diag.warnings)


def test_partial_and_complete_missing_pack_diagnostics() -> None:
    engine = _full_engine(installed_packs=("eng", "fra"))

    partial = oq.resolve_ocr_configuration(
        oq.OcrConfigRequest(requested_langs="eng+fra+ukr+jpn", mode="explicit"),
        engine,
    )
    assert partial.status == "partial_packs_missing"
    assert partial.resolved_langs == "eng+fra"
    assert partial.resolved_packs == ("eng", "fra")
    assert partial.missing_packs == ("ukr", "jpn")
    assert any("ukr, jpn" in w for w in partial.warnings)

    complete = oq.resolve_ocr_configuration(
        oq.OcrConfigRequest(requested_langs="jpn+ara", mode="explicit"),
        engine,
    )
    assert complete.status == "all_packs_missing"
    assert complete.resolved_langs is None
    assert complete.resolved_packs == ()
    assert complete.missing_packs == ("jpn", "ara")
    assert complete.footprint_mib == 0.0


def test_mixed_script_warning_for_single_language_config() -> None:
    mixed_text = (
        "Observed CVE-2025-31102 targeting relay.example-cti[.]org. "
        "Звіт: сервер 203.0.113.55 використовувався для керування."
    )
    diag = oq.resolve_ocr_configuration(
        oq.OcrConfigRequest(requested_langs="eng", mode="explicit"),
        _full_engine(),
        sample_text=mixed_text,
    )
    assert diag.mixed_document is True
    assert set(diag.detected_scripts) == {"Cyrillic", "Latin"}
    assert any("Mixed-script" in w for w in diag.warnings)
    assert any("Cyrillic" in w for w in diag.warnings)


def test_auto_mode_disabled_falls_back_without_calling_detect_language(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import pipeline.language as lang_mod

    def _boom(*args: object, **kwargs: object) -> None:
        raise AssertionError("disabled auto mode must not invoke detect_language")

    monkeypatch.setattr(lang_mod, "detect_language", _boom)

    diag = oq.resolve_ocr_configuration(
        oq.OcrConfigRequest(requested_langs="auto", mode="auto", allow_auto_language=False),
        _full_engine(),
        sample_text="Le rapport décrit une campagne de sécurité.",
    )
    assert diag.status == "auto_fallback_disabled"
    assert diag.resolved_langs == "eng"
    assert diag.auto_language_used is False
    assert diag.fallback_used is True


def test_auto_mode_enabled_resolves_and_falls_back() -> None:
    fr_text = (
        "Le rapport décrit une campagne de sécurité ciblant le réseau et les données "
        "chiffrées après exploitation de la faille sur le serveur."
    )
    resolved = oq.resolve_ocr_configuration(
        oq.OcrConfigRequest(requested_langs="auto", mode="auto", allow_auto_language=True),
        _full_engine(),
        sample_text=fr_text,
    )
    assert resolved.status == "auto_resolved"
    assert resolved.resolved_langs == "fra"
    assert resolved.detected_language == "fr"
    assert resolved.auto_language_used is True
    assert resolved.fallback_used is False

    # Missing detected pack falls back deterministically to AUTO_FALLBACK_LANG.
    missing_pack = oq.resolve_ocr_configuration(
        oq.OcrConfigRequest(requested_langs="auto", mode="auto", allow_auto_language=True),
        _full_engine(installed_packs=("eng",)),
        sample_text=fr_text,
    )
    assert missing_pack.status == "auto_fallback_pack_missing"
    assert missing_pack.resolved_langs == "eng"
    assert missing_pack.missing_packs == ("fra",)
    assert missing_pack.fallback_used is True

    # Short IoC-only text falls back deterministically due to low confidence / unknown.
    low_conf = oq.resolve_ocr_configuration(
        oq.OcrConfigRequest(requested_langs="auto", mode="auto", allow_auto_language=True),
        _full_engine(),
        sample_text="198.51.100.42",
    )
    assert low_conf.status == "auto_fallback_low_confidence"
    assert low_conf.resolved_langs == "eng"
    assert low_conf.fallback_used is True
    assert low_conf.auto_language_used is True

    # Blank sample text skips detect_language and falls back deterministically.
    blank = oq.resolve_ocr_configuration(
        oq.OcrConfigRequest(requested_langs="auto", mode="auto", allow_auto_language=True),
        _full_engine(),
        sample_text="   ",
    )
    assert blank.status == "auto_fallback_low_confidence"
    assert blank.auto_language_used is False
    assert blank.fallback_used is True


def test_auto_mode_enabled_mixed_document() -> None:
    mixed = oq.DEFAULT_OCR_QUALIFICATION_SAMPLES[-1].reference_text
    diag = oq.resolve_ocr_configuration(
        oq.OcrConfigRequest(requested_langs="auto", mode="auto", allow_auto_language=True),
        _full_engine(),
        sample_text=mixed,
    )
    assert diag.auto_language_used is True
    assert diag.mixed_document is True
    assert diag.status in ("auto_resolved", "auto_fallback_low_confidence")
    assert diag.warnings


def test_resolve_validation_errors() -> None:
    with pytest.raises(ValueError):
        oq.resolve_ocr_configuration(
            oq.OcrConfigRequest(mode="invalid"),
            _full_engine(),
        )
    with pytest.raises(ValueError):
        oq.resolve_ocr_configuration(
            oq.OcrConfigRequest(mode="auto", auto_min_confidence=1.5),
            _full_engine(),
        )
    with pytest.raises(ValueError):
        oq.resolve_ocr_configuration(
            oq.OcrConfigRequest(requested_langs=" + ", mode="explicit"),
            _full_engine(),
        )


# ── Evaluation harness ───────────────────────────────────────────────────────


def test_evaluate_ocr_qualification_provenance_and_tradeoffs() -> None:
    engine = _full_engine()
    scores = oq.evaluate_ocr_qualification(
        ("eng", "eng+fra", "eng+fra+ukr+rus+pol", "eng+fra+jpn"),
        oq.DEFAULT_OCR_QUALIFICATION_SAMPLES,
        engine,
    )
    by_cfg = {s.config_langs: s for s in scores}

    for score in scores:
        assert score.source == "synthetic_offline_fixture"
        assert score.real_scans_executed is False
        assert score.engine_provenance["engine"] == "tesseract"
        assert score.engine_provenance["version"] == "tesseract 5.5.0"

    assert by_cfg["eng"].mean_cer is not None
    assert by_cfg["eng+fra+ukr+rus+pol"].mean_cer is not None
    assert by_cfg["eng+fra+ukr+rus+pol"].mean_cer < by_cfg["eng"].mean_cer
    assert by_cfg["eng+fra+ukr+rus+pol"].pack_footprint_mib > by_cfg["eng"].pack_footprint_mib

    partial = by_cfg["eng+fra+jpn"]
    assert partial.status == "partial_packs_missing"
    assert partial.resolved_langs == "eng+fra"
    assert partial.missing_packs == ("jpn",)
    assert partial.per_sample[0]["hypothesis_source"] == "resolved_config"


def test_evaluate_ocr_qualification_engine_missing() -> None:
    scores = oq.evaluate_ocr_qualification(
        ("eng",),
        oq.DEFAULT_OCR_QUALIFICATION_SAMPLES,
        oq.OcrEngineMetadata(available=False),
    )
    assert scores[0].status == "engine_missing"
    assert scores[0].mean_cer is None
    assert scores[0].per_sample == ()
    assert scores[0].real_scans_executed is False


# ── CLI subprocess execution ─────────────────────────────────────────────────


def test_cli_help_json_and_outputs(tmp_path: Path) -> None:
    help_proc = subprocess.run(
        [sys.executable, str(SCRIPT), "--help"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert help_proc.returncode == 0
    assert "--installed-packs" in help_proc.stdout
    assert "--out-json" in help_proc.stdout
    assert "--out-md" in help_proc.stdout

    out_json = tmp_path / "ocr.json"
    out_md = tmp_path / "ocr.md"
    proc = subprocess.run(
        [
            sys.executable,
            str(SCRIPT),
            "--json",
            "--out-json",
            str(out_json),
            "--out-md",
            str(out_md),
            "--installed-packs",
            "eng,fra,ukr,rus,pol",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    data = json.loads(proc.stdout)
    assert data["issue"] == 679
    assert data["source"] == "synthetic_offline_fixture"
    assert data["real_scans_executed"] is False
    assert data["ocr_lang_default_changed"] is False
    assert data["runtime_ocr_lang_default"] == "auto"

    by_cfg = {row["config_langs"]: row for row in data["scores"]}
    assert by_cfg["eng+fra+deu"]["status"] == "partial_packs_missing"
    assert by_cfg["eng+fra+deu"]["missing_packs"] == ["deu"]
    assert by_cfg["eng+fra+jpn"]["status"] == "partial_packs_missing"
    assert by_cfg["eng+fra+jpn"]["missing_packs"] == ["jpn"]

    assert json.loads(out_json.read_text(encoding="utf-8")) == data
    md_text = out_md.read_text(encoding="utf-8")
    assert "# Multilingual OCR Qualification Report (#679)" in md_text
    assert "Real scans executed" in md_text
