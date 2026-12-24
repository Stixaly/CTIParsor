"""Unit and CLI tests for offline language detection and scope warnings (#685, #1389)."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from evaluation.language_bench import (
    DEFAULT_LANGUAGE_FIXTURES,
    render_benchmark_markdown,
    run_language_benchmark,
)
from pipeline.language import (
    DEFAULT_METHOD,
    MIXED_LANGUAGE,
    UNKNOWN_LANGUAGE,
    detect_language,
)

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "benchmark_language_detection.py"


def _fixture_text(fixture_id: str) -> str:
    for item in DEFAULT_LANGUAGE_FIXTURES:
        if item.fixture_id == fixture_id:
            return item.text
    raise AssertionError(f"missing fixture: {fixture_id}")


@pytest.mark.parametrize(
    ("fixture_id", "expected_lang"),
    [
        ("clean_en", "en"),
        ("clean_fr", "fr"),
        ("clean_de", "de"),
        ("clean_es", "es"),
        ("clean_ru", "ru"),
        ("clean_zh", "zh"),
    ],
)
def test_clean_language_detection(fixture_id: str, expected_lang: str):
    text = _fixture_text(fixture_id)
    result = detect_language(text)

    assert result.language == expected_lang
    assert result.method == DEFAULT_METHOD
    assert result.is_unknown is False
    assert result.is_mixed is False
    assert result.is_short is False
    assert result.is_poor_ocr is False
    assert result.refused is False
    assert result.fallback_used is False
    assert result.fallback_reason is None
    assert result.confidence > 0.5

    if expected_lang == "en":
        assert result.warnings == ()
    else:
        assert result.warnings
        assert any("English" in warning for warning in result.warnings)


@pytest.mark.parametrize(
    ("text", "expected_lang"),
    [
        (
            "Команда реагування зафіксувала шкідливе програмне забезпечення на серверах "
            "організації та дослідила індикатори компрометації мережі.",
            "uk",
        ),
        (
            "今回のサイバー攻撃では、攻撃者が侵害したサーバーにマルウェアを展開し、"
            "継続的な通信を行っていることが確認されました。",
            "ja",
        ),
        (
            "이번 침해 사고에서 공격자는 감염된 서버에 악성코드를 배포하고 내부 네트워크를 "
            "지속적으로 탐색한 것으로 확인되었습니다.",
            "ko",
        ),
        (
            "رصد فريق الاستجابة للحوادث حملة هجمات إلكترونية استهدفت الخوادم الداخلية "
            "واستخدمت برمجيات خبيثة للحفاظ على الاتصال المستمر.",
            "ar",
        ),
    ],
)
def test_additional_non_latin_scripts(text: str, expected_lang: str):
    result = detect_language(text)
    assert result.language == expected_lang
    assert result.refused is False
    assert result.warnings


def test_short_text_and_indeterminate_ocr_return_unknown():
    for text in ("", "   \r\n  ", _fixture_text("short_ocr_excerpt"), _fixture_text("ioc_only_block")):
        result = detect_language(text)
        assert result.language == UNKNOWN_LANGUAGE
        assert result.is_unknown is True
        assert result.is_short is True
        assert result.refused is False
        assert result.confidence <= 0.30
        assert result.warnings
        assert any("English" in warning for warning in result.warnings)


def test_poor_ocr_returns_unknown_with_flag():
    text = _fixture_text("poor_ocr_garbled")
    result = detect_language(text)

    assert result.language == UNKNOWN_LANGUAGE
    assert result.is_unknown is True
    assert result.is_poor_ocr is True
    assert result.confidence <= 0.30
    assert result.refused is False
    assert any("#679" in warning for warning in result.warnings)


def test_en_report_with_fr_excerpt_and_exact_offsets():
    text = _fixture_text("en_with_fr_excerpt")
    result = detect_language(text)

    assert result.language == "en"
    assert result.is_mixed is False
    assert "fr" in result.secondary_languages
    assert result.refused is False
    assert result.warnings
    assert any("fr" in warning for warning in result.warnings)

    fr_spans = [span for span in result.segments if span.language == "fr"]
    assert len(fr_spans) == 1
    fr_text = text[fr_spans[0].start : fr_spans[0].end]
    assert fr_text.startswith("Note d’alerte interne")
    assert "sauvegarde pendant la nuit." in fr_text

    # Every span slice matches the untouched original string.
    for span in result.segments:
        assert 0 <= span.start < span.end <= len(text)
        assert text[span.start : span.end]


def test_fr_report_with_en_table_and_exact_offsets():
    text = _fixture_text("fr_with_en_table")
    result = detect_language(text)

    assert result.language == "fr"
    assert "en" in result.secondary_languages
    assert result.refused is False
    assert result.warnings

    en_spans = [span for span in result.segments if span.language == "en"]
    assert len(en_spans) == 1
    en_text = text[en_spans[0].start : en_spans[0].end]
    assert en_text.startswith("| Indicator | Type | Description |")
    assert "Command and control server" in en_text

    for span in result.segments:
        assert 0 <= span.start < span.end <= len(text)
        assert text[span.start : span.end]


def test_balanced_mixed_en_fr_preserves_shares_in_to_dict():
    text = _fixture_text("mixed_en_fr")
    result = detect_language(text)

    assert result.language == MIXED_LANGUAGE
    assert result.is_mixed is True
    assert set(result.secondary_languages) == {"en", "fr"}
    assert result.refused is False
    assert result.warnings
    assert any("Mixed-language" in warning for warning in result.warnings)

    payload = result.to_dict()
    assert payload["language"] == MIXED_LANGUAGE
    assert payload["is_mixed"] is True
    assert payload["refused"] is False
    assert set(payload["language_shares"].keys()) == {"en", "fr"}
    assert abs(sum(payload["language_shares"].values()) - 1.0) <= 0.001
    assert isinstance(payload["segments"], list)
    assert payload["segments"]


def test_source_text_immutability_with_crlf_accents_and_typographic_apostrophes():
    text = (
        "L’équipe d’analyse a détecté une activité suspecte sur le réseau interne.\r\n"
        "Les journaux confirment l'utilisation de scripts chiffrés par la menace.\r\n"
        "\r\n"
        "| Indicator | Type | Description |\r\n"
        "| --- | --- | --- |\r\n"
        "| 198.51.100.44 | IPv4 | Observed command and control server endpoint |"
    )
    snapshot = str(text)
    result = detect_language(text)

    assert text == snapshot
    reconstructed = [text[span.start : span.end] for span in result.segments]
    assert len(reconstructed) == 2
    assert "L’équipe" in reconstructed[0]
    assert "l'utilisation" in reconstructed[0]
    assert "\r\n" in reconstructed[0]
    assert reconstructed[1].startswith("| Indicator |")


def test_unavailable_optional_backend_falls_back_cleanly():
    text = _fixture_text("clean_fr")
    result = detect_language(text, detector_backend="langdetect")

    assert result.language == "fr"
    assert result.method == DEFAULT_METHOD
    assert result.fallback_used is True
    assert result.fallback_reason is not None
    assert "langdetect" in result.fallback_reason
    assert result.refused is False
    assert any("fallback" in warning.lower() for warning in result.warnings)


def test_script_only_ablation_differs_from_builtin():
    result = detect_language(_fixture_text("clean_en"), detector_backend="script_only")
    assert result.method == "script_only"
    assert result.language == UNKNOWN_LANGUAGE
    assert result.is_unknown is True
    assert result.refused is False


def test_benchmark_runner_and_markdown():
    report = run_language_benchmark(repeats=2)
    assert report["fixture_count"] == 12
    assert report["repeats"] == 2

    builtin = next(b for b in report["backends"] if b["method"] == DEFAULT_METHOD)
    script_only = next(b for b in report["backends"] if b["method"] == "script_only")

    assert builtin["global_accuracy"] == 1.0
    assert builtin["local_span_accuracy"] == 1.0
    assert builtin["offset_preservation_rate"] == 1.0
    assert builtin["avg_ms"] >= 0.0
    assert builtin["p95_ms"] >= 0.0
    assert builtin["peak_memory_kib"] > 0.0
    assert script_only["global_accuracy"] < builtin["global_accuracy"]

    markdown = render_benchmark_markdown(report)
    assert "trigram_stopword_v1" in markdown
    assert "script_only" in markdown
    assert "Optional Third-Party Detectors" in markdown

    with pytest.raises(ValueError, match="repeats"):
        run_language_benchmark(repeats=0)


def test_cli_detect_file_and_benchmark_subprocess(tmp_path: Path):
    sample = tmp_path / "sample_fr.txt"
    original = _fixture_text("clean_fr")
    sample.write_text(original, encoding="utf-8")

    detect_proc = subprocess.run(
        [sys.executable, str(SCRIPT), "--detect-file", str(sample), "--backend", "lingua"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert detect_proc.returncode == 0, detect_proc.stderr
    detect_payload = json.loads(detect_proc.stdout)
    assert detect_payload["language"] == "fr"
    assert detect_payload["fallback_used"] is True
    assert detect_payload["refused"] is False
    assert sample.read_text(encoding="utf-8") == original

    missing_proc = subprocess.run(
        [sys.executable, str(SCRIPT), "--detect-file", str(tmp_path / "does_not_exist.txt")],
        capture_output=True,
        text=True,
        check=False,
    )
    assert missing_proc.returncode == 1

    out_json = tmp_path / "bench.json"
    out_md = tmp_path / "bench.md"
    bench_proc = subprocess.run(
        [
            sys.executable,
            str(SCRIPT),
            "--repeats",
            "2",
            "--out-json",
            str(out_json),
            "--out-md",
            str(out_md),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert bench_proc.returncode == 0, bench_proc.stderr
    assert out_json.is_file()
    assert out_md.is_file()
    bench_payload = json.loads(out_json.read_text(encoding="utf-8"))
    assert bench_payload["fixture_count"] == 12
    assert "Language Detection Benchmark Summary" in out_md.read_text(encoding="utf-8")
