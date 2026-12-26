"""Deterministic offline benchmark harness for language detection (#685, #1389).

Evaluates built-in language detection backends (``trigram_stopword_v1``,
``stopword_only``, ``script_only``) and probes optional third-party libraries
(``langdetect``, ``lingua``) without requiring network access or modifying
source text.
"""
from __future__ import annotations

import importlib.util
import math
import time
import tracemalloc
from dataclasses import dataclass
from typing import Any

from pipeline.language import DEFAULT_METHOD, detect_language

OPTIONAL_BACKENDS: tuple[str, ...] = ("langdetect", "lingua")
BENCHMARK_BACKENDS: tuple[tuple[str, str], ...] = (
    ("builtin", DEFAULT_METHOD),
    ("stopword_only", "stopword_only"),
    ("script_only", "script_only"),
)


@dataclass(frozen=True)
class LanguageFixture:
    """Single deterministic test case for language detection evaluation."""

    fixture_id: str
    category: str
    text: str
    expected_language: str
    expected_local_languages: tuple[str, ...] = ()
    expect_short: bool | None = None
    expect_poor_ocr: bool | None = None
    description: str = ""


DEFAULT_LANGUAGE_FIXTURES: tuple[LanguageFixture, ...] = (
    LanguageFixture(
        fixture_id="clean_en",
        category="clean",
        text=(
            "During the observed intrusion campaign, the threat actor deployed a custom malware "
            "payload onto compromised enterprise servers. Network telemetry shows repeated command "
            "and control beacons toward hxxps://cdn[.]example[.]com/stage2 and 198.51.100.42 after "
            "exploiting CVE-2025-12345. Analysts confirmed persistence through technique T1053.005 "
            "and recorded the SHA-256 hash "
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 for triage."
        ),
        expected_language="en",
        description="Clean English CTI report with defanged IoCs and ATT&CK references.",
    ),
    LanguageFixture(
        fixture_id="clean_fr",
        category="clean",
        text=(
            "Au cours de la campagne d’intrusion observée, le groupe a déployé un logiciel "
            "malveillant sur les systèmes compromis de l'organisation. L'analyse du réseau montre "
            "des communications répétées vers hxxps://mise-a-jour[.]example[.]fr/api et "
            "203.0.113.10 après l'exploitation de CVE-2025-23456. Les équipes de sécurité n'ont "
            "pas constaté d'exfiltration massive, mais l'indicateur T1059.001 confirme que la "
            "menace utilisait des scripts pour maintenir l'accès sur le serveur interne."
        ),
        expected_language="fr",
        description="Clean French CTI report with straight and typographic apostrophes and IoCs.",
    ),
    LanguageFixture(
        fixture_id="clean_de",
        category="clean",
        text=(
            "Während der beobachteten Angriffskampagne setzte die Bedrohungsgruppe eine neue "
            "Schadsoftware auf den kompromittierten Systemen des Unternehmens ein. Die Analyse "
            "des Netzwerks zeigt wiederholte Verbindungen zu 192.0.2.55 sowie Hinweise auf die "
            "Ausnutzung von CVE-2025-34567. Ohne rechtzeitige Erkennung kann dieser Angriff zu "
            "einem vollständigen Verlust der Kontrolle über wichtige Server und Daten führen."
        ),
        expected_language="de",
        description="Clean German CTI report with umlauts and IoCs.",
    ),
    LanguageFixture(
        fixture_id="clean_es",
        category="clean",
        text=(
            "Durante la campaña de intrusión observada, el grupo de amenazas desplegó código "
            "malicioso en varios sistemas comprometidos de la red corporativa. El análisis del "
            "informe muestra conexiones persistentes hacia 198.51.100.88 y el uso de la técnica "
            "T1071.001 para mantener el control. Los indicadores de compromiso confirman que el "
            "ataque afectó también los datos almacenados en servidores internos."
        ),
        expected_language="es",
        description="Clean Spanish CTI report with accents and IoCs.",
    ),
    LanguageFixture(
        fixture_id="clean_ru",
        category="clean",
        text=(
            "В ходе наблюдаемой кампании злоумышленники развернули вредоносное программное "
            "обеспечение на скомпрометированных серверах организации. Анализ сетевого трафика "
            "выявил регулярные соединения с адресом 203.0.113.77 и эксплуатацию уязвимости "
            "CVE-2025-45678. Команда реагирования зафиксировала закрепление через технику "
            "T1053.005 и собрала ключевые индикаторы компрометации."
        ),
        expected_language="ru",
        description="Clean Russian CTI report in Cyrillic script.",
    ),
    LanguageFixture(
        fixture_id="clean_zh",
        category="clean",
        text=(
            "在本次观测到的入侵活动中，攻击组织在受影响的内部服务器上部署了定制恶意软件。"
            "网络流量分析显示，受害主机持续向 198.51.100.99 发起命令与控制连接，并利用 "
            "CVE-2025-56789 实现初始访问。安全团队已确认攻击者使用 T1059.001 执行脚本，"
            "并整理了相关的失陷指标用于后续排查和防御加固。"
        ),
        expected_language="zh",
        description="Clean Chinese CTI report in Han script.",
    ),
    LanguageFixture(
        fixture_id="en_with_fr_excerpt",
        category="local_excerpt",
        text=(
            "Threat analysts investigated a multi-stage intrusion affecting several regional "
            "endpoints across the corporate network. The threat actor initially gained access "
            "through a vulnerable public service and then executed living-off-the-land scripts "
            "under technique T1059.001 to stage additional tools in temporary directories.\r\n"
            "\r\n"
            "Further forensic triage identified persistent scheduled tasks, credential access "
            "attempts, and outbound encrypted beacons toward 198.51.100.14. Security teams "
            "isolated the compromised servers, rotated service credentials, and reviewed proxy "
            "logs to verify that no lateral movement reached the core database environment. "
            "Indicators from this investigation remain tracked under the ongoing incident "
            "response effort and were validated against endpoint telemetry.\r\n"
            "\r\n"
            "Note d’alerte interne : l’équipe a également observé une tentative de connexion "
            "suspecte sur le serveur de sauvegarde pendant la nuit."
        ),
        expected_language="en",
        expected_local_languages=("fr",),
        description="English report containing a short local French excerpt (#1389).",
    ),
    LanguageFixture(
        fixture_id="fr_with_en_table",
        category="local_excerpt",
        text=(
            "Le rapport décrit une campagne d’intrusion prolongée visant des infrastructures "
            "critiques et des postes d’administration. Les analystes ont observé plusieurs phases "
            "de reconnaissance, de persistance et de mouvement latéral sur le réseau interne.\n"
            "\n"
            "Les équipes de réponse à incident ont isolé les serveurs compromis, réinitialisé "
            "les comptes privilégiés et analysé les journaux système afin d’écarter toute "
            "exfiltration supplémentaire. L’ensemble des éléments techniques recueillis confirme "
            "que le groupe utilisait des scripts légitimes pour masquer son activité malveillante "
            "et retarder la détection par les outils de supervision. Les recommandations "
            "prioritaires incluent le durcissement des accès distants, la surveillance accrue "
            "des tâches planifiées et le blocage des domaines identifiés dans le tableau "
            "ci-dessous.\n"
            "\n"
            "| Indicator | Type | Description |\n"
            "| --- | --- | --- |\n"
            "| 198.51.100.23 | IPv4 | Command and control server observed in the campaign |"
        ),
        expected_language="fr",
        expected_local_languages=("en",),
        description="French report containing an English IoC/ATT&CK markdown table (#1389).",
    ),
    LanguageFixture(
        fixture_id="short_ocr_excerpt",
        category="short",
        text="Brief OCR note: see annex.",
        expected_language="unknown",
        expect_short=True,
        description="Short indeterminate OCR excerpt (#1389).",
    ),
    LanguageFixture(
        fixture_id="poor_ocr_garbled",
        category="poor_ocr",
        text=(
            "Th3 r3p0rt ||| ### 0cr_err x9z! q@w# 4tt4ck p4yl0ad m4lw4r3 "
            "~~ ^^ $$ __ b4d_sc4n 7y8u 1n7ru510n"
        ),
        expected_language="unknown",
        expect_poor_ocr=True,
        description="Garbled OCR passage with mixed alphanumeric noise and symbol artifacts (#679).",
    ),
    LanguageFixture(
        fixture_id="mixed_en_fr",
        category="mixed",
        text=(
            "During this intrusion campaign, the threat actor deployed a custom malware payload "
            "onto compromised servers and maintained command and control access through encrypted "
            "channels. Analysts observed persistent scheduled tasks and collected indicators for "
            "immediate defensive blocking across the enterprise network.\n"
            "\n"
            "Au cours de cette même campagne, le groupe a déployé un logiciel malveillant sur les "
            "serveurs compromis et a maintenu l’accès grâce à des communications chiffrées. Les "
            "analystes ont observé des tâches planifiées et ont rassemblé les indicateurs pour le "
            "blocage défensif sur l’ensemble du réseau."
        ),
        expected_language="mixed",
        expected_local_languages=("en", "fr"),
        description="Balanced bilingual EN/FR report exceeding the mixed threshold.",
    ),
    LanguageFixture(
        fixture_id="ioc_only_block",
        category="short",
        text=(
            "198.51.100.10\n"
            "203.0.113.20\n"
            "hxxps://evil[.]example[.]com/dropper.bin\n"
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\n"
            "CVE-2025-99999 T1059.001"
        ),
        expected_language="unknown",
        expect_short=True,
        description="IoC-only block containing no prose.",
    ),
)


def probe_optional_detectors() -> list[dict[str, Any]]:
    """Check whether optional third-party language detectors are installed."""
    results: list[dict[str, Any]] = []
    for name in OPTIONAL_BACKENDS:
        available = importlib.util.find_spec(name) is not None
        results.append(
            {
                "backend": name,
                "available": available,
                "status": "installed" if available else "unavailable (built-in fallback used)",
            }
        )
    return results


def _percentile_95(samples: list[float]) -> float:
    """Compute the 95th percentile from a non-empty list of latency samples (ms)."""
    ordered = sorted(samples)
    if len(ordered) == 1:
        return ordered[0]
    rank = 0.95 * (len(ordered) - 1)
    low = math.floor(rank)
    high = math.ceil(rank)
    if low == high:
        return ordered[low]
    frac = rank - low
    return ordered[low] + frac * (ordered[high] - ordered[low])


def _evaluate_backend(
    backend_arg: str,
    method_name: str,
    fixtures: tuple[LanguageFixture, ...],
    repeats: int,
) -> dict[str, Any]:
    """Run one backend across all fixtures and collect accuracy, offset, latency, and memory stats."""
    latencies_ms: list[float] = []
    total_chars = 0
    global_correct = 0
    local_total = 0
    local_correct = 0
    offset_checks = 0
    offset_passed = 0
    category_counts: dict[str, list[int]] = {}
    fixture_rows: list[dict[str, Any]] = []

    tracemalloc.start()
    try:
        for fixture in fixtures:
            result = None
            for _ in range(repeats):
                t0 = time.perf_counter()
                result = detect_language(fixture.text, detector_backend=backend_arg)
                elapsed_ms = (time.perf_counter() - t0) * 1000.0
                latencies_ms.append(elapsed_ms)
                total_chars += len(fixture.text)

            if result is None:
                raise RuntimeError("repeats must be >= 1")
            global_ok = result.language == fixture.expected_language
            if fixture.expect_short is not None:
                global_ok = global_ok and (result.is_short is fixture.expect_short)
            if fixture.expect_poor_ocr is not None:
                global_ok = global_ok and (result.is_poor_ocr is fixture.expect_poor_ocr)
            if global_ok:
                global_correct += 1

            cat_entry = category_counts.setdefault(fixture.category, [0, 0])
            cat_entry[1] += 1
            if global_ok:
                cat_entry[0] += 1

            # Offset preservation invariant.
            offset_ok = True
            for span in result.segments:
                offset_checks += 1
                if 0 <= span.start <= span.end <= len(fixture.text) and fixture.text[span.start : span.end]:
                    offset_passed += 1
                else:
                    offset_ok = False

            detected_local = {span.language for span in result.segments if span.language != "unknown"}
            if fixture.expected_local_languages:
                local_total += 1
                local_ok = set(fixture.expected_local_languages).issubset(detected_local)
                if local_ok:
                    local_correct += 1
            else:
                local_ok = True

            fixture_rows.append(
                {
                    "fixture_id": fixture.fixture_id,
                    "category": fixture.category,
                    "expected_language": fixture.expected_language,
                    "detected_language": result.language,
                    "confidence": result.confidence,
                    "is_short": result.is_short,
                    "is_poor_ocr": result.is_poor_ocr,
                    "is_mixed": result.is_mixed,
                    "secondary_languages": list(result.secondary_languages),
                    "detected_segment_languages": sorted(detected_local),
                    "expected_local_languages": list(fixture.expected_local_languages),
                    "global_ok": global_ok,
                    "local_ok": local_ok,
                    "offset_ok": offset_ok,
                    "refused": result.refused,
                    "warning_count": len(result.warnings),
                }
            )
        _, peak_bytes = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()

    total_time_s = sum(latencies_ms) / 1000.0
    category_accuracy = {
        cat: {
            "correct": pair[0],
            "total": pair[1],
            "accuracy": round(pair[0] / pair[1], 4) if pair[1] else 0.0,
        }
        for cat, pair in sorted(category_counts.items())
    }

    return {
        "backend": backend_arg,
        "method": method_name,
        "available": True,
        "fixture_count": len(fixtures),
        "repeats": repeats,
        "global_correct": global_correct,
        "global_accuracy": round(global_correct / len(fixtures), 4) if fixtures else 0.0,
        "category_accuracy": category_accuracy,
        "local_span_correct": local_correct,
        "local_span_total": local_total,
        "local_span_accuracy": round(local_correct / local_total, 4) if local_total else None,
        "offset_checks": offset_checks,
        "offset_passed": offset_passed,
        "offset_preservation_rate": round(offset_passed / offset_checks, 4) if offset_checks else None,
        "avg_ms": round(sum(latencies_ms) / len(latencies_ms), 4) if latencies_ms else 0.0,
        "p95_ms": round(_percentile_95(latencies_ms), 4) if latencies_ms else 0.0,
        "chars_per_sec": round(total_chars / total_time_s, 1) if total_time_s > 0.0 else 0.0,
        "peak_memory_kib": round(peak_bytes / 1024.0, 2),
        "fixtures": fixture_rows,
    }


def run_language_benchmark(
    repeats: int = 5,
    fixtures: tuple[LanguageFixture, ...] = DEFAULT_LANGUAGE_FIXTURES,
) -> dict[str, Any]:
    """Run the offline language detection benchmark across built-in backends.

    Args:
        repeats: Number of timing repetitions per fixture (minimum 1).
        fixtures: Fixture suite to evaluate; defaults to :data:`DEFAULT_LANGUAGE_FIXTURES`.

    Returns:
        JSON-serializable benchmark report dictionary.
    """
    if repeats < 1:
        raise ValueError("repeats must be >= 1")

    backends = [
        _evaluate_backend(backend_arg, method_name, fixtures, repeats)
        for backend_arg, method_name in BENCHMARK_BACKENDS
    ]
    return {
        "benchmark": "language_detection_685",
        "fixture_count": len(fixtures),
        "repeats": repeats,
        "backends": backends,
        "optional_detectors": probe_optional_detectors(),
    }


def _percent(rate: float | None) -> str:
    """A rate as a percentage; None is a rate nothing was measured for, not a full score (#1631)."""
    return "not measured" if rate is None else f"{rate * 100:.1f}%"


def render_benchmark_markdown(report: dict[str, Any]) -> str:
    """Render a benchmark report dictionary as a concise Markdown summary."""
    lines: list[str] = [
        "## Language Detection Benchmark Summary",
        "",
        f"- Fixtures: {report['fixture_count']}",
        f"- Repeats per fixture: {report['repeats']}",
        "",
        "### Backend Comparison",
        "",
        "| Backend | Global Acc | Local Span Acc | Offset Invariant | Avg ms | P95 ms | Chars/sec | Peak KiB |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]

    for row in report["backends"]:
        global_pct = f"{row['global_correct']}/{row['fixture_count']} ({row['global_accuracy'] * 100:.1f}%)"
        local_pct = f"{row['local_span_correct']}/{row['local_span_total']} ({_percent(row['local_span_accuracy'])})"
        offset_pct = f"{row['offset_passed']}/{row['offset_checks']} ({_percent(row['offset_preservation_rate'])})"
        lines.append(
            f"| `{row['method']}` | {global_pct} | {local_pct} | {offset_pct} | "
            f"{row['avg_ms']:.4f} | {row['p95_ms']:.4f} | {row['chars_per_sec']:.1f} | {row['peak_memory_kib']:.2f} |"
        )

    lines.extend(["", "### Per-Category Accuracy (`trigram_stopword_v1`)", ""])
    builtin = next((b for b in report["backends"] if b["method"] == DEFAULT_METHOD), report["backends"][0])
    lines.append("| Category | Correct / Total | Accuracy |")
    lines.append("| --- | ---: | ---: |")
    for cat, stats in builtin["category_accuracy"].items():
        lines.append(f"| `{cat}` | {stats['correct']}/{stats['total']} | {stats['accuracy'] * 100:.1f}% |")

    lines.extend(["", "### Optional Third-Party Detectors", ""])
    lines.append("| Detector | Available | Status |")
    lines.append("| --- | --- | --- |")
    for probe in report["optional_detectors"]:
        lines.append(f"| `{probe['backend']}` | `{probe['available']}` | {probe['status']} |")

    lines.append("")
    return "\n".join(lines)
