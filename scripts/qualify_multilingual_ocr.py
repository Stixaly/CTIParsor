#!/usr/bin/env python3
"""Offline multilingual OCR qualification harness CLI (#679).

Evaluates candidate Tesseract language pack configurations against curated
synthetic offline fixtures without modifying runtime OCR defaults. Real scanned
PDF benchmarks are NOT executed by this script.

Usage:
    python scripts/qualify_multilingual_ocr.py [--json] [--out-json PATH] [--out-md PATH]
        [--installed-packs eng,fra,deu,spa,ukr,rus,pol,osd]
"""
from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from pipeline.ocr_qualification import (
    CANDIDATE_PACK_CATALOG,
    DEFAULT_OCR_QUALIFICATION_SAMPLES,
    QUALIFICATION_SOURCE,
    OcrConfigRequest,
    OcrEngineMetadata,
    estimate_pack_footprint_mib,
    evaluate_ocr_qualification,
    resolve_ocr_configuration,
)

DEFAULT_CANDIDATE_CONFIGS: tuple[str, ...] = (
    "eng",
    "eng+fra",
    "eng+fra+deu",
    "eng+fra+ukr+rus+pol",
    "eng+fra+jpn",
)


def _probe_local_tesseract() -> dict[str, Any]:
    """Read-only probe of the local Tesseract binary and installed packs."""
    binary = shutil.which("tesseract")
    if binary is None:
        return {
            "available": False,
            "binary": None,
            "version": "unavailable",
            "leptonica_version": None,
            "tessdata_path": None,
            "installed_packs": [],
        }

    version = "unknown"
    leptonica_version: str | None = None
    try:
        proc = subprocess.run(
            [binary, "--version"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        lines = (proc.stdout or proc.stderr).splitlines()
        if lines:
            version = lines[0].strip()
        for line in lines[1:]:
            if "leptonica-" in line:
                leptonica_version = line.strip()
                break
    except (OSError, subprocess.SubprocessError):
        version = "probe_failed"

    tessdata_path: str | None = None
    installed_packs: list[str] = []
    try:
        langs_proc = subprocess.run(
            [binary, "--list-langs"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        raw_lines = [line.strip() for line in (langs_proc.stdout or "").splitlines() if line.strip()]
        if raw_lines and raw_lines[0].startswith("List of available languages"):
            header = raw_lines[0]
            if '"' in header:
                tessdata_path = header.split('"', 2)[1]
            installed_packs = sorted(raw_lines[1:])
        else:
            installed_packs = sorted(raw_lines)
    except (OSError, subprocess.SubprocessError):
        installed_packs = []

    return {
        "available": True,
        "binary": binary,
        "version": version,
        "leptonica_version": leptonica_version,
        "tessdata_path": tessdata_path,
        "installed_packs": installed_packs,
    }


def _build_report(installed_packs: tuple[str, ...]) -> dict[str, Any]:
    """Run candidate config scoring and diagnostic checks offline."""
    local_probe = _probe_local_tesseract()
    pack_versions = {
        pack: str(CANDIDATE_PACK_CATALOG[pack]["footprint_source"])
        for pack in installed_packs
        if pack in CANDIDATE_PACK_CATALOG
    }
    engine_meta = OcrEngineMetadata(
        engine="tesseract",
        version=str(local_probe["version"]),
        available=True,
        installed_packs=installed_packs,
        leptonica_version=local_probe["leptonica_version"],
        tessdata_path=local_probe["tessdata_path"],
        pack_versions=pack_versions,
    )

    scores = evaluate_ocr_qualification(
        DEFAULT_CANDIDATE_CONFIGS,
        DEFAULT_OCR_QUALIFICATION_SAMPLES,
        engine_meta,
    )

    mixed_sample = next(
        sample.reference_text for sample in DEFAULT_OCR_QUALIFICATION_SAMPLES if sample.is_mixed
    )
    french_sample = next(
        sample.reference_text
        for sample in DEFAULT_OCR_QUALIFICATION_SAMPLES
        if sample.language == "fr"
    )
    diagnostics = [
        {
            "case": "explicit_eng_fra_no_685",
            "diagnostic": resolve_ocr_configuration(
                OcrConfigRequest(requested_langs="eng+fra", mode="explicit"),
                engine_meta,
            ).to_dict(),
        },
        {
            "case": "engine_missing",
            "diagnostic": resolve_ocr_configuration(
                OcrConfigRequest(requested_langs="eng+fra", mode="explicit"),
                OcrEngineMetadata(engine="tesseract", version="unavailable", available=False),
            ).to_dict(),
        },
        {
            "case": "partial_missing_pack_jpn",
            "diagnostic": resolve_ocr_configuration(
                OcrConfigRequest(requested_langs="eng+fra+jpn", mode="explicit"),
                engine_meta,
            ).to_dict(),
        },
        {
            "case": "complete_missing_packs",
            "diagnostic": resolve_ocr_configuration(
                OcrConfigRequest(requested_langs="jpn+ara", mode="explicit"),
                engine_meta,
            ).to_dict(),
        },
        {
            "case": "mixed_script_warning_eng_only",
            "diagnostic": resolve_ocr_configuration(
                OcrConfigRequest(requested_langs="eng", mode="explicit"),
                engine_meta,
                sample_text=mixed_sample,
            ).to_dict(),
        },
        {
            "case": "auto_disabled_fallback",
            "diagnostic": resolve_ocr_configuration(
                OcrConfigRequest(requested_langs="auto", mode="auto", allow_auto_language=False),
                engine_meta,
                sample_text=french_sample,
            ).to_dict(),
        },
        {
            "case": "auto_enabled_french_sample",
            "diagnostic": resolve_ocr_configuration(
                OcrConfigRequest(requested_langs="auto", mode="auto", allow_auto_language=True),
                engine_meta,
                sample_text=french_sample,
            ).to_dict(),
        },
        {
            "case": "auto_enabled_low_confidence_fallback",
            "diagnostic": resolve_ocr_configuration(
                OcrConfigRequest(requested_langs="auto", mode="auto", allow_auto_language=True),
                engine_meta,
                sample_text="198.51.100.42",
            ).to_dict(),
        },
    ]

    footprint_catalog = {
        code: {
            **meta,
            "installed_locally": code in local_probe["installed_packs"],
            "configured_in_matrix": code in installed_packs,
        }
        for code, meta in CANDIDATE_PACK_CATALOG.items()
    }

    return {
        "issue": 679,
        "source": QUALIFICATION_SOURCE,
        "real_scans_executed": False,
        "ocr_lang_default_changed": False,
        "runtime_ocr_lang_default": "auto",
        "qualified_default_lang": "eng",
        "caveat": (
            "Offline synthetic fixtures only. Real scanned PDF benchmarks were NOT executed, "
            "and pipeline/stage1_ingestion.py (OCR_LANG_DEFAULT='auto') is unchanged."
        ),
        "engine_provenance": engine_meta.to_dict(),
        "local_environment_probe": local_probe,
        "sample_count": len(DEFAULT_OCR_QUALIFICATION_SAMPLES),
        "configured_total_footprint_mib": estimate_pack_footprint_mib(installed_packs),
        "scores": [score.to_dict() for score in scores],
        "diagnostics": diagnostics,
        "pack_catalog": footprint_catalog,
    }


def _fmt_float(value: float | None, digits: int = 4) -> str:
    if value is None:
        return "n/a"
    return f"{value:.{digits}f}"


def _render_markdown(report: dict[str, Any]) -> str:
    """Render the offline qualification report as concise Markdown tables."""
    probe = report["local_environment_probe"]
    eng = report["engine_provenance"]
    lines: list[str] = [
        "# Multilingual OCR Qualification Report (#679)",
        "",
        f"> **Caveat:** {report['caveat']}",
        "",
        f"- **Source:** `{report['source']}`",
        f"- **Real scans executed:** `{report['real_scans_executed']}`",
        f"- **Runtime `OCR_LANG_DEFAULT` changed:** `{report['ocr_lang_default_changed']}` "
        f"(remains `{report['runtime_ocr_lang_default']}` in `pipeline/stage1_ingestion.py`)",
        f"- **Engine provenance:** `{eng['engine']}` (`{eng['version']}`)",
        f"- **Local Leptonica:** `{probe['leptonica_version'] or 'unavailable'}`",
        f"- **Local installed packs:** `{', '.join(probe['installed_packs']) or 'none'}`",
        f"- **Matrix configured packs:** `{', '.join(eng['installed_packs']) or 'none'}`",
        f"- **Configured pack footprint:** `{report['configured_total_footprint_mib']:.2f} MiB`",
        "",
        "## Candidate Configuration Scores (Synthetic Offline Fixtures)",
        "",
        "| Config | Status | Resolved | Missing | Mean CER | Mean WER | IoC Recall | Latency (ms) | Footprint (MiB) |",
        "| --- | --- | --- | --- | ---: | ---: | ---: | ---: | ---: |",
    ]
    for row in report["scores"]:
        missing = ", ".join(row["missing_packs"]) if row["missing_packs"] else "-"
        resolved = row["resolved_langs"] or "none"
        lines.append(
            f"| `{row['config_langs']}` | `{row['status']}` | `{resolved}` | `{missing}` | "
            f"{_fmt_float(row['mean_cer'], 4)} | {_fmt_float(row['mean_wer'], 4)} | "
            f"{_fmt_float(row['mean_ioc_recall'], 4)} | {_fmt_float(row['mean_latency_ms'], 1)} | "
            f"{row['pack_footprint_mib']:.2f} |"
        )

    lines.extend([
        "",
        "## Resolution Diagnostic Matrix",
        "",
        "| Case | Status | Resolved | Missing | Auto #685 | Fallback | Mixed |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ])
    for item in report["diagnostics"]:
        diag = item["diagnostic"]
        missing = ", ".join(diag["missing_packs"]) if diag["missing_packs"] else "-"
        resolved = diag["resolved_langs"] or "none"
        lines.append(
            f"| `{item['case']}` | `{diag['status']}` | `{resolved}` | `{missing}` | "
            f"`{diag['auto_language_used']}` | `{diag['fallback_used']}` | `{diag['mixed_document']}` |"
        )
    return "\n".join(lines) + "\n"


def build_parser() -> argparse.ArgumentParser:
    """Build the command-line argument parser."""
    parser = argparse.ArgumentParser(
        description=(
            "Run the offline #679 multilingual OCR qualification harness against synthetic fixtures."
        )
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print the report as JSON instead of Markdown.",
    )
    parser.add_argument(
        "--out-json",
        type=Path,
        default=None,
        help="Optional path to write the JSON report.",
    )
    parser.add_argument(
        "--out-md",
        type=Path,
        default=None,
        help="Optional path to write the Markdown report.",
    )
    parser.add_argument(
        "--installed-packs",
        type=str,
        default=",".join(CANDIDATE_PACK_CATALOG.keys()),
        help=(
            "Comma-separated Tesseract packs simulated as installed "
            f"(default: {','.join(CANDIDATE_PACK_CATALOG.keys())})."
        ),
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """Execute the multilingual OCR qualification CLI."""
    parser = build_parser()
    args = parser.parse_args(argv)

    installed_packs = tuple(
        dict.fromkeys(part.strip() for part in args.installed_packs.split(",") if part.strip())
    )
    report = _build_report(installed_packs)
    markdown = _render_markdown(report)
    json_payload = json.dumps(report, indent=2, ensure_ascii=False) + "\n"

    if args.out_json is not None:
        args.out_json.parent.mkdir(parents=True, exist_ok=True)
        args.out_json.write_text(json_payload, encoding="utf-8")

    if args.out_md is not None:
        args.out_md.parent.mkdir(parents=True, exist_ok=True)
        args.out_md.write_text(markdown, encoding="utf-8")

    if args.json:
        print(json_payload, end="")
    else:
        print(markdown, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
