#!/usr/bin/env python3
"""Inspect standalone EML, Slack JSON, and Teams JSON/HTML ingestion (#1024)."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from pipeline.messaging_ingest import (  # noqa: E402
    MessagingIngestResult,
    build_demo_samples,
    ingest_messaging_bytes,
)


def _summarize_result(name: str, result: MessagingIngestResult) -> dict[str, Any]:
    """Build a structured inspection summary for a single parsed message export."""
    return {
        "sample": name,
        "format": result.format_name,
        "title": result.title,
        "x_source_published": result.x_source_published,
        "provenance_count": len(result.provenance),
        "attachment_count": len(result.attachments),
        "total_attachment_bytes": result.total_attachment_bytes,
        "attachments": [
            {
                "filename": att.filename,
                "content_type": att.content_type,
                "size_bytes": att.size_bytes,
                "nesting_depth": att.nesting_depth,
                "status": att.status,
                "reason": att.reason,
                "sha256_prefix": att.sha256[:12],
            }
            for att in result.attachments
        ],
        "warnings": list(result.warnings),
        "text_length": len(result.text),
    }


def _render_markdown(summaries: list[dict[str, Any]]) -> str:
    """Render inspection summaries as a compact Markdown table."""
    lines = [
        "# Messaging Ingestion Inspection (#1024)",
        "",
        "| Sample | Format | x_source_published | Provenance | Attachments | Att. Bytes | Warnings | Text Len |",
        "|---|---|---|---:|---:|---:|---:|---:|",
    ]
    for item in summaries:
        lines.append(
            f"| {item['sample']} | `{item['format']}` | `{item['x_source_published'] or 'none'}` "
            f"| {item['provenance_count']} | {item['attachment_count']} | {item['total_attachment_bytes']} "
            f"| {len(item['warnings'])} | {item['text_length']} |"
        )
    lines.append("")
    for item in summaries:
        if item["attachments"]:
            lines.append(f"## Quarantine Decisions — `{item['sample']}`")
            lines.append("")
            for att in item["attachments"]:
                lines.append(
                    f"- `{att['filename']}` (`{att['content_type']}`, {att['size_bytes']} B, "
                    f"depth={att['nesting_depth']}, sha256={att['sha256_prefix']}…): "
                    f"**{att['status']}** — {att['reason']}"
                )
            lines.append("")
        if item["warnings"]:
            lines.append(f"## Warnings — `{item['sample']}`")
            lines.append("")
            for warning in item["warnings"]:
                lines.append(f"- {warning}")
            lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def _render_text(summaries: list[dict[str, Any]]) -> str:
    """Render inspection summaries as readable plain text."""
    lines: list[str] = []
    for item in summaries:
        lines.append(
            f"[{item['sample']}] format={item['format']} "
            f"x_source_published={item['x_source_published'] or 'none'} "
            f"provenance={item['provenance_count']} "
            f"attachments={item['attachment_count']} "
            f"att_bytes={item['total_attachment_bytes']} "
            f"warnings={len(item['warnings'])} "
            f"text_length={item['text_length']}"
        )
        for att in item["attachments"]:
            lines.append(
                f"  attachment: {att['filename']} status={att['status']} "
                f"depth={att['nesting_depth']} bytes={att['size_bytes']} "
                f"sha256={att['sha256_prefix']}..."
            )
        for warning in item["warnings"]:
            lines.append(f"  warning: {warning}")
    return "\n".join(lines) + "\n"


def build_parser() -> argparse.ArgumentParser:
    """Build the CLI argument parser for ``inspect_messaging_ingest.py``."""
    parser = argparse.ArgumentParser(
        description="Inspect standalone EML, Slack JSON, and Teams JSON/HTML ingestion (#1024)."
    )
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--demo", action="store_true", help="Run against synthetic RFC 2606 demo payloads.")
    source.add_argument("--input", type=Path, help="Path to a messaging export file to inspect.")
    parser.add_argument(
        "--format",
        choices=("auto", "eml", "slack_json", "teams_json", "teams_html"),
        default="auto",
        help="Input format selector (default: auto).",
    )
    parser.add_argument("--json", action="store_true", help="Emit JSON output to stdout.")
    parser.add_argument("--out-json", type=Path, default=None, help="Write JSON summary report to this path.")
    parser.add_argument("--out-md", type=Path, default=None, help="Write Markdown summary report to this path.")
    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entry point."""
    parser = build_parser()
    args = parser.parse_args(argv)

    summaries: list[dict[str, Any]] = []
    try:
        if args.demo:
            samples = build_demo_samples()
            for name, payload in samples.items():
                result = ingest_messaging_bytes(payload, filename=f"demo.{name}", fmt="auto")
                summaries.append(_summarize_result(name, result))
        else:
            input_path: Path = args.input
            if not input_path.is_file():
                print(f"error: input file not found: {input_path}", file=sys.stderr)
                return 2
            raw_bytes = input_path.read_bytes()
            result = ingest_messaging_bytes(
                raw_bytes,
                filename=input_path.name,
                fmt=args.format,
            )
            summaries.append(_summarize_result(input_path.name, result))
    except (ValueError, TypeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    report = {"results": summaries}
    json_payload = json.dumps(report, indent=2, sort_keys=True) + "\n"
    md_payload = _render_markdown(summaries)

    if args.out_json is not None:
        args.out_json.parent.mkdir(parents=True, exist_ok=True)
        args.out_json.write_text(json_payload, encoding="utf-8")
    if args.out_md is not None:
        args.out_md.parent.mkdir(parents=True, exist_ok=True)
        args.out_md.write_text(md_payload, encoding="utf-8")

    if args.json:
        print(json_payload, end="")
    else:
        print(_render_text(summaries), end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
