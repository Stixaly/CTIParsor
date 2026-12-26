#!/usr/bin/env python3
"""Run the read-only TAXII 2.1 conformance suite and client interop checks (#701).

Usage:
    python scripts/check_taxii_conformance.py [--json] [--out-json PATH] [--out-md PATH]

Exits 0 only when every conformance and interoperability check passes.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from api.taxii_client import TaxiiResponseError, parse_taxii_collections, parse_taxii_discovery  # noqa: E402
from pipeline.taxii_readonly import (  # noqa: E402
    TAXII_MEDIA_TYPE,
    TaxiiConformanceResult,
    assess_taxii_deployment_option,
    build_conformance_server,
    run_taxii_conformance_suite,
)


def _run_client_interop_checks() -> list[TaxiiConformanceResult]:
    """Verify responses interoperate with api.taxii_client parsers."""
    server = build_conformance_server()
    headers = {
        "Authorization": "Bearer reader-beta",
        "Accept": TAXII_MEDIA_TYPE,
    }
    results: list[TaxiiConformanceResult] = []

    disc_resp = server.handle_request("GET", "/taxii2/", headers=headers)
    try:
        parsed_disc = parse_taxii_discovery(disc_resp.body)
        disc_ok = (
            disc_resp.status_code == 200
            and bool(parsed_disc.title)
            and parsed_disc.default is not None
            and parsed_disc.default in parsed_disc.api_roots
        )
        disc_actual = (
            f"title={parsed_disc.title!r}, default={parsed_disc.default!r}, "
            f"roots={len(parsed_disc.api_roots)}"
        )
    except TaxiiResponseError as exc:
        disc_ok = False
        disc_actual = f"TaxiiResponseError: {exc}"
    results.append(
        TaxiiConformanceResult(
            case_id="interop-parse-discovery",
            description="Discovery response parses cleanly with api.taxii_client.parse_taxii_discovery",
            passed=disc_ok,
            expected="valid TaxiiDiscovery with default in api_roots",
            actual=disc_actual,
        )
    )

    cols_resp = server.handle_request("GET", "/taxii2/api1/collections/", headers=headers)
    try:
        parsed_cols = parse_taxii_collections(cols_resp.body)
        cols_ok = (
            cols_resp.status_code == 200
            and [c.id for c in parsed_cols] == ["col-public", "col-restricted"]
            and all(c.can_read is True and c.can_write is False for c in parsed_cols)
        )
        cols_actual = f"ids={[c.id for c in parsed_cols]}, can_write={[c.can_write for c in parsed_cols]}"
    except TaxiiResponseError as exc:
        cols_ok = False
        cols_actual = f"TaxiiResponseError: {exc}"
    results.append(
        TaxiiConformanceResult(
            case_id="interop-parse-collections",
            description="Collections response parses cleanly with api.taxii_client.parse_taxii_collections",
            passed=cols_ok,
            expected="2 read-only TaxiiCollection entries (col-public, col-restricted)",
            actual=cols_actual,
        )
    )

    return results


def _render_markdown(
    results: list[TaxiiConformanceResult],
    assessment_dict: dict[str, object],
) -> str:
    passed = sum(1 for item in results if item.passed)
    total = len(results)
    lines = [
        "# TAXII 2.1 read-only conformance report (#701)",
        "",
        f"Summary: **{passed}/{total} passed**.",
        "",
        "| Case ID | Passed | Expected | Actual |",
        "|---|---|---|---|",
    ]
    for item in results:
        status = "PASS" if item.passed else "FAIL"
        lines.append(f"| `{item.case_id}` | {status} | {item.expected} | {item.actual} |")
    lines.extend(
        [
            "",
            "## Deployment assessment",
            "",
            f"- Recommended option: `{assessment_dict['recommended_option']}`",
            f"- External server + push client score: `{assessment_dict['external_server_score']}`",
            f"- Embedded read-only MVP score: `{assessment_dict['embedded_mvp_score']}`",
        ]
    )
    return "\n".join(lines) + "\n"


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run the standalone read-only TAXII 2.1 conformance and client interop checks (#701)."
    )
    parser.add_argument("--json", action="store_true", help="Print results as JSON to stdout.")
    parser.add_argument("--out-json", type=Path, help="Write JSON report to the given path.")
    parser.add_argument("--out-md", type=Path, help="Write Markdown report to the given path.")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    """Execute the conformance suite, optionally persist reports, and return exit code."""
    args = _parse_args(argv)
    results = [*run_taxii_conformance_suite(), *_run_client_interop_checks()]
    assessment = assess_taxii_deployment_option()
    passed = sum(1 for item in results if item.passed)
    total = len(results)
    all_passed = total > 0 and passed == total      # an empty suite checked nothing (#1667)

    report = {
        "total": total,
        "passed": passed,
        "failed": total - passed,
        "all_passed": all_passed,
        "results": [item.to_dict() for item in results],
        "assessment": assessment.to_dict(),
    }
    json_text = json.dumps(report, indent=2, sort_keys=True) + "\n"
    md_text = _render_markdown(results, assessment.to_dict())

    if args.out_json:
        args.out_json.parent.mkdir(parents=True, exist_ok=True)
        args.out_json.write_text(json_text, encoding="utf-8")
    if args.out_md:
        args.out_md.parent.mkdir(parents=True, exist_ok=True)
        args.out_md.write_text(md_text, encoding="utf-8")

    if args.json:
        sys.stdout.write(json_text)
    else:
        sys.stdout.write(md_text)

    return 0 if all_passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
