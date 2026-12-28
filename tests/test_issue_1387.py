# SPDX-FileCopyrightText: CTIParsor contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""Tests for the offline table-row file/hash grouping evaluation harness (#1387)."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from evaluation.table_file_hash_eval import (
    SOURCE_JSON_INPUT,
    SOURCE_SYNTHETIC,
    TableRow,
    _synthetic_hex,
    build_synthetic_table_fixtures,
    classify_header,
    evaluate_row,
    evaluate_rows,
    evaluate_table_file_hash,
    load_table_eval_input,
    normalize_name_cell,
    render_markdown_report,
    validate_hash_cell,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
CLI_SCRIPT = REPO_ROOT / "scripts" / "eval_table_file_hash.py"


def test_default_synthetic_report_invariants() -> None:
    """Default synthetic run achieves zero improper groupings and full stability."""
    report = evaluate_table_file_hash(seed=13)
    m = report.metrics

    assert report.dataset_source == SOURCE_SYNTHETIC
    assert report.real_pipeline_executed is False
    assert report.shuffled_order_stable is True
    assert m.total_rows == 20
    assert m.labelled_rows == 20
    assert m.correct_groupings == 12
    assert m.improper_groupings == 0
    assert m.missed_groupings == 0
    assert m.correct_separations == 7
    assert m.certificate_exclusions == 1
    assert m.missed_certificate_exclusions == 0
    assert m.improper_certificate_merges == 0
    assert m.duplicate_name_groups_checked == 1
    assert m.duplicate_name_improper_merges == 0
    assert m.orphan_ref_count == 0
    assert m.rebuild_unstable_count == 0
    assert m.grouping_precision == 1.0
    assert m.grouping_recall == 1.0
    assert m.ioc_recall_baseline == 1.0
    assert m.ioc_recall_grouped == 1.0
    assert m.ioc_recall_delta == 0.0
    assert m.grouped_file_object_count < m.baseline_file_object_count
    assert m.indicator_pattern_delta == m.grouped_indicator_patterns - m.baseline_indicator_patterns
    assert set(m.by_format) == {"csv", "xlsx", "pdf"}


def test_complete_rows_preserve_stix_and_cell_provenance() -> None:
    """Grouped SCOs carry name, lowercase hashes, STIX 2.1 fields, and verbatim provenance."""
    md5 = _synthetic_hex("prov-md5", 32)
    sha256 = _synthetic_hex("prov-sha256", 64)
    row = TableRow(
        row_id="r_complete",
        source_format="xlsx",
        source_file="appendix.xlsx",
        sheet_or_page="IoCs",
        row_index=7,
        headers=("Filename", "MD5", "SHA-256"),
        cells=("Stage2.exe", md5.upper(), sha256.upper()),
        gold_group_expected=True,
        gold_expected_name="Stage2.exe",
        gold_expected_hashes={"MD5": md5, "SHA-256": sha256},
        referenced_by_indicator=True,
    )
    decision = evaluate_row(row)
    assert decision.action == "grouped"
    assert decision.abstention_reason is None
    assert decision.gold_outcome == "correct_group"
    assert decision.orphan_refs == 0
    assert len(decision.file_objects) == 1

    sco = decision.file_objects[0]
    stix = sco.to_stix_dict()
    assert stix["type"] == "file"
    assert stix["spec_version"] == "2.1"
    assert stix["id"].startswith("file--")
    assert stix["name"] == "Stage2.exe"
    assert stix["hashes"] == {"MD5": md5, "SHA-256": sha256}
    assert sco.indicator_pattern() == f"[file:hashes.'SHA-256' = '{sha256}']"

    serialized = sco.to_dict()
    assert serialized["provenance"] == [
        {
            "source_file": "appendix.xlsx",
            "sheet_or_page": "IoCs",
            "row_index": 7,
            "col_index": 0,
            "header": "Filename",
            "raw_written_form": "Stage2.exe",
            "was_wrapped": False,
        },
        {
            "source_file": "appendix.xlsx",
            "sheet_or_page": "IoCs",
            "row_index": 7,
            "col_index": 1,
            "header": "MD5",
            "raw_written_form": md5.upper(),
            "was_wrapped": False,
        },
        {
            "source_file": "appendix.xlsx",
            "sheet_or_page": "IoCs",
            "row_index": 7,
            "col_index": 2,
            "header": "SHA-256",
            "raw_written_form": sha256.upper(),
            "was_wrapped": False,
        },
    ]


def test_duplicate_filename_different_hashes_never_merges() -> None:
    """Two rows sharing the same filename with different hashes emit distinct SCO IDs."""
    sha_1 = _synthetic_hex("dup-1", 64)
    sha_2 = _synthetic_hex("dup-2", 64)
    rows = [
        TableRow(
            row_id="dup_a",
            source_format="csv",
            source_file="dup.csv",
            sheet_or_page="s1",
            row_index=1,
            headers=("Name", "SHA-256"),
            cells=("svchost.exe", sha_1),
            gold_group_expected=True,
            referenced_by_indicator=True,
        ),
        TableRow(
            row_id="dup_b",
            source_format="csv",
            source_file="dup.csv",
            sheet_or_page="s1",
            row_index=2,
            headers=("Name", "SHA-256"),
            cells=("svchost.exe", sha_2),
            gold_group_expected=True,
            referenced_by_indicator=True,
        ),
    ]
    report = evaluate_rows(rows)
    assert report.metrics.duplicate_name_groups_checked == 1
    assert report.metrics.duplicate_name_improper_merges == 0
    assert report.metrics.grouped_file_object_count == 2
    ids = {o.sco_id for d in report.decisions for o in d.file_objects}
    assert len(ids) == 2


def test_missing_hash_is_never_fabricated() -> None:
    """Empty or placeholder hash cells stay omitted from file.hashes."""
    sha256 = _synthetic_hex("missing-md5-sha256", 64)
    row = TableRow(
        row_id="missing_md5",
        source_format="csv",
        source_file="f.csv",
        sheet_or_page="s1",
        row_index=1,
        headers=("Name", "MD5", "SHA-256"),
        cells=("beacon.exe", "-", sha256),
        gold_group_expected=True,
        gold_expected_hashes={"SHA-256": sha256},
    )
    decision = evaluate_row(row)
    assert decision.action == "grouped"
    assert list(decision.file_objects[0].hashes.keys()) == ["SHA-256"]


def test_wrapped_complete_and_truncated_hashes() -> None:
    """Complete wrapped hash normalizes cleanly; truncated wrapped hash abstains."""
    full_sha = _synthetic_hex("wrap-full", 64)
    wrapped = f"{full_sha[:32]}\n{full_sha[32:]}"
    algo, norm, reason, was_wrapped = validate_hash_cell(wrapped, "SHA-256")
    assert (algo, norm, reason, was_wrapped) == ("SHA-256", full_sha, None, True)

    truncated = f"{full_sha[:20]}\n{full_sha[20:40]}..."
    algo_t, norm_t, reason_t, wrapped_t = validate_hash_cell(truncated, "SHA-256")
    assert algo_t is None
    assert norm_t is None
    assert reason_t == "wrapped_incomplete_hash"
    assert wrapped_t is True

    name_norm, name_wrapped = normalize_name_cell("stage2_\npayload.dll")
    assert (name_norm, name_wrapped) == ("stage2_payload.dll", True)


@pytest.mark.parametrize(
    ("headers", "cells", "reliable", "expected_reason"),
    [
        (("Name", "MD5"), ("a.exe", _synthetic_hex("mismatch", 64)), True, "header_algorithm_mismatch"),
        (
            ("Name", "SHA-256", "SHA-256"),
            ("b.exe", _synthetic_hex("c1", 64), _synthetic_hex("c2", 64)),
            True,
            "conflicting_same_algo_hash",
        ),
        (
            ("Name", "Filename", "MD5"),
            ("one.exe", "two.exe", _synthetic_hex("cn", 32)),
            True,
            "contradictory_name_columns",
        ),
        (
            ("Name", "MD5", "SHA-256"),
            ("u.exe", _synthetic_hex("um", 32), _synthetic_hex("us", 64)),
            False,
            "unreliable_table_layout",
        ),
        (("Name", "MD5"), ("bad.exe", "gggg" + _synthetic_hex("bad", 28)), True, "invalid_hex_digest"),
    ],
)
def test_abstention_keeps_values_separate(
    headers: tuple[str, ...],
    cells: tuple[str, ...],
    reliable: bool,
    expected_reason: str,
) -> None:
    """Contradictory, malformed, or unreliable rows abstain and never merge."""
    row = TableRow(
        row_id=f"abstain_{expected_reason}",
        source_format="pdf",
        source_file="test.pdf",
        sheet_or_page="p1",
        row_index=1,
        headers=headers,
        cells=cells,
        reliable_table=reliable,
        gold_group_expected=False,
        gold_expected_abstain_reason=expected_reason,
    )
    decision = evaluate_row(row)
    assert decision.action == "abstained"
    assert decision.abstention_reason == expected_reason
    assert decision.gold_outcome == "correct_separate"
    assert all(not (o.name and o.hashes) for o in decision.file_objects)


def test_certificate_and_non_file_fingerprints_excluded() -> None:
    """X.509 thumbprints (#1379) and imphash/ja3 headers never enter file.hashes."""
    assert classify_header("X.509 Thumbprint") == "certificate"
    assert classify_header("Certificate SHA-256") == "certificate"
    assert classify_header("Imphash") == "non_file_fingerprint"
    assert classify_header("JA3 Fingerprint") == "non_file_fingerprint"

    cert_only = TableRow(
        row_id="cert_only",
        source_format="csv",
        source_file="certs.csv",
        sheet_or_page="s1",
        row_index=1,
        headers=("Subject", "Certificate Thumbprint"),
        cells=("Signer Corp", _synthetic_hex("cert-only", 40)),
        gold_is_certificate=True,
    )
    d_cert = evaluate_row(cert_only)
    assert d_cert.action == "excluded_certificate"
    assert d_cert.gold_outcome == "correct_certificate_exclusion"
    assert d_cert.file_objects == ()

    mixed = TableRow(
        row_id="file_plus_cert",
        source_format="xlsx",
        source_file="mix.xlsx",
        sheet_or_page="s1",
        row_index=2,
        headers=("Filename", "SHA-256", "X.509 Thumbprint", "Imphash"),
        cells=(
            "signed.exe",
            _synthetic_hex("signed-file", 64),
            _synthetic_hex("signed-cert", 40),
            _synthetic_hex("signed-imp", 32),
        ),
        gold_group_expected=True,
        gold_expected_hashes={"SHA-256": _synthetic_hex("signed-file", 64)},
    )
    d_mixed = evaluate_row(mixed)
    assert d_mixed.action == "grouped"
    assert list(d_mixed.file_objects[0].hashes.keys()) == ["SHA-256"]
    assert {v["reason"] for v in d_mixed.discarded_values} == {
        "certificate_thumbprint_excluded",
        "non_file_fingerprint_excluded",
    }


def test_zero_denominator_and_seed_determinism() -> None:
    """Empty row list reports not_measurable ratios; different seeds stay stable."""
    empty = evaluate_rows([])
    assert empty.metrics.grouping_precision is None
    assert empty.metrics.grouping_precision_status == "not_measurable"
    assert empty.metrics.grouping_recall is None
    assert empty.metrics.grouping_recall_status == "not_measurable"
    assert empty.metrics.object_reduction_ratio is None
    assert empty.shuffled_order_stable is True

    r1 = evaluate_table_file_hash(seed=7)
    r2 = evaluate_table_file_hash(seed=99)
    assert r1.metrics.to_dict() == r2.metrics.to_dict()
    assert r1.shuffled_order_stable is True
    assert r2.shuffled_order_stable is True
    assert "# Table-Row File/Hash Grouping Evaluation (#1387)" in render_markdown_report(r1)


def test_json_input_loader_and_validation(tmp_path: Path) -> None:
    """Valid JSON payloads load cleanly; malformed payloads raise ValueError."""
    fixtures = build_synthetic_table_fixtures()[:3]
    payload = {
        "dataset_name": "custom-mini",
        "metadata": {"origin": "unit-test"},
        "rows": [r.to_dict() for r in fixtures],
    }
    valid_path = tmp_path / "valid.json"
    valid_path.write_text(json.dumps(payload), encoding="utf-8")

    name, rows, meta = load_table_eval_input(valid_path)
    assert name == "custom-mini"
    assert len(rows) == 3
    assert meta == {"origin": "unit-test"}

    report = evaluate_table_file_hash(valid_path, seed=5)
    assert report.dataset_source == SOURCE_JSON_INPUT
    assert report.metrics.correct_groupings == 3

    bad_path = tmp_path / "bad.json"
    bad_payload = {"rows": [{"row_id": "x", "source_format": "csv", "headers": ["Name"], "cells": []}]}
    bad_path.write_text(json.dumps(bad_payload), encoding="utf-8")
    with pytest.raises(ValueError, match="headers length"):
        load_table_eval_input(bad_path)

    dup_path = tmp_path / "dup.json"
    dup_payload = {"rows": [fixtures[0].to_dict(), fixtures[0].to_dict()]}
    dup_path.write_text(json.dumps(dup_payload), encoding="utf-8")
    with pytest.raises(ValueError, match="duplicate row_id"):
        load_table_eval_input(dup_path)


def test_cli_outputs_and_exit_codes(tmp_path: Path) -> None:
    """CLI supports --json, --json-out, --markdown-out, --seed, and returns 2 on error."""
    json_out = tmp_path / "out.json"
    md_out = tmp_path / "out.md"

    ok = subprocess.run(
        [
            sys.executable,
            str(CLI_SCRIPT),
            "--seed",
            "17",
            "--json",
            "--json-out",
            str(json_out),
            "--markdown-out",
            str(md_out),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert ok.returncode == 0
    stdout_payload = json.loads(ok.stdout)
    assert stdout_payload["seed"] == 17
    assert stdout_payload["metrics"]["improper_groupings"] == 0
    assert json.loads(json_out.read_text(encoding="utf-8")) == stdout_payload
    assert md_out.read_text(encoding="utf-8").startswith("# Table-Row File/Hash Grouping Evaluation (#1387)")

    bad_json = tmp_path / "not_json.json"
    bad_json.write_text("{broken", encoding="utf-8")
    err = subprocess.run(
        [sys.executable, str(CLI_SCRIPT), "--input", str(bad_json)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert err.returncode == 2
    assert "error:" in err.stderr

    missing = subprocess.run(
        [sys.executable, str(CLI_SCRIPT), "--input", str(tmp_path / "missing.json")],
        capture_output=True,
        text=True,
        check=False,
    )
    assert missing.returncode == 2
