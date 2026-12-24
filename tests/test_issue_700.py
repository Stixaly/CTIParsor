"""Tests for the qualified evaluation summary module and CLI (#700)."""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from evaluation.qualified_summary import (
    SCHEMA_VERSION,
    EvaluationEntry,
    QualifiedEvaluationSummary,
    SummaryPolicy,
    build_default_qualified_summary,
    evaluate_badge,
    load_summary_from_json,
    render_summary_markdown,
    scan_for_leaks,
    summary_to_json,
    validate_report_links,
    validate_summary,
    verify_attack_script_no_annoctr,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
CLI_SCRIPT = REPO_ROOT / "scripts" / "publish_eval_summary.py"


def _make_entry(
    *,
    entry_id: str = "dev-run-1",
    tier: str = "dev",
    commit: str = "abcdef1",
    date: str = "2026-12-20",
    model: str = "vLLM Inferact/Qwen3.8-27B-NVFP4",
    config: dict | str | None = None,
    metrics: dict | None = None,
    report_path: str = "docs/eval/baseline-2026-10.md",
    limits: tuple[str, ...] = ("Single dev split only.",),
    executed: bool = True,
    non_executed_reason: str | None = None,
    is_mock_llm: bool = False,
    cadence: str = "on_change",
    max_age_days: int | None = None,
) -> EvaluationEntry:
    return EvaluationEntry(
        entry_id=entry_id,
        tier=tier,
        title=f"Title for {entry_id}",
        commit=commit,
        date=date,
        corpus="AnnoCTR",
        corpus_split=tier,
        model=model,
        config={"temperature": 0} if config is None else config,
        metrics={"f1": 0.6} if (metrics is None and executed) else (metrics or {}),
        report_path=report_path,
        limits=limits,
        executed=executed,
        non_executed_reason=non_executed_reason,
        is_mock_llm=is_mock_llm,
        cadence=cadence,
        max_age_days=max_age_days,
    )


def _make_summary(
    entries: tuple[EvaluationEntry, ...] | None = None,
    *,
    schema_version: str = SCHEMA_VERSION,
    generated_at: str = "2026-12-24",
    policy: SummaryPolicy | None = None,
) -> QualifiedEvaluationSummary:
    default_entries = (
        _make_entry(entry_id="dev-1", tier="dev", cadence="on_change"),
        _make_entry(entry_id="final-1", tier="final_test", cadence="on_release"),
        _make_entry(
            entry_id="det-1",
            tier="deterministic_checks",
            model="none (deterministic)",
            cadence="ci",
        ),
    )
    return QualifiedEvaluationSummary(
        schema_version=schema_version,
        generated_at=generated_at,
        policy=policy or SummaryPolicy(),
        entries=default_entries if entries is None else entries,
    )


def test_default_summary_is_valid_fresh_and_leak_free() -> None:
    summary = build_default_qualified_summary(
        REPO_ROOT,
        reference_date="2026-12-24",
        max_age_days=90,
    )
    report = validate_summary(
        summary,
        repo_root=REPO_ROOT,
        reference_date="2026-12-24",
        max_age_days=90,
        check_attack_script=True,
    )
    assert report.valid, report
    assert report.errors == ()
    assert report.leak_findings == ()
    assert report.link_errors == ()
    assert report.attack_script_errors == ()
    assert report.badge.status == "fresh"

    roundtrip = load_summary_from_json(summary_to_json(summary))
    assert roundtrip.schema_version == SCHEMA_VERSION
    assert len(roundtrip.entries) == len(summary.entries)

    rendered = render_summary_markdown(summary, report)
    assert "## Badge: `fresh`" in rendered
    assert "## Final Test" in rendered
    assert "## Dev" in rendered
    assert "## Deterministic Checks" in rendered


def test_schema_validation_rejects_bad_fields_and_duplicates() -> None:
    bad_summary = _make_summary(
        schema_version="wrong/0",
        generated_at="2026-02-30",
        entries=(
            _make_entry(entry_id="", tier="unknown", commit="XYZ", date="2026-13-01", limits=()),
            _make_entry(entry_id="dup", config="", metrics={}, executed=True),
            _make_entry(entry_id="dup", executed=False, non_executed_reason="  "),
        ),
    )
    report = validate_summary(bad_summary, reference_date="2026-12-24")
    assert not report.valid
    assert report.badge.status == "invalid"
    joined = "\n".join(report.errors)
    assert "schema_version" in joined
    assert "generated_at" in joined
    assert "entry_id must be a non-empty" in joined
    assert "invalid tier" in joined
    assert "commit must be 7-40" in joined
    assert "date must be a valid ISO" in joined
    assert "limits must be a non-empty" in joined
    assert "config string must be non-empty" in joined
    assert "executed entry must have non-empty metrics" in joined
    assert "duplicate entry_id" in joined
    assert "non_executed_reason is required" in joined


def test_final_test_nightly_is_forbidden() -> None:
    summary = _make_summary(
        entries=(
            _make_entry(entry_id="dev-1", tier="dev"),
            _make_entry(entry_id="final-nightly", tier="final_test", cadence="Nightly"),
            _make_entry(entry_id="det-1", tier="deterministic_checks", model="none", cadence="ci"),
        )
    )
    report = validate_summary(summary, reference_date="2026-12-24")
    assert not report.valid
    assert report.badge.status == "invalid"
    assert any("nightly" in err.lower() and "ADR-0060" in err for err in report.errors)

    # Disabling the policy flag itself must also be rejected.
    bypass = _make_summary(
        policy=SummaryPolicy(final_test_nightly_forbidden=False),
    )
    bypass_report = validate_summary(bypass, reference_date="2026-12-24")
    assert not bypass_report.valid
    assert any("final_test_nightly_forbidden" in err for err in bypass_report.errors)


@pytest.mark.parametrize("tier", ["dev", "final_test"])
@pytest.mark.parametrize(
    ("is_mock", "model_name"),
    [
        (True, "vLLM Inferact/Qwen3.8-27B-NVFP4"),
        (False, "mock-llm-v1"),
        (False, "FakeProvider/test"),
        (False, "stub model"),
        (False, "Simulated Qwen"),
    ],
)
def test_mock_llm_rejected_for_dev_and_final_test(tier: str, is_mock: bool, model_name: str) -> None:
    entry = _make_entry(
        entry_id=f"{tier}-mock",
        tier=tier,
        is_mock_llm=is_mock,
        model=model_name,
        cadence="on_release" if tier == "final_test" else "on_change",
    )
    summary = _make_summary(entries=(entry,))
    report = validate_summary(summary, reference_date="2026-12-24")
    assert not report.valid
    assert report.badge.status == "invalid"
    assert any("mock_llm_not_qualified" in err for err in report.errors)


def test_unexecuted_entry_requires_reason() -> None:
    without_reason = _make_summary(
        entries=(_make_entry(entry_id="unexec-bad", executed=False, non_executed_reason=None),)
    )
    bad = validate_summary(without_reason, reference_date="2026-12-24")
    assert not bad.valid
    assert any("non_executed_reason" in err for err in bad.errors)

    with_reason = _make_summary(
        entries=(
            _make_entry(entry_id="dev-1", tier="dev"),
            _make_entry(entry_id="final-1", tier="final_test", cadence="on_release"),
            _make_entry(entry_id="det-1", tier="deterministic_checks", model="none", cadence="ci"),
            _make_entry(
                entry_id="pending-1",
                tier="dev",
                executed=False,
                metrics={},
                non_executed_reason="Pending human pilot session.",
            ),
        )
    )
    ok = validate_summary(with_reason, reference_date="2026-12-24")
    assert ok.valid
    assert ok.badge.status == "fresh"


def test_badge_precedence_and_states() -> None:
    fresh = _make_summary()
    assert evaluate_badge(fresh, reference_date="2026-12-24", max_age_days=90).status == "fresh"

    stale = _make_summary(
        entries=(
            _make_entry(entry_id="dev-old", tier="dev", date="2026-08-01"),
            _make_entry(entry_id="final-1", tier="final_test", date="2026-12-20", cadence="on_release"),
            _make_entry(entry_id="det-1", tier="deterministic_checks", date="2026-12-20", model="none", cadence="ci"),
        )
    )
    stale_badge = evaluate_badge(stale, reference_date="2026-12-24", max_age_days=90)
    assert stale_badge.status == "stale"
    assert stale_badge.stale_entries == ("dev-old (145d > 90d)",)

    # Missing takes precedence over stale.
    missing_and_stale = _make_summary(
        entries=(
            _make_entry(entry_id="dev-old", tier="dev", date="2026-08-01"),
        )
    )
    missing_badge = evaluate_badge(missing_and_stale, reference_date="2026-12-24", max_age_days=90)
    assert missing_badge.status == "missing"
    assert missing_badge.missing_tiers == ("final_test", "deterministic_checks")
    assert missing_badge.stale_entries == ("dev-old (145d > 90d)",)

    # Invalid takes precedence over missing and stale.
    invalid_badge = evaluate_badge(
        missing_and_stale,
        reference_date="2026-12-24",
        max_age_days=90,
        has_invalid_errors=True,
    )
    assert invalid_badge.status == "invalid"


@pytest.mark.parametrize(
    ("secret_value", "expected_category"),
    [
        ("sk-test1234567890abcd", "api_token_sk"),
        ("ghp_1234567890abcdef", "github_token_ghp"),
        ("AKIA1234567890ABCDEF", "aws_access_key"),
        ("Bearer abcdefgh.ijklmnop", "bearer_token"),
        ("-----BEGIN RSA PRIVATE KEY-----", "private_key_block"),
        ("load from .env.local", "dotenv_reference"),
        ("CTIPARSOR_API_SECRET", "secret_env_var"),
        ("/mnt/c/private/report.md", "local_path_mnt"),
        ("/home/alice/work", "local_path_home"),
        ("/Users/alice/work", "local_path_macos_users"),
        ("C:\\Users\\alice\\work", "local_path_windows_users"),
        ("data/inhouse/doc1/gold.json", "private_data_inhouse"),
        ("data/eval/runs/sel-dev", "private_data_eval"),
        ("http://192.168.10.20:8000", "private_ip_192_168"),
        ("http://10.0.1.5:8000", "private_ip_10"),
        ("http://172.16.0.9:8000", "private_ip_172"),
        ("http://127.0.0.1:5433", "loopback_ip"),
        ("classification TLP:RED", "restricted_tlp"),
        ("classification tlp:amber+strict", "restricted_tlp"),
    ],
)
def test_leak_scanner_detects_patterns_without_echoing_value(
    secret_value: str,
    expected_category: str,
) -> None:
    payload = {"notes": secret_value}
    findings = scan_for_leaks(payload)
    assert len(findings) >= 1
    assert any(expected_category in item for item in findings), findings
    for item in findings:
        assert secret_value not in item


def test_leak_scanner_checks_dict_keys() -> None:
    raw_key = "sk-secretkeyvalue99999"
    findings = scan_for_leaks({raw_key: "clean"})
    assert any("api_token_sk" in item for item in findings)
    assert all(raw_key not in item for item in findings)


def test_report_link_validation(tmp_path: Path) -> None:
    eval_dir = tmp_path / "docs" / "eval"
    eval_dir.mkdir(parents=True)
    (eval_dir / "valid.md").write_text("# Valid\n", encoding="utf-8")
    (tmp_path / "docs" / "outside.md").write_text("# Outside\n", encoding="utf-8")

    ok_summary = _make_summary(entries=(_make_entry(report_path="docs/eval/valid.md"),))
    assert validate_report_links(ok_summary, tmp_path) == ()

    bad_paths = (
        "docs/eval/missing.md",
        "docs/eval/../outside.md",
        "docs/outside.md",
        "docs\\eval\\valid.md",
        "/docs/eval/valid.md",
    )
    bad_summary = _make_summary(
        entries=tuple(
            _make_entry(entry_id=f"e-{i}", report_path=path)
            for i, path in enumerate(bad_paths)
        )
    )
    errors = validate_report_links(bad_summary, tmp_path)
    assert len(errors) == len(bad_paths), errors


def test_verify_attack_script_no_annoctr(tmp_path: Path) -> None:
    # Real repository script must pass.
    assert verify_attack_script_no_annoctr(REPO_ROOT) == ()

    # Synthetic script mentioning AnnoCTR must fail.
    scripts_dir = tmp_path / "scripts"
    scripts_dir.mkdir()
    (scripts_dir / "download_attack.py").write_text(
        'URL = "https://github.com/boschresearch/anno-ctr-lrec-coling-2024"\n',
        encoding="utf-8",
    )
    errors = verify_attack_script_no_annoctr(tmp_path)
    assert len(errors) >= 2
    assert any("anno-ctr" in err for err in errors)
    assert any("boschresearch" in err for err in errors)


def _interpreters() -> list[str]:
    interpreters = [sys.executable]
    sys_python = shutil.which("python3")
    if sys_python and Path(sys_python).resolve() != Path(sys.executable).resolve():
        interpreters.append(sys_python)
    return interpreters


@pytest.mark.parametrize("interpreter", _interpreters())
def test_cli_exit_codes_0_1_and_2(interpreter: str, tmp_path: Path) -> None:
    out_json = tmp_path / "summary.json"
    out_md = tmp_path / "summary.md"

    # Exit 0: valid and fresh default summary
    ok = subprocess.run(
        [
            interpreter,
            str(CLI_SCRIPT),
            "--build-default",
            "--repo-root",
            str(REPO_ROOT),
            "--reference-date",
            "2026-12-24",
            "--check-repo",
            "--validate",
            "--fail-on-stale",
            "--fail-on-missing",
            "--out-json",
            str(out_json),
            "--out-md",
            str(out_md),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert ok.returncode == 0, ok.stderr
    assert out_json.is_file()
    assert out_md.is_file()

    # Exit 2: stale when --fail-on-stale is set
    stale = subprocess.run(
        [
            interpreter,
            str(CLI_SCRIPT),
            "--input",
            str(out_json),
            "--repo-root",
            str(REPO_ROOT),
            "--reference-date",
            "2027-06-01",
            "--validate",
            "--fail-on-stale",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert stale.returncode == 2, stale.stderr

    # Exit 2: missing when --fail-on-missing is set
    missing_data = json.loads(out_json.read_text(encoding="utf-8"))
    missing_data["entries"] = [
        e for e in missing_data["entries"] if e["tier"] != "deterministic_checks"
    ]
    missing_path = tmp_path / "missing.json"
    missing_path.write_text(json.dumps(missing_data), encoding="utf-8")
    missing = subprocess.run(
        [
            interpreter,
            str(CLI_SCRIPT),
            "--input",
            str(missing_path),
            "--repo-root",
            str(REPO_ROOT),
            "--reference-date",
            "2026-12-24",
            "--validate",
            "--fail-on-missing",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert missing.returncode == 2, missing.stderr

    # Exit 1: invalid (secret leak)
    leak_data = json.loads(out_json.read_text(encoding="utf-8"))
    leak_data["entries"][0]["limits"].append("token sk-1234567890abcdef")
    leak_path = tmp_path / "leak.json"
    leak_path.write_text(json.dumps(leak_data), encoding="utf-8")
    leak = subprocess.run(
        [
            interpreter,
            str(CLI_SCRIPT),
            "--input",
            str(leak_path),
            "--repo-root",
            str(REPO_ROOT),
            "--reference-date",
            "2026-12-24",
            "--validate",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert leak.returncode == 1, leak.stderr
    assert "api_token_sk" in leak.stderr
    assert "sk-1234567890abcdef" not in leak.stderr
