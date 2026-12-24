"""Tests for reviewed legitimate-observables enrichment proposals (#674)."""
from __future__ import annotations

import copy
import hashlib
import json
import subprocess
import sys
from pathlib import Path

import pytest

from pipeline import benign
from pipeline import benign_candidates as bc

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "propose_legitimate_observables.py"
BASE_LIST_SHA256 = hashlib.sha256(benign._LEGIT_PATH.read_bytes()).hexdigest()


def _obs(
    entity_type: str,
    value: str,
    report_id: str = "rep-1",
    *,
    context_excerpt: str = "Observed standard OS component in inventory listing.",
    analyst_reason: str = "Default operating system artifact present on all hosts.",
    source: str = "triage-export",
    disposition: str = "legitimate_artifact",
    has_hash: bool = False,
) -> bc.RejectionObservation:
    return bc.RejectionObservation(
        entity_type=entity_type,
        value=value,
        report_id=report_id,
        context_excerpt=context_excerpt,
        analyst_reason=analyst_reason,
        source=source,
        disposition=disposition,
        has_hash=has_hash,
    )


def _provenance() -> bc.CorpusProvenance:
    return bc.CorpusProvenance(
        corpus_id="unit-test-corpus",
        corpus_version="2026-12-24",
        source_description="Synthetic triage refusals for #674 tests",
        generated_at="2026-12-24T00:00:00+00:00",
    )


@pytest.mark.parametrize(
    "entity_type, value",
    [
        ("registry_key", r"HKLM\SAM"),
        ("registry_key", r"HKLM\SECURITY"),
        ("registry_key", r"HKLM\SYSTEM"),
        ("registry_key", r"HKEY_LOCAL_MACHINE\SAM"),
        ("file", "ntds.dit"),
        ("file", "/etc/shadow"),
        ("file", "lsass.dmp"),
    ],
)
def test_never_listed_entries_are_always_rejected(entity_type: str, value: str) -> None:
    observations = [_obs(entity_type, value, "rep-1"), _obs(entity_type, value, "rep-2")]
    proposed, rejected, already = bc.evaluate_candidates(observations)
    assert not proposed
    assert not already
    assert len(rejected) == 1
    assert "never_listed_protected" in rejected[0].rejection_codes
    assert rejected[0].classification == "never_listed"


def test_attack_context_and_non_standard_dirs_and_hashes_are_rejected() -> None:
    observations = [
        _obs(
            "file",
            r"C:\Windows\System32\comsvcs.dll",
            "rep-1",
            context_excerpt="Attacker used rundll32 to dump lsass via comsvcs.dll MiniDump.",
            analyst_reason="LOLBin abuse during credential dumping.",
            disposition="malicious_abuse_of_legitimate_tool",
        ),
        _obs(
            "file",
            r"C:\Windows\System32\comsvcs.dll",
            "rep-2",
            context_excerpt="Second report showing lsass dump using comsvcs.dll.",
            analyst_reason="Credential dumping helper.",
            disposition="malicious_abuse_of_legitimate_tool",
        ),
        _obs("file", r"C:\Users\Public\svchost.exe", "rep-1"),
        _obs("file", r"C:\Users\Public\svchost.exe", "rep-2"),
        _obs("file", "/tmp/curl", "rep-1"),
        _obs("file", "/tmp/curl", "rep-2"),
        _obs("file", r"C:\Windows\System32\newtool.exe", "rep-1", has_hash=True),
        _obs("file", r"C:\Windows\System32\newtool.exe", "rep-2", has_hash=True),
    ]
    proposed, rejected, already = bc.evaluate_candidates(observations)
    assert not proposed
    assert not already
    by_val = {c.normalized_value: c for c in rejected}
    assert "attack_context_detected" in by_val["comsvcs.dll"].rejection_codes
    assert "non_standard_directory" in by_val["svchost.exe"].rejection_codes
    assert "non_standard_directory" in by_val["curl"].rejection_codes
    assert "hashed_file_forbidden" in by_val["newtool.exe"].rejection_codes


@pytest.mark.parametrize("entity_type, value", [
    ("ipv4", "203.0.113.10"),
    ("domain", "evil.example"),
    ("url", "https://evil.example/payload"),
])
def test_unsupported_entity_types_are_rejected(entity_type: str, value: str) -> None:
    proposed, rejected, already = bc.evaluate_candidates(
        [_obs(entity_type, value, "rep-1"), _obs(entity_type, value, "rep-2")]
    )
    assert not proposed
    assert not already
    assert "unsupported_entity_type" in rejected[0].rejection_codes


def test_documentation_examples_are_rejected() -> None:
    observations = [
        _obs(
            "file",
            r"C:\Windows\System32\example.exe",
            "rep-1",
            context_excerpt="Syntax guide shows example.exe as a placeholder.",
            disposition="documentation_example",
        ),
        _obs(
            "file",
            r"C:\Users\<user>\AppData\sample.dll",
            "rep-2",
            context_excerpt="Path template uses <user>.",
            analyst_reason="Documentation path template.",
            disposition="legitimate_artifact",
        ),
    ]
    proposed, rejected, _ = bc.evaluate_candidates(observations)
    assert not proposed
    assert len(rejected) == 2
    for item in rejected:
        assert "documentation_example_not_global" in item.rejection_codes
        assert item.classification == "documentation_example"


def test_ambiguous_conflicting_and_missing_context_are_rejected() -> None:
    observations = [
        # Conflicting dispositions
        _obs("file", r"C:\Windows\System32\conflict.exe", "rep-1", disposition="legitimate_artifact"),
        _obs(
            "file",
            r"C:\Windows\System32\conflict.exe",
            "rep-2",
            disposition="malicious_abuse_of_legitimate_tool",
        ),
        # Unknown disposition
        _obs("file", r"C:\Windows\System32\mystery.exe", "rep-1", disposition="unknown"),
        _obs("file", r"C:\Windows\System32\mystery.exe", "rep-2", disposition="unknown"),
        # Missing provenance/context
        _obs("file", r"C:\Windows\System32\nocontext.exe", "rep-1", context_excerpt="", analyst_reason="", source=""),
        _obs(
            "file",
            r"C:\Windows\System32\nocontext.exe",
            "rep-2",
            context_excerpt="ok",
            analyst_reason="ok",
            source="s",
        ),
    ]
    proposed, rejected, _ = bc.evaluate_candidates(observations)
    assert not proposed
    by_val = {c.normalized_value: c for c in rejected}
    assert "conflicting_dispositions" in by_val["conflict.exe"].rejection_codes
    assert "ambiguous_candidate" in by_val["mystery.exe"].rejection_codes
    assert "missing_provenance_or_context" in by_val["nocontext.exe"].rejection_codes


def test_single_report_refusal_is_rejected_and_multi_report_valid_are_proposed() -> None:
    observations = [
        # Single report refusal -> rejected
        _obs("file", r"C:\Windows\System32\singleonly.exe", "rep-1"),
        # Valid Windows file across 2 reports
        _obs("file", r"C:\Windows\System32\certmgr_test.exe", "rep-1"),
        _obs("file", r"%SystemRoot%\System32\certmgr_test.exe", "rep-2"),
        # Valid Unix file across 2 reports
        _obs("file", "/usr/bin/gawk_test", "rep-1"),
        _obs("file", "/usr/bin/gawk_test", "rep-2"),
        # Valid registry key across 2 reports
        _obs("registry_key", r"HKLM\SOFTWARE\WOW6432Node\Vendor\TestKey", "rep-1"),
        _obs("registry_key", r"HKCU\Software\Vendor\TestKey", "rep-2"),
        # Already listed observable (should not be duplicated)
        _obs("file", r"C:\Windows\System32\rundll32.exe", "rep-1"),
        _obs("file", r"C:\Windows\System32\rundll32.exe", "rep-2"),
    ]
    proposal = bc.generate_enrichment_proposal(
        observations,
        _provenance(),
        proposed_version="2026-12-24",
    )
    assert proposal.auto_apply_allowed is False
    assert proposal.schema_version == bc.PROPOSAL_SCHEMA_VERSION
    assert proposal.base_list_sha256 == BASE_LIST_SHA256
    assert proposal.proposed_version == "2026-12-24"
    assert proposal.corpus_provenance.corpus_id == "unit-test-corpus"
    assert proposal.corpus_provenance.reviewer_required is True

    proposed_values = {(c.category, c.normalized_value, c.target_dir) for c in proposal.candidates}
    assert proposed_values == {
        ("windows_file", "certmgr_test.exe", "system32"),
        ("unix_file", "gawk_test", "/usr/bin"),
        ("registry_key", r"software\vendor\testkey", None),
    }
    assert len(proposal.already_listed) == 1
    assert proposal.already_listed[0].normalized_value == "rundll32.exe"
    assert len(proposal.rejected_candidates) == 1
    assert "insufficient_report_support" in proposal.rejected_candidates[0].rejection_codes

    assert "--- legitimate_observables.json@" in proposal.unified_diff
    assert "+++ legitimate_observables.json@2026-12-24" in proposal.unified_diff
    assert "certmgr_test.exe" in proposal.unified_diff
    assert "gawk_test" in proposal.unified_diff
    assert r"software\\vendor\\testkey" in proposal.unified_diff

    report = bc.verify_proposal_non_regression(
        proposal.proposed_list,
        bc.default_positive_cases(),
        bc.default_negative_cases(),
    )
    assert report.passed is True
    assert report.never_listed_ok is True
    assert report.unique_entries_ok is True
    assert report.sorted_registry_keys_ok is True
    assert not report.positive_regressions
    assert not report.negative_regressions


def test_non_regression_verifier_catches_all_failure_modes() -> None:
    base = json.loads(benign._LEGIT_PATH.read_text(encoding="utf-8"))

    # Inject never_listed key
    bad_never = copy.deepcopy(base)
    bad_never["windows_registry_keys"].append("sam")
    bad_never["windows_registry_keys"].sort()
    rep_never = bc.verify_proposal_non_regression(bad_never, (), ())
    assert rep_never.passed is False and rep_never.never_listed_ok is False

    # Inject duplicate file entry
    bad_dup = copy.deepcopy(base)
    bad_dup["windows_files"][0]["names"].append("rundll32.exe")
    rep_dup = bc.verify_proposal_non_regression(bad_dup, (), ())
    assert rep_dup.passed is False and rep_dup.unique_entries_ok is False

    # Unsorted registry keys
    bad_sort = copy.deepcopy(base)
    bad_sort["windows_registry_keys"] = list(reversed(bad_sort["windows_registry_keys"]))
    rep_sort = bc.verify_proposal_non_regression(bad_sort, (), ())
    assert rep_sort.passed is False and rep_sort.sorted_registry_keys_ok is False

    # Positive regression (suppressing an IoC that must keep an Indicator)
    bad_pos = copy.deepcopy(base)
    bad_pos["windows_files"].append({"dirs": ["system32"], "names": ["schtask.exe"]})
    rep_pos = bc.verify_proposal_non_regression(bad_pos, (("file", r"C:\Windows\System32\schtask.exe"),), ())
    assert rep_pos.passed is False and rep_pos.positive_regressions == (r"file:C:\Windows\System32\schtask.exe",)

    # Negative regression (dropping an existing legitimate observable)
    bad_neg = copy.deepcopy(base)
    bad_neg["unix_files"][1]["names"] = [n for n in bad_neg["unix_files"][1]["names"] if n != "curl"]
    rep_neg = bc.verify_proposal_non_regression(bad_neg, (), (("file", "/usr/bin/curl"),))
    assert rep_neg.passed is False and rep_neg.negative_regressions == ("file:/usr/bin/curl",)


def test_cli_generates_artifacts_and_refuses_to_overwrite_base_list(tmp_path: Path) -> None:
    obs_path = tmp_path / "observations.jsonl"
    lines = [
        _obs("file", r"C:\Windows\System32\certmgr_cli.exe", "r1").to_dict(),
        _obs("file", r"C:\Windows\System32\certmgr_cli.exe", "r2").to_dict(),
        _obs("registry_key", r"HKLM\SAM", "r1").to_dict(),
    ]
    obs_path.write_text("\n".join(json.dumps(x) for x in lines) + "\n", encoding="utf-8")

    out_json = tmp_path / "proposal.json"
    out_md = tmp_path / "proposal.md"
    out_diff = tmp_path / "proposal.diff"

    ok = subprocess.run(
        [
            sys.executable,
            str(SCRIPT),
            "--input",
            str(obs_path),
            "--corpus-id",
            "cli-corpus",
            "--corpus-version",
            "2026-12-24",
            "--source-description",
            "CLI end-to-end test",
            "--proposed-version",
            "2026-12-24",
            "--out-json",
            str(out_json),
            "--out-md",
            str(out_md),
            "--out-diff",
            str(out_diff),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert ok.returncode == 0, ok.stderr
    payload = json.loads(out_json.read_text(encoding="utf-8"))
    assert payload["auto_apply_allowed"] is False
    assert payload["non_regression"]["passed"] is True
    assert payload["summary"]["proposed_count"] == 1
    assert payload["summary"]["rejected_count"] == 1
    assert "certmgr_cli.exe" in out_md.read_text(encoding="utf-8")
    assert "certmgr_cli.exe" in out_diff.read_text(encoding="utf-8")

    refused = subprocess.run(
        [
            sys.executable,
            str(SCRIPT),
            "--input",
            str(obs_path),
            "--corpus-id",
            "cli-corpus",
            "--corpus-version",
            "2026-12-24",
            "--source-description",
            "Should refuse overwrite",
            "--out-json",
            str(benign._LEGIT_PATH),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert refused.returncode == 1
    assert "Refusing to overwrite" in refused.stderr


def test_base_legitimate_observables_file_is_unchanged() -> None:
    current_sha256 = hashlib.sha256(benign._LEGIT_PATH.read_bytes()).hexdigest()
    assert current_sha256 == BASE_LIST_SHA256
    assert current_sha256 == "34400df8e16db7a681fb32809275019ccf5934f36667f9160944c837a6b23d42"
