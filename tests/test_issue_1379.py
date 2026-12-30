# SPDX-FileCopyrightText: CTIParsor contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""Tests for the standalone extended SCO objects evaluation harness (#1379)."""
from __future__ import annotations

import ast
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from evaluation import sco_extended_objects_eval as ev
from scripts import eval_sco_extended_objects as cli


def test_pure_stdlib_imports_and_no_top_level_errors():
    """Harness module must use stdlib only and declare no top-level *Error/*Exception classes."""
    module_path = ROOT / "evaluation" / "sco_extended_objects_eval.py"
    tree = ast.parse(module_path.read_text(encoding="utf-8"), filename=str(module_path))

    for node in tree.body:
        if isinstance(node, ast.ClassDef):
            assert not node.name.endswith("Error"), f"Unexpected error class: {node.name}"
            assert not node.name.endswith("Exception"), f"Unexpected exception class: {node.name}"
        elif isinstance(node, ast.Import):
            for alias in node.names:
                root_mod = alias.name.split(".", 1)[0]
                assert root_mod in sys.stdlib_module_names, f"Non-stdlib import: {alias.name}"
        elif isinstance(node, ast.ImportFrom):
            assert node.level == 0
            assert node.module is not None
            root_mod = node.module.split(".", 1)[0]
            assert root_mod in sys.stdlib_module_names, f"Non-stdlib import: {node.module}"


def test_default_feature_flags_and_phase_order():
    """All modeled #1379 phases must remain default-off in the agreed evaluation order."""
    assert ev.EVALUATION_PHASES == (
        "email-message",
        "x509-certificate",
        "software",
        "tool-version",
    )
    assert all(enabled is False for enabled in ev.DEFAULT_FEATURE_FLAGS.values())
    assert set(ev.DEFAULT_FEATURE_FLAGS.keys()) == {
        "extract_email_message",
        "extract_x509_certificate",
        "extract_software",
        "extract_tool_version",
    }


def test_read_only_baseline_inspection_matches_repo():
    """AST inspection accurately detects current gaps in stage2 and stage4 without importing them."""
    info = ev.inspect_pipeline_baseline(ROOT)
    assert info.inspected is True
    assert "imphash" in info.stage2_non_file_labels
    assert "ja3" in info.stage2_non_file_labels
    assert info.stage2_has_cert_thumbprint_label is False
    assert "software" in info.stage4_observable_sco_types
    assert info.stage4_has_email_message_sco is False
    assert info.stage4_has_x509_certificate_sco is False
    assert info.stage4_has_software_sco_emitter is False
    assert info.stage4_tool_sets_tool_version is False


def test_full_synthetic_suite_metrics_and_invariants():
    """Full synthetic offline suite achieves clean metrics and holds all invariants."""
    scenarios = ev.build_synthetic_scenarios()
    assert len(scenarios) == 13
    result = ev.evaluate_scenarios(scenarios, selected_type="all", seed=1379, repo_root=ROOT)

    assert result.network_calls_made == 0
    assert result.real_llm_executed is False
    assert result.cert_thumbprint_as_file_hash_leakage == 0
    assert result.out_of_scope_974_emitted == 0
    assert result.non_rfc2606_email_count == 0
    assert result.stix_stability.ids_stable is True
    assert result.stix_stability.deterministic_id_collisions == 0
    assert result.stix_stability.pass_one_equals_pass_two is True
    assert result.stix_stability.shuffled_ids_match is True
    assert result.all_invariants_ok is True

    for obj_type in ev.EVALUATION_PHASES:
        tm = result.type_metrics[obj_type]
        assert tm.fp == 0, f"Unexpected FP for {obj_type}: {tm}"
        assert tm.fn == 0, f"Unexpected FN for {obj_type}: {tm}"
        assert tm.precision == 1.0
        assert tm.recall == 1.0
        assert tm.f1 == 1.0

    assert result.link_metrics.email_attachment_correct == result.link_metrics.email_attachment_total == 4
    assert result.link_metrics.software_cve_correct == result.link_metrics.software_cve_total == 5
    assert result.link_metrics.combined_accuracy == 1.0

    for sc_res in result.scenarios:
        assert not sc_res.errors, f"Span errors in {sc_res.scenario_id}: {sc_res.errors}"


def test_email_message_scenarios_and_suppression():
    """Email extractor handles EN/FR headers, attachment links, no-attachment, and negation."""
    scenarios = {s.scenario_id: s for s in ev.build_synthetic_scenarios()}

    full = ev.extract_email_messages(scenarios["phishing_email_full"].text)
    assert len(full) == 1
    assert full[0].emitted is True
    assert full[0].rfc2606_valid is True
    assert full[0].attachment_name == "quarterly_invoice.docm"
    assert full[0].stix_object is not None
    assert full[0].stix_object["is_multipart"] is True
    assert "body_multipart" in full[0].stix_object

    fr = ev.extract_email_messages(scenarios["phishing_email_inline_fr"].text)
    assert len(fr) == 1
    assert fr[0].emitted is True
    assert fr[0].from_ref == "support@client.example.org"
    assert fr[0].attachment_name == "facture_octobre.zip"

    no_att = ev.extract_email_messages(scenarios["email_subject_sender_no_attachment"].text)
    assert len(no_att) == 1
    assert no_att[0].emitted is True
    assert no_att[0].attachment_name is None
    assert no_att[0].stix_object is not None
    assert no_att[0].stix_object["is_multipart"] is False

    neg = ev.extract_email_messages(scenarios["email_negated_hypothetical"].text)
    assert len(neg) == 1
    assert neg[0].emitted is False
    assert neg[0].is_negated_or_hypothetical is True
    assert neg[0].suppression_reason == "negated_or_hypothetical"
    assert neg[0].stix_id is None


def test_non_rfc2606_email_is_suppressed():
    """Addresses outside RFC 2606 reserved domains must never be emitted."""
    scenario = ev.ExtendedScoScenario(
        scenario_id="non_rfc2606_check",
        description="Reject non-RFC-2606 sender.",
        text='Subject: "Alert"\nFrom: operator@corp-invalid.internal\n',
    )
    result = ev.evaluate_scenarios((scenario,), selected_type="email-message", repo_root=ROOT)
    assert len(result.scenarios[0].emails) == 1
    em = result.scenarios[0].emails[0]
    assert em.rfc2606_valid is False
    assert em.emitted is False
    assert em.suppression_reason == "non_rfc2606_address"
    assert result.non_rfc2606_email_count == 0


def test_cert_thumbprint_and_file_hash_separation_and_leak_detector():
    """Adjacent certificate thumbprints and file hashes stay strictly separated."""
    thumb_256 = "aa" * 32
    file_256 = "bb" * 32
    text = f"X.509 certificate thumbprint (SHA-256): {thumb_256}; Payload file SHA-256: {file_256}."
    certs, fhs = ev.extract_x509_and_file_hashes(text, known_cert_thumbprints=frozenset({thumb_256}))
    assert len(certs) == 1
    assert certs[0].thumbprint_alg == "SHA-256"
    assert certs[0].thumbprint_value == thumb_256
    assert len(fhs) == 1
    assert fhs[0].algorithm == "SHA-256"
    assert fhs[0].value == file_256
    assert fhs[0].is_cert_thumbprint_leak is False

    # Reverse adjacency: file hash immediately before cert thumbprint.
    reversed_text = f"File SHA-256: {file_256}; Certificate thumbprint (SHA-256): {thumb_256}."
    certs_rev, fhs_rev = ev.extract_x509_and_file_hashes(
        reversed_text,
        known_cert_thumbprints=frozenset({thumb_256}),
    )
    assert len(certs_rev) == 1 and certs_rev[0].thumbprint_value == thumb_256
    assert len(fhs_rev) == 1 and fhs_rev[0].value == file_256

    # Prove the leak detector flags a thumbprint if mislabeled as a file hash.
    leaked_text = f"File SHA-256: {thumb_256}."
    _, leaked_fhs = ev.extract_x509_and_file_hashes(
        leaked_text,
        known_cert_thumbprints=frozenset({thumb_256}),
    )
    assert len(leaked_fhs) == 1
    assert leaked_fhs[0].is_cert_thumbprint_leak is True


def test_cert_serial_subject_only_and_sha1_colon():
    """Supports serial/subject-only certs and normalizes colon-separated SHA-1 thumbprints."""
    scenarios = {s.scenario_id: s for s in ev.build_synthetic_scenarios()}

    serial_only = scenarios["cert_serial_and_subject_only"]
    certs, fhs = ev.extract_x509_and_file_hashes(serial_only.text)
    assert len(certs) == 1
    assert certs[0].serial_number == "01:23:45:67:89:ab:cd:ef"
    assert certs[0].subject_dn == "CN=Example Signer, O=Example Corp, C=US"
    assert certs[0].thumbprint_value is None
    assert fhs == ()

    sha1_sc = scenarios["cert_thumbprint_sha1_colon_and_file_sha1"]
    certs1, fhs1 = ev.extract_x509_and_file_hashes(sha1_sc.text)
    assert len(certs1) == 1
    assert certs1[0].thumbprint_alg == "SHA-1"
    assert certs1[0].thumbprint_value == "cc" * 20
    assert len(fhs1) == 1
    assert fhs1[0].algorithm == "SHA-1"
    assert fhs1[0].value == "dd" * 20


def test_software_and_tool_version_rules():
    """Software captures version pairs and unnegated CVE links; tools never guess versions."""
    scenarios = {s.scenario_id: s for s in ev.build_synthetic_scenarios()}

    pair = ev.extract_software_objects(scenarios["software_version_pair"].text)
    assert [(s.name, s.version, s.linked_cve) for s in pair] == [
        ("Acme Gateway", "2.4.1", None),
        ("ExamplePortal", "1.9.0", None),
    ]

    linked = ev.extract_software_objects(scenarios["software_cve_explicit_link"].text)
    assert [(s.name, s.version, s.linked_cve) for s in linked] == [
        ("ExampleServer", "4.2.0", "CVE-2025-10001"),
    ]

    neg_cve = ev.extract_software_objects(scenarios["software_negated_cve_no_link"].text)
    assert [(s.name, s.version, s.linked_cve) for s in neg_cve] == [
        ("ExampleAgent", "3.1.0", None),
    ]

    tools = ev.extract_tool_versions(scenarios["tool_explicit_vs_versionless"].text)
    assert [(t.tool_name, t.tool_version) for t in tools] == [("Cobalt Strike", "4.9.1")]


def test_excluded_974_artifacts_never_emit():
    """All six #974 artifact types are identified as excluded and never emitted."""
    scenarios = {s.scenario_id: s for s in ev.build_synthetic_scenarios()}
    sc = scenarios["excluded_974_artifacts"]
    result = ev.evaluate_scenarios((sc,), selected_type="all", repo_root=ROOT)
    sr = result.scenarios[0]
    found_types = {x.artifact_type for x in sr.excluded_974}
    assert found_types == set(ev.OUT_OF_SCOPE_974_TYPES)
    assert sr.out_of_scope_974_emitted == 0
    assert sr.emails == ()
    assert sr.certificates == ()
    assert sr.file_hashes == ()
    assert sr.software == ()
    assert sr.tool_versions == ()


def test_stix_tool_id_matches_opencti_name_only_parity():
    """Two versions of the same tool share the same OpenCTI-parity tool ID."""
    id_v1, obj_v1 = ev.project_tool_version_stix("Cobalt Strike", "4.8.0")
    id_v2, obj_v2 = ev.project_tool_version_stix("cobalt strike", "4.9.1")
    assert id_v1 == id_v2
    assert id_v1.startswith("tool--")
    assert obj_v1["tool_version"] == "4.8.0"
    assert obj_v2["tool_version"] == "4.9.1"


def test_cli_modes_and_error_handling(tmp_path: Path, capsys: pytest.CaptureFixture[str]):
    """CLI supports --json, --type, file outputs, replay input, and exit code 2 on bad input."""
    json_out = tmp_path / "out.json"
    md_out = tmp_path / "out.md"

    rc = cli.main(["--json", "--json-out", str(json_out), "--markdown-out", str(md_out)])
    assert rc == 0
    stdout = capsys.readouterr().out
    payload = json.loads(stdout)
    assert payload["schema_version"] == ev.SCHEMA_VERSION
    assert payload["all_invariants_ok"] is True
    assert json_out.is_file()
    assert md_out.is_file()
    assert "Extended SCO Objects Offline Evaluation Report (#1379)" in md_out.read_text(encoding="utf-8")

    # Single-type filtering
    rc_single = cli.main(["--type", "x509-certificate", "--json"])
    assert rc_single == 0
    single_payload = json.loads(capsys.readouterr().out)
    assert list(single_payload["type_metrics"].keys()) == ["x509-certificate"]

    # Valid replay JSON input
    replay_path = tmp_path / "replay.json"
    replay_path.write_text(
        json.dumps(
            {
                "source": "unit_test_replay",
                "scenarios": [s.to_dict() for s in ev.build_synthetic_scenarios()[:2]],
            }
        ),
        encoding="utf-8",
    )
    assert cli.main(["--input", str(replay_path), "--json"]) == 0
    replay_payload = json.loads(capsys.readouterr().out)
    assert replay_payload["source"] == "unit_test_replay"
    assert replay_payload["scenario_count"] == 2

    # Missing file -> exit 2
    assert cli.main(["--input", str(tmp_path / "missing.json")]) == 2

    # Malformed JSON -> exit 2
    bad_json = tmp_path / "bad.json"
    bad_json.write_text("{not json", encoding="utf-8")
    assert cli.main(["--input", str(bad_json)]) == 2

    # Invalid schema -> exit 2
    bad_schema = tmp_path / "bad_schema.json"
    bad_schema.write_text(json.dumps({"scenarios": []}), encoding="utf-8")
    assert cli.main(["--input", str(bad_schema)]) == 2
