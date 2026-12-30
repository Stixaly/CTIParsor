# SPDX-FileCopyrightText: CTIParsor contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""Offline evaluation harness tests for network-traffic flow proposals (#1388)."""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest

from evaluation.network_traffic_flow_eval import (
    DEFAULT_SEED,
    SCHEMA_VERSION,
    FlowScenario,
    builtin_scenarios,
    evaluate_network_traffic_flows,
    load_scenarios_from_file,
    propose_flow,
    render_evaluation_markdown,
)
from pipeline.network_traffic import parse_network_traffic

ROOT = Path(__file__).resolve().parent.parent
CLI_PATH = ROOT / "scripts" / "eval_network_traffic_flows.py"


def _load_cli_module():
    spec = importlib.util.spec_from_file_location("eval_network_traffic_flows", CLI_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_builtin_evaluation_invariants_and_baseline_contrast():
    """Flow-aware mode meets all safety invariants and eliminates baseline inversions."""
    report = evaluate_network_traffic_flows()
    assert report["schema_version"] == SCHEMA_VERSION
    assert report["issue"] == 1388
    assert report["seed"] == DEFAULT_SEED
    assert report["scenario_count"] == len(builtin_scenarios())

    naive = report["modes"]["naive_first_host"]
    aware = report["modes"]["flow_aware_review"]

    # Naive first-host baseline must exhibit the direction inversion bug #1388 calls out.
    assert naive["metrics"]["direction_inversions"] >= 3
    assert naive["metrics"]["fabricated_ports"] > 0
    assert naive["metrics"]["fabricated_protocols"] > 0

    # Flow-aware strategy must satisfy every strict invariant.
    assert aware["invariants_all_passed"] is True
    am = aware["metrics"]
    assert am["correctly_reconstructed_flows"] == am["expected_proposals"]
    assert am["flow_precision"] == 1.0
    assert am["flow_recall"] == 1.0
    assert am["flow_f1"] == 1.0
    assert am["direction_inversions"] == 0
    assert am["fabricated_ports"] == 0
    assert am["fabricated_protocols"] == 0
    assert am["invalid_ports_dropped"] == 2
    assert am["correct_abstentions"] == am["expected_abstentions"]
    assert am["isolated_observables_preserved"] == am["isolated_observables_expected"]
    assert am["span_quote_exact_matches"] == am["total_scenarios"]
    assert am["maliciousness_inferences"] == 0
    assert am["attribution_inferences"] == 0

    al = aware["review_lifecycle"]
    assert al["destination_objects_reused"] >= 3
    assert al["duplicate_destination_objects"] == 0
    assert al["dangling_references"] == 0
    assert al["rebuild_deterministic"] is True
    assert al["decisions_preserved"] is True


def test_seed_determinism_and_order_invariance():
    """Running with the same or different seeds produces identical canonical outputs."""
    report_a = evaluate_network_traffic_flows(seed=1388)
    report_b = evaluate_network_traffic_flows(seed=1388)
    report_c = evaluate_network_traffic_flows(seed=42)

    assert report_a == report_b
    assert report_a["modes"]["flow_aware_review"]["metrics"] == report_c["modes"]["flow_aware_review"]["metrics"]
    assert report_a["modes"]["flow_aware_review"]["scenarios"] == report_c["modes"]["flow_aware_review"]["scenarios"]
    assert (
        report_a["modes"]["flow_aware_review"]["review_lifecycle"]
        == report_c["modes"]["flow_aware_review"]["review_lifecycle"]
    )


def test_no_port_to_app_protocol_inference():
    """Port 443 and port 53 never fabricate https, tls, tcp, or dns."""
    port_443 = FlowScenario(
        scenario_id="p443_only",
        category="no_port_inference",
        input_format="prose",
        text="Connection to 192.0.2.44 port 443.",
        expected_status="proposed",
        expected_dst="192.0.2.44",
        expected_dst_type="ipv4-addr",
        expected_port=443,
        expected_protocols=("ipv4",),
    )
    prop = propose_flow(port_443, "flow_aware_review")
    assert prop.status == "proposed"
    assert prop.dst == "192.0.2.44"
    assert prop.dst_port == 443
    assert prop.protocols == ("ipv4",)
    assert "https" not in prop.protocols
    assert "tls" not in prop.protocols
    assert "tcp" not in prop.protocols
    assert prop.malicious is False
    assert prop.threat_attribution is None


def test_swapped_table_headers_and_multi_dest_abstention():
    """Swapped Destination | Source headers map by header name, never column order."""
    swapped = FlowScenario(
        scenario_id="swapped",
        category="table",
        input_format="table",
        text=(
            "| Destination | Source | Protocol | Port |\n"
            "| --- | --- | --- | --- |\n"
            "| 192.0.2.9 | 198.51.100.6 | udp | 53 |\n"
        ),
        expected_status="proposed",
        expected_src="198.51.100.6",
        expected_dst="192.0.2.9",
        expected_dst_type="ipv4-addr",
        expected_port=53,
        expected_protocols=("ipv4", "udp"),
    )
    prop = propose_flow(swapped, "flow_aware_review")
    assert prop.status == "proposed"
    assert prop.src == "198.51.100.6"
    assert prop.dst == "192.0.2.9"
    assert prop.dst_port == 53
    assert prop.protocols == ("ipv4", "udp")
    assert "dns" not in prop.protocols
    assert swapped.text[prop.span_start:prop.span_end] == prop.quote


def test_domain_protocol_substring_and_ipv6_edge_cases():
    """Domain labels never become protocols and bare IPv6 is never truncated."""
    domain_sub = FlowScenario(
        scenario_id="dom_sub",
        category="domain_substring",
        input_format="prose",
        text="udp/5353 -> tcp-portal.example",
        expected_status="proposed",
        expected_dst="tcp-portal.example",
        expected_dst_type="domain-name",
        expected_port=5353,
        expected_protocols=("udp",),
    )
    p_dom = propose_flow(domain_sub, "flow_aware_review")
    assert p_dom.status == "proposed"
    assert p_dom.protocols == ("udp",)
    assert "tcp" not in p_dom.protocols

    bare_v6 = FlowScenario(
        scenario_id="bare_v6",
        category="ipv6",
        input_format="prose",
        text="tcp -> 2001:db8::1:443",
        expected_status="proposed",
        expected_dst="2001:db8::1:443",
        expected_dst_type="ipv6-addr",
        expected_port=None,
        expected_protocols=("ipv6", "tcp"),
    )
    p_bare = propose_flow(bare_v6, "flow_aware_review")
    assert p_bare.dst == "2001:db8::1:443"
    assert p_bare.dst_port is None

    bracket_v6 = FlowScenario(
        scenario_id="bracket_v6",
        category="ipv6",
        input_format="prose",
        text="tcp -> [2001:db8::1]:443",
        expected_status="proposed",
        expected_dst="2001:db8::1",
        expected_dst_type="ipv6-addr",
        expected_port=443,
        expected_protocols=("ipv6", "tcp"),
    )
    p_brk = propose_flow(bracket_v6, "flow_aware_review")
    assert p_brk.dst == "2001:db8::1"
    assert p_brk.dst_port == 443
    assert p_brk.protocols == ("ipv6", "tcp")


def test_manual_entry_parity_with_pipeline_parser():
    """Manual-entry IP destination phrases match pipeline.network_traffic.parse_network_traffic."""
    text = "beacon to 192.0.2.99:443"
    expected = parse_network_traffic(text)
    assert expected is not None

    scenario = FlowScenario(
        scenario_id="manual_parity",
        category="manual_compat",
        input_format="prose",
        text=text,
        expected_status="proposed",
        expected_dst=expected.host,
        expected_dst_type=expected.host_type,
        expected_port=expected.port,
        expected_protocols=expected.protocols,
    )
    actual = propose_flow(scenario, "flow_aware_review")
    assert actual.status == "proposed"
    assert actual.dst == expected.host
    assert actual.dst_type == expected.host_type
    assert actual.dst_port == expected.port
    assert actual.protocols == expected.protocols


def test_invalid_mode_and_invalid_input_loading(tmp_path: Path):
    """Invalid mode or malformed JSON input raises ValueError with clear diagnostics."""
    scenario = builtin_scenarios()[0]
    with pytest.raises(ValueError, match="Unsupported evaluation mode"):
        propose_flow(scenario, "unknown_mode")

    bad_json = tmp_path / "bad.json"
    bad_json.write_text("{not valid json", encoding="utf-8")
    with pytest.raises(ValueError, match="Failed to parse JSON"):
        load_scenarios_from_file(bad_json)

    missing_fields = tmp_path / "missing.json"
    missing_fields.write_text(json.dumps({"scenarios": [{"scenario_id": "x"}]}), encoding="utf-8")
    with pytest.raises(ValueError, match="missing non-empty string field"):
        load_scenarios_from_file(missing_fields)

    dup_ids = tmp_path / "dup.json"
    sample = builtin_scenarios()[0].to_dict()
    dup_ids.write_text(json.dumps({"scenarios": [sample, sample]}), encoding="utf-8")
    with pytest.raises(ValueError, match="Duplicate scenario_id"):
        load_scenarios_from_file(dup_ids)


def test_cli_outputs_and_exit_codes(tmp_path: Path, capsys: pytest.CaptureFixture[str]):
    """CLI supports --input, --seed, --json, --json-out, --markdown-out, and exit 2 on error."""
    cli = _load_cli_module()
    json_out = tmp_path / "report.json"
    md_out = tmp_path / "report.md"

    rc = cli.main(["--seed", "1388", "--json", "--json-out", str(json_out), "--markdown-out", str(md_out)])
    assert rc == 0
    stdout_payload = json.loads(capsys.readouterr().out)
    file_payload = json.loads(json_out.read_text(encoding="utf-8"))
    assert stdout_payload == file_payload
    assert md_out.read_text(encoding="utf-8").startswith("# Network-Traffic Flow Proposal Evaluation (#1388)")
    assert render_evaluation_markdown(file_payload) == md_out.read_text(encoding="utf-8")

    custom_file = tmp_path / "custom.json"
    custom_file.write_text(json.dumps({"scenarios": [builtin_scenarios()[0].to_dict()]}), encoding="utf-8")
    rc_custom = cli.main(["--input", str(custom_file), "--seed", "7", "--json"])
    assert rc_custom == 0
    custom_report = json.loads(capsys.readouterr().out)
    assert custom_report["scenario_count"] == 1
    assert custom_report["seed"] == 7

    # Invalid seed returns exit code 2.
    rc_bad_seed = cli.main(["--seed", "-1"])
    assert rc_bad_seed == 2
    assert "error:" in capsys.readouterr().err

    # Missing input file returns exit code 2.
    rc_missing = cli.main(["--input", str(tmp_path / "does_not_exist.json")])
    assert rc_missing == 2
    assert "error:" in capsys.readouterr().err
