"""Offline tools that crashed or reported a success on nothing
(#1590, #1616, #1623, #1627, #1631, #1667, #1673, #1692)."""
from __future__ import annotations

import http.client
import json
import os
import ssl
import stat
from dataclasses import replace

import pytest

from evaluation import language_bench
from evaluation.llm_inference_bench import format_report_markdown, run_comparison
from pipeline.export_signing import (
    KEY_STATUS_RETIRED,
    SignedExportEnvelope,
    SigningKeyMetadata,
    TrustStore,
    generate_signing_keypair,
    load_private_key_from_pem,
    sign_export_bytes,
    verify_export_bytes,
)
from pipeline.queue_priority import BoundedPriorityQueue
from pipeline.webhook_delivery import validate_destination_url
from scripts import check_taxii_conformance, verify_export_signature
from tests.test_issue_684 import TEST_SIG_ONE, WebhookDispatcher, _sample_destination, _sample_event
from tests.test_issue_1435 import ProviderResponse, VariantSpec, _sample_docs, _sample_spec

# ── #1623, #1627, #1692: export signatures ───────────────────────────────────

@pytest.fixture
def signed():
    pem, metadata = generate_signing_keypair(key_id="k1", consumer_id="c1")
    store = TrustStore()
    store.add_key(metadata)
    envelope = sign_export_bytes(b"{}", private_key=load_private_key_from_pem(pem), key_id="k1", consumer_id="c1")
    return envelope, metadata, store


@pytest.mark.parametrize("digest", ["é" * 64, "\ud800"])
def test_a_non_ascii_digest_is_refused_not_a_crash(signed, tmp_path, capsys, digest):
    envelope, metadata, store = signed
    data = {**envelope.to_dict(), "payload_sha256": digest}
    result = verify_export_bytes(b"{}", SignedExportEnvelope.from_dict(data), store)
    assert (result.status, result.reason_code) == ("refused", "payload_tampered_or_transformed")
    with pytest.raises(ValueError, match="fingerprint_sha256"):
        SigningKeyMetadata.from_dict({**metadata.to_dict(), "fingerprint_sha256": digest})
    (tmp_path / "payload").write_bytes(b"{}")
    (tmp_path / "sig.json").write_text(json.dumps(data), encoding="utf-8")
    store.save_json(tmp_path / "trust.json")
    args = ["verify", "--payload", str(tmp_path / "payload"), "--signature", str(tmp_path / "sig.json"),
            "--trust-store", str(tmp_path / "trust.json")]
    assert verify_export_signature.main(args) == 1
    assert capsys.readouterr().out.startswith("refused:")


def test_a_retired_key_needs_an_end(signed):
    _, metadata, _ = signed
    with pytest.raises(ValueError, match="Retired keys must record not_after"):
        SigningKeyMetadata.from_dict({**metadata.to_dict(), "status": KEY_STATUS_RETIRED, "not_after": None})
    replace(metadata, status=KEY_STATUS_RETIRED, not_after="2099-01-01T00:00:00Z")


def test_a_private_key_file_is_private_or_the_user_is_told(tmp_path, monkeypatch, capsys):
    path = tmp_path / "key.pem"
    path.write_text("old", encoding="utf-8")
    path.chmod(0o644)
    verify_export_signature._write_private_key_file(path, b"new")
    assert path.read_bytes() == b"new" and stat.S_IMODE(path.stat().st_mode) == 0o600
    assert capsys.readouterr().err == ""
    path.chmod(0o644)
    monkeypatch.setattr(os, "chmod", lambda *_a, **_k: None)      # a drive that keeps no mode
    verify_export_signature._write_private_key_file(path, b"new")
    assert "may be readable by other users" in capsys.readouterr().err


# ── #1616: webhooks ──────────────────────────────────────────────────────────

@pytest.mark.parametrize("url", ["https://exa mple.com/", "https://example.com/a b", "https://example.com/\u00a0x"])
def test_a_url_with_a_blank_is_invalid(url):
    assert validate_destination_url(url) == (False, "invalid_url")


@pytest.mark.parametrize(("error", "code", "attempts"), [
    (http.client.InvalidURL("bad"), "invalid_request", 1),
    (UnicodeEncodeError("ascii", "é", 0, 1, "x"), "invalid_request", 1),
    (ValueError("bad header"), "invalid_request", 1),
    (http.client.BadStatusLine("?"), "network_error", 2),
    (ssl.SSLCertVerificationError("expired"), "network_error", 2),
    (TimeoutError(), "timeout", 2),
])
def test_whatever_the_client_raises_ends_as_a_dead_letter(error, code, attempts):
    def transport(*_args):
        raise error

    outcome = WebhookDispatcher().deliver_one(
        _sample_event(), _sample_destination(), transport_fn=transport, signing_bytes=TEST_SIG_ONE,
        max_attempts=2, sleep_fn=lambda _s: None)
    assert outcome.status == "dead_lettered"
    assert [a.error_code for a in outcome.attempts] == [code] * attempts


# ── #1631, #1667: nothing measured is not a success ──────────────────────────

def test_a_rate_nothing_was_measured_for_is_none(monkeypatch):
    fixture = next(f for f in language_bench.DEFAULT_LANGUAGE_FIXTURES if not f.expected_local_languages)
    real = language_bench.detect_language
    monkeypatch.setattr(language_bench, "detect_language", lambda *a, **k: replace(real(*a, **k), segments=()))
    report = language_bench.run_language_benchmark(repeats=1, fixtures=(fixture,))
    assert {(b["offset_preservation_rate"], b["local_span_accuracy"]) for b in report["backends"]} == {(None, None)}
    assert "0/0 (not measured)" in language_bench.render_benchmark_markdown(report)


def test_an_empty_conformance_suite_is_a_failure(monkeypatch, capsys):
    monkeypatch.setattr(check_taxii_conformance, "run_taxii_conformance_suite", lambda: [])
    monkeypatch.setattr(check_taxii_conformance, "_run_client_interop_checks", lambda: [])
    assert check_taxii_conformance.main(["--json"]) == 1
    assert json.loads(capsys.readouterr().out)["all_passed"] is False


# ── #1673: the queue ─────────────────────────────────────────────────────────

def test_the_history_of_the_queue_is_bounded_and_the_role_is_explicit():
    queue = BoundedPriorityQueue(history_limit=3)
    with pytest.raises(TypeError, match="actor_role"):
        queue.enqueue("j")
    for i in range(5):
        with pytest.raises(PermissionError):
            queue.enqueue(f"high-{i}", priority=2, actor_role="analyst")
        queue.enqueue(f"job-{i}", actor_role="analyst")
        queue.claim_next("w1")
    assert [e.job_id for e in queue.audit_log()] == ["high-2", "high-3", "high-4"]
    assert {len(samples) for samples in queue._wait_samples.values()} == {0, 3}
    with pytest.raises(ValueError, match="history_limit"):
        BoundedPriorityQueue(history_limit=0)


# ── #1590: the inference bench ───────────────────────────────────────────────

def test_a_variant_that_fails_on_the_hard_document_shows_no_gain():
    spec = _sample_spec(variants=[VariantSpec(variant_id="flaky", params={"temperature": 0.2}),
                                  VariantSpec(variant_id="down", params={"temperature": 0.4})])
    docs = _sample_docs()

    def provider(doc, _params, _spec, variant_id, _repeat):
        if variant_id == "down" or variant_id == "flaky" and doc.doc_id == "doc-1":
            raise RuntimeError("no answer")
        predictions = {"ttps": ["T9999"]} if doc.doc_id == "doc-1" else {"ttps": ["T1105"]}
        return ProviderResponse(predictions=predictions, duration_s=1.0, prompt_tokens=1, completion_tokens=1)

    report = run_comparison(spec, docs, provider)
    assert report["quality"]["flaky"]["f1"] > report["quality"]["baseline"]["f1"]     # each on its own documents
    delta = report["deltas_vs_baseline"]["flaky"]
    assert (delta["f1_delta"], delta["fp_delta"], delta["residual_errors_delta"]) == (0.0, 0.0, 0.0)
    assert (delta["compared_docs"], delta["corpus_docs"]) == (1, len(docs))
    assert delta["quality_classification"] == "insufficient_data"
    down = report["deltas_vs_baseline"]["down"]
    assert (down["f1_delta"], down["quality_classification"]) == (None, "insufficient_data")
    assert f"| 1 / {len(docs)} |" in format_report_markdown(report)
