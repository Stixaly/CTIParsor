"""Tests for lifecycle webhook delivery, egress checks, signing, and CLI (#684)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from collections.abc import Mapping
from pathlib import Path

import pytest

from pipeline.webhook_delivery import (
    ALLOWED_EVENT_TYPES,
    DEFAULT_REPLAY_WINDOW_SECONDS,
    EVENT_ID_HEADER,
    KEY_ID_HEADER,
    SIGNATURE_HEADER,
    TIMESTAMP_HEADER,
    WEBHOOK_SCHEMA_VERSION,
    ConsumerEventDeduplicator,
    WebhookDestination,
    WebhookDispatcher,
    WebhookEvent,
    sign_webhook_payload,
    validate_destination_url,
    validate_minimal_payload,
    verify_webhook_signature,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
CLI_SCRIPT = REPO_ROOT / "scripts" / "verify_webhook_signature.py"
TEST_SIG_ONE = b"unit-test-sig-1"
TEST_SIG_TWO = b"unit-test-sig-2"


def _sample_event(
    *,
    event_id: str = "evt-001",
    event_type: str = "job.completed",
    job_id: str = "job-42",
    status: str = "completed",
) -> WebhookEvent:
    return WebhookEvent(
        schema_version=WEBHOOK_SCHEMA_VERSION,
        event_id=event_id,
        event_type=event_type,
        job_id=job_id,
        occurred_at="2026-12-24T15:00:00+00:00",
        status=status,
        tlp="AMBER",
        report_sha256="a" * 64,
    )


def _sample_destination(
    *,
    url: str = "https://hooks.example.org/ctiparsor",
    enabled: bool = True,
    allowed_events: frozenset[str] = ALLOWED_EVENT_TYPES,
    key_id: str = "primary",
    previous_key_id: str | None = "previous",
    allow_http_local: bool = False,
) -> WebhookDestination:
    return WebhookDestination(
        destination_id="dest-1",
        url=url,
        enabled=enabled,
        allowed_events=allowed_events,
        key_id=key_id,
        previous_key_id=previous_key_id,
        timeout_seconds=5.0,
        allow_http_local=allow_http_local,
    )


def test_delivery_happy_path_and_headers() -> None:
    dispatcher = WebhookDispatcher()
    event = _sample_event()
    destination = _sample_destination()
    captured: list[tuple[str, dict[str, str], bytes, float]] = []

    def transport(url: str, headers: Mapping[str, str], body: bytes, timeout: float) -> tuple[int, dict[str, str]]:
        captured.append((url, dict(headers), body, timeout))
        return (200, {"X-Request-Id": "ok-1"})

    outcome = dispatcher.deliver_one(
        event,
        destination,
        transport_fn=transport,
        signing_bytes=TEST_SIG_ONE,
        now_fn=lambda: 1_766_590_000.0,
        sleep_fn=lambda _delay: None,
    )

    assert outcome.status == "delivered"
    assert outcome.delivered_at is not None
    assert outcome.dead_letter is None
    assert len(outcome.attempts) == 1
    assert outcome.attempts[0].outcome == "delivered"
    assert outcome.attempts[0].status_code == 200
    assert dispatcher.dead_letters == []
    assert len(captured) == 1

    sent_url, sent_headers, sent_body, sent_timeout = captured[0]
    assert sent_url == destination.url
    assert sent_timeout == 5.0
    assert sent_headers[EVENT_ID_HEADER] == event.event_id
    assert sent_headers[KEY_ID_HEADER] == "primary"
    assert sent_headers[TIMESTAMP_HEADER] == "1766590000"
    assert json.loads(sent_body.decode("utf-8")) == event.to_dict()

    valid, reason = verify_webhook_signature(
        sent_body,
        signature=sent_headers[SIGNATURE_HEADER],
        timestamp=int(sent_headers[TIMESTAMP_HEADER]),
        event_id=sent_headers[EVENT_ID_HEADER],
        key_id=sent_headers[KEY_ID_HEADER],
        keyring={"primary": TEST_SIG_ONE},
        now_epoch=1_766_590_010,
    )
    assert (valid, reason) == (True, "valid")

    # Serialization helpers return plain dictionaries without raw signing bytes.
    dest_dict = destination.to_dict()
    assert "signing_bytes" not in dest_dict
    assert outcome.to_dict()["status"] == "delivered"


def test_skip_disabled_and_unfiltered_events() -> None:
    dispatcher = WebhookDispatcher()
    event = _sample_event(event_type="job.queued", status="queued")
    called = False

    def transport(*_args: object) -> tuple[int, dict[str, str]]:
        nonlocal called
        called = True
        return (200, {})

    disabled_outcome = dispatcher.deliver_one(
        event,
        _sample_destination(enabled=False),
        transport_fn=transport,
        signing_bytes=TEST_SIG_ONE,
    )
    assert disabled_outcome.status == "skipped_disabled"
    assert disabled_outcome.attempts == ()

    filtered_outcome = dispatcher.deliver_one(
        event,
        _sample_destination(allowed_events=frozenset({"job.finalized"})),
        transport_fn=transport,
        signing_bytes=TEST_SIG_ONE,
    )
    assert filtered_outcome.status == "skipped_event_filter"
    assert filtered_outcome.attempts == ()
    assert called is False


@pytest.mark.parametrize(
    "extra_field",
    ["text", "content", "report_text", "bundle", "entities", "relationships", "excerpt", "unexpected_key"],
)
def test_minimal_payload_rejects_sensitive_and_extra_fields(extra_field: str) -> None:
    payload = _sample_event().to_dict()
    payload[extra_field] = "must-not-be-sent"
    with pytest.raises(ValueError):
        validate_minimal_payload(payload)


def test_consumer_deduplicator_handles_duplicates_out_of_order_and_eviction() -> None:
    dedup = ConsumerEventDeduplicator(max_entries=3)
    # Simulate out-of-order arrival: finalized before started, with duplicates.
    assert dedup.mark_if_new("evt-finalized") is True
    assert dedup.mark_if_new("evt-started") is True
    assert dedup.mark_if_new("evt-finalized") is False
    assert dedup.mark_if_new("evt-completed") is True
    assert len(dedup) == 3
    assert dedup.has_seen("evt-finalized") is True

    # Adding a fourth entry evicts the oldest ("evt-finalized").
    assert dedup.mark_if_new("evt-queued") is True
    assert len(dedup) == 3
    assert dedup.has_seen("evt-finalized") is False
    assert dedup.mark_if_new("evt-finalized") is True


def test_retry_429_caps_retry_after_and_eventually_succeeds() -> None:
    dispatcher = WebhookDispatcher()
    responses: list[tuple[int, dict[str, str]]] = [
        (429, {"Retry-After": "120"}),
        (429, {"retry-after": "2"}),
        (202, {}),
    ]
    delays: list[float] = []

    def transport(*_args: object) -> tuple[int, dict[str, str]]:
        return responses.pop(0)

    outcome = dispatcher.deliver_one(
        _sample_event(),
        _sample_destination(),
        transport_fn=transport,
        signing_bytes=TEST_SIG_ONE,
        max_attempts=4,
        base_delay_seconds=0.5,
        max_backoff_seconds=10.0,
        sleep_fn=delays.append,
        now_fn=lambda: 1_766_590_000.0,
    )

    assert outcome.status == "delivered"
    assert len(outcome.attempts) == 3
    assert outcome.attempts[0].error_code == "http_429"
    assert outcome.attempts[0].retry_after_seconds == 10.0
    assert outcome.attempts[1].retry_after_seconds == 2.0
    assert delays == [10.0, 2.0]


def test_retry_500_and_timeout_eventual_success_and_dead_letter() -> None:
    dispatcher = WebhookDispatcher()
    delays: list[float] = []
    call_count = 0

    def flaky_transport(*_args: object) -> tuple[int, dict[str, str]]:
        nonlocal call_count
        call_count += 1
        if call_count == 1:
            raise TimeoutError("timed out")
        if call_count == 2:
            return (503, {})
        return (200, {})

    ok = dispatcher.deliver_one(
        _sample_event(event_id="evt-retry-ok"),
        _sample_destination(),
        transport_fn=flaky_transport,
        signing_bytes=TEST_SIG_ONE,
        max_attempts=3,
        base_delay_seconds=0.5,
        max_backoff_seconds=5.0,
        sleep_fn=delays.append,
        now_fn=lambda: 1_766_590_000.0,
    )
    assert ok.status == "delivered"
    assert [a.error_code for a in ok.attempts] == ["timeout", "http_503", None]
    assert delays == [0.5, 1.0]

    def always_fail(*_args: object) -> tuple[int, dict[str, str]]:
        return (500, {})

    fail_delays: list[float] = []
    dead = dispatcher.deliver_one(
        _sample_event(event_id="evt-dead"),
        _sample_destination(),
        transport_fn=always_fail,
        signing_bytes=TEST_SIG_ONE,
        max_attempts=3,
        base_delay_seconds=1.0,
        max_backoff_seconds=1.5,
        sleep_fn=fail_delays.append,
        now_fn=lambda: 1_766_590_000.0,
    )
    assert dead.status == "dead_lettered"
    assert len(dead.attempts) == 3
    assert dead.dead_letter is not None
    assert dead.dead_letter.attempts_made == 3
    assert dead.dead_letter.final_error_code == "http_500"
    assert dead.dead_letter.final_status_code == 500
    assert fail_delays == [1.0, 1.5]
    assert len(dispatcher.dead_letters) == 1
    assert dead.dead_letter.to_dict()["event_id"] == "evt-dead"


@pytest.mark.parametrize("status_code", [400, 404])
def test_non_retryable_4xx_dead_letters_immediately(status_code: int) -> None:
    dispatcher = WebhookDispatcher()
    calls = 0

    def transport(*_args: object) -> tuple[int, dict[str, str]]:
        nonlocal calls
        calls += 1
        return (status_code, {})

    outcome = dispatcher.deliver_one(
        _sample_event(event_id=f"evt-{status_code}"),
        _sample_destination(),
        transport_fn=transport,
        signing_bytes=TEST_SIG_ONE,
        max_attempts=5,
        sleep_fn=lambda _d: pytest.fail("must not sleep on permanent 4xx"),
    )

    assert calls == 1
    assert outcome.status == "dead_lettered"
    assert outcome.attempts[0].outcome == "permanent_error"
    assert outcome.dead_letter is not None
    assert outcome.dead_letter.final_status_code == status_code


def test_key_rotation_replay_and_tamper_detection() -> None:
    body = b'{"event_id":"evt-rot"}'
    ts = 1_766_590_000
    event_id = "evt-rot"
    keyring = {"primary": TEST_SIG_TWO, "previous": TEST_SIG_ONE}

    sig_active = sign_webhook_payload(body, timestamp=ts, event_id=event_id, signing_bytes=TEST_SIG_TWO)
    sig_previous = sign_webhook_payload(body, timestamp=ts, event_id=event_id, signing_bytes=TEST_SIG_ONE)

    assert verify_webhook_signature(
        body,
        signature=sig_active,
        timestamp=ts,
        event_id=event_id,
        key_id="primary",
        keyring=keyring,
        now_epoch=ts + 10,
    ) == (True, "valid")

    assert verify_webhook_signature(
        body,
        signature=sig_previous,
        timestamp=ts,
        event_id=event_id,
        key_id="previous",
        keyring=keyring,
        now_epoch=ts + 10,
    ) == (True, "valid")

    assert verify_webhook_signature(
        body,
        signature=sig_active,
        timestamp=ts,
        event_id=event_id,
        key_id="unknown",
        keyring=keyring,
        now_epoch=ts + 10,
    ) == (False, "unknown_key_id")

    assert verify_webhook_signature(
        body,
        signature=sig_previous,
        timestamp=ts,
        event_id=event_id,
        key_id="primary",
        keyring=keyring,
        now_epoch=ts + 10,
    ) == (False, "signature_mismatch")

    assert verify_webhook_signature(
        body + b" ",
        signature=sig_active,
        timestamp=ts,
        event_id=event_id,
        key_id="primary",
        keyring=keyring,
        now_epoch=ts + 10,
    ) == (False, "signature_mismatch")

    assert verify_webhook_signature(
        body,
        signature=sig_active,
        timestamp=ts,
        event_id="evt-other",
        key_id="primary",
        keyring=keyring,
        now_epoch=ts + 10,
    ) == (False, "signature_mismatch")

    assert verify_webhook_signature(
        body,
        signature=sig_active,
        timestamp=ts,
        event_id=event_id,
        key_id="primary",
        keyring=keyring,
        now_epoch=ts + DEFAULT_REPLAY_WINDOW_SECONDS + 1,
    ) == (False, "replay_window_exceeded")

    assert verify_webhook_signature(
        body,
        signature=sig_active,
        timestamp=ts,
        event_id=event_id,
        key_id="primary",
        keyring=keyring,
        now_epoch=ts - DEFAULT_REPLAY_WINDOW_SECONDS - 1,
    ) == (False, "replay_window_exceeded")


@pytest.mark.parametrize(
    "blocked_url",
    [
        "https://10.0.0.1/hook",
        "https://192.168.1.5/hook",
        "https://172.16.0.9/hook",
        "https://169.254.169.254/latest/meta-data",
        "https://127.0.0.1/hook",
        "https://[::1]/hook",
        "https://localhost/hook",
        "https://svc.internal/hook",
        "https://box.local/hook",
        "https://0.0.0.0/hook",
        "http://hooks.example.org/hook",
        "https://user:pass@hooks.example.org/hook",
    ],
)
def test_egress_guard_blocks_private_local_http_and_credentials(blocked_url: str) -> None:
    allowed, reason = validate_destination_url(blocked_url)
    assert allowed is False
    assert reason


def test_egress_guard_blocks_private_dns_and_allows_explicit_http_local() -> None:
    allowed_dns, reason_dns = validate_destination_url(
        "https://hooks.example.org/hook",
        resolver_fn=lambda _host: ["93.184.216.34", "10.1.2.3"],
    )
    assert allowed_dns is False
    assert reason_dns == "private_ip_disallowed"

    allowed_public, reason_public = validate_destination_url(
        "https://hooks.example.org/hook",
        resolver_fn=lambda _host: ["93.184.216.34"],
    )
    assert (allowed_public, reason_public) == (True, "allowed")

    allowed_local_http, _ = validate_destination_url(
        "http://127.0.0.1:8080/hook",
        explicit_allowlist=frozenset({"127.0.0.1"}),
        allow_http_local=True,
    )
    assert allowed_local_http is True

    dispatcher = WebhookDispatcher()
    blocked_outcome = dispatcher.deliver_one(
        _sample_event(),
        _sample_destination(url="https://169.254.169.254/hook"),
        transport_fn=lambda *_args: pytest.fail("transport must not be called for blocked URL"),
        signing_bytes=TEST_SIG_ONE,
    )
    assert blocked_outcome.status == "blocked"
    assert blocked_outcome.attempts[0].outcome == "blocked_egress"
    assert dispatcher.dead_letters == []


@pytest.mark.parametrize("redirect_code", [302, 307])
def test_redirects_are_never_followed_and_dead_letter_immediately(redirect_code: int) -> None:
    dispatcher = WebhookDispatcher()
    calls = 0

    def redirect_transport(*_args: object) -> tuple[int, dict[str, str]]:
        nonlocal calls
        calls += 1
        return (redirect_code, {"Location": "https://other.example.org/steal"})

    outcome = dispatcher.deliver_one(
        _sample_event(event_id=f"evt-redir-{redirect_code}"),
        _sample_destination(),
        transport_fn=redirect_transport,
        signing_bytes=TEST_SIG_ONE,
        max_attempts=5,
    )

    assert calls == 1
    assert outcome.status == "dead_lettered"
    assert outcome.attempts[0].outcome == "redirect_blocked"
    assert outcome.attempts[0].error_code == f"http_redirect_{redirect_code}"
    assert outcome.dead_letter is not None
    assert len(dispatcher.dead_letters) == 1


def test_outbox_enqueue_performs_zero_transport_calls() -> None:
    dispatcher = WebhookDispatcher()
    event = _sample_event(event_id="evt-outbox-1")
    enqueued_id = dispatcher.enqueue_event(event)
    assert enqueued_id == "evt-outbox-1"
    assert dispatcher.pending_count() == 1
    popped = dispatcher.pop_outbox()
    assert popped == event
    assert dispatcher.pending_count() == 0
    assert dispatcher.pop_outbox() is None


def test_verify_webhook_signature_cli(tmp_path: Path) -> None:
    payload_file = tmp_path / "event.json"
    body = json.dumps(_sample_event().to_dict(), sort_keys=True, separators=(",", ":")).encode("utf-8")
    payload_file.write_bytes(body)

    ts = 1_766_590_000
    sig = sign_webhook_payload(body, timestamp=ts, event_id="evt-001", signing_bytes=TEST_SIG_ONE)
    env = dict(os.environ)
    env["UNIT_TEST_WH_SIG"] = TEST_SIG_ONE.decode("utf-8")

    ok_proc = subprocess.run(
        [
            sys.executable,
            str(CLI_SCRIPT),
            "--payload",
            str(payload_file),
            "--signature",
            sig,
            "--timestamp",
            str(ts),
            "--event-id",
            "evt-001",
            "--key-id",
            "primary",
            "--key-env",
            "UNIT_TEST_WH_SIG",
            "--now",
            str(ts + 5),
            "--json",
        ],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    assert ok_proc.returncode == 0
    ok_json = json.loads(ok_proc.stdout)
    assert ok_json["valid"] is True
    assert TEST_SIG_ONE.decode("utf-8") not in ok_proc.stdout
    assert TEST_SIG_ONE.decode("utf-8") not in ok_proc.stderr

    replay_proc = subprocess.run(
        [
            sys.executable,
            str(CLI_SCRIPT),
            "--payload",
            str(payload_file),
            "--signature",
            sig,
            "--timestamp",
            str(ts),
            "--event-id",
            "evt-001",
            "--key-id",
            "primary",
            "--key-env",
            "UNIT_TEST_WH_SIG",
            "--now",
            str(ts + 500),
            "--json",
        ],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    assert replay_proc.returncode == 1
    assert json.loads(replay_proc.stdout)["reason"] == "replay_window_exceeded"

    tampered_file = tmp_path / "tampered.json"
    tampered_file.write_bytes(body + b" ")
    tampered_proc = subprocess.run(
        [
            sys.executable,
            str(CLI_SCRIPT),
            "--payload",
            str(tampered_file),
            "--signature",
            sig,
            "--timestamp",
            str(ts),
            "--event-id",
            "evt-001",
            "--key-id",
            "primary",
            "--key-env",
            "UNIT_TEST_WH_SIG",
            "--now",
            str(ts + 5),
            "--json",
        ],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    assert tampered_proc.returncode == 1
    assert json.loads(tampered_proc.stdout)["reason"] == "signature_mismatch"
