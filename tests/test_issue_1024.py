"""Tests for standalone stdlib messaging ingestion (#1024)."""
from __future__ import annotations

import email.message
import email.policy
import json
import subprocess
import sys
from pathlib import Path

import pytest

from pipeline.messaging_ingest import (
    DEFAULT_MAX_ATTACHMENTS,
    DEFAULT_MAX_NESTING_DEPTH,
    DEFAULT_MAX_SINGLE_ATTACHMENT_BYTES,
    DEFAULT_MAX_TOTAL_BYTES,
    IngestLimits,
    ProvenanceNote,
    QuarantinedAttachment,
    build_demo_samples,
    detect_messaging_format,
    html_to_plain_text,
    ingest_messaging_bytes,
    parse_eml_bytes,
    parse_slack_export_json,
    parse_teams_export,
    sanitize_attachment_filename,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
CLI_SCRIPT = REPO_ROOT / "scripts" / "inspect_messaging_ingest.py"


def _make_nested_eml(depth_remaining: int, leaf_text: str) -> bytes:
    """Build a synthetic nested ``message/rfc822`` EML chain."""
    msg = email.message.EmailMessage()
    msg["From"] = f"Sender {depth_remaining} <sender{depth_remaining}@example.org>"
    msg["To"] = "Analyst <analyst@example.org>"
    msg["Date"] = "Mon, 12 Jan 2026 12:00:00 +0000"
    msg["Subject"] = f"Level {depth_remaining}"
    body = (
        f"Body at level {depth_remaining}: {leaf_text}"
        if depth_remaining == 0
        else f"Body at level {depth_remaining}"
    )
    msg.set_content(body)
    if depth_remaining > 0:
        inner_bytes = _make_nested_eml(depth_remaining - 1, leaf_text)
        inner_msg = email.message_from_bytes(inner_bytes, policy=email.policy.default)
        msg.make_mixed()
        rfc822 = email.message.EmailMessage()
        rfc822["Content-Type"] = "message/rfc822"
        rfc822["Content-Disposition"] = f'attachment; filename="nested-{depth_remaining}.eml"'
        rfc822.set_payload([inner_msg])
        msg.attach(rfc822)
    return msg.as_bytes()


def test_default_constants_and_limits_validation() -> None:
    assert DEFAULT_MAX_ATTACHMENTS == 20
    assert DEFAULT_MAX_NESTING_DEPTH == 2
    assert DEFAULT_MAX_TOTAL_BYTES == 10 * 1024 * 1024
    assert DEFAULT_MAX_SINGLE_ATTACHMENT_BYTES == 5 * 1024 * 1024

    limits = IngestLimits()
    assert limits.to_dict() == {
        "max_attachments": 20,
        "max_nesting_depth": 2,
        "max_total_bytes": 10 * 1024 * 1024,
        "max_single_attachment_bytes": 5 * 1024 * 1024,
    }
    assert IngestLimits(max_nesting_depth=0).max_nesting_depth == 0

    for bad_kwargs in (
        {"max_attachments": 0},
        {"max_attachments": -1},
        {"max_attachments": True},
        {"max_nesting_depth": -1},
        {"max_nesting_depth": False},
        {"max_total_bytes": 0},
        {"max_single_attachment_bytes": -5},
    ):
        with pytest.raises(ValueError):
            IngestLimits(**bad_kwargs)


@pytest.mark.parametrize(
    ("raw_name", "expected"),
    [
        (None, "attachment.bin"),
        ("", "attachment.bin"),
        ("   ", "attachment.bin"),
        ("..", "attachment.bin"),
        ("\x00\x01\x02", "attachment.bin"),
        ("../../etc/passwd", "passwd"),
        ("..\\..\\Windows\\System32\\cmd.exe", "cmd.exe"),
        ("C:\\Windows\\Temp\\evil.exe", "evil.exe"),
        ("C:secret.doc", "secret.doc"),
        ("C:\\", "attachment.bin"),
        ("foo\x00bar\n.txt", "foobar.txt"),
        (".hidden.conf", "hidden.conf"),
        ("report..v2.pdf", "report.v2.pdf"),
        ("notes.txt:Zone.Identifier", "notes.txt_Zone.Identifier"),
    ],
)
def test_sanitize_attachment_filename(raw_name: str | None, expected: str) -> None:
    assert sanitize_attachment_filename(raw_name) == expected


def test_sanitize_attachment_filename_bounds_length_preserving_extension() -> None:
    long_name = "a" * 200 + ".json"
    result = sanitize_attachment_filename(long_name)
    assert len(result) <= 120
    assert result.endswith(".json")


@pytest.mark.parametrize(
    "unsafe",
    ["", ".", "..", "../passwd", "a\\b.txt", "C:evil.exe", "foo\x00bar.txt", "a..b.txt"],
)
def test_quarantined_attachment_rejects_unsafe_filenames(unsafe: str) -> None:
    with pytest.raises(ValueError, match="Unsafe attachment filename"):
        QuarantinedAttachment(
            filename=unsafe,
            content_type="application/octet-stream",
            size_bytes=0,
            sha256="0" * 64,
            nesting_depth=1,
            status="quarantined",
            reason="test",
        )


def test_html_to_plain_text_strips_active_tags_and_normalizes_newlines() -> None:
    html = (
        "<html><head><title>Ignored Title</title>"
        "<style>body { color: red; }</style></head><body>"
        "<script>alert('xss')</script>"
        "<noscript>enable js</noscript>"
        "<h1>Heading</h1><p>First line<br>Second line</p>"
        "<div>Third &amp; final line</div></body></html>"
    )
    rendered = html_to_plain_text(html)
    assert "alert('xss')" not in rendered
    assert "color: red" not in rendered
    assert "enable js" not in rendered
    assert "Ignored Title" not in rendered
    assert rendered == "Heading\n\nFirst line\nSecond line\n\nThird & final line"


def test_parse_eml_plain_html_multipart_and_provenance_isolation() -> None:
    # Plain text email
    plain = email.message.EmailMessage()
    plain["From"] = "Alice Analyst <alice@example.org>"
    plain["To"] = "Bob Responder <bob@example.org>"
    plain["Cc"] = "Carol Lead <carol@example.net>"
    plain["Date"] = "Sat, 10 Jan 2026 09:15:00 +0000"
    plain["Subject"] = "Plain report"
    plain.set_content("Beacon observed at 198.51.100.10.")
    res_plain = parse_eml_bytes(plain.as_bytes())
    assert res_plain.format_name == "eml"
    assert res_plain.title == "Plain report"
    assert res_plain.x_source_published == "2026-01-10T09:15:00Z"
    assert "198.51.100.10" in res_plain.text
    for leaked in ("Alice Analyst", "alice@example.org", "Bob Responder", "bob@example.org", "carol@example.net"):
        assert leaked not in res_plain.text
    assert {(n.role, n.author) for n in res_plain.provenance} == {
        ("from", "Alice Analyst <alice@example.org>"),
        ("to", "Bob Responder <bob@example.org>"),
        ("cc", "Carol Lead <carol@example.net>"),
    }

    # HTML-only email with <script>
    html_msg = email.message.EmailMessage()
    html_msg["From"] = "sender@example.org"
    html_msg["Date"] = "2026-01-11T08:00:00Z"
    html_msg["Subject"] = "HTML report"
    html_msg.set_content(
        "<html><body><script>steal()</script><p>Callback domain example.com.</p></body></html>",
        subtype="html",
    )
    res_html = parse_eml_bytes(html_msg.as_bytes())
    assert "steal()" not in res_html.text
    assert "Callback domain example.com." in res_html.text
    assert "sender@example.org" not in res_html.text

    # Multipart/alternative with traversal attachment
    multi = email.message.EmailMessage()
    multi["From"] = "Dana <dana@example.org>"
    multi["Date"] = "not-a-valid-date"
    multi["Subject"] = "Multipart report"
    multi.set_content("Plain alternative text mentioning 203.0.113.20.")
    multi.add_alternative(
        "<html><body><script>bad()</script><p>HTML alternative text.</p></body></html>",
        subtype="html",
    )
    multi.add_attachment(
        b"payload-bytes",
        maintype="application",
        subtype="octet-stream",
        filename="..\\..\\evil\x00.bin",
    )
    res_multi = parse_eml_bytes(multi.as_bytes())
    assert res_multi.x_source_published is None
    assert any("Unparseable email Date header" in w for w in res_multi.warnings)
    assert "Plain alternative text" in res_multi.text
    assert "bad()" not in res_multi.text
    assert len(res_multi.attachments) == 1
    att = res_multi.attachments[0]
    assert att.filename == "evil.bin"
    assert att.status == "quarantined"
    assert att.size_bytes == len(b"payload-bytes")
    assert len(att.sha256) == 64
    assert res_multi.total_attachment_bytes == len(b"payload-bytes")


def test_parse_eml_nesting_depth_limit_allows_2_rejects_3() -> None:
    chain_bytes = _make_nested_eml(depth_remaining=3, leaf_text="secret-leaf-marker")
    res = parse_eml_bytes(chain_bytes)

    assert len(res.attachments) == 1
    lvl1 = res.attachments[0]
    assert lvl1.nesting_depth == 1
    assert lvl1.status == "parsed_nested"
    assert lvl1.nested_message is not None

    lvl2 = lvl1.nested_message.attachments[0]
    assert lvl2.nesting_depth == 2
    assert lvl2.status == "parsed_nested"
    assert lvl2.nested_message is not None

    lvl3 = lvl2.nested_message.attachments[0]
    assert lvl3.nesting_depth == 3
    assert lvl3.status == "rejected_depth"
    assert lvl3.nested_message is None
    assert "max_nesting_depth" in lvl3.reason
    assert any("rejected" in w.lower() or "depth" in w.lower() for w in res.warnings)
    assert "secret-leaf-marker" not in res.text

    serialized = res.to_dict()
    assert serialized["attachments"][0]["nested_message"]["attachments"][0]["status"] == "parsed_nested"


def test_parse_eml_attachment_count_and_byte_budget_caps() -> None:
    msg = email.message.EmailMessage()
    msg["From"] = "alice@example.org"
    msg["Date"] = "Sat, 10 Jan 2026 09:00:00 +0000"
    msg["Subject"] = "Limits check"
    msg.set_content("Attachment cap test.")
    msg.add_attachment(b"1" * 10, maintype="application", subtype="octet-stream", filename="a.bin")
    msg.add_attachment(b"2" * 25, maintype="application", subtype="octet-stream", filename="too-big.bin")
    msg.add_attachment(b"3" * 10, maintype="application", subtype="octet-stream", filename="b.bin")
    msg.add_attachment(b"4" * 10, maintype="application", subtype="octet-stream", filename="over-total.bin")
    msg.add_attachment(b"5" * 2, maintype="application", subtype="octet-stream", filename="over-count.bin")

    limits = IngestLimits(
        max_attachments=4,
        max_nesting_depth=2,
        max_single_attachment_bytes=20,
        max_total_bytes=22,
    )
    res = parse_eml_bytes(msg.as_bytes(), limits=limits)
    statuses = {att.filename: att.status for att in res.attachments}
    assert statuses == {
        "a.bin": "quarantined",
        "too-big.bin": "rejected_single_size",
        "b.bin": "quarantined",
        "over-total.bin": "rejected_total_size",
        "over-count.bin": "rejected_count",
    }
    assert res.total_attachment_bytes == 20


def test_parse_slack_export_chronological_threads_refs_and_provenance() -> None:
    payload = [
        {
            "type": "message",
            "user": "U02BOB",
            "user_profile": {"real_name": "Bob Responder"},
            "ts": "1768036600.000000",
            "thread_ts": "1768036500.000000",
            "text": "Reply inside thread.",
        },
        {
            "type": "message",
            "user": "U03CAROL",
            "ts": "1768036700.000000",
            "text": "Later root message.",
        },
        {
            "type": "message",
            "user": "U01ALICE",
            "user_profile": {"real_name": "Alice Analyst"},
            "ts": "1768036500.000000",
            "thread_ts": "1768036500.000000",
            "text": "Root message with 198.51.100.10.",
            "files": [
                {"name": "../drop/report.pdf", "mimetype": "application/pdf", "size": 2048},
            ],
        },
        {
            "type": "message",
            "user": "U04ORPHAN",
            "ts": "1768036800.000000",
            "thread_ts": "1768036000.000000",
            "text": "Orphan reply.",
        },
    ]
    res = parse_slack_export_json(json.dumps(payload).encode("utf-8"))
    assert res.format_name == "slack_json"
    assert res.x_source_published == "2026-01-10T09:15:00Z"
    assert res.total_attachment_bytes == 0

    lines = res.text.splitlines()
    assert len(lines) == 4
    assert "Root message with 198.51.100.10." in lines[0]
    assert lines[1].startswith("  ") and "Reply inside thread." in lines[1]
    assert "Later root message." in lines[2]
    assert lines[3].startswith("  ") and "Orphan reply." in lines[3]
    for line in lines:
        assert " @ " in line and " : " in line
    for leaked in ("Alice Analyst", "Bob Responder", "U01ALICE", "U02BOB", "U03CAROL", "U04ORPHAN"):
        assert leaked not in res.text
    assert {n.author for n in res.provenance} == {"Alice Analyst", "Bob Responder", "U03CAROL", "U04ORPHAN"}
    assert len(res.attachments) == 1
    assert res.attachments[0].filename == "report.pdf"
    assert res.attachments[0].status == "reference_only"
    assert any("without a root message" in w for w in res.warnings)


def test_parse_teams_json_and_html_exports() -> None:
    teams_json = json.dumps(
        {
            "displayName": "IR Channel",
            "value": [
                {
                    "createdDateTime": "2026-01-11T10:30:00Z",
                    "from": {"user": {"displayName": "Dana Defender"}},
                    "body": {
                        "contentType": "html",
                        "content": "<script>x()</script><p>IOC 192.0.2.15 observed.</p>",
                    },
                    "attachments": [{"name": "C:\\temp\\notes.csv", "contentType": "text/csv"}],
                },
                {
                    "createdDateTime": "2026-01-11T10:00:00Z",
                    "from": {"user": {"displayName": "Evan Engineer"}},
                    "body": {"contentType": "text", "content": "Opening alert."},
                },
            ],
        }
    ).encode("utf-8")
    res_json = parse_teams_export(teams_json, filename="teams.json")
    assert res_json.format_name == "teams_json"
    assert res_json.title == "IR Channel"
    assert res_json.x_source_published == "2026-01-11T10:00:00Z"
    assert res_json.text.index("Opening alert.") < res_json.text.index("IOC 192.0.2.15 observed.")
    assert "x()" not in res_json.text
    assert "Dana Defender" not in res_json.text
    assert "Evan Engineer" not in res_json.text
    assert {n.author for n in res_json.provenance} == {"Dana Defender", "Evan Engineer"}
    assert res_json.attachments[0].filename == "notes.csv"
    assert res_json.attachments[0].status == "reference_only"

    teams_html = (
        "<!DOCTYPE html><html><head><title>Bridge</title>"
        '<meta name="author" content="Dana Defender">'
        '<meta property="article:published_time" content="2026-01-12T08:00:00Z">'
        "<style>p{margin:0}</style><script>alert(1)</script></head><body>"
        '<div data-tid="message-author-name">Evan Engineer</div>'
        '<time datetime="2026-01-12T08:05:00Z">08:05</time>'
        "<p>Confirmed callback to example.org.</p></body></html>"
    ).encode("utf-8")
    res_html = parse_teams_export(teams_html, filename="teams-chat.html")
    assert res_html.format_name == "teams_html"
    assert res_html.title == "Bridge"
    assert res_html.x_source_published == "2026-01-12T08:00:00Z"
    assert "alert(1)" not in res_html.text
    assert "margin:0" not in res_html.text
    assert "Dana Defender" not in res_html.text
    assert "Evan Engineer" not in res_html.text
    assert "Confirmed callback to example.org." in res_html.text
    assert {n.author for n in res_html.provenance} == {"Dana Defender", "Evan Engineer"}


def test_detect_messaging_format_and_msg_rejection() -> None:
    samples = build_demo_samples()
    assert detect_messaging_format(samples["eml"], "sample.eml") == "eml"
    assert detect_messaging_format(samples["eml"]) == "eml"
    assert detect_messaging_format(samples["slack_json"]) == "slack_json"
    assert detect_messaging_format(samples["teams_json"]) == "teams_json"
    assert detect_messaging_format(samples["teams_html"]) == "teams_html"
    assert detect_messaging_format(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1payload") == "msg_unsupported"
    assert detect_messaging_format(b"anything", "report.MSG") == "msg_unsupported"
    assert detect_messaging_format(b"plain unstructured notes") == "unknown"

    expected_msg = "MSG format requires optional external parser and is not supported in the stdlib MVP"
    with pytest.raises(ValueError, match=expected_msg):
        ingest_messaging_bytes(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1data")
    with pytest.raises(ValueError, match=expected_msg):
        ingest_messaging_bytes(b"data", filename="incident.msg")
    with pytest.raises(ValueError, match="Unsupported or unrecognized messaging format"):
        ingest_messaging_bytes(b"not a messaging export")

    note = ProvenanceNote(kind="email_header", author="a@example.org", role="from", timestamp_iso=None)
    assert note.to_dict()["author"] == "a@example.org"


def test_cli_subprocess_demo_input_and_outputs(tmp_path: Path) -> None:
    help_proc = subprocess.run(
        [sys.executable, str(CLI_SCRIPT), "--help"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert help_proc.returncode == 0
    assert "--demo" in help_proc.stdout
    assert "--input" in help_proc.stdout
    assert "--out-json" in help_proc.stdout
    assert "--out-md" in help_proc.stdout

    demo_proc = subprocess.run(
        [sys.executable, str(CLI_SCRIPT), "--demo"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert demo_proc.returncode == 0
    assert "format=eml" in demo_proc.stdout
    assert "format=slack_json" in demo_proc.stdout
    assert "format=teams_json" in demo_proc.stdout
    assert "format=teams_html" in demo_proc.stdout

    out_json = tmp_path / "report.json"
    out_md = tmp_path / "report.md"
    json_proc = subprocess.run(
        [
            sys.executable,
            str(CLI_SCRIPT),
            "--demo",
            "--json",
            "--out-json",
            str(out_json),
            "--out-md",
            str(out_md),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert json_proc.returncode == 0
    parsed = json.loads(json_proc.stdout)
    assert {item["format"] for item in parsed["results"]} == {"eml", "slack_json", "teams_json", "teams_html"}
    assert json.loads(out_json.read_text(encoding="utf-8")) == parsed
    md_text = out_md.read_text(encoding="utf-8")
    assert "# Messaging Ingestion Inspection (#1024)" in md_text
    assert "forwarded.eml" in md_text

    eml_file = tmp_path / "sample.eml"
    eml_file.write_bytes(build_demo_samples()["eml"])
    input_proc = subprocess.run(
        [sys.executable, str(CLI_SCRIPT), "--input", str(eml_file), "--format", "eml", "--json"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert input_proc.returncode == 0
    single = json.loads(input_proc.stdout)["results"][0]
    assert single["format"] == "eml"
    assert single["x_source_published"] == "2026-01-10T09:15:00Z"

    msg_file = tmp_path / "sample.msg"
    msg_file.write_bytes(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1stub")
    msg_proc = subprocess.run(
        [sys.executable, str(CLI_SCRIPT), "--input", str(msg_file)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert msg_proc.returncode == 2
    assert "MSG format requires optional external parser" in msg_proc.stderr
