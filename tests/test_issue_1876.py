"""Regression tests for silent messaging ingestion losses (#1876 Teams HTML, #1877 EML)."""
from __future__ import annotations

import hashlib
import time

import pytest

from pipeline.messaging_ingest import IngestLimits, parse_eml_bytes, parse_teams_export

_UNCLOSED_WARNING = "Teams HTML: an author element is never closed; the text after it was not extracted."
_EMPTY_SHA256 = hashlib.sha256(b"").hexdigest()

_EML_HEADERS = (
    "From: Alice Analyst <alice@example.org>\n"
    "To: Bob Responder <bob@example.org>\n"
    "Date: Sat, 10 Jan 2026 09:15:00 +0000\n"
    "Subject: Messaging regression\n"
    "MIME-Version: 1.0\n"
)


def _teams_html(body: str) -> bytes:
    """Wrap a Teams HTML fragment in a minimal document."""
    return f"<html><body>{body}</body></html>".encode("utf-8")


def _eml_mixed(content_type: str, *parts: str) -> bytes:
    """Build a multipart EML whose boundary is ``sep``; each part string holds its own headers."""
    body = "".join(f"--sep\n{part}\n" for part in parts)
    text = f'{_EML_HEADERS}Content-Type: {content_type}; boundary="sep"\n\n{body}--sep--\n'
    return text.encode("utf-8")


def test_issue_1876_br_in_author_keeps_both_message_bodies() -> None:
    html = (
        '<div data-tid="message-author-name">Dana<br>Defender</div>'
        "<p>Message body one: callback to 198.51.100.10.</p>"
        "<p>Message body two: beacon to example.org.</p>"
    )
    res = parse_teams_export(_teams_html(html), filename="teams.html")
    assert "Message body one: callback to 198.51.100.10." in res.text
    assert "Message body two: beacon to example.org." in res.text
    assert "Dana" not in res.text
    assert [n.author for n in res.provenance] == ["Dana Defender"]
    assert res.warnings == ()


@pytest.mark.parametrize(
    ("author_html", "expected_author"),
    [
        ('Dana<img src="avatar.png">Defender', "DanaDefender"),
        ("Dana<hr>Defender", "DanaDefender"),
        ("Dana <b>D</b>efender", "Dana Defender"),
        ("Dana</p>Defender", "DanaDefender"),
    ],
)
def test_issue_1876_void_nested_and_stray_tags_in_author(author_html: str, expected_author: str) -> None:
    html = (
        f'<div data-tid="message-author-name">{author_html}</div>'
        "<p>Body one.</p>"
        "<p>Body two.</p>"
    )
    res = parse_teams_export(_teams_html(html), filename="teams.html")
    assert "Body one." in res.text
    assert "Body two." in res.text
    assert "Dana" not in res.text
    assert [n.author for n in res.provenance] == [expected_author]
    assert res.warnings == ()


def test_issue_1876_void_element_with_data_author_records_author_without_opening_node() -> None:
    html = '<img data-author="Dana Defender"><p>Body after image.</p>'
    res = parse_teams_export(_teams_html(html), filename="teams.html")
    assert "Body after image." in res.text
    assert [n.author for n in res.provenance] == ["Dana Defender"]
    assert res.warnings == ()


def test_issue_1876_unclosed_author_warns_and_does_not_leak_text() -> None:
    html = '<div data-tid="message-author-name">Dana<p>Body text that is swallowed.</p>'
    res = parse_teams_export(_teams_html(html), filename="teams.html")
    assert _UNCLOSED_WARNING in res.warnings
    assert "Body text that is swallowed." not in res.text
    assert "Body text that is swallowed." not in " ".join(n.author for n in res.provenance)


def test_issue_1876_closed_author_has_no_unclosed_warning() -> None:
    html = '<div data-tid="message-author-name">Dana</div><p>Closed author body.</p>'
    res = parse_teams_export(_teams_html(html), filename="teams.html")
    assert "Closed author body." in res.text
    assert _UNCLOSED_WARNING not in res.warnings


def test_issue_1876_hostile_nesting_and_stray_end_tags_stay_linear() -> None:
    depth = 100_000
    html = (
        '<div data-tid="message-author-name">Dana'
        + "<b>" * depth
        + "</i>" * depth
        + "</div><p>Body after author.</p>"
    )
    started = time.perf_counter()
    res = parse_teams_export(_teams_html(html), filename="teams.html")
    elapsed = time.perf_counter() - started
    assert elapsed < 5.0
    assert "Body after author." in res.text
    assert [n.author for n in res.provenance] == ["Dana"]
    assert _UNCLOSED_WARNING not in res.warnings


_INLINE_PART_CASES = [
    (
        'Content-Type: text/plain; charset=utf-8; name="body.txt"\n'
        'Content-Disposition: inline; filename="body.txt"\n\n'
        "Beacon observed at 198.51.100.10.\n",
        "Beacon observed at 198.51.100.10.",
    ),
    (
        'Content-Type: text/html; charset=utf-8; name="body.html"\n'
        'Content-Disposition: inline; filename="body.html"\n\n'
        "<p>Beacon observed at example.org.</p>\n",
        "Beacon observed at example.org.",
    ),
]


@pytest.mark.parametrize(("part", "expected"), _INLINE_PART_CASES)
def test_issue_1877_inline_text_part_with_filename_is_body(part: str, expected: str) -> None:
    res = parse_eml_bytes(_eml_mixed("multipart/mixed", part))
    assert expected in res.text
    assert res.attachments == ()
    assert any("read as message body" in w for w in res.warnings)


def test_issue_1877_inline_text_inside_multipart_alternative_is_body() -> None:
    alternative = (
        'Content-Type: multipart/alternative; boundary="alt"\n\n'
        "--alt\n"
        'Content-Type: text/plain; charset=utf-8; name="body.txt"\n'
        'Content-Disposition: inline; filename="body.txt"\n\n'
        "Alternative plain beacon to example.net.\n"
        "--alt\n"
        "Content-Type: text/html; charset=utf-8\n\n"
        "<p>Alternative html beacon.</p>\n"
        "--alt--\n"
    )
    res = parse_eml_bytes(_eml_mixed("multipart/mixed", alternative))
    assert "Alternative plain beacon to example.net." in res.text
    assert "Alternative html beacon." not in res.text
    assert res.attachments == ()


def test_issue_1877_attachment_disposition_still_wins_for_text_part() -> None:
    part = (
        'Content-Type: text/plain; charset=utf-8; name="body.txt"\n'
        'Content-Disposition: attachment; filename="body.txt"\n\n'
        "Attached beacon notes.\n"
    )
    res = parse_eml_bytes(_eml_mixed("multipart/mixed", part))
    assert res.text == ""
    assert [a.filename for a in res.attachments] == ["body.txt"]
    assert res.attachments[0].status == "quarantined"


def _multipart_attachment_eml() -> bytes:
    """Return an EML whose only attachment is a ``multipart/mixed`` part."""
    nested = (
        'Content-Type: multipart/mixed; boundary="inner"\n'
        'Content-Disposition: attachment; filename="forwarded-thread.bin"\n\n'
        "--inner\n"
        "Content-Type: text/plain; charset=utf-8\n\n"
        "Nested thread text.\n"
        "--inner--\n"
    )
    return _eml_mixed("multipart/mixed", "Content-Type: text/plain; charset=utf-8\n\nOuter body.\n", nested)


def test_issue_1877_multipart_attachment_is_sized_digested_and_warned() -> None:
    res = parse_eml_bytes(_multipart_attachment_eml())
    assert "Outer body." in res.text
    assert len(res.attachments) == 1
    att = res.attachments[0]
    assert att.filename == "forwarded-thread.bin"
    assert att.status == "quarantined"
    assert att.size_bytes > 0
    assert att.sha256 != _EMPTY_SHA256
    assert any("forwarded-thread.bin" in w and "multipart attachment" in w.lower() for w in res.warnings)


def test_issue_1877_multipart_attachment_still_honours_single_size_limit() -> None:
    res = parse_eml_bytes(_multipart_attachment_eml(), limits=IngestLimits(max_single_attachment_bytes=10))
    att = res.attachments[0]
    assert att.status == "rejected_single_size"
    assert att.size_bytes > 10


def test_issue_1877_deeply_nested_multipart_attachment_does_not_raise() -> None:
    depth = 300
    opening = "".join(
        f'Content-Type: multipart/mixed; boundary="b{i}"\n'
        + ('Content-Disposition: attachment; filename="deep.bin"\n' if i == 0 else "")
        + f"\n--b{i}\n"
        for i in range(depth)
    )
    nested = opening + "Content-Type: text/plain\n\nleaf\n"
    res = parse_eml_bytes(
        _eml_mixed("multipart/mixed", "Content-Type: text/plain; charset=utf-8\n\nOuter body.\n", nested)
    )
    assert "Outer body." in res.text
    assert [a.filename for a in res.attachments] == ["deep.bin"]
    assert any("deep.bin could not be read" in w for w in res.warnings)
