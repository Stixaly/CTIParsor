"""pipeline/summary.py — the pure renderers: escaping, caps, table paging, print HTML."""
from __future__ import annotations

from html.parser import HTMLParser

from pipeline.summary import (
    MAX_FIELD_CHARS,
    MAX_REPORT_EXCERPT_CHARS,
    TABLE_PAGE_ROWS,
    _cap,
    _cell,
    _md_table,
    render_html,
    render_markdown,
    summary_filename,
)


def _data(**over) -> dict:
    """A small collected summary, as collect_summary returns it."""
    data = {
        "job_id": "j1",
        "filename": "report.pdf",
        "status": "reviewing",
        "status_label": "reviewing",
        "tlp_level": "AMBER",
        "pap_level": "GREEN",
        "pipeline_mode": "full",
        "created_at": "2026-11-10T10:00:00+00:00",
        "updated_at": "2026-11-12T10:00:00+00:00",
        "generated_at": "2026-11-12T11:00:00+00:00",
        "version": "1.0.0",
        "validation": "validated",
        "validation_label": "validated against the STIX 2.1 JSON schemas",
        "pending_decisions": 0,
        "object_counts": {"indicator": 1, "malware": 1, "relationship": 1, "report": 1},
        "report_name": "report.pdf",
        "report_id": "report--1",
        "author_name": "CTIParsor",
        "source_sha256": "abc123",
        "source_published": "2026-11-01",
        "stages": [{"stage": "4", "label": "Stage 4 — STIX mapping", "status": "ran"}],
        "review": {
            "entities": {"total": 2, "accepted": 1, "rejected": 1, "held": 0, "pending": 0,
                         "control_sample": 0, "origins": {"human": 1, "None": 1}},
            "relationships": {"total": 1, "accepted": 1, "rejected": 0, "held": 0, "pending": 0,
                              "origins": {"default": 1}},
        },
        "entities": {
            "ships": [{"value": "SUNBURST", "entity_type": "malware", "confidence": "90%",
                       "source": "gazetteer", "mitre_id": None, "context": "a quote",
                       "state": "accepted", "decision": "analyst decision", "held_reason": ""}],
            "withheld": [{"value": "BadActor", "entity_type": "threat-actor", "confidence": "40%",
                          "source": "llm", "mitre_id": None, "context": "",
                          "state": "rejected", "decision": "rejected", "held_reason": ""}],
        },
        "relationships": {
            "ships": [{"source_value": "SUNBURST", "relationship_type": "uses",
                       "target_value": "185.220.101.45", "confidence": "80%",
                       "evidence": "SUNBURST used 185.220.101.45 for C2.",
                       "state": "accepted", "decision": "pipeline default", "held_reason": ""}],
            "withheld": [],
        },
        "report_excerpt": "APT29 deployed SUNBURST.",
        "report_excerpt_truncated": False,
        "report_text_length": 24,
    }
    data.update(over)
    return data


# ── Markdown escaping ─────────────────────────────────────────────────────────

def test_cell_escapes_markdown_active_characters_and_collapses_lines():
    assert _cell("a|b") == "a\\|b"
    assert _cell("**bold**") == "\\*\\*bold\\*\\*"
    assert _cell("line1\nline2") == "line1 line2"
    # What GFM would autolink is defanged: no live link out of a value.
    assert _cell("see http://evil.example/x") == "see hxxp://evil.example/x"
    # The brackets of the defang marks are escaped too, so they stay literal.
    assert _cell("www.example.com") == "www\\[.\\]example.com"
    assert _cell("a@b.com") == "a\\[@\\]b.com"


def test_markdown_escapes_report_values_everywhere():
    data = _data()
    data["entities"]["ships"][0]["value"] = "<script>alert(1)</script> http://evil.example/x"
    md = render_markdown(data)
    assert "<script>" not in md                      # the raw tag never appears
    assert "\\<script\\>alert(1)\\</script\\>" in md
    assert "hxxp://evil.example/x" in md             # defanged, not a link
    assert "http://evil.example" not in md
    assert "](http" not in md                        # no Markdown link is built


# ── Caps and long text ────────────────────────────────────────────────────────

def test_cap_cuts_and_says_the_total():
    assert _cap("short", 10) == "short"
    out = _cap("x" * 100, 10)
    assert out.startswith("x" * 10)
    assert "truncated, 100 chars total" in out


def test_long_fields_and_report_excerpt_are_capped_in_both_renderings():
    data = _data()
    data["entities"]["ships"][0]["context"] = "y" * (MAX_FIELD_CHARS * 10)
    data["report_excerpt"] = "z" * (MAX_FIELD_CHARS * 10)
    data["report_excerpt_truncated"] = True
    data["report_text_length"] = MAX_FIELD_CHARS * 10
    md = render_markdown(data)
    assert f"truncated, {MAX_FIELD_CHARS * 10} chars total" in md
    assert len(md) < MAX_FIELD_CHARS + MAX_REPORT_EXCERPT_CHARS + 6000
    page = render_html(data)
    assert f"truncated, {MAX_FIELD_CHARS * 10} chars total" in page
    assert len(page) < MAX_FIELD_CHARS + MAX_REPORT_EXCERPT_CHARS + 6000


# ── Table paging ──────────────────────────────────────────────────────────────

def test_md_table_splits_long_tables_into_paginated_pages():
    rows = [[f"v{i}"] for i in range(TABLE_PAGE_ROWS * 2 + 5)]
    out = _md_table(["Value"], rows)
    text = "\n".join(out)
    assert f"Rows 1–{TABLE_PAGE_ROWS} of {TABLE_PAGE_ROWS * 2 + 5}" in text
    assert f"Rows {TABLE_PAGE_ROWS + 1}–{TABLE_PAGE_ROWS * 2} of {TABLE_PAGE_ROWS * 2 + 5}" in text
    assert f"Rows {TABLE_PAGE_ROWS * 2 + 1}–{TABLE_PAGE_ROWS * 2 + 5} of {TABLE_PAGE_ROWS * 2 + 5}" in text
    # Each page repeats the header.
    assert out.count("| Value |") == 3
    assert out.count("|---|") == 3


def test_md_table_short_table_is_one_table():
    out = _md_table(["A", "B"], [["1", "2"]])
    assert out == ["| A | B |", "|---|---|", "| 1 | 2 |"]


# ── HTML / print rendering ────────────────────────────────────────────────────

class _Parser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.tags: list[str] = []
        self.metas: list[dict] = []
        self.title = ""
        self._in_title = False
        self.style = ""
        self._in_style = False

    def handle_starttag(self, tag, attrs):
        self.tags.append(tag)
        if tag == "meta":
            self.metas.append(dict(attrs))
        if tag == "title":
            self._in_title = True
        if tag == "style":
            self._in_style = True

    def handle_endtag(self, tag):
        if tag == "title":
            self._in_title = False
        if tag == "style":
            self._in_style = False

    def handle_data(self, data):
        if self._in_title:
            self.title += data
        if self._in_style:
            self.style += data


def test_html_is_a_standalone_printable_page_and_escapes_everything():
    data = _data()
    data["entities"]["ships"][0]["value"] = '<script>alert(1)</script> <img src=x onerror=1>'
    page = render_html(data)

    parser = _Parser()
    parser.feed(page)
    assert page.startswith("<!DOCTYPE html>")
    assert 'lang="en"' in page
    assert any(m.get("charset") == "utf-8" for m in parser.metas)
    csp = next((m for m in parser.metas if m.get("http-equiv") == "Content-Security-Policy"), None)
    assert csp is not None and "default-src 'none'" in csp["content"]
    assert parser.title == "Report summary: report.pdf"
    # Print pagination: page size, repeated table headers, unbroken rows.
    assert "@page" in parser.style
    assert "@media print" in parser.style
    assert "display: table-header-group" in parser.style
    assert "page-break-inside" in parser.style
    assert "<thead>" in page and "<tbody>" in page
    # Escaping: no raw tag, no attribute injection, and no link is ever built
    # from report content.
    assert "<script>alert(1)</script>" not in page
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in page
    assert "<img src=x" not in page
    assert "<a " not in page and "href=" not in page


def test_html_states_the_unverified_bundle_and_pending_rows():
    data = _data(validation="unverified",
                 validation_label="unverified — the JSON schemas were missing, the bundle was not checked",
                 pending_decisions=3)
    page = render_html(data)
    assert "unverified" in page
    assert "3 review decision(s) behind" in page
    assert "Not in the bundle" in page
    assert "rejected" in page  # the withheld row's state is shown, not approved
    md = render_markdown(data)
    assert "> **Bundle validation: unverified.**" in md
    assert "unverified — the JSON schemas were missing" in md
    assert "3 review decision(s) behind" in md


# ── Filename ──────────────────────────────────────────────────────────────────

def test_summary_filename_sanitises_the_report_name():
    assert summary_filename("My Report (v2).pdf", "markdown") == "My_Report__v2_summary.md"
    assert summary_filename("report.pdf", "html") == "report_summary.html"
    assert summary_filename(".pdf", "markdown") == "report_summary.md"
    assert summary_filename(None, "markdown") == "report_summary.md"
