"""Edge cases (cas limites) of GET /api/jobs/{job_id}/summary — feature #695, ADR-0114.

Non-regression suite for the review list of the exported summary:

1.  Unicode/emoji report name -> 200, a Content-Disposition that is pure ASCII
    (`filename=`) plus, when the name has non-ASCII letters, `filename*=UTF-8''...`
    (RFC 5987, ADR-0103) — never the 500 of #922.
2.  Report name with quotes/CRLF -> sanitised into the slug, no header injection.
3.  Report name over 200 chars -> truncated to the 80-char slug cap.
4.  Detail table over 1 000 rows -> "First 1000 of N rows listed." cap, paginated, no hang.
5.  5 000-row bundle -> bounded perf test (documented budget; xfail if ever blown).
6.  Corrupted bundle_json -> a clean, controlled error, no raw traceback.
7.  A pipeline stage without a `reason` -> still a three-cell table row (the fix).
8.  A `reader`-role account gets the summary (the route is a read, ADR-0097).
9.  format=pdf (or anything but markdown/html) -> 422.
10. A job without a bundle (or an unknown job) -> a clean 404.
"""
from __future__ import annotations

import json
import re
import time
from urllib.parse import unquote

import pytest

from pipeline.summary import MAX_LISTED_ROWS, summary_filename, summary_filename_ascii
from tests.test_summary_export import _add_job, _bundle

# The bounded-perf budget of case 5: a summary over 5 000 stored rows must answer
# in under PERF_BUDGET_S (the GET only; seeding is not timed).  Measured on the CI
# reference (PostgreSQL 17 on loopback, 2026-12-06): ~1.7 s.  If a change ever
# blows the budget, mark the test xfail with the measured time in the reason
# instead of letting a slow render fail the suite.
PERF_BUDGET_S = 15.0


def _raw_header(resp, name: str) -> bytes:
    """The raw bytes of one response header (what would go on the wire)."""
    for key, value in resp.headers.raw:
        if key.decode("latin-1").lower() == name:
            return value
    raise AssertionError(f"no {name!r} header in the response")


def _set_raw_bundle(db, job_id: str, raw: str) -> None:
    with db.get_conn() as conn:
        conn.execute("UPDATE jobs SET bundle_json=? WHERE id=?", (raw, job_id))
        conn.commit()


def _add_many_entities(db, job_id: str, n: int) -> None:
    with db.get_conn() as conn:
        conn.executemany(
            "INSERT INTO entities (id, job_id, value, entity_type, context, confidence, source, "
            "accepted, decision_origin, held_reason) VALUES (?,?,?,?,?,?,?,?,?,?)",
            [(f"{job_id}_e{i}", job_id, f"e{i}", "domain-name", "", 0.9, "regex", 1, "default", None)
             for i in range(n)],
        )
        conn.commit()


# ── 1. Unicode / emoji report name ────────────────────────────────────────────

def test_edge_unicode_emoji_filename_is_200_with_an_ascii_disposition(temp_db_client, temp_db):
    # An emoji is not a word character: the slug drops it, the header is pure
    # ASCII and needs no filename* — and it is a 200, not the 500 of #922.
    _add_job(temp_db, "j1", filename="rapport🚨.pdf", bundle=_bundle())
    resp = temp_db_client.get("/api/jobs/j1/summary")
    assert resp.status_code == 200
    cd = _raw_header(resp, "content-disposition").decode("ascii")   # latin-1 header: must not raise
    assert cd == 'attachment; filename="rapport_summary.md"'

    # Non-ASCII letters: the ASCII fallback in filename=, the report's own name
    # percent-encoded in filename* (RFC 5987, ADR-0103).
    _add_job(temp_db, "j2", filename="rapport café.pdf", bundle=_bundle())
    resp = temp_db_client.get("/api/jobs/j2/summary")
    assert resp.status_code == 200
    cd = _raw_header(resp, "content-disposition").decode("ascii")
    assert cd == ("attachment; filename=\"rapport_cafe_summary.md\"; "
                  "filename*=UTF-8''rapport_caf%C3%A9_summary.md")
    star = re.search(r"filename\*=UTF-8''([^;]+)", cd)
    assert star is not None
    assert unquote(star.group(1)) == summary_filename("rapport café.pdf", "markdown") == "rapport_café_summary.md"

    # Cyrillic: no ASCII decomposition, so filename= falls back to "report" and
    # filename* carries the whole name.
    _add_job(temp_db, "j3", filename="отчёт.pdf", bundle=_bundle())
    resp = temp_db_client.get("/api/jobs/j3/summary")
    assert resp.status_code == 200
    cd = _raw_header(resp, "content-disposition").decode("ascii")
    assert cd.startswith('attachment; filename="report_summary.md"; filename*=UTF-8\'\'')
    assert unquote(re.search(r"filename\*=UTF-8''([^;]+)", cd).group(1)) == "отчёт_summary.md"


# ── 2. Quotes / CRLF in the report name ───────────────────────────────────────

def test_edge_filename_with_quotes_and_crlf_cannot_inject_a_header(temp_db_client, temp_db):
    nasty = 'evil"\r\nX-Injected: yes\r\n.pdf'
    _add_job(temp_db, "j1", filename=nasty, bundle=_bundle())

    resp = temp_db_client.get("/api/jobs/j1/summary")

    assert resp.status_code == 200
    raw = _raw_header(resp, "content-disposition")
    assert b"\r" not in raw and b"\n" not in raw          # no header split
    cd = raw.decode("ascii")
    assert cd.count('"') == 2                             # only the filename= delimiters
    # The whole header is exactly the expected disposition: the CRLF payload is
    # gone (folded into the slug), and it never became a header of its own.
    assert cd == f'attachment; filename="{summary_filename_ascii(nasty, "markdown")}"'
    assert "x-injected" not in {k.lower() for k in resp.headers.keys()}
    # The HTML format answers 200 too (it carries no Content-Disposition).
    assert temp_db_client.get("/api/jobs/j1/summary?format=html").status_code == 200


# ── 3. Overlong report name ───────────────────────────────────────────────────

def test_edge_overlong_filename_is_truncated_to_the_slug_cap(temp_db_client, temp_db):
    long_name = "x" * 250 + ".pdf"
    _add_job(temp_db, "j1", filename=long_name, bundle=_bundle())

    resp = temp_db_client.get("/api/jobs/j1/summary")

    assert resp.status_code == 200
    cd = _raw_header(resp, "content-disposition").decode("ascii")
    name = re.search(r'filename="([^"]+)"', cd).group(1)
    assert len(name) <= 80 + len("_summary.md")           # the 80-char stem cap + the suffix
    assert name == summary_filename_ascii(long_name, "markdown")


# ── 4. Detail table over 1 000 rows ───────────────────────────────────────────

def test_edge_table_over_1000_rows_is_capped_with_a_note_and_paginated(temp_db_client, temp_db):
    _add_job(temp_db, "j1", bundle=_bundle())
    _add_many_entities(temp_db, "j1", 1200)

    resp = temp_db_client.get("/api/jobs/j1/summary")

    assert resp.status_code == 200
    md = resp.text
    assert f"First {MAX_LISTED_ROWS} of 1200 rows listed." in md
    ships = md.split("### Entities that ship (1200)")[1].split("### Relationships that ship")[0]
    rows = [line for line in ships.splitlines() if re.match(r"^\| e\d+ \|", line)]
    assert len(rows) == MAX_LISTED_ROWS                   # the cap, not the whole table
    assert "Rows 801–1000 of 1000" in ships               # the 1 000 listed rows still paginate by 200

    page = temp_db_client.get("/api/jobs/j1/summary?format=html").text
    assert f"First {MAX_LISTED_ROWS} of 1200 rows listed." in page
    table = page.split("Entities that ship (1200)")[1].split("</table>")[0]
    assert table.count("<tr>") == MAX_LISTED_ROWS + 1     # the listed rows + the repeated header


# ── 5. Bounded perf: 5 000 rows ───────────────────────────────────────────────

def test_edge_5000_rows_answer_within_the_documented_budget(temp_db_client, temp_db):
    _add_job(temp_db, "j1", bundle=_bundle())
    _add_many_entities(temp_db, "j1", 5000)

    t0 = time.perf_counter()
    resp = temp_db_client.get("/api/jobs/j1/summary")
    elapsed = time.perf_counter() - t0

    assert resp.status_code == 200
    assert f"First {MAX_LISTED_ROWS} of 5000 rows listed." in resp.text
    assert elapsed < PERF_BUDGET_S, f"summary over 5000 rows took {elapsed:.2f}s (budget {PERF_BUDGET_S}s)"


# ── 6. Corrupted bundle_json ──────────────────────────────────────────────────

def test_edge_corrupted_bundle_json_is_a_clean_controlled_error(temp_db_client, temp_db):
    _add_job(temp_db, "j1")
    _set_raw_bundle(temp_db, "j1", "{not json")

    for url in ("/api/jobs/j1/summary", "/api/jobs/j1/summary?format=html"):
        resp = temp_db_client.get(url)
        assert resp.status_code == 500
        assert resp.headers["content-type"].startswith("application/json")
        assert resp.json() == {"detail": "Bundle JSON is corrupted"}
        assert "Traceback" not in resp.text               # a handled error, not a raw traceback

    # Valid JSON that is not an object is not corruption: it renders as an empty bundle.
    _set_raw_bundle(temp_db, "j1", "[]")
    resp = temp_db_client.get("/api/jobs/j1/summary")
    assert resp.status_code == 200
    assert "In the exported bundle" in resp.text


# ── 7. A pipeline stage without a reason ──────────────────────────────────────

def test_edge_stage_without_reason_still_renders_a_three_cell_row(temp_db_client, temp_db):
    _add_job(temp_db, "j1", bundle=_bundle(), run_config_json=json.dumps({"stage_report": [
        {"stage": "1", "status": "ran"},                              # no reason (the fix)
        {"stage": "5", "status": "skipped", "reason": "schemas missing"},
    ]}))

    resp = temp_db_client.get("/api/jobs/j1/summary")
    assert resp.status_code == 200
    md = resp.text
    block = md.split("### Pipeline stages")[1]
    table_lines = []
    for line in block.splitlines():
        if line.startswith("|"):
            table_lines.append(line)
        elif table_lines:
            break
    header, sep, *data_rows = table_lines
    assert header == "| Stage | Status | Reason |"
    assert sep == "|---|---|---|"
    assert len(data_rows) == 2
    for row in data_rows:                                 # always three cells under a three-column header
        assert row.count("|") == 4
    assert data_rows[0] == "| ingestion | ran |  |"        # no reason -> empty third cell, not a short row
    assert data_rows[1] == "| validation | skipped | schemas missing |"

    page = temp_db_client.get("/api/jobs/j1/summary?format=html").text
    stages_table = page.split("<h3>Pipeline stages</h3>")[1].split("</table>")[0]
    body_rows = re.findall(r"<tr><td>.*?</td></tr>", stages_table)
    assert len(body_rows) == 2
    for row in body_rows:
        assert row.count("<td>") == 3
    assert "<tr><td>ingestion</td><td>ran</td><td></td></tr>" in stages_table


# ── 8. The reader role gets the summary ───────────────────────────────────────

def test_edge_reader_role_gets_the_summary(auth_client, make_user, sign_in, temp_db):
    _add_job(temp_db, "j1", bundle=_bundle(), validation="validated")

    # Guarded: no credentials -> 401 (the route is not open).
    assert auth_client.get("/api/jobs/j1/summary").status_code == 401

    headers = sign_in(make_user("reader"))                # reader is the route's minimum role (ADR-0097)
    resp = auth_client.get("/api/jobs/j1/summary", headers=headers)
    assert resp.status_code == 200
    assert resp.headers["content-type"].startswith("text/markdown")
    assert resp.headers["x-bundle-validation"] == "validated"
    assert resp.headers["content-disposition"] == 'attachment; filename="report_summary.md"'
    assert resp.text.startswith("# Report summary: report.pdf")
    assert auth_client.get("/api/jobs/j1/summary?format=html", headers=headers).status_code == 200


# ── 9. format=pdf and friends ─────────────────────────────────────────────────

@pytest.mark.parametrize("fmt", ["pdf", "PDF", "", "markdown ", "html;drop=1"])
def test_edge_unknown_format_is_422(temp_db_client, temp_db, fmt):
    _add_job(temp_db, "j1", bundle=_bundle())

    resp = temp_db_client.get("/api/jobs/j1/summary", params={"format": fmt})

    assert resp.status_code == 422
    detail = resp.json()["detail"]
    assert isinstance(detail, list) and any("format" in str(err.get("loc")) for err in detail)


# ── 10. Job without a bundle / unknown job ────────────────────────────────────

def test_edge_job_without_bundle_or_unknown_job_is_a_clean_404(temp_db_client, temp_db):
    _add_job(temp_db, "j1")                               # exists, but no bundle yet

    resp = temp_db_client.get("/api/jobs/nope/summary")
    assert resp.status_code == 404
    assert resp.json() == {"detail": "Job not found"}

    resp = temp_db_client.get("/api/jobs/j1/summary")
    assert resp.status_code == 404
    assert resp.headers["content-type"].startswith("application/json")
    assert resp.json() == {"detail": "Bundle not yet available"}
    assert "Traceback" not in resp.text
    assert temp_db_client.get("/api/jobs/j1/summary?format=html").status_code == 404
