"""GET /api/jobs/{job_id}/summary — the readable summary route (ADR-0114), against a disposable
PostgreSQL schema: fields vs source and bundle, escaping, long text, paginated tables, the
unverified status, errors, and the printable HTML."""
from __future__ import annotations

import json
from html.parser import HTMLParser

import pytest


def _bundle() -> dict:
    """A small stored bundle: identity, markings, a Report carrying the source
    hash, one SDO, one SCO, one SRO."""
    return {
        "type": "bundle",
        "id": "bundle--11111111-1111-4111-8111-111111111111",
        "objects": [
            {"type": "identity", "id": "identity--aaaa", "name": "CTIParsor",
             "identity_class": "system"},
            {"type": "marking-definition", "id": "marking-definition--amber",
             "definition_type": "TLP", "definition": {"tlp": "amber"}},
            {"type": "report", "id": "report--bbbb", "name": "report.pdf",
             "external_references": [{"source_name": "original_document",
                                      "hashes": {"SHA-256": "abc123def456"}}],
             "x_source_published": {"value": "2026-11-01", "source": "file metadata"}},
            {"type": "malware", "id": "malware--cccc", "name": "SUNBURST"},
            {"type": "ipv4-addr", "id": "ipv4-addr--dddd", "value": "185.220.101.45"},
            {"type": "relationship", "id": "relationship--eeee", "relationship_type": "uses",
             "source_ref": "malware--cccc", "target_ref": "ipv4-addr--dddd"},
        ],
    }


def _add_job(db, job_id: str, *, filename: str = "report.pdf", status: str = "reviewing",
             bundle: dict | None = None, validation: str | None = "validated", **cols) -> None:
    ts = db.now_iso()
    fields = {"id": job_id, "original_filename": filename, "status": status,
              "created_at": ts, "updated_at": ts,
              "bundle_json": json.dumps(bundle) if bundle is not None else None,
              "bundle_validation": validation, **cols}
    with db.get_conn() as conn:
        conn.execute(
            f"INSERT INTO jobs ({', '.join(fields)}) VALUES ({', '.join('?' for _ in fields)})",
            tuple(fields.values()),
        )
        conn.commit()


def _add_entity(db, job_id: str, eid: str, value: str, entity_type: str = "malware", *,
                accepted: int | None = None, origin: str | None = None,
                held_reason: str | None = None, context: str = "", source: str = "gazetteer",
                confidence: float = 0.9) -> None:
    with db.get_conn() as conn:
        conn.execute(
            "INSERT INTO entities (id, job_id, value, entity_type, context, confidence, source, "
            "accepted, decision_origin, held_reason) VALUES (?,?,?,?,?,?,?,?,?,?)",
            (eid, job_id, value, entity_type, context, confidence, source, accepted, origin, held_reason),
        )
        conn.commit()


def _add_rel(db, job_id: str, rid: str, source: str, verb: str, target: str, *,
             accepted: int | None = 1, origin: str | None = "default",
             held_reason: str | None = None, evidence: str = "") -> None:
    with db.get_conn() as conn:
        conn.execute(
            "INSERT INTO relationships (id, job_id, source_value, relationship_type, target_value, "
            "confidence, accepted, decision_origin, evidence_text, held_reason) VALUES (?,?,?,?,?,?,?,?,?,?)",
            (rid, job_id, source, verb, target, 0.8, accepted, origin, evidence, held_reason),
        )
        conn.commit()


def _seed_reviewed_job(db, job_id: str = "j1") -> None:
    """One accepted, one pending, one rejected, one held entity; one accepted
    and one rejected relationship."""
    _add_job(db, job_id, bundle=_bundle(), validation="validated", tlp_level="AMBER",
             pap_level="GREEN", report_text="APT29 deployed SUNBURST against SolarWinds.")
    _add_entity(db, job_id, f"{job_id}_e1", "SUNBURST", accepted=1, origin="human",
                context="SUNBURST was used in the SolarWinds compromise.")
    _add_entity(db, job_id, f"{job_id}_e2", "PendingThing", entity_type="threat-actor",
                accepted=None, origin=None)
    _add_entity(db, job_id, f"{job_id}_e3", "BadActor", entity_type="threat-actor",
                accepted=0, origin="human")
    _add_entity(db, job_id, f"{job_id}_e4", "HeldThing", entity_type="tool",
                accepted=None, origin=None, held_reason="verification call failed")
    _add_rel(db, job_id, f"{job_id}_r1", "SUNBURST", "uses", "185.220.101.45",
             accepted=1, origin="default", evidence="SUNBURST used 185.220.101.45 for C2.")
    _add_rel(db, job_id, f"{job_id}_r2", "BadActor", "drops", "HeldThing",
             accepted=0, origin="human")


# ── Fields vs source and bundle ───────────────────────────────────────────────

def test_summary_markdown_matches_the_source_bundle_and_decisions(temp_db_client, temp_db):
    _seed_reviewed_job(temp_db)

    resp = temp_db_client.get("/api/jobs/j1/summary")

    assert resp.status_code == 200
    assert resp.headers["content-type"].startswith("text/markdown")
    assert resp.headers["content-disposition"] == 'attachment; filename="report_summary.md"'
    assert resp.headers["x-bundle-validation"] == "validated"
    md = resp.text

    # Identity / sharing, from the job row.
    assert "report.pdf" in md
    assert "TLP:AMBER" in md and "PAP:GREEN" in md
    assert "reviewing" in md
    assert "Bundle validation:** validated" in md
    # Provenance, from the bundle's Report object.
    assert "abc123def456" in md
    assert "2026-11-01" in md
    assert "CTIParsor" in md
    # Bundle content: the object-type counts come from the bundle itself.
    assert "| malware | 1 |" in md
    assert "| relationship | 1 |" in md
    # Review state: complete counts.
    assert "4 total: 1 accepted, 1 pending, 1 rejected, 1 held" in md
    ships = md.split("## In the exported bundle")[1].split("## Not in the bundle")[0]
    # SHIPS: the accepted AND the pending (not held) entity ship; the pending
    # one is shown as not reviewed, never as approved.
    assert "Entities that ship (2)" in ships
    assert "SUNBURST" in ships and "uses" in ships and "185.220.101.45" in ships
    assert "SUNBURST used 185.220.101.45 for C2." in ships   # the quoted evidence
    assert "PendingThing" in ships and "pending — not reviewed" in ships
    assert "Relationships that ship (1)" in ships
    withheld = md.split("## Not in the bundle")[1]
    assert "BadActor" in withheld and "rejected" in withheld
    assert "HeldThing" in withheld and "verification call failed" in withheld
    # The withheld rows never appear in the shipping section, and the pending
    # one (which ships) never appears as withheld.
    assert "BadActor" not in ships and "HeldThing" not in ships
    assert "PendingThing" not in withheld
    # The report text excerpt is there.
    assert "APT29 deployed SUNBURST against SolarWinds." in md


def test_summary_html_format_serves_a_printable_page(temp_db_client, temp_db):
    _seed_reviewed_job(temp_db)

    resp = temp_db_client.get("/api/jobs/j1/summary?format=html")

    assert resp.status_code == 200
    assert resp.headers["content-type"].startswith("text/html")
    assert "default-src 'none'" in resp.headers["content-security-policy"]
    page = resp.text
    assert page.startswith("<!DOCTYPE html>")
    assert "<title>Report summary: report.pdf</title>" in page
    assert "SUNBURST" in page and "BadActor" in page
    # The printable page repeats table headers on every printed page.
    assert "display: table-header-group" in page and "@page" in page


# ── Escaping ──────────────────────────────────────────────────────────────────

def test_summary_escapes_html_and_markdown_in_both_formats(temp_db_client, temp_db):
    _add_job(temp_db, "j1", bundle=_bundle())
    nasty = '<script>alert(1)</script> **bold** http://evil.example/x www.evil.example a@b.example |pipe|'
    _add_entity(temp_db, "j1", "e1", nasty, accepted=1, origin="human",
                context="line1\n# not a heading\nline3")

    md = temp_db_client.get("/api/jobs/j1/summary").text
    assert "<script>" not in md
    assert "\\<script\\>" in md
    assert "\\*\\*bold\\*\\*" in md
    assert "hxxp://evil.example/x" in md            # defanged: no live link in Markdown
    assert "www\\[.\\]evil.example" in md
    assert "a\\[@\\]b.example" in md
    assert "\\|pipe\\|" in md                       # the pipe cannot open a table column
    assert "# not a heading" not in md or "\\# not a heading" in md

    page = temp_db_client.get("/api/jobs/j1/summary?format=html").text
    assert "<script>alert(1)</script>" not in page
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in page
    assert "<a " not in page and "href=" not in page   # no link is ever built
    assert "**bold**" in page                           # inert text, shown as written


# ── Long text ─────────────────────────────────────────────────────────────────

def test_summary_caps_long_text_and_says_so(temp_db_client, temp_db):
    _add_job(temp_db, "j1", bundle=_bundle(), report_text="R" * 50_000)
    _add_entity(temp_db, "j1", "e1", "SUNBURST", accepted=1, origin="human",
                context="C" * 100_000)

    md = temp_db_client.get("/api/jobs/j1/summary").text

    assert "truncated, 100000 chars total" in md
    assert "truncated, 50000 chars total" in md
    assert len(md) < 30_000
    page = temp_db_client.get("/api/jobs/j1/summary?format=html").text
    assert "truncated, 100000 chars total" in page
    assert len(page) < 30_000


# ── Paginated tables ──────────────────────────────────────────────────────────

def test_summary_paginates_long_tables(temp_db_client, temp_db):
    _add_job(temp_db, "j1", bundle=_bundle())
    with temp_db.get_conn() as conn:
        for i in range(450):
            conn.execute(
                "INSERT INTO relationships (id, job_id, source_value, relationship_type, "
                "target_value, accepted) VALUES (?,?,?,?,?,1)",
                (f"r{i}", "j1", f"src{i}", "uses", f"tgt{i}"),
            )
        conn.commit()

    md = temp_db_client.get("/api/jobs/j1/summary").text
    assert "Rows 1–200 of 450" in md
    assert "Rows 201–400 of 450" in md
    assert "Rows 401–450 of 450" in md
    # Each page repeats the header row.
    assert md.count("| Source | Relationship | Target | Confidence | Decision | Evidence (quoted) |") == 3

    page = temp_db_client.get("/api/jobs/j1/summary?format=html").text
    # The HTML page keeps every row in one table; the print CSS paginates it.
    assert page.count("<tr>") >= 450 + 1   # the 450 body rows + their header rows
    assert "<thead>" in page and "display: table-header-group" in page


# ── Bundle validation status and staleness ───────────────────────────────────

@pytest.mark.parametrize("validation,shown", [
    ("unverified", "unverified"),
    (None, "unknown"),
])
def test_summary_displays_the_unverified_or_unknown_bundle(temp_db_client, temp_db, validation, shown):
    _add_job(temp_db, "j1", bundle=_bundle(), validation=validation)
    _add_entity(temp_db, "j1", "e1", "SUNBURST", accepted=1, origin="human")

    resp = temp_db_client.get("/api/jobs/j1/summary")

    assert resp.status_code == 200
    assert resp.headers["x-bundle-validation"] == shown
    assert f"Bundle validation:** {shown}" in resp.text
    assert f"> **Bundle validation: {shown}.**" in resp.text   # the warning blockquote
    page = temp_db_client.get("/api/jobs/j1/summary?format=html").text
    assert shown in page and "Bundle validation" in page


def test_summary_refuses_a_bundle_stage_5_refused(temp_db_client, temp_db):
    _add_job(temp_db, "j1", bundle=_bundle(), validation="invalid",
             bundle_validation_errors=json.dumps(["bad id", "bad ref"]))

    resp = temp_db_client.get("/api/jobs/j1/summary")

    assert resp.status_code == 409
    assert resp.json() == {"detail": {"validation": "invalid", "errors": ["bad id", "bad ref"]}}
    assert temp_db_client.get("/api/jobs/j1/summary?format=html").status_code == 409


def test_summary_states_how_many_decisions_the_bundle_is_behind(temp_db_client, temp_db):
    _add_job(temp_db, "j1", bundle=_bundle())
    _add_entity(temp_db, "j1", "e1", "SUNBURST", accepted=1, origin="human")
    # The entities/relationships triggers bump review_revision on every write
    # (migration v0012), so the revisions are set after the seeding.
    with temp_db.get_conn() as conn:
        conn.execute("UPDATE jobs SET review_revision=5, bundle_review_revision=2 WHERE id='j1'")
        conn.commit()

    md = temp_db_client.get("/api/jobs/j1/summary").text

    assert "3 review decision(s) behind" in md
    assert "the stored bundle does not include them" in md


# ── Errors ────────────────────────────────────────────────────────────────────

def test_summary_errors(temp_db_client, temp_db):
    _add_job(temp_db, "j1")   # no bundle yet

    assert temp_db_client.get("/api/jobs/nope/summary").status_code == 404
    assert temp_db_client.get("/api/jobs/j1/summary").status_code == 404   # bundle not yet available
    _add_job(temp_db, "j2", bundle=_bundle())
    assert temp_db_client.get("/api/jobs/j2/summary?format=pdf").status_code == 422


# ── The printed rendering, read as HTML ───────────────────────────────────────

class _Page(HTMLParser):
    def __init__(self):
        super().__init__()
        self.starts: list[str] = []
        self.metas: list[dict] = []
        self.style = ""
        self._style = False

    def handle_starttag(self, tag, attrs):
        self.starts.append(tag)
        if tag == "meta":
            self.metas.append(dict(attrs))
        if tag == "style":
            self._style = True

    def handle_endtag(self, tag):
        if tag == "style":
            self._style = False

    def handle_data(self, data):
        if self._style:
            self.style += data


def test_summary_html_parses_as_a_well_formed_printable_document(temp_db_client, temp_db):
    _seed_reviewed_job(temp_db)

    page = temp_db_client.get("/api/jobs/j1/summary?format=html").text
    parser = _Page()
    parser.feed(page)   # raises on malformed HTML

    assert page.startswith("<!DOCTYPE html>")
    assert "html" in parser.starts and "head" in parser.starts and "body" in parser.starts
    assert any(m.get("charset") == "utf-8" for m in parser.metas)
    assert any(m.get("http-equiv") == "Content-Security-Policy" for m in parser.metas)
    assert "@media print" in parser.style and "@page" in parser.style
    assert "thead" in parser.starts and "table" in parser.starts
    # Every section of the synthesis is present.
    for section in ("Identity and sharing", "Provenance", "Review state",
                    "In the exported bundle", "Not in the bundle", "Coverage limits"):
        assert section in page
