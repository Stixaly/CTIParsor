"""The readable summary of a report: Markdown and printable HTML (ADR-0114).

`GET /api/jobs/{job_id}/summary` serves what this module builds. The summary is
generated only from stored, structured data — the job row, the stored STIX
bundle and the review decisions read with the same `SHIPS` / `WITHHELD`
filters every other reader uses (pipeline.decisions) — so it cannot drift from
what the bundle and the review actually say. Nothing is inferred and nothing is
promoted: a pending row ships with the bundle but its Decision column says
"pending — not reviewed"; rejected and held rows do not ship and are listed
under "Not in the bundle" with their state.

Two renderings of one collected dict:

* `render_markdown` — GitHub-flavoured Markdown.  Every value coming from a
  report is escaped with `pipeline.markdown_text` (the same module Stage 4
  uses for STIX descriptions, ADR-0093): no heading, list, emphasis or link
  the report did not have, URLs and addresses defanged.  Tables longer than
  `TABLE_PAGE_ROWS` are split into pages, each with its own header and a
  "rows X–Y of N" caption, so a long report still reads page by page.
* `render_html` — a standalone HTML page meant to be printed.  Everything is
  `html.escape`d, no report-derived URL ever becomes an `<a href>`, and the
  print CSS repeats each table's header on every printed page (`thead` with
  `display: table-header-group`).

Long texts (context, evidence, the report's own text) are cut at a cap and the
cut is stated in the text, and detail tables list at most `MAX_LISTED_ROWS`
rows with the total in the caption: the counts are always complete, the row
list is not, and the summary says so.
"""
from __future__ import annotations

import html
import math
import re
import unicodedata
from collections import Counter
from collections.abc import Mapping, Sequence
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from pipeline import __version__
from pipeline.decisions import SHIPS, WITHHELD
from pipeline.markdown_text import collapse_whitespace, escape_inline
from pipeline.report_markdown import text_to_markdown

# A single long field (an entity's context, a relationship's quoted evidence,
# a held reason): cut past this, with the total in the text.
MAX_FIELD_CHARS = 2000
# The report's own text, shown as an excerpt in the provenance section.
MAX_REPORT_EXCERPT_CHARS = 4000
# A Markdown table longer than this is split into pages of this many rows.
TABLE_PAGE_ROWS = 200
# A detail table lists at most this many rows; the caption gives the total.
MAX_LISTED_ROWS = 1000

# How a decision origin reads in the summary.  The keys are
# pipeline.decisions' origins.
_ORIGIN_LABELS: dict[str, str] = {
    "human": "analyst decision",
    "human_bulk": "analyst decision (bulk)",
    "auto_policy": "auto-accept policy",
    "default": "pipeline default",
    "baseline_stix": "stated by the analyst's baseline bundle",
    "propagated": "propagated",
    "legacy": "legacy decision",
}

_VALIDATION_LABELS: dict[str, str] = {
    "validated": "validated against the STIX 2.1 JSON schemas",
    "unverified": "the JSON schemas were missing, the bundle was not checked",
    "unknown": "built before the verdict was stored",
}

_STATUS_LABELS: dict[str, str] = {
    "uploaded": "uploaded (not yet processed)",
    "queued": "queued",
    "processing": "processing",
    "for_review": "for review",
    "reviewing": "reviewing",
    "completed": "completed",
    "failed": "failed",
}

_PRINT_CSS = """
:root { color-scheme: light; }
body { font-family: -apple-system, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
       margin: 2rem auto; max-width: 62rem; padding: 0 1rem; line-height: 1.5; color: #1a1a1a; }
h1 { font-size: 1.6rem; margin-bottom: 0.2rem; }
h2 { font-size: 1.25rem; margin-top: 2rem; border-bottom: 1px solid #ccc; padding-bottom: 0.2rem; }
.meta { color: #555; font-size: 0.9rem; }
table { border-collapse: collapse; width: 100%; margin: 1rem 0; font-size: 0.9rem; }
th, td { border: 1px solid #bbb; padding: 0.3rem 0.5rem; text-align: left; vertical-align: top; }
th { background: #eee; }
code { background: #f4f4f4; padding: 0 0.2rem; }
blockquote { border-left: 3px solid #bbb; margin-left: 0; padding-left: 1rem; color: #444; }
.note { color: #555; }
.warn { color: #8a5a00; font-weight: 600; }
@page { margin: 2cm; }
@media print {
  body { margin: 0; max-width: none; }
  h2 { page-break-after: avoid; }
  table { page-break-inside: auto; }
  thead { display: table-header-group; }
  tr, blockquote { page-break-inside: avoid; }
}
""".strip()


def _state(accepted: Any, held_reason: Any) -> str:
    """The review state of one row: accepted / rejected / held / pending."""
    if accepted == 1:
        return "accepted"
    if accepted == 0:
        return "rejected"
    if held_reason is not None:
        return "held"
    return "pending"


def _decision_label(state: str, origin: Any) -> str:
    if state == "accepted":
        return _ORIGIN_LABELS.get(str(origin), str(origin) or "accepted")
    if state == "rejected":
        return "rejected" + (f" ({_ORIGIN_LABELS.get(str(origin), origin)})" if origin else "")
    if state == "held":
        return "held — not decided"
    return "pending — not reviewed"


def _cap(text: Any, limit: int = MAX_FIELD_CHARS) -> str:
    """`text` cut at `limit` characters, the cut stated: "… [truncated, N chars total]"."""
    s = "" if text is None else str(text)
    if len(s) <= limit:
        return s
    return s[:limit] + f"… [truncated, {len(s)} chars total]"


def _confidence(value: Any) -> str:
    try:
        percent = float(value) * 100
    except (TypeError, ValueError):
        return "—"
    # round() raises on infinity, and a NaN has no percentage: both are "—" (#1632).
    if not math.isfinite(percent):
        return "—"
    return f"{round(percent)}%"


def _entity_row(row) -> dict[str, Any]:
    # Long texts are capped by the renderers, once (capping here too would
    # rewrite the truncation note with the already-capped length).
    state = _state(row["accepted"], row["held_reason"])
    return {
        "value": row["value"],
        "entity_type": row["entity_type"],
        "confidence": _confidence(row["confidence"]),
        "source": row["source"],
        "mitre_id": row["mitre_id"],
        "context": row["context"] if "context" in row.keys() else "",
        "state": state,
        "decision": _decision_label(state, row["decision_origin"]),
        "held_reason": row["held_reason"] or "",
    }


def _relationship_row(row) -> dict[str, Any]:
    state = _state(row["accepted"], row["held_reason"])
    evidence = row["evidence_text"] if "evidence_text" in row.keys() else None
    return {
        "source_value": row["source_value"],
        "relationship_type": row["relationship_type"],
        "target_value": row["target_value"],
        "confidence": _confidence(row["confidence"]),
        "evidence": evidence or "",
        "state": state,
        "decision": _decision_label(state, row["decision_origin"]),
        "held_reason": row["held_reason"] or "",
    }


def _state_counts(conn, table: str, job_id: str, *, with_control: bool) -> dict[str, Any]:
    row = conn.execute(
        f"SELECT COUNT(*) AS total, "
        "COALESCE(SUM(CASE WHEN accepted=1 THEN 1 ELSE 0 END),0) AS accepted, "
        "COALESCE(SUM(CASE WHEN accepted=0 THEN 1 ELSE 0 END),0) AS rejected, "
        "COALESCE(SUM(CASE WHEN accepted IS NULL AND held_reason IS NOT NULL THEN 1 ELSE 0 END),0) AS held, "
        "COALESCE(SUM(CASE WHEN accepted IS NULL AND held_reason IS NULL THEN 1 ELSE 0 END),0) AS pending "
        f"FROM {table} WHERE job_id=?",
        (job_id,),
    ).fetchone()
    origins = {
        str(r["decision_origin"]): int(r["n"])
        for r in conn.execute(
            f"SELECT decision_origin, COUNT(*) AS n FROM {table} WHERE job_id=? GROUP BY decision_origin",
            (job_id,),
        ).fetchall()
    }
    out: dict[str, Any] = {k: int(row[k]) for k in ("total", "accepted", "rejected", "held", "pending")}
    out["origins"] = origins
    if with_control:
        out["control_sample"] = int(conn.execute(
            f"SELECT COUNT(*) FROM {table} WHERE job_id=? AND control_sample=1", (job_id,)
        ).fetchone()[0])
    return out


def collect_summary(conn, job_id: str, job_row, bundle: Mapping[str, Any],
                    stages: Sequence[Mapping[str, Any]] | None) -> dict[str, Any]:
    """Everything the summary renders, read from the store and the bundle.

    `job_row` is the job's `jobs` row (the route read it and checked the
    bundle), `bundle` its parsed `bundle_json`, `stages` the stored stage
    report (already labelled, as GET /api/jobs/{id} returns it).
    """
    objects = bundle.get("objects") if isinstance(bundle, Mapping) else None
    objects = [o for o in (objects or []) if isinstance(o, Mapping)]
    object_counts = Counter(str(o.get("type", "?")) for o in objects)
    report_obj = next((o for o in objects if o.get("type") == "report"), None)
    identity = next((o for o in objects if o.get("type") == "identity"), None)

    source_sha256: str | None = None
    source_published: Any = None
    if report_obj is not None:
        for ref in report_obj.get("external_references") or []:
            if isinstance(ref, Mapping):
                hashes = ref.get("hashes")
                if isinstance(hashes, Mapping) and hashes.get("SHA-256"):
                    source_sha256 = str(hashes["SHA-256"])
        published = report_obj.get("x_source_published")
        if isinstance(published, Mapping) and published.get("value"):
            source_published = published["value"]

    ships_entities = conn.execute(
        f"SELECT * FROM entities WHERE job_id=? AND {SHIPS} ORDER BY entity_type, value", (job_id,)
    ).fetchall()
    withheld_entities = conn.execute(
        f"SELECT * FROM entities WHERE job_id=? AND {WITHHELD} ORDER BY entity_type, value", (job_id,)
    ).fetchall()
    ships_rels = conn.execute(
        f"SELECT * FROM relationships WHERE job_id=? AND {SHIPS} "
        "ORDER BY relationship_type, source_value, target_value", (job_id,)
    ).fetchall()
    withheld_rels = conn.execute(
        f"SELECT * FROM relationships WHERE job_id=? AND {WITHHELD} "
        "ORDER BY relationship_type, source_value, target_value", (job_id,)
    ).fetchall()

    report_text = job_row["report_text"] or ""
    review_revision = int(job_row["review_revision"] or 0)
    bundle_revision = job_row["bundle_review_revision"]
    # How many review decisions landed after the stored bundle was built
    # (migration v0012): they are in this summary's review state but not in
    # the bundle.  None when the bundle predates the revision counters.
    pending_decisions: int | None = None
    if bundle_revision is not None:
        pending_decisions = max(0, review_revision - int(bundle_revision))

    return {
        "job_id": job_id,
        "filename": job_row["original_filename"],
        "status": job_row["status"],
        "status_label": _STATUS_LABELS.get(str(job_row["status"]), str(job_row["status"])),
        "tlp_level": job_row["tlp_level"],
        "pap_level": job_row["pap_level"],
        "pipeline_mode": job_row["pipeline_mode"],
        "created_at": job_row["created_at"],
        "updated_at": job_row["updated_at"],
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "version": __version__,
        "validation": job_row["bundle_validation"] or "unknown",
        "validation_label": _VALIDATION_LABELS.get(
            str(job_row["bundle_validation"] or "unknown"), "unknown"),
        "pending_decisions": pending_decisions,
        "object_counts": dict(sorted(object_counts.items())),
        "report_name": report_obj.get("name") if report_obj is not None else None,
        "report_id": report_obj.get("id") if report_obj is not None else None,
        "author_name": identity.get("name") if identity is not None else None,
        "source_sha256": source_sha256,
        "source_published": source_published,
        "stages": [dict(s) for s in stages] if stages else None,
        "review": {
            "entities": _state_counts(conn, "entities", job_id, with_control=True),
            "relationships": _state_counts(conn, "relationships", job_id, with_control=False),
        },
        "entities": {
            "ships": [_entity_row(r) for r in ships_entities],
            "withheld": [_entity_row(r) for r in withheld_entities],
        },
        "relationships": {
            "ships": [_relationship_row(r) for r in ships_rels],
            "withheld": [_relationship_row(r) for r in withheld_rels],
        },
        "report_excerpt": report_text,
        "report_excerpt_truncated": len(report_text) > MAX_REPORT_EXCERPT_CHARS,
        "report_text_length": len(report_text),
    }


# ── Markdown ──────────────────────────────────────────────────────────────────

def _cell(value: Any) -> str:
    """One Markdown table cell: whitespace collapsed (a line break would break
    the row), then escaped — the pipe included, so the cell cannot open a
    column, and a URL in it is defanged."""
    return escape_inline(collapse_whitespace("" if value is None else str(value)))


def _md_table(headers: Sequence[str], rows: Sequence[Sequence[str]],
              page: int = TABLE_PAGE_ROWS) -> list[str]:
    """A Markdown table; longer than `page` rows it is split into pages, each
    with the header repeated and a "rows X–Y of N" caption."""
    header = "| " + " | ".join(headers) + " |"
    sep = "|" + "|".join("---" for _ in headers) + "|"
    if len(rows) <= page:
        return [header, sep, *(f"| {' | '.join(row)} |" for row in rows)]
    out: list[str] = []
    for start in range(0, len(rows), page):
        chunk = rows[start:start + page]
        out.append(f"_Rows {start + 1}–{start + len(chunk)} of {len(rows)}._")
        out.append("")
        out.append(header)
        out.append(sep)
        out.extend(f"| {' | '.join(row)} |" for row in chunk)
        out.append("")
    return out


def _md_kv(pairs: Sequence[tuple[str, Any]]) -> list[str]:
    """A definition list as Markdown list items; values collapsed and escaped."""
    return [f"- **{label}:** {_cell(value)}" for label, value in pairs if value not in (None, "")]


def render_markdown(data: Mapping[str, Any]) -> str:
    """The summary as GitHub-flavoured Markdown.  All report-derived text is
    escaped/defanged (pipeline.markdown_text), so the Markdown reads the values
    as they are: nothing in it is a link, a heading or emphasis the report did
    not have."""
    lines: list[str] = []
    lines.append(f"# Report summary: {_cell(data['filename'])}")
    lines.append("")
    lines.append(f"_Generated by CTIParsor {data['version']} on {data['generated_at']} "
                 f"from the stored bundle and review decisions — job `{data['job_id']}`. "
                 "Nothing below is inferred: rows not in the bundle are marked as such._")
    lines.append("")

    # ── Identity and sharing ──
    lines.append("## Identity and sharing")
    lines.append("")
    lines.extend(_md_kv([
        ("Report file", data["filename"]),
        ("Job", data["job_id"]),
        ("Review status", f"{data['status_label']} (`{data['status']}`)"),
        ("TLP", f"TLP:{data['tlp_level']}" if data["tlp_level"] else None),
        ("PAP", f"PAP:{data['pap_level']}" if data["pap_level"] else None),
        ("Pipeline mode", data["pipeline_mode"]),
        ("Created", data["created_at"]),
        ("Last updated", data["updated_at"]),
        ("Bundle validation", f"{data['validation']} — {data['validation_label']}"),
    ]))
    if data["validation"] != "validated":
        lines.append("")
        lines.append(f"> **Bundle validation: {data['validation']}.** "
                     f"{escape_inline(str(data['validation_label']))}.")
    if data["pending_decisions"]:
        lines.append("")
        lines.append(f"> **The bundle is {data['pending_decisions']} review decision(s) behind:** "
                     "they are counted below, but the stored bundle does not include them "
                     "(finalize to rebuild it).")
    lines.append("")

    # ── Provenance ──
    lines.append("## Provenance")
    lines.append("")
    lines.extend(_md_kv([
        ("Source file", data["filename"]),
        ("Source SHA-256", data["source_sha256"]),
        ("Source published", data["source_published"]),
        ("Bundle Report object", f"{data['report_name']} ({data['report_id']})"
         if data["report_name"] else None),
        ("Author identity", data["author_name"]),
        ("CTIParsor version", data["version"]),
    ]))
    lines.append("")
    if data["stages"]:
        lines.append("### Pipeline stages")
        lines.append("")
        rows = []
        for s in data["stages"]:
            # Always three cells: a row under a three-column header must not
            # carry two.
            rows.append([_cell(str(s.get("label") or s.get("stage"))),
                         _cell(str(s.get("status", ""))),
                         _cell(_cap(s["reason"])) if s.get("reason") else ""])
        lines.extend(_md_table(["Stage", "Status", "Reason"], rows))
        lines.append("")
    if data["report_excerpt"]:
        excerpt = _cap(data["report_excerpt"], MAX_REPORT_EXCERPT_CHARS)
        lines.append(f"### Report text (excerpt, first {MAX_REPORT_EXCERPT_CHARS} of "
                     f"{data['report_text_length']} chars)"
                     if data["report_excerpt_truncated"] else "### Report text")
        lines.append("")
        lines.append(text_to_markdown(excerpt))
        if data["report_excerpt_truncated"]:
            lines.append("")
            lines.append(f"_… [truncated, {data['report_text_length']} chars total]_")
        lines.append("")

    # ── Review state ──
    lines.append("## Review state")
    lines.append("")
    lines.append("Only the rows that **ship** (accepted, or pending and not held) are in the "
                 "exported STIX bundle; every other reader of the store filters with the same "
                 "rule. A pending row ships but was never reviewed — its Decision column says "
                 "“pending — not reviewed”. Rejected and held rows do not ship; they are listed "
                 "below, under “Not in the bundle”, with their state.")
    lines.append("")
    for kind in ("entities", "relationships"):
        c = data["review"][kind]
        lines.append(f"**{kind.capitalize()}** — {c['total']} total: "
                     f"{c['accepted']} accepted, {c['pending']} pending, "
                     f"{c['rejected']} rejected, {c['held']} held"
                     + (f", {c['control_sample']} in the auto-accept control sample"
                        if kind == "entities" and c.get("control_sample") else "")
                     + ".")
        lines.append("")
        if c["origins"]:
            origin_rows = [[_cell(k if k != "None" else "(none)"), _cell(v)]
                           for k, v in sorted(c["origins"].items(), key=lambda kv: (-kv[1], kv[0]))]
            lines.extend(_md_table(["Decision origin", "Rows"], origin_rows))
            lines.append("")

    # ── What the bundle holds ──
    lines.append("## In the exported bundle")
    lines.append("")
    if data["object_counts"]:
        lines.extend(_md_table(
            ["STIX object type", "Objects"],
            [[_cell(k), _cell(v)] for k, v in data["object_counts"].items()],
        ))
        lines.append("")
    ships_e = data["entities"]["ships"]
    lines.append(f"### Entities that ship ({len(ships_e)})")
    lines.append("")
    if ships_e:
        rows = [[_cell(e["value"]), _cell(e["entity_type"]), _cell(e["confidence"]),
                 _cell(e["source"]), _cell(e["decision"]), _cell(_cap(e["context"]))]
                for e in ships_e[:MAX_LISTED_ROWS]]
        if len(ships_e) > MAX_LISTED_ROWS:
            lines.append(f"_First {MAX_LISTED_ROWS} of {len(ships_e)} rows listed._")
            lines.append("")
        lines.extend(_md_table(
            ["Value", "Type", "Confidence", "Source", "Decision", "Context"], rows))
    else:
        lines.append("_None._")
    lines.append("")
    ships_r = data["relationships"]["ships"]
    lines.append(f"### Relationships that ship ({len(ships_r)})")
    lines.append("")
    if ships_r:
        rows = [[_cell(r["source_value"]), _cell(r["relationship_type"]), _cell(r["target_value"]),
                 _cell(r["confidence"]), _cell(r["decision"]), _cell(_cap(r["evidence"]))]
                for r in ships_r[:MAX_LISTED_ROWS]]
        if len(ships_r) > MAX_LISTED_ROWS:
            lines.append(f"_First {MAX_LISTED_ROWS} of {len(ships_r)} rows listed._")
            lines.append("")
        lines.extend(_md_table(
            ["Source", "Relationship", "Target", "Confidence", "Decision", "Evidence (quoted)"], rows))
    else:
        lines.append("_None._")
    lines.append("")

    # ── Not in the bundle ──
    lines.append("## Not in the bundle (rejected or held)")
    lines.append("")
    lines.append("These rows are **not** in the exported bundle: a rejected row was refused in "
                 "review, a held row was held back by the pipeline (the reason is shown) and "
                 "ships only once an analyst accepts it. Neither is an approved fact.")
    lines.append("")
    withheld_e = data["entities"]["withheld"]
    lines.append(f"### Entities ({len(withheld_e)})")
    lines.append("")
    if withheld_e:
        rows = [[_cell(e["value"]), _cell(e["entity_type"]), _cell(e["state"]),
                 _cell(e["decision"]), _cell(_cap(e["held_reason"]))]
                for e in withheld_e[:MAX_LISTED_ROWS]]
        if len(withheld_e) > MAX_LISTED_ROWS:
            lines.append(f"_First {MAX_LISTED_ROWS} of {len(withheld_e)} rows listed._")
            lines.append("")
        lines.extend(_md_table(["Value", "Type", "State", "Decision", "Held reason"], rows))
    else:
        lines.append("_None._")
    lines.append("")
    withheld_r = data["relationships"]["withheld"]
    lines.append(f"### Relationships ({len(withheld_r)})")
    lines.append("")
    if withheld_r:
        rows = [[_cell(r["source_value"]), _cell(r["relationship_type"]), _cell(r["target_value"]),
                 _cell(r["state"]), _cell(r["decision"]), _cell(_cap(r["held_reason"]))]
                for r in withheld_r[:MAX_LISTED_ROWS]]
        if len(withheld_r) > MAX_LISTED_ROWS:
            lines.append(f"_First {MAX_LISTED_ROWS} of {len(withheld_r)} rows listed._")
            lines.append("")
        lines.extend(_md_table(
            ["Source", "Relationship", "Target", "State", "Decision", "Held reason"], rows))
    else:
        lines.append("_None._")
    lines.append("")

    # ── Coverage limits ──
    lines.append("## Coverage limits")
    lines.append("")
    lines.extend(_md_kv([
        ("Bundle validation", f"{data['validation']} — {data['validation_label']}"),
        ("Bundle freshness", (
            f"{data['pending_decisions']} review decision(s) since the bundle was built"
            if data["pending_decisions"] else "current — the bundle includes every review decision")),
        ("Detail rows", f"at most {MAX_LISTED_ROWS} rows per table are listed; counts are complete"),
        ("Long texts", f"cut at {MAX_FIELD_CHARS} characters, the cut stated in the text"),
    ]))
    failed = [s for s in (data["stages"] or []) if s.get("status") in ("failed", "skipped")]
    if failed:
        lines.append("")
        lines.append("**Stages that did not fully run:**")
        lines.append("")
        for s in failed:
            label = s.get("label") or s.get("stage")
            reason = f" — {_cap(s.get('reason'))}" if s.get("reason") else ""
            lines.append(f"- {escape_inline(collapse_whitespace(str(label)))}: "
                         f"{escape_inline(str(s.get('status')))}{escape_inline(collapse_whitespace(reason))}")
    lines.append("")
    return "\n".join(lines)


# ── Printable HTML ────────────────────────────────────────────────────────────

def _esc(value: Any) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def _html_table(headers: Sequence[str], rows: Sequence[Sequence[Any]]) -> list[str]:
    """One HTML table.  `thead` repeats on every printed page (print CSS), and
    every cell is escaped; no value ever becomes a link."""
    out = ["<table>", "<thead><tr>" + "".join(f"<th>{_esc(h)}</th>" for h in headers)
           + "</tr></thead>", "<tbody>"]
    for row in rows:
        out.append("<tr>" + "".join(f"<td>{_esc(c)}</td>" for c in row) + "</tr>")
    out.append("</tbody></table>")
    return out


def _html_kv(pairs: Sequence[tuple[str, Any]]) -> list[str]:
    return [f"<li><strong>{_esc(label)}:</strong> {_esc(value)}</li>"
            for label, value in pairs if value not in (None, "")]


def render_html(data: Mapping[str, Any]) -> str:
    """The summary as a standalone, printable HTML page.  Every report-derived
    value is HTML-escaped, report URLs are shown as text (never `<a href>`),
    and a CSP meta tag keeps the page inert if it is ever opened from disk."""
    parts: list[str] = [
        "<!DOCTYPE html>",
        '<html lang="en">',
        "<head>",
        '<meta charset="utf-8">',
        '<meta http-equiv="Content-Security-Policy" '
        'content="default-src \'none\'; style-src \'unsafe-inline\'; base-uri \'none\'; form-action \'none\'">',
        f"<title>Report summary: {_esc(data['filename'])}</title>",
        f"<style>{_PRINT_CSS}</style>",
        "</head>",
        "<body>",
        f"<h1>Report summary: {_esc(data['filename'])}</h1>",
        f'<p class="meta">Generated by CTIParsor {_esc(data["version"])} on {_esc(data["generated_at"])} '
        f'from the stored bundle and review decisions — job <code>{_esc(data["job_id"])}</code>. '
        "Nothing on this page is inferred: rows not in the bundle are marked as such.</p>",
    ]

    parts.append("<h2>Identity and sharing</h2>")
    parts.append("<ul>")
    parts.extend(_html_kv([
        ("Report file", data["filename"]),
        ("Job", data["job_id"]),
        ("Review status", f'{data["status_label"]} ({data["status"]})'),
        ("TLP", f'TLP:{data["tlp_level"]}' if data["tlp_level"] else None),
        ("PAP", f'PAP:{data["pap_level"]}' if data["pap_level"] else None),
        ("Pipeline mode", data["pipeline_mode"]),
        ("Created", data["created_at"]),
        ("Last updated", data["updated_at"]),
        ("Bundle validation", f'{data["validation"]} — {data["validation_label"]}'),
    ]))
    parts.append("</ul>")
    if data["validation"] != "validated":
        parts.append(f'<p class="warn">Bundle validation: {_esc(data["validation"])}. '
                     f'{_esc(data["validation_label"])}.</p>')
    if data["pending_decisions"]:
        parts.append(f'<p class="warn">The bundle is {_esc(data["pending_decisions"])} review '
                     "decision(s) behind: they are counted below, but the stored bundle does not "
                     "include them (finalize to rebuild it).</p>")

    parts.append("<h2>Provenance</h2>")
    parts.append("<ul>")
    parts.extend(_html_kv([
        ("Source file", data["filename"]),
        ("Source SHA-256", data["source_sha256"]),
        ("Source published", data["source_published"]),
        ("Bundle Report object", f'{data["report_name"]} ({data["report_id"]})'
         if data["report_name"] else None),
        ("Author identity", data["author_name"]),
        ("CTIParsor version", data["version"]),
    ]))
    parts.append("</ul>")
    if data["stages"]:
        parts.append("<h3>Pipeline stages</h3>")
        rows = [[s.get("label") or s.get("stage"), s.get("status", ""), _cap(s.get("reason"))]
                for s in data["stages"]]
        parts.extend(_html_table(["Stage", "Status", "Reason"], rows))
    if data["report_excerpt"]:
        heading = (f"Report text (excerpt, first {MAX_REPORT_EXCERPT_CHARS} of "
                   f"{data['report_text_length']} chars)") if data["report_excerpt_truncated"] \
            else "Report text"
        parts.append(f"<h3>{_esc(heading)}</h3>")
        parts.append("<blockquote>")
        # Escaped as HTML: no Markdown is interpreted, so no link, image or
        # script the report's text tried to carry.
        parts.append("<br>".join(_esc(line)
                                for line in _cap(data["report_excerpt"], MAX_REPORT_EXCERPT_CHARS).split("\n")))
        parts.append("</blockquote>")
        if data["report_excerpt_truncated"]:
            parts.append(f'<p class="note">… [truncated, {data["report_text_length"]} chars total]</p>')

    parts.append("<h2>Review state</h2>")
    parts.append("<p>Only the rows that <strong>ship</strong> (accepted, or pending and not held) "
                 "are in the exported STIX bundle. A pending row ships but was never reviewed — "
                 "its Decision column says “pending — not reviewed”. Rejected and held rows do "
                 "not ship; they are listed below, under “Not in the bundle”, with their "
                 "state.</p>")
    for kind in ("entities", "relationships"):
        c = data["review"][kind]
        # The markup stays out of _esc; the values are the counts (ints) and
        # the kind name, a literal of this loop.
        text = (f"{c['total']} total: {c['accepted']} accepted, {c['pending']} pending, "
                f"{c['rejected']} rejected, {c['held']} held")
        if kind == "entities" and c.get("control_sample"):
            text += f", {c['control_sample']} in the auto-accept control sample"
        parts.append(f"<p><strong>{_esc(kind.capitalize())}</strong> — {_esc(text)}.</p>")
        if c["origins"]:
            rows = [[k if k != "None" else "(none)", v]
                    for k, v in sorted(c["origins"].items(), key=lambda kv: (-kv[1], kv[0]))]
            parts.extend(_html_table(["Decision origin", "Rows"], rows))

    parts.append("<h2>In the exported bundle</h2>")
    if data["object_counts"]:
        parts.extend(_html_table(["STIX object type", "Objects"],
                                 list(data["object_counts"].items())))
    ships_e = data["entities"]["ships"]
    parts.append(f"<h3>Entities that ship ({len(ships_e)})</h3>")
    if ships_e:
        if len(ships_e) > MAX_LISTED_ROWS:
            parts.append(f'<p class="note">First {MAX_LISTED_ROWS} of {len(ships_e)} rows listed.</p>')
        rows = [[e["value"], e["entity_type"], e["confidence"], e["source"], e["decision"],
                 _cap(e["context"])] for e in ships_e[:MAX_LISTED_ROWS]]
        parts.extend(_html_table(
            ["Value", "Type", "Confidence", "Source", "Decision", "Context"], rows))
    else:
        parts.append("<p><em>None.</em></p>")
    ships_r = data["relationships"]["ships"]
    parts.append(f"<h3>Relationships that ship ({len(ships_r)})</h3>")
    if ships_r:
        if len(ships_r) > MAX_LISTED_ROWS:
            parts.append(f'<p class="note">First {MAX_LISTED_ROWS} of {len(ships_r)} rows listed.</p>')
        rows = [[r["source_value"], r["relationship_type"], r["target_value"], r["confidence"],
                 r["decision"], _cap(r["evidence"])] for r in ships_r[:MAX_LISTED_ROWS]]
        parts.extend(_html_table(
            ["Source", "Relationship", "Target", "Confidence", "Decision", "Evidence (quoted)"], rows))
    else:
        parts.append("<p><em>None.</em></p>")

    parts.append("<h2>Not in the bundle (rejected or held)</h2>")
    parts.append("<p>These rows are <strong>not</strong> in the exported bundle: a rejected row "
                 "was refused in review, a held row was held back by the pipeline (the reason is "
                 "shown) and ships only once an analyst accepts it. Neither is an approved "
                 "fact.</p>")
    withheld_e = data["entities"]["withheld"]
    parts.append(f"<h3>Entities ({len(withheld_e)})</h3>")
    if withheld_e:
        if len(withheld_e) > MAX_LISTED_ROWS:
            parts.append(f'<p class="note">First {MAX_LISTED_ROWS} of {len(withheld_e)} rows listed.</p>')
        rows = [[e["value"], e["entity_type"], e["state"], e["decision"], _cap(e["held_reason"])]
                for e in withheld_e[:MAX_LISTED_ROWS]]
        parts.extend(_html_table(["Value", "Type", "State", "Decision", "Held reason"], rows))
    else:
        parts.append("<p><em>None.</em></p>")
    withheld_r = data["relationships"]["withheld"]
    parts.append(f"<h3>Relationships ({len(withheld_r)})</h3>")
    if withheld_r:
        if len(withheld_r) > MAX_LISTED_ROWS:
            parts.append(f'<p class="note">First {MAX_LISTED_ROWS} of {len(withheld_r)} rows listed.</p>')
        rows = [[r["source_value"], r["relationship_type"], r["target_value"], r["state"],
                 r["decision"], _cap(r["held_reason"])] for r in withheld_r[:MAX_LISTED_ROWS]]
        parts.extend(_html_table(
            ["Source", "Relationship", "Target", "State", "Decision", "Held reason"], rows))
    else:
        parts.append("<p><em>None.</em></p>")

    parts.append("<h2>Coverage limits</h2>")
    parts.append("<ul>")
    parts.extend(_html_kv([
        ("Bundle validation", f'{data["validation"]} — {data["validation_label"]}'),
        ("Bundle freshness", (
            f'{data["pending_decisions"]} review decision(s) since the bundle was built'
            if data["pending_decisions"] else "current — the bundle includes every review decision")),
        ("Detail rows", f"at most {MAX_LISTED_ROWS} rows per table are listed; counts are complete"),
        ("Long texts", f"cut at {MAX_FIELD_CHARS} characters, the cut stated in the text"),
    ]))
    parts.append("</ul>")
    failed = [s for s in (data["stages"] or []) if s.get("status") in ("failed", "skipped")]
    if failed:
        parts.append("<p><strong>Stages that did not fully run:</strong></p>")
        parts.append("<ul>")
        for s in failed:
            label = s.get("label") or s.get("stage")
            reason = f" — {_cap(s.get('reason'))}" if s.get("reason") else ""
            parts.append(f"<li>{_esc(str(label))}: {_esc(s.get('status'))}{_esc(reason)}</li>")
        parts.append("</ul>")

    parts.append("</body>")
    parts.append("</html>")
    return "\n".join(parts) + "\n"


def _stem_slug(original_filename: str | None) -> str:
    """The report's stem as a slug: word characters kept (as the worker names
    files), a name that is only an extension (".pdf") read as empty, so the
    download name never falls back to a hidden file (#630)."""
    stem = Path(original_filename or "").stem
    if stem.startswith("."):          # ".pdf": an extension, not a name
        stem = ""
    return re.sub(r"[^\w\-]", "_", stem).strip("_")[:80]


def summary_filename(original_filename: str | None, fmt: str) -> str:
    """The download name of a summary: `<report>_summary.md` / `.html`.  This is
    the UTF-8 form, carried by `filename*` in Content-Disposition (ADR-0103)."""
    ext = "html" if fmt == "html" else "md"
    return f"{_stem_slug(original_filename) or 'report'}_summary.{ext}"


def summary_filename_ascii(original_filename: str | None, fmt: str) -> str:
    """The ASCII form of `summary_filename`, for the `filename=` of
    Content-Disposition: a header is latin-1, so a Unicode report name cannot
    go there as it is — it made the ZIP export answer 500 (#922, ADR-0103)."""
    ext = "html" if fmt == "html" else "md"
    folded = unicodedata.normalize("NFKD", _stem_slug(original_filename))
    folded = folded.encode("ascii", "ignore").decode("ascii")
    slug = re.sub(r"[^A-Za-z0-9_\-]+", "_", folded.strip()).strip("_")[:80]
    return f"{slug or 'report'}_summary.{ext}"


__all__ = [
    "MAX_FIELD_CHARS",
    "MAX_LISTED_ROWS",
    "MAX_REPORT_EXCERPT_CHARS",
    "TABLE_PAGE_ROWS",
    "collect_summary",
    "render_html",
    "render_markdown",
    "summary_filename",
    "summary_filename_ascii",
]
