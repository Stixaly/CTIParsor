"""Paginated search across the stored reports (issue #688, ADR-0115): `GET /api/search`.

One page of the reports that match `q`, newest first, each with the places it
matched and a plain-text excerpt of each.  The minimum role is `reader`
(`api/auth/permissions.py`): the search reads nothing a reader cannot already
read through `GET /api/jobs` and the job routes (ADR-0097: one team, shared
data), and its answer carries no total and no per-field count — only the page
and the `X-Next-Cursor` header — so the shape of an answer teaches nothing but
the page itself.  Snippets are excerpts of stored text, capped, and are plain
text: the client renders them escaped.

Matching, on the fields that are really stored:
  * exact IoC, defanged or not: `lower(value) = lower(q)` or `= lower(refang(q))`
    on `entities.value`, `relationships.source_value` and `relationships.target_value`
    (the pipeline refangs before it stores, so stored values are live);
  * full text: `to_tsvector('simple', report_text) @@ plainto_tsquery(...)` on
    `jobs.report_text` (GIN index, migration 23), and case-insensitive substring
    (`strpos`, so `%` and `_` are literal) on `jobs.original_filename`,
    `entities.value`, `entities.context`, `entities.mitre_id`,
    `relationships.source_value`, `relationships.target_value` and
    `relationships.relationship_type`.

Pagination is keyset, like `GET /api/jobs`: `created_at DESC, id DESC`, and
`X-Next-Cursor` carries the `(created_at, id)` of the last hit of the page.
"""
from __future__ import annotations

import base64
import json
from typing import Any

from fastapi import APIRouter, HTTPException, Query, Request, Response

from api.db import get_conn
from api.rate_limit import limiter
from api.response_models.search import SearchHit
from api.routes._common import storable_text
from pipeline.stage2_extraction import refang

router = APIRouter(prefix="/api/search", tags=["search"])

Q_MAX_CHARS = 512            # a longer q is refused by FastAPI with 422
DEFAULT_LIMIT = 20
LIMIT_MAX = 100
MATCHES_PER_HIT = 5          # excerpts per report; no total is ever returned
SNIPPET_CHARS = 240          # excerpt length cap
SEARCH_RATE_LIMIT = "120/minute"   # per user, or per address without one: a search scans stored text

_CURSOR_MALFORMED = "malformed cursor"
_Q_BLANK = "q must not be blank"
_Q_UNSTORABLE = "q holds a character that cannot be stored"

# ts_headline's delimiters: control characters, stripped from the excerpt in
# Python, so a snippet never carries markup a client could render.
_HEADLINE_OPTIONS = "MinWords=15, MaxWords=40, StartSel=\x01, StopSel=\x02"


def _encode_cursor(created_at: str, job_id: str) -> str:
    """The opaque `cursor` of a page: the (created_at, id) of its last hit, base64url of JSON."""
    raw = json.dumps([created_at, job_id], separators=(",", ":")).encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _decode_cursor(cursor: str) -> tuple[str, str]:
    """(created_at, id) of a `cursor`; 400 when this endpoint did not write it."""
    try:
        padded = cursor + "=" * (-len(cursor) % 4)
        value = json.loads(base64.b64decode(padded.encode("ascii"), altchars=b"-_", validate=True))
    except (ValueError, TypeError):
        raise HTTPException(400, _CURSOR_MALFORMED) from None
    if not (isinstance(value, list) and len(value) == 2 and all(isinstance(v, str) for v in value)):
        raise HTTPException(400, _CURSOR_MALFORMED)
    # A NUL or a lone surrogate cannot reach the WHERE clause: PostgreSQL would fail with a 500 (#618).
    for v in value:
        try:
            storable_text(v)
        except ValueError:
            raise HTTPException(400, _CURSOR_MALFORMED) from None
    return value[0], value[1]


def _match_where(alias: str, value_cols: list[str], text_cols: list[str], needles: list[str]) -> tuple[str, list[Any]]:
    """The WHERE fragment matching a row whose value column equals a needle (exact IoC)
    or whose any column contains one (case-insensitive substring, `strpos`: `%` and `_`
    are literal, no wildcard can be injected).  NULL columns never match."""
    clauses: list[str] = []
    params: list[Any] = []
    for n in needles:
        for col in value_cols:
            clauses.append(f"lower({alias}.{col}) = ?")
            params.append(n)
        for col in value_cols + text_cols:
            clauses.append(f"strpos(lower({alias}.{col}), ?) > 0")
            params.append(n)
    return " OR ".join(f"({c})" for c in clauses), params


def _contains(text: str, needles: list[str]) -> bool:
    low = text.lower()
    return any(n in low for n in needles)


def _excerpt(text: str, needles: list[str], size: int = SNIPPET_CHARS) -> str:
    """A window of at most `size` characters of `text` around the first occurrence of any
    needle (case-insensitive), `...` where text was dropped (counted inside `size`); the
    whole text when it fits.  Plain text: no escaping happens here, the client does it."""
    if len(text) <= size:
        return text
    if size <= 3:
        return text[:size]
    low = text.lower()
    pos = -1
    for n in needles:
        found = low.find(n.lower()) if n else -1
        if found >= 0 and (pos < 0 or found < pos):
            pos = found
    if pos < 0:
        return text[:size - 3] + "..."
    pos = min(pos, len(text) - 1)
    if size <= 6:
        if pos < size - 3:
            return text[:size - 3] + "..."
        return "..." + text[len(text) - (size - 3):]
    budget = size - 3
    start = max(0, min(pos - budget // 3, len(text) - budget))
    end = start + budget
    if start > 0 and end < len(text):
        budget = size - 6
        start = max(0, min(pos - budget // 3, len(text) - budget))
        end = start + budget
    return ("..." if start > 0 else "") + text[start:end] + ("..." if end < len(text) else "")


def _clean_headline(snippet: str | None) -> str:
    """A ts_headline excerpt without its \x01/\x02 delimiters, capped."""
    if not snippet:
        return ""
    return snippet.replace("\x01", "").replace("\x02", "")[:SNIPPET_CHARS]


@router.get("", response_model=list[SearchHit], response_model_exclude_unset=True)
@limiter.limit(SEARCH_RATE_LIMIT)
def search_reports(
    request: Request,
    response: Response,
    q: str = Query(..., min_length=1, max_length=Q_MAX_CHARS,
                   description="What to look for: an IoC, defanged or not, or words of the reports. 1-512 characters."),
    limit: int = Query(DEFAULT_LIMIT, ge=1, le=LIMIT_MAX, description="Most reports in this page (1-100)."),
    cursor: str | None = Query(None, description="The X-Next-Cursor of the previous page."),
):
    """The reports that match `q`, newest first.  A page holds at most `limit` reports, ordered by
    created_at DESC then id DESC; when more follow, the header X-Next-Cursor holds the cursor of the
    next page (keyset pagination, no OFFSET).  Each hit lists where it matched — at most 5 excerpts,
    each at most 240 characters, as plain text — and the answer has no total count."""
    query = q.strip()
    if not query:
        raise HTTPException(400, _Q_BLANK)
    try:
        storable_text(query)
    except ValueError:
        raise HTTPException(400, _Q_UNSTORABLE) from None
    # The defanged spelling of the same query: "evil[.]com" finds the stored "evil.com" (#694 reuses refang).
    variants = list(dict.fromkeys([query, refang(query)]))
    needles = [v.lower() for v in variants]

    # One arm per source and per match kind, UNIONed: each arm can then use its
    # own index (the GIN full-text one for report_text, the lower(value) one for
    # the exact IoC) — an OR over the arms would force a sequential scan of
    # jobs, detoasting every report_text (measured 6.4 s for 500 reports /
    # 40 MB with the GIN index in place, against 17 ms with the UNION).
    arms: list[str] = []
    params: list[Any] = []
    filename_where, filename_params = _match_where("j2", [], ["original_filename"], needles)
    arms.append(f"SELECT j2.id FROM jobs j2 WHERE {filename_where}")
    params += filename_params
    for v in variants:
        arms.append("SELECT j2.id FROM jobs j2 "
                    "WHERE to_tsvector('simple', j2.report_text) @@ plainto_tsquery('simple', ?)")
        params.append(v)
    # exact IoC on entity values, its own arm so the lower(value) index serves it
    arms.append("SELECT e.job_id FROM entities e WHERE "
                + " OR ".join("(lower(e.value) = ?)" for _ in needles))
    params += needles
    entity_where, entity_params = _match_where("e", [], ["value", "context", "mitre_id"], needles)
    arms.append(f"SELECT e.job_id FROM entities e WHERE {entity_where}")
    params += entity_params
    rel_where, rel_params = _match_where("r", ["source_value", "target_value"], ["relationship_type"], needles)
    arms.append(f"SELECT r.job_id FROM relationships r WHERE {rel_where}")
    params += rel_params
    where = "j.id IN (" + " UNION ".join(arms) + ")"     # what the query matches
    if cursor is not None:                               # ... and where the page starts after
        created_at, last_id = _decode_cursor(cursor)
        where += " AND (j.created_at < ? OR (j.created_at = ? AND j.id < ?))"
        params += [created_at, created_at, last_id]

    sql = ("SELECT j.id, j.original_filename, j.status, j.tlp_level, j.pap_level, j.created_at FROM jobs j WHERE "
           + where
           + " ORDER BY j.created_at DESC, j.id DESC LIMIT ?")
    params.append(limit + 1)     # one row more than the page: its presence says whether another page follows
    with get_conn() as conn:
        rows = conn.execute(sql, tuple(params)).fetchall()
    page = rows[:limit]
    if len(rows) > limit:
        last = page[-1]
        response.headers["X-Next-Cursor"] = _encode_cursor(last["created_at"], last["id"])
    return _hits(page, variants, needles)


def _hits(page: list[Any], variants: list[str], needles: list[str]) -> list[dict]:
    """The page's reports with their matches.  Four queries in all, whatever the page size."""
    if not page:
        return []
    ids = [row["id"] for row in page]
    placeholders = ", ".join("?" for _ in ids)
    entity_where, entity_params = _match_where("e", ["value"], ["context", "mitre_id"], needles)
    rel_where, rel_params = _match_where("r", ["source_value", "target_value"], ["relationship_type"], needles)
    entity_sql = (f"SELECT t.job_id, t.id, t.value, t.entity_type, t.context, t.mitre_id FROM ("
                  f"SELECT e.job_id, e.id, e.value, e.entity_type, e.context, e.mitre_id, "
                  f"ROW_NUMBER() OVER (PARTITION BY e.job_id ORDER BY e.id) AS rn "
                  f"FROM entities e WHERE e.job_id IN ({placeholders}) AND {entity_where}) t "
                  f"WHERE t.rn <= ? ORDER BY t.job_id, t.id")
    rel_sql = (f"SELECT t.job_id, t.id, t.source_value, t.target_value, t.relationship_type FROM ("
               f"SELECT r.job_id, r.id, r.source_value, r.target_value, r.relationship_type, "
               f"ROW_NUMBER() OVER (PARTITION BY r.job_id ORDER BY r.id) AS rn "
               f"FROM relationships r WHERE r.job_id IN ({placeholders}) AND {rel_where}) t "
               f"WHERE t.rn <= ? ORDER BY t.job_id, t.id")
    report_sql = (f"SELECT j.id, ts_headline('simple', j.report_text, plainto_tsquery('simple', ?), ?) AS h "
                  f"FROM jobs j WHERE j.id IN ({placeholders}) "
                  f"AND to_tsvector('simple', j.report_text) @@ plainto_tsquery('simple', ?)")
    with get_conn() as conn:
        entity_rows = conn.execute(entity_sql, (*ids, *entity_params, MATCHES_PER_HIT)).fetchall()
        rel_rows = conn.execute(rel_sql, (*ids, *rel_params, MATCHES_PER_HIT)).fetchall()
        report_snippets: dict[str, str] = {}
        for v in variants:      # the first variant that matched gives the excerpt
            for r in conn.execute(report_sql, (v, _HEADLINE_OPTIONS, *ids, v)).fetchall():
                report_snippets.setdefault(r["id"], _clean_headline(r["h"]))

    entities: dict[str, list[Any]] = {}
    for r in entity_rows:
        entities.setdefault(r["job_id"], []).append(r)
    relationships: dict[str, list[Any]] = {}
    for r in rel_rows:
        relationships.setdefault(r["job_id"], []).append(r)

    exact = set(needles)
    hits: list[dict] = []
    for row in page:
        job_id = row["id"]
        matches: list[dict] = []
        name = row["original_filename"] or ""
        if _contains(name, needles):
            matches.append({"source": "filename", "field": "original_filename", "match": "text",
                            "value": None, "entity_type": None, "snippet": _excerpt(name, needles)})
        for e in entities.get(job_id, []):
            for col, text in (("value", e["value"] or ""), ("context", e["context"] or ""),
                              ("mitre_id", e["mitre_id"] or "")):
                if text and _contains(text, needles):
                    matches.append({"source": "entity", "field": col,
                                    "match": "exact_ioc" if (col == "value" and text.lower() in exact) else "text",
                                    "value": e["value"], "entity_type": e["entity_type"],
                                    "snippet": _excerpt(text, needles)})
                    break            # one excerpt per row: the first field that matched
        for r in relationships.get(job_id, []):
            for col, text in (("source_value", r["source_value"] or ""), ("target_value", r["target_value"] or ""),
                              ("relationship_type", r["relationship_type"] or "")):
                if text and _contains(text, needles):
                    matches.append({"source": "relationship", "field": col,
                                    "match": "exact_ioc" if (col in ("source_value", "target_value")
                                                             and text.lower() in exact) else "text",
                                    "value": text, "entity_type": None,
                                    "snippet": _excerpt(text, needles)})
                    break
        if job_id in report_snippets:
            matches.append({"source": "report", "field": "report_text", "match": "text",
                            "value": None, "entity_type": None, "snippet": report_snippets[job_id]})
        matches.sort(key=lambda m: (m["match"] != "exact_ioc", m["source"]))
        hits.append({
            "job_id": job_id,
            "filename": row["original_filename"],
            "status": row["status"],
            "tlp_level": row["tlp_level"],
            "pap_level": row["pap_level"],
            "created_at": row["created_at"],
            "matches": matches[:MATCHES_PER_HIT],
        })
    return hits
