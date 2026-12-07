"""Edge cases of GET /api/search (issue #688, ADR-0115) — the non-regression list of the
round-1 review, centralised here even where tests/test_search_api.py already covers a case,
so the whole list lives in one file.

 1. q with tsquery operators (a & b, a | b, !x, a <-> b, a'b"c) → 200, literal, no 500.
 2. q emoji / 512 unicode characters → 200 (513 → 422).
 3. NUL in q → 400.
 4. Lone surrogate over raw HTTP (%ED%A0%80) → 200 with U+FFFD, or 400 — never a 500.
 5. Forged cursor (page jump) → 200, a position only, no error, no leak.
 6. Cursor with NUL / lone surrogate / malformed → 400.
 7. Cursor reuse → the same page twice (idempotent).
 8. ~60 pages deep, no duplicate (rate limit reset per test).
 9. Search on a job in progress (processing, partial text) → same visibility as GET /api/jobs.
10. limit non-integer / negative / float → 422.
11. Rows inserted between two pages → no duplicate across pages.
12. Ties on created_at → deterministic order by id, including through a cursor.
13. IoC with regex metacharacters (.* , (?i)) → literal, not a pattern.
14. No "total" anywhere: exact response keys, no total header.
15. Snippets ≤ 240 chars of plain text, and only of their own job.
"""
from __future__ import annotations

import base64
import concurrent.futures
import json

import pytest


@pytest.fixture(autouse=True)
def _fresh_rate_limit():
    """The search route is rate-limited per client address; give every test a fresh window."""
    import api.main

    api.main.limiter.reset()
    yield
    api.main.limiter.reset()


def _job(db, jid: str, created_at: str, text: str | None = None, filename: str | None = None,
         status: str = "for_review") -> None:
    with db.get_conn() as conn:
        conn.execute(
            "INSERT INTO jobs (id, original_filename, status, report_text, created_at, updated_at) "
            "VALUES (?,?,?,?,?,?)",
            (jid, filename or f"{jid}.pdf", status, text, created_at, created_at),
        )
        conn.commit()


def _entity(db, eid: str, jid: str, value: str, entity_type: str = "domain", context: str = "",
            mitre_id: str | None = None) -> None:
    with db.get_conn() as conn:
        conn.execute(
            "INSERT INTO entities (id, job_id, value, entity_type, context, mitre_id) VALUES (?,?,?,?,?,?)",
            (eid, jid, value, entity_type, context, mitre_id),
        )
        conn.commit()


def _stamp(day: int) -> str:
    return f"2026-03-{day:02d}T10:00:00+00:00"


def _b64(value) -> str:
    """A cursor exactly as the route writes them: base64url of JSON, padding stripped."""
    raw = value if isinstance(value, bytes) else json.dumps(value).encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _walk(client, q: str, limit: int, on_page=None) -> tuple[list[dict], int]:
    """Every hit of every page (optionally calling on_page(n) after each request)."""
    hits, pages, params = [], 0, {"q": q, "limit": limit}
    while True:
        resp = client.get("/api/search", params=params)
        assert resp.status_code == 200, resp.text
        pages += 1
        hits += resp.json()
        if on_page is not None:
            on_page(pages)
        cursor = resp.headers.get("X-Next-Cursor")
        if cursor is None:
            return hits, pages
        params = {"q": q, "limit": limit, "cursor": cursor}


# ── 1. tsquery operators in q ────────────────────────────────────────────────

def test_tsquery_operators_in_q_are_200_and_literal(temp_db, temp_db_client):
    _job(temp_db, "ops1", _stamp(1), text="operators seen: a & b, a | b, !x, a <-> b and a'b\"c in prose")
    for q in ("a & b", "a | b", "!x", "a <-> b", 'a\'b"c'):
        resp = temp_db_client.get("/api/search", params={"q": q})
        assert resp.status_code == 200, (q, resp.text)          # plainto_tsquery, never a 500
    # the literal string is what the substring arms find
    resp = temp_db_client.get("/api/search", params={"q": "a <-> b"})
    assert [h["job_id"] for h in resp.json()] == ["ops1"]


# ── 2. emoji / 512 unicode chars — 3. NUL in q — 4. lone surrogate over HTTP ──

def test_emoji_and_512_unicode_chars_are_200(temp_db_client):
    for q in ("🦠", "🦠" * 512, ("é🦠𝔘🚀" * 128)):
        resp = temp_db_client.get("/api/search", params={"q": q})
        assert resp.status_code == 200, (len(q), resp.text)
    assert temp_db_client.get("/api/search", params={"q": "🦠" * 513}).status_code == 422


def test_nul_in_q_is_400(temp_db_client):
    resp = temp_db_client.get("/api/search", params={"q": "a\x00b"})
    assert resp.status_code == 400
    assert resp.json()["detail"] == "q holds a character that cannot be stored"
    resp = temp_db_client.get("/api/search?q=a%00b")           # the same byte over raw HTTP
    assert resp.status_code == 400


def test_lone_surrogate_over_raw_http_never_500(temp_db_client):
    # %ED%A0%80 is the UTF-8 encoding of U+D800; the server decodes the query with
    # errors=replace, so q arrives as U+FFFD — storable, inoffensive.
    resp = temp_db_client.get("/api/search?q=%ED%A0%80")
    assert resp.status_code in (200, 400), resp.text
    assert resp.status_code != 500
    if resp.status_code == 200:
        assert resp.json() == []


# ── 5. forged cursor — 6. hostile cursors — 7. cursor reuse ─────────────────

def test_forged_cursor_is_a_position_only(temp_db, temp_db_client):
    for i in range(1, 6):
        _job(temp_db, f"c{i}", _stamp(i), text="needle")
    # the order is created_at DESC, id DESC: the next page holds the rows that sort strictly
    # after the cursor position.  A cursor far in the future therefore yields the whole list...
    future = _b64(["2999-01-01T00:00:00+00:00", "zz"])
    resp = temp_db_client.get("/api/search", params={"q": "needle", "cursor": future})
    assert resp.status_code == 200
    assert [h["job_id"] for h in resp.json()] == ["c5", "c4", "c3", "c2", "c1"]
    # ...and a cursor far in the past yields an empty page, 200, no next cursor
    resp = temp_db_client.get("/api/search", params={"q": "needle", "cursor": _b64(["2000-01-01T00:00:00+00:00", "0"])})
    assert resp.status_code == 200 and resp.json() == [] and "X-Next-Cursor" not in resp.headers
    # a cursor mid-list names a position: exactly the rows after (created_at, id) = (stamp(3), "c3")
    resp = temp_db_client.get("/api/search", params={"q": "needle", "cursor": _b64([_stamp(3), "c3"])})
    assert resp.status_code == 200
    assert [h["job_id"] for h in resp.json()] == ["c2", "c1"]


def test_cursor_with_nul_surrogate_or_garbage_is_400(temp_db_client):
    bad_cursors = (
        _b64(["a\x00b", "x"]),                 # NUL inside the JSON
        _b64(["\ud800", "x"]),                 # lone UTF-16 surrogate inside the JSON
        _b64(["2026-01-01T00:00:00+00:00", "a\x00b"]),
        "!!!",                                 # not base64
        "",                                    # empty
        _b64(b"not json"),                     # valid base64, not JSON
        _b64("hello"),                         # JSON, but not a pair
        _b64([1, 2]),                          # numbers, not strings
        _b64(["only-one"]),
        _b64(["a", "b", "c"]),
    )
    for bad in bad_cursors:
        resp = temp_db_client.get("/api/search", params={"q": "evil", "cursor": bad})
        assert resp.status_code == 400, bad
        assert resp.json()["detail"] == "malformed cursor"


def test_cursor_reuse_returns_the_same_page(temp_db, temp_db_client):
    for i in range(1, 6):
        _job(temp_db, f"r{i}", _stamp(i), text="needle")
    first = temp_db_client.get("/api/search", params={"q": "needle", "limit": 2})
    assert first.status_code == 200
    cursor = first.headers["X-Next-Cursor"]
    again = temp_db_client.get("/api/search", params={"q": "needle", "limit": 2, "cursor": cursor})
    replay = temp_db_client.get("/api/search", params={"q": "needle", "limit": 2, "cursor": cursor})
    assert again.status_code == 200 and replay.status_code == 200
    assert again.json() == replay.json()                                   # idempotent
    assert again.headers.get("X-Next-Cursor") == replay.headers.get("X-Next-Cursor")
    assert [h["job_id"] for h in again.json()] == ["r3", "r2"]
    assert again.json() != first.json()


# ── 8. depth: ~60 pages — 11. inserts between pages — 12. ties ──────────────

def test_sixty_pages_deep_without_duplicate(temp_db, temp_db_client):
    stamps = [f"2026-06-01T00:{i // 60:02d}:{i % 60:02d}+00:00" for i in range(60)]
    for i, s in enumerate(stamps):
        _job(temp_db, f"d{i:02d}", s, text=f"needle report {i}")
    hits, pages = _walk(temp_db_client, "needle", 1)          # 60 requests, under the 120/min window
    assert pages == 60
    ids = [h["job_id"] for h in hits]
    assert len(ids) == 60 and len(set(ids)) == 60
    assert ids == sorted(ids, key=lambda j: (stamps[int(j[1:])], j), reverse=True)


def test_inserts_between_pages_never_duplicate(temp_db, temp_db_client):
    for i in range(1, 13):
        _job(temp_db, f"p{i:02d}", _stamp(i), text="needle")
    def insert_mid_walk(page_no: int) -> None:
        if page_no == 2:
            _job(temp_db, "p-newest", "2026-04-01T00:00:00+00:00", text="needle")   # ahead of the cursor
            _job(temp_db, "p-middle", "2026-03-02T12:00:00+00:00", text="needle")   # behind the cursor

    hits, _ = _walk(temp_db_client, "needle", 3, on_page=insert_mid_walk)
    ids = [h["job_id"] for h in hits]
    assert len(ids) == len(set(ids)), "a job appeared twice across pages"
    assert set(ids) <= {f"p{i:02d}" for i in range(1, 13)} | {"p-newest", "p-middle"}
    assert "p-middle" in ids            # behind the cursor: picked up on a later page
    assert "p-newest" not in ids        # ahead of the cursor: never re-served, never duplicated


def test_concurrent_walks_and_inserts_stay_duplicate_free(temp_db, temp_db_client):
    for i in range(1, 21):
        _job(temp_db, f"w{i:02d}", _stamp(i % 28 + 1), text=f"needle {i}")

    # A bounded number of inserts: an endless inserter keeps adding rows behind
    # every cursor, so a walk could never reach its end (the CI job hung 6 h).
    inserts = 60

    def inserter() -> None:
        for i in range(100, 100 + inserts):
            _job(temp_db, f"wi{i}", f"2026-03-{(i % 28) + 1:02d}T11:00:00+00:00", text=f"needle extra {i}")

    def walk():
        hits, params = [], {"q": "needle", "limit": 4}
        for _ in range((20 + inserts) // 4 + 10):        # every row once, and then some
            resp = temp_db_client.get("/api/search", params=params)
            assert resp.status_code == 200, resp.text
            hits += [h["job_id"] for h in resp.json()]
            cursor = resp.headers.get("X-Next-Cursor")
            if cursor is None:
                return hits
            params = {"q": "needle", "limit": 4, "cursor": cursor}
        raise AssertionError("the walk never ended: more pages than rows")

    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
        ins = pool.submit(inserter)
        walks = [pool.submit(walk) for _ in range(5)]
        results = [f.result(timeout=120) for f in walks]
        ins.result(timeout=120)
    for ids in results:
        assert len(ids) == len(set(ids)), "duplicate across pages under concurrency"


def test_ties_on_created_at_are_ordered_by_id_through_the_cursor(temp_db, temp_db_client):
    for jid in ("t-b", "t-a", "t-c"):
        _job(temp_db, jid, _stamp(9), text="needle")           # identical created_at
    hits, pages = _walk(temp_db_client, "needle", 1)           # every page goes through a cursor
    assert pages == 3
    assert [h["job_id"] for h in hits] == ["t-c", "t-b", "t-a"]  # id DESC within the tie


# ── 9. job in progress — 10. limit validation ───────────────────────────────

def test_a_processing_job_has_the_same_visibility_as_the_jobs_list(temp_db, temp_db_client):
    _job(temp_db, "run1", _stamp(1), text="partial needle text while the worker runs", status="processing")
    _job(temp_db, "done1", _stamp(2), text="final needle text", status="completed")
    listed = temp_db_client.get("/api/jobs")
    assert listed.status_code == 200
    by_id = {j["id"]: j for j in listed.json()}
    assert set(by_id) == {"run1", "done1"}                     # GET /api/jobs lists the running job too
    resp = temp_db_client.get("/api/search", params={"q": "needle"})
    assert resp.status_code == 200
    hits = {h["job_id"]: h for h in resp.json()}
    assert set(hits) <= set(by_id)                              # the search adds no visibility
    assert set(hits) == {"run1", "done1"}                       # ... and hides nothing either
    assert hits["run1"]["status"] == by_id["run1"]["status"] == "processing"


def test_limit_must_be_an_integer_in_range(temp_db_client):
    for bad in ("abc", "-1", "2.5", "0", "101", "1e3", ""):
        resp = temp_db_client.get("/api/search", params={"q": "evil", "limit": bad})
        assert resp.status_code == 422, bad
    resp = temp_db_client.get("/api/search", params={"q": "evil", "limit": 100})
    assert resp.status_code == 200
    resp = temp_db_client.get("/api/search", params={"q": "evil", "limit": "20"})
    assert resp.status_code == 200


# ── 13. regex metacharacters in an IoC ───────────────────────────────────────

def test_regex_metacharacters_in_q_match_literally(temp_db, temp_db_client):
    _job(temp_db, "rx1", _stamp(1), text="the pattern .* matches all, (?i) is an inline flag")
    _entity(temp_db, "re1", "rx1", "weird.*.example")
    _job(temp_db, "rx2", _stamp(2), text="nothing special here", filename="plain.pdf")
    _entity(temp_db, "re2", "rx2", "example.com")
    for q in (".*", "(?i)", "a+b", "[a-z]", "\\d+"):
        resp = temp_db_client.get("/api/search", params={"q": q})
        assert resp.status_code == 200, (q, resp.text)
    # ".*" as a regex would match everything; as a literal it matches only rx1
    resp = temp_db_client.get("/api/search", params={"q": ".*"})
    assert [h["job_id"] for h in resp.json()] == ["rx1"]
    resp = temp_db_client.get("/api/search", params={"q": "(?i)"})
    assert [h["job_id"] for h in resp.json()] == ["rx1"]


# ── 14. exact keys, no total — 15. snippets of their own job only ───────────

def test_response_keys_are_exact_and_carry_no_total(temp_db, temp_db_client):
    for i in range(1, 4):
        _job(temp_db, f"k{i}", _stamp(i), text=f"needle in report {i}")
    resp = temp_db_client.get("/api/search", params={"q": "needle", "limit": 2})
    assert resp.status_code == 200
    assert not any("total" in k.lower() for k in resp.headers), dict(resp.headers)
    assert '"total"' not in resp.text.lower()
    body = resp.json()
    assert len(body) == 2 and "X-Next-Cursor" in resp.headers
    for hit in body:
        assert set(hit) == {"job_id", "filename", "status", "tlp_level", "pap_level", "created_at", "matches"}
        for m in hit["matches"]:
            assert set(m) == {"source", "field", "match", "value", "entity_type", "snippet"}


def test_snippets_are_capped_plain_text_of_their_own_job(temp_db, temp_db_client):
    text_a = "needleA " + "A" * 500 + " secretA-end"
    text_b = "needleB " + "B" * 500 + " secretB-end"
    _job(temp_db, "jA", _stamp(1), text=text_a, filename="alpha.pdf")
    _entity(temp_db, "eA", "jA", "ioc-a.example", context="ctxA needleA <b>bold</b>")
    _job(temp_db, "jB", _stamp(2), text=text_b, filename="beta.pdf")
    _entity(temp_db, "eB", "jB", "ioc-b.example", context="ctxB needleB")
    resp = temp_db_client.get("/api/search", params={"q": "needle", "limit": 10})
    assert resp.status_code == 200
    hits = {h["job_id"]: h for h in resp.json()}
    assert set(hits) == {"jA", "jB"}
    own_texts = {
        "jA": {text_a, "alpha.pdf", "ioc-a.example", "ctxA needleA <b>bold</b>"},
        "jB": {text_b, "beta.pdf", "ioc-b.example", "ctxB needleB"},
    }
    for jid, hit in hits.items():
        assert hit["matches"], jid
        for m in hit["matches"]:
            snip = m["snippet"]
            assert len(snip) <= 240 + 6, (jid, len(snip))                 # 240 chars + the two "..."
            assert "\x00" not in snip and "\x01" not in snip and "\x02" not in snip
            if m["source"] in ("entity", "filename"):                      # _excerpt: a window of the field
                core = snip.removeprefix("...").removesuffix("...")
                assert core in own_texts[jid], (jid, m["source"], m["field"])
            else:                                                           # ts_headline: words of the report
                for word in snip.split():
                    if len(word) >= 3:
                        assert word in own_texts[jid] or any(word in t for t in own_texts[jid]), (jid, word)
        blob = json.dumps(hit["matches"])
        other = "secretB-end" if jid == "jA" else "secretA-end"
        assert other not in blob                                            # no content of the other job
    # plain text, not markup: served raw, the client escapes it
    snip = next(m["snippet"] for m in hits["jA"]["matches"] if m["field"] == "context")
    assert "<b>bold</b>" in snip
