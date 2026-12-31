"""GET /api/search — paginated search across reports with effective permissions and safe
excerpts (issue #688, ADR-0115).

Covered: exact IoC matching defanged or not, full-text and substring matching on the stored
fields, keyset pagination (stable order, cursor names a position, not an offset), hostile and
short/empty queries, malformed cursors, limits, no leak through counts or snippets (no total,
capped excerpts that are excerpts of the stored text), the `reader` permission in auth mode,
concurrency, and a larger volume.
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


def _rel(db, rid: str, jid: str, source: str, rtype: str, target: str) -> None:
    with db.get_conn() as conn:
        conn.execute(
            "INSERT INTO relationships (id, job_id, source_value, relationship_type, target_value) "
            "VALUES (?,?,?,?,?)",
            (rid, jid, source, rtype, target),
        )
        conn.commit()


def _stamp(day: int) -> str:
    return f"2026-03-{day:02d}T10:00:00+00:00"


@pytest.fixture()
def seeded(temp_db):
    """Three reports: j1 holds the IoC and a CVE in its text, j2 a relationship, j3 nothing."""
    _job(temp_db, "j1", _stamp(1), text="The actor used CVE-2021-44228 and beaconed hourly to the c2. "
                                       "Contact admin@evil.com for access.", filename="apt-report.pdf")
    _entity(temp_db, "e1", "j1", "evil.com", context="mail to admin@evil.com was seen")
    _entity(temp_db, "e2", "j1", "CVE-2021-44228", entity_type="cve", mitre_id=None)
    _job(temp_db, "j2", _stamp(2), text="Ransomware campaign against hospitals.")
    _rel(temp_db, "r1", "j2", "185.220.101.45", "communicates-with", "evil-c2.example.net")
    _job(temp_db, "j3", _stamp(3), text="Quarterly compliance summary.")
    return temp_db


# ── Matching ─────────────────────────────────────────────────────────────────

def test_exact_ioc_live_defanged_and_uppercase_all_match(temp_db_client, seeded):
    for q in ("evil.com", "evil[.]com", "EVIL.COM", "Evil[.]Com"):
        resp = temp_db_client.get("/api/search", params={"q": q})
        assert resp.status_code == 200, (q, resp.text)
        hits = [h for h in resp.json() if h["job_id"] == "j1"]
        assert len(hits) == 1, q
        m = [m for m in hits[0]["matches"] if m["source"] == "entity" and m["field"] == "value"]
        assert m and m[0]["match"] == "exact_ioc" and m[0]["value"] == "evil.com", q


def test_exact_ioc_on_relationship_endpoints(temp_db_client, seeded):
    for q in ("185.220.101.45", "185[.]220[.]101[.]45"):
        resp = temp_db_client.get("/api/search", params={"q": q})
        assert resp.status_code == 200
        hits = [h for h in resp.json() if h["job_id"] == "j2"]
        assert hits, q
        m = [m for m in hits[0]["matches"] if m["source"] == "relationship" and m["field"] == "source_value"]
        assert m and m[0]["match"] == "exact_ioc", q


def test_full_text_in_report_context_and_filename(temp_db_client, seeded):
    # report_text (token full-text): CVE id and a prose word
    for q, expected in (("CVE-2021-44228", "report"), ("beaconed", "report")):
        resp = temp_db_client.get("/api/search", params={"q": q})
        assert resp.status_code == 200
        hit = next(h for h in resp.json() if h["job_id"] == "j1")
        assert any(m["source"] == expected and m["field"] == "report_text" for m in hit["matches"]), q
    # entities.context, substring
    resp = temp_db_client.get("/api/search", params={"q": "admin@evil"})
    assert resp.status_code == 200
    hit = next(h for h in resp.json() if h["job_id"] == "j1")
    assert any(m["source"] == "entity" and m["field"] == "context" and m["match"] == "text"
               for m in hit["matches"])
    # original_filename
    resp = temp_db_client.get("/api/search", params={"q": "apt-report"})
    assert resp.status_code == 200
    assert [h["job_id"] for h in resp.json()] == ["j1"]
    assert resp.json()[0]["matches"][0]["source"] == "filename"
    # a partial IoC is a text match on the value, not an exact one
    resp = temp_db_client.get("/api/search", params={"q": "evil"})
    hit = next(h for h in resp.json() if h["job_id"] == "j1")
    value_matches = [m for m in hit["matches"] if m["field"] == "value"]
    assert value_matches and all(m["match"] == "text" for m in value_matches)


def test_no_match_returns_an_empty_page(temp_db_client, seeded):
    resp = temp_db_client.get("/api/search", params={"q": "nothing-like-this-anywhere"})
    assert resp.status_code == 200
    assert resp.json() == []
    assert "X-Next-Cursor" not in resp.headers


def test_a_report_matches_only_its_own_rows(temp_db_client, seeded):
    resp = temp_db_client.get("/api/search", params={"q": "ransomware"})
    assert [h["job_id"] for h in resp.json()] == ["j2"]


# ── Pagination ───────────────────────────────────────────────────────────────

def _walk(client, q, limit):
    """Every hit of every page, and the number of pages."""
    hits, pages, params = [], 0, {"q": q, "limit": limit}
    while True:
        resp = client.get("/api/search", params=params)
        assert resp.status_code == 200, resp.text
        pages += 1
        hits += resp.json()
        cursor = resp.headers.get("X-Next-Cursor")
        if cursor is None:
            return hits, pages
        params = {"q": q, "limit": limit, "cursor": cursor}


def test_pagination_walks_every_page_once_in_order(temp_db, temp_db_client):
    for i in range(1, 13):
        _job(temp_db, f"p{i:02d}", _stamp(i), text=f"needle number {i} in the text")
    expected = sorted((f"p{i:02d}" for i in range(1, 13)), key=lambda j: (_stamp(int(j[1:])), j), reverse=True)
    for limit in (1, 5, 12, 50):
        hits, pages = _walk(temp_db_client, "needle", limit)
        assert [h["job_id"] for h in hits] == expected, f"limit {limit}"
        assert pages == (12 + limit - 1) // limit


def test_a_cursor_names_a_position_not_an_offset(temp_db, temp_db_client):
    for i in range(1, 6):
        _job(temp_db, f"c{i}", _stamp(i), text="needle")
    first = temp_db_client.get("/api/search", params={"q": "needle", "limit": 2})
    cursor = first.headers["X-Next-Cursor"]
    _job(temp_db, "c-new", "2026-04-01T00:00:00+00:00", text="needle")     # arrives between the two requests
    second = temp_db_client.get("/api/search", params={"q": "needle", "limit": 2, "cursor": cursor})
    seen = [h["job_id"] for h in first.json()] + [h["job_id"] for h in second.json()]
    assert seen == ["c5", "c4", "c3", "c2"] and len(set(seen)) == 4


def test_ties_on_created_at_are_ordered_by_id(temp_db, temp_db_client):
    for jid in ("t-b", "t-a", "t-c"):
        _job(temp_db, jid, _stamp(9), text="needle")
    hits, _ = _walk(temp_db_client, "needle", 2)
    assert [h["job_id"] for h in hits] == ["t-c", "t-b", "t-a"]


def test_limit_bounds_and_defaults(temp_db_client, seeded):
    assert temp_db_client.get("/api/search", params={"q": "evil", "limit": 0}).status_code == 422
    assert temp_db_client.get("/api/search", params={"q": "evil", "limit": 101}).status_code == 422
    assert temp_db_client.get("/api/search").status_code == 422          # q is required
    resp = temp_db_client.get("/api/search", params={"q": "evil"})
    assert resp.status_code == 200 and len(resp.json()) <= 20               # the default page size


def test_malformed_cursors_are_400(temp_db_client, seeded):
    for bad in ("not-a-cursor", "!!!", base64.urlsafe_b64encode(json.dumps([1, 2]).encode()).decode().rstrip("="),
                base64.urlsafe_b64encode(json.dumps(["only-one"]).encode()).decode().rstrip("="),
                base64.urlsafe_b64encode(json.dumps(["2026-01-01", 5]).encode()).decode().rstrip("="),
                base64.urlsafe_b64encode(b"not json").decode().rstrip("=")):
        resp = temp_db_client.get("/api/search", params={"q": "evil", "cursor": bad})
        assert resp.status_code == 400, bad
        assert resp.json()["detail"] == "malformed cursor"


# ── Hostile, short and empty queries ─────────────────────────────────────────

def test_hostile_queries_are_matched_literally(temp_db, temp_db_client):
    _job(temp_db, "h1", _stamp(1), text="cpu load at 100% and a_b under score")
    _entity(temp_db, "he1", "h1", "10.0.0.1", entity_type="ipv4", context="100% sure of a_b")
    for q in ("%", "_", "%%", "a_b", "' OR '1'='1' --", ".*", "(?i)", "\\", "100% sure", "🦠"):
        resp = temp_db_client.get("/api/search", params={"q": q})
        assert resp.status_code == 200, (q, resp.text)
    resp = temp_db_client.get("/api/search", params={"q": "%"})
    assert [h["job_id"] for h in resp.json()] == ["h1"]          # literal % only, not a wildcard
    resp = temp_db_client.get("/api/search", params={"q": "' OR '1'='1' --"})
    assert resp.json() == []                                     # no injection, no error


def test_short_empty_and_unstorable_queries(temp_db_client, seeded):
    assert temp_db_client.get("/api/search", params={"q": ""}).status_code == 422
    assert temp_db_client.get("/api/search", params={"q": "   "}).status_code == 400
    assert temp_db_client.get("/api/search", params={"q": "a\x00b"}).status_code == 400
    assert temp_db_client.get("/api/search", params={"q": "a" * 513}).status_code == 422
    resp = temp_db_client.get("/api/search", params={"q": "a"})                     # one character is allowed
    assert resp.status_code == 200
    resp = temp_db_client.get("/api/search", params={"q": "café"})
    assert resp.status_code == 200
    resp = temp_db_client.get("/api/search", params={"q": "é" * 512})
    assert resp.status_code == 200


# ── No leak through counts or snippets ───────────────────────────────────────

def test_the_answer_has_no_total_and_capped_excerpts(temp_db, temp_db_client):
    for i in range(1, 8):
        _job(temp_db, f"l{i}", _stamp(i), text="needle " * 50)
        for e in range(4):
            _entity(temp_db, f"le{i}-{e}", f"l{i}", f"needle-{i}-{e}.example", context="needle " * 80)
    resp = temp_db_client.get("/api/search", params={"q": "needle", "limit": 3})
    assert resp.status_code == 200
    body = resp.json()
    assert len(body) == 3
    for hit in body:
        assert set(hit) == {"job_id", "filename", "status", "tlp_level", "pap_level", "created_at", "matches"}
        assert len(hit["matches"]) <= 5
        for m in hit["matches"]:
            assert set(m) == {"source", "field", "match", "value", "entity_type", "snippet"}
            assert len(m["snippet"]) <= 240                # capped at SNIPPET_CHARS including ellipses
            assert "\x00" not in m["snippet"]
    assert "total" not in resp.text.lower()


def test_excerpts_are_excerpts_of_the_stored_text(temp_db, temp_db_client, seeded):
    resp = temp_db_client.get("/api/search", params={"q": "admin@evil"})
    hit = next(h for h in resp.json() if h["job_id"] == "j1")
    stored = "mail to admin@evil.com was seen"
    for m in hit["matches"]:
        if m["field"] in ("context", "value"):
            core = m["snippet"].removeprefix("...").removesuffix("...")
            assert core in (stored, "evil.com")


def test_a_snippet_is_plain_text_not_markup(temp_db, temp_db_client):
    _job(temp_db, "x1", _stamp(1), text="fine")
    _entity(temp_db, "xe1", "x1", "markup.example", context="<script>alert(1)</script> needle")
    resp = temp_db_client.get("/api/search", params={"q": "needle"})
    assert resp.status_code == 200
    hit = next(h for h in resp.json() if h["job_id"] == "x1")
    snippet = next(m["snippet"] for m in hit["matches"] if m["field"] == "context")
    assert "<script>alert(1)</script>" in snippet          # served as text; the client escapes it


def test_excerpt_respects_size_cap_and_ellipses_invariants():
    from api.routes.search import SNIPPET_CHARS, _clean_headline, _excerpt

    assert SNIPPET_CHARS == 240

    # Short and boundary lengths: <= 240 returned unchanged without ellipses.
    for length in (0, 1, 239, 240):
        text = "a" * length
        assert _excerpt(text, ["a"]) == text
        assert _excerpt(text, ["missing"]) == text

    # Length 241: always <= 240, ellipses only on truncated sides.
    text_241_start = "XYZ" + "b" * 238
    snip = _excerpt(text_241_start, ["xyz"])
    assert len(snip) == 240
    assert snip.startswith("XYZ") and snip.endswith("...")

    text_241_end = "a" * 238 + "XYZ"
    snip = _excerpt(text_241_end, ["xyz"])
    assert len(snip) == 240
    assert snip.startswith("...") and snip.endswith("XYZ")

    text_241_mid = "a" * 100 + "XYZ" + "b" * 138
    snip = _excerpt(text_241_mid, ["xyz"])
    assert len(snip) == 240
    assert snip.startswith("...") and not snip.endswith("...")
    assert snip.endswith("b") and "XYZ" in snip

    text_241_both = "a" * 81 + "XYZ" + "b" * 157
    snip = _excerpt(text_241_both, ["xyz"])
    assert len(snip) == 240
    assert snip.startswith("...") and snip.endswith("...")
    assert "XYZ" in snip

    # Long text with match at start, middle, end.
    long_start = "XYZ" + "b" * 400
    snip = _excerpt(long_start, ["XYZ"])
    assert len(snip) == 240
    assert snip.startswith("XYZ") and not snip.startswith("...") and snip.endswith("...")

    long_mid = "a" * 200 + "XYZ" + "b" * 200
    snip = _excerpt(long_mid, ["XYZ"])
    assert len(snip) == 240
    assert snip.startswith("...") and snip.endswith("...")
    assert "XYZ" in snip
    assert snip.removeprefix("...").removesuffix("...") in long_mid

    long_end = "a" * 400 + "XYZ"
    snip = _excerpt(long_end, ["XYZ"])
    assert len(snip) == 240
    assert snip.startswith("...") and not snip.endswith("...") and snip.endswith("XYZ")

    # No match / empty needles.
    assert _excerpt("a" * 241, []) == "a" * 237 + "..."
    assert _excerpt("a" * 241, [""]) == "a" * 237 + "..."
    assert _excerpt("a" * 241, ["missing"]) == "a" * 237 + "..."

    # Very long needle and empty needle mixed with valid needle.
    very_long = "p" * 100 + "N" * 300 + "q" * 100
    snip = _excerpt(very_long, ["", "N" * 300])
    assert len(snip) == 240
    assert snip.startswith("...") and snip.endswith("...")
    assert "N" * 100 in snip

    # Unicode needles (accented and emoji).
    uni_text = "é" * 200 + "café🦠" + "ô" * 200
    snip = _excerpt(uni_text, ["CAFÉ🦠"])
    assert len(snip) <= 240
    assert snip.startswith("...") and snip.endswith("...")
    assert "café🦠" in snip

    # Small size edge cases.
    assert _excerpt("abcdefghij", ["e"], size=3) == "abc"
    assert len(_excerpt("abcdefghij", ["e"], size=6)) <= 6
    assert len(_excerpt("abcdefghij", ["e"], size=7)) <= 7

    # _clean_headline strips delimiters and caps strictly at 240.
    assert _clean_headline(None) == ""
    raw = "\x01" + "x" * 300 + "\x02"
    cleaned = _clean_headline(raw)
    assert len(cleaned) == 240 and "\x01" not in cleaned and "\x02" not in cleaned


def test_snippets_across_all_sources_and_pagination_stay_within_240(temp_db, temp_db_client):
    needle = "markerxyz"
    long_val = "a" * 200 + needle + "b" * 200
    for i in range(1, 5):
        _job(temp_db, f"cap{i}", _stamp(i),
             text=f"{'word ' * 60}{needle} {'end ' * 60}",
             filename=f"{'f' * 180}-{needle}-{'g' * 180}.pdf")
        _entity(temp_db, f"cape-v-{i}", f"cap{i}", f"{'v' * 180}{needle}{'w' * 180}",
                entity_type="domain", context=long_val)
        _entity(temp_db, f"cape-c-{i}", f"cap{i}", f"other-{i}.example",
                entity_type="domain", context=long_val)
        _entity(temp_db, f"cape-m-{i}", f"cap{i}", f"tech-{i}",
                entity_type="technique", mitre_id=f"{'M' * 180}{needle}{'0' * 180}")
        _rel(temp_db, f"capr-{i}", f"cap{i}",
             f"{'s' * 180}{needle}{'t' * 180}",
             f"{'r' * 180}{needle}{'u' * 180}",
             f"{'x' * 180}{needle}{'y' * 180}")

    hits, pages = _walk(temp_db_client, needle, 2)
    assert pages == 2
    assert len(hits) == 4
    seen_sources: set[str] = set()
    for hit in hits:
        assert len(hit["matches"]) <= 5
        for m in hit["matches"]:
            seen_sources.add(m["source"])
            assert len(m["snippet"]) <= 240
            assert "\x00" not in m["snippet"]
            if m["source"] != "report":
                assert needle in m["snippet"].lower()
    assert "filename" in seen_sources
    assert "entity" in seen_sources
    assert "relationship" in seen_sources

    # Verify report_text snippet specifically is capped <= 240.
    _job(temp_db, "cap-report", _stamp(10), text=f"{'alpha ' * 80}{needle} {'beta ' * 80}")
    resp = temp_db_client.get("/api/search", params={"q": needle})
    assert resp.status_code == 200
    hit = next(h for h in resp.json() if h["job_id"] == "cap-report")
    report_match = next(m for m in hit["matches"] if m["source"] == "report")
    assert len(report_match["snippet"]) <= 240
    assert "\x00" not in report_match["snippet"]


# ── Permissions (ADR-0097) ───────────────────────────────────────────────────

def test_reader_can_search_and_anonymous_cannot(auth_client, make_user, sign_in, temp_db):
    _job(temp_db, "a1", _stamp(1), text="needle in the report")
    assert auth_client.get("/api/search", params={"q": "needle"}).status_code == 401
    headers = sign_in(make_user("reader"))
    resp = auth_client.get("/api/search", params={"q": "needle"}, headers=headers)
    assert resp.status_code == 200
    assert [h["job_id"] for h in resp.json()] == ["a1"]


def test_with_authentication_off_search_is_open_as_the_other_reads(temp_db_client, seeded):
    resp = temp_db_client.get("/api/search", params={"q": "evil"})
    assert resp.status_code == 200
    assert resp.json()


def test_the_search_reads_nothing_the_job_routes_do_not(temp_db_client, seeded):
    """Every hit is a job GET /api/jobs lists: the search adds no visibility."""
    listed = {j["id"] for j in temp_db_client.get("/api/jobs").json()}
    resp = temp_db_client.get("/api/search", params={"q": "e"})
    assert resp.status_code == 200
    assert {h["job_id"] for h in resp.json()} <= listed


# ── Volume and concurrency ───────────────────────────────────────────────────

def test_a_larger_volume_paginates_completely(temp_db, temp_db_client):
    for i in range(1, 151):
        _job(temp_db, f"v{i:03d}", f"2026-05-{(i % 28) + 1:02d}T{i % 24:02d}:00:00+00:00",
             text=f"report {i} mentions needle-{i} here")
        _entity(temp_db, f"ve{i}", f"v{i:03d}", f"needle-{i}.example")
    hits, pages = _walk(temp_db_client, "needle-", 13)
    got = [h["job_id"] for h in hits]
    assert len(got) == 150 and len(set(got)) == 150
    stamps = {f"v{i:03d}": f"2026-05-{(i % 28) + 1:02d}T{i % 24:02d}:00:00+00:00" for i in range(1, 151)}
    assert got == sorted(got, key=lambda j: (stamps[j], j), reverse=True)
    assert pages == (150 + 12) // 13


def test_concurrent_searches_and_walks_stay_consistent(temp_db, temp_db_client):
    for i in range(1, 31):
        _job(temp_db, f"w{i:02d}", _stamp(i % 28 + 1), text=f"needle {i}")
        _entity(temp_db, f"we{i}", f"w{i:02d}", f"ioc-{i}.example")

    def walk(q, limit):
        hits, params = [], {"q": q, "limit": limit}
        while True:
            resp = temp_db_client.get("/api/search", params=params)
            assert resp.status_code == 200, resp.text
            hits += [h["job_id"] for h in resp.json()]
            cursor = resp.headers.get("X-Next-Cursor")
            if cursor is None:
                return hits
            params = {"q": q, "limit": limit, "cursor": cursor}

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        futures = [pool.submit(walk, "needle", 7) for _ in range(8)]
        futures += [pool.submit(walk, "ioc-", 4) for _ in range(8)]
        futures += [pool.submit(lambda: temp_db_client.get("/api/search", params={"q": "nothing"}))
                    for _ in range(8)]
        results = [f.result() for f in futures]
    for ids in results[:8]:
        assert len(ids) == 30 and len(set(ids)) == 30
    for ids in results[8:16]:
        assert len(ids) == 30 and len(set(ids)) == 30
    for resp in results[16:]:
        assert resp.status_code == 200 and resp.json() == []


def test_the_route_is_rate_limited(temp_db_client, seeded):
    codes = [temp_db_client.get("/api/search", params={"q": "evil"}).status_code for _ in range(121)]
    assert codes[:120] == [200] * 120 and codes[120] == 429
