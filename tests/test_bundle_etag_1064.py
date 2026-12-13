"""#1064 — the ETag on GET /api/jobs/{job_id}/bundle, for the stored bundle only.

The stored bundle is served with a strong `ETag` — the sha256 of the four stored
parts that decide the response (the bundle text, Stage 5's verdict, the resolved
export mode and the ledger) — and `Cache-Control: no-store`.  A matching
`If-None-Match` gets a 304 and no body.  The 409 for a refused bundle comes
before any 304, and the export rebuilt on demand (`?mode=` ≠ the stored mode)
carries no ETag.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture(autouse=True)
def _reset_limiter():
    # The bundle route is rate-limited (10/minute per client): start every test with
    # an empty bucket, as the other bundle tests do.
    import api.main
    api.main.limiter.reset()


@pytest.fixture()
def db(temp_db):
    from api.paths import output_dir, uploads_dir
    uploads_dir().mkdir(parents=True, exist_ok=True)
    output_dir().mkdir(parents=True, exist_ok=True)
    return temp_db


def _add_job(db, job_id: str, *, status: str = "for_review", **cols) -> None:
    ts = db.now_iso()
    fields = {"id": job_id, "original_filename": "report.pdf", "status": status,
              "created_at": ts, "updated_at": ts, **cols}
    with db.get_conn() as conn:
        conn.execute(
            f"INSERT INTO jobs ({', '.join(fields)}) VALUES ({', '.join('?' for _ in fields)})",
            tuple(fields.values()),
        )
        conn.commit()


def _etag(client, job_id: str = "j1") -> str:
    resp = client.get(f"/api/jobs/{job_id}/bundle")
    assert resp.status_code == 200, resp.text
    return resp.headers["etag"]


def _set(db, job_id: str = "j1", **cols) -> None:
    with db.get_conn() as conn:
        conn.execute(f"UPDATE jobs SET {', '.join(f'{k}=?' for k in cols)} WHERE id=?",
                     (*cols.values(), job_id))
        conn.commit()


_BUNDLE = {"type": "bundle", "id": "bundle--1", "objects": []}
_STORED = json.dumps(_BUNDLE)
# A stored build record pins the resolved export mode, whatever EXPORT_MODE the env says.
_BUILD_ALL = json.dumps({"export_mode": "all"})


def _stored(db, *, bundle=_STORED, validation="validated", build=_BUILD_ALL, ledger=None):
    _add_job(db, "j1", bundle_json=bundle, bundle_validation=validation,
             bundle_build_json=build, bundle_ledger_json=ledger)


# ── A. The tag, the 304 and the If-None-Match forms ─────────────────────────

def test_two_gets_give_the_same_etag_and_a_matching_inm_gives_a_304(temp_db_client, db):
    _stored(db)

    first = temp_db_client.get("/api/jobs/j1/bundle")
    second = temp_db_client.get("/api/jobs/j1/bundle")

    assert first.status_code == second.status_code == 200
    assert first.headers["etag"] == second.headers["etag"]
    assert first.headers["cache-control"] == "no-store"

    held = temp_db_client.get("/api/jobs/j1/bundle", headers={"If-None-Match": first.headers["etag"]})

    assert held.status_code == 304
    assert held.content == b""
    assert held.headers["etag"] == first.headers["etag"]
    assert held.headers["cache-control"] == "no-store"


def test_the_if_none_match_forms_that_name_the_tag_get_a_304(temp_db_client, db):
    _stored(db)
    etag = _etag(temp_db_client)

    for inm in (etag, f"W/{etag}", f'"other", {etag}', f'{etag}, "other"', "*"):
        resp = temp_db_client.get("/api/jobs/j1/bundle", headers={"If-None-Match": inm})
        assert resp.status_code == 304, inm
        assert resp.content == b""


def test_an_if_none_match_that_names_nothing_gets_the_200(temp_db_client, db):
    _stored(db)
    _etag(temp_db_client)

    for inm in ('"deadbeef"', 'W/"deadbeef"', '"a", "b"', '"other"'):
        resp = temp_db_client.get("/api/jobs/j1/bundle", headers={"If-None-Match": inm})
        assert resp.status_code == 200, inm


def test_only_an_exact_star_is_the_wildcard(temp_db_client, db):
    """RFC 9110: `*` is the only wildcard of If-None-Match — `W/*` is not one
    (a weak validator cannot be `*`), so it names nothing and gets the 200."""
    _stored(db)
    _etag(temp_db_client)

    weak = temp_db_client.get("/api/jobs/j1/bundle", headers={"If-None-Match": "W/*"})
    assert weak.status_code == 200, "W/* is not a wildcard"

    star = temp_db_client.get("/api/jobs/j1/bundle", headers={"If-None-Match": "*"})
    assert star.status_code == 304

    tag_then_star = temp_db_client.get("/api/jobs/j1/bundle", headers={"If-None-Match": '"x", *'})
    assert tag_then_star.status_code == 304


def test_an_empty_huge_or_malformed_inm_is_treated_as_absent_never_a_500(temp_db_client, db):
    _stored(db)
    _etag(temp_db_client)

    for inm in ("", "   ", '"', "not a tag", '"' * 3, "x" * 8192, ",,,", "W/"):
        resp = temp_db_client.get("/api/jobs/j1/bundle", headers={"If-None-Match": inm})
        assert resp.status_code == 200, inm


# ── B. Each of the four ingredients changes the tag ─────────────────────────

def test_changing_the_bundle_changes_the_etag(temp_db_client, db):
    _stored(db)
    before = _etag(temp_db_client)
    _set(db, bundle_json=json.dumps({"type": "bundle", "id": "bundle--2", "objects": []}))
    assert _etag(temp_db_client) != before


def test_changing_the_verdict_changes_the_etag(temp_db_client, db):
    _stored(db)
    before = _etag(temp_db_client)
    _set(db, bundle_validation="unverified")
    assert _etag(temp_db_client) != before


def test_changing_the_mode_changes_the_etag(temp_db_client, db):
    _stored(db)
    before = _etag(temp_db_client)
    _set(db, bundle_build_json=json.dumps({"export_mode": "reviewed_only"}))
    assert _etag(temp_db_client) != before


def test_changing_the_ledger_changes_the_etag(temp_db_client, db):
    _stored(db)
    before = _etag(temp_db_client)
    _set(db, bundle_ledger_json=json.dumps({"objects": {}}))
    assert _etag(temp_db_client) != before


def test_a_null_ledger_gets_a_stable_etag(temp_db_client, db):
    _add_job(db, "j1", bundle_json=_STORED, bundle_validation="validated",
             bundle_build_json=_BUILD_ALL, bundle_ledger_json=None)

    first = _etag(temp_db_client)
    assert _etag(temp_db_client) == first
    assert first.startswith('"') and first.endswith('"')


# ── C. A refused bundle is a 409 before any 304 ─────────────────────────────

def test_an_invalid_bundle_is_a_409_even_with_a_matching_inm(temp_db_client, db):
    from api.routes.jobs import bundle_etag
    _add_job(db, "j1", status="for_review", bundle_json=_STORED, bundle_validation="invalid",
             bundle_validation_errors=json.dumps(["bad"]), bundle_build_json=_BUILD_ALL)
    # The tag the route would hash if it got past the refusal.
    etag = bundle_etag(_STORED, "invalid", "all", None)

    resp = temp_db_client.get("/api/jobs/j1/bundle", headers={"If-None-Match": etag})

    assert resp.status_code == 409
    assert "etag" not in resp.headers


# ── D. Authentication comes before any 304 ──────────────────────────────────

def test_without_a_session_a_matching_inm_is_a_401_never_a_304(auth_client, db):
    from api.routes.jobs import bundle_etag
    _stored(db)
    etag = bundle_etag(_STORED, "validated", "all", None)

    resp = auth_client.get("/api/jobs/j1/bundle", headers={"If-None-Match": etag})

    assert resp.status_code == 401
    assert "etag" not in resp.headers


# ── E. The 200 body is byte for byte what the route served before ───────────

def test_the_200_body_is_byte_for_byte_the_stored_bundle(temp_db_client, db):
    from starlette.responses import JSONResponse
    _stored(db)

    resp = temp_db_client.get("/api/jobs/j1/bundle")

    assert resp.status_code == 200
    # stamp_export_props is a no-op on a bundle with no Report: the body is the
    # stored bundle re-serialized — the same bytes #1064's headers sit on top of.
    assert resp.content == JSONResponse(_BUNDLE).body
    assert resp.json() == _BUNDLE
    # A non-matching If-None-Match does not change the body.
    again = temp_db_client.get("/api/jobs/j1/bundle", headers={"If-None-Match": '"nope"'})
    assert again.status_code == 200 and again.content == resp.content


# ── The on-demand export carries no ETag ────────────────────────────────────

def test_the_on_demand_export_carries_no_etag(temp_db_client, db, monkeypatch):
    """#1064: the export rebuilt on demand (?mode= ≠ the stored mode) is never stored
    and carries no ETag — only the stored bundle does."""
    import api.worker as worker
    from pipeline.stage5_validation import VALIDATED, ValidationResult
    monkeypatch.setattr("pipeline.stage5_validation.validate_bundle",
                        lambda text, **kw: ValidationResult(VALIDATED))
    _add_job(db, "j1", status="completed", report_text="APT29 used SUNBURST.")
    with db.get_conn() as conn:
        conn.execute("INSERT INTO entities (id, job_id, value, entity_type, accepted, source) "
                     "VALUES ('j1-e', 'j1', 'APT29', 'threat_actor', 1, 'llm')")
        conn.commit()
    worker.re_run_final_stages("j1", quick=True, mode="all")     # stored, built in "all"

    resp = temp_db_client.get("/api/jobs/j1/bundle", params={"mode": "reviewed_only"})

    assert resp.status_code == 200, resp.text
    assert "etag" not in resp.headers
    assert resp.headers["cache-control"] == "no-store"


def test_the_on_demand_export_answers_no_store_and_carries_no_etag(temp_db_client, db, monkeypatch):
    """#1064 (F2): the export rebuilt on demand (?mode= different from the stored
    mode) is never stored and carries no ETag, but it answers `Cache-Control:
    no-store` like the stored bundle: a TLP:RED export must not sit in a proxy or
    a browser cache either.  The stored bundle, by contrast, carries the ETag and
    no-store."""
    import api.worker as worker
    from pipeline.stage5_validation import VALIDATED, ValidationResult
    monkeypatch.setattr("pipeline.stage5_validation.validate_bundle",
                        lambda text, **kw: ValidationResult(VALIDATED))
    _add_job(db, "j1", status="completed", report_text="APT29 used SUNBURST.")
    with db.get_conn() as conn:
        conn.execute("INSERT INTO entities (id, job_id, value, entity_type, accepted, source) "
                     "VALUES ('j1-e', 'j1', 'APT29', 'threat_actor', 1, 'llm')")
        conn.commit()
    worker.re_run_final_stages("j1", quick=True, mode="all")     # stored, built in "all"

    stored = temp_db_client.get("/api/jobs/j1/bundle")
    on_demand = temp_db_client.get("/api/jobs/j1/bundle", params={"mode": "reviewed_only"})

    assert stored.status_code == 200 and on_demand.status_code == 200
    # Both are no-store: no proxy or browser keeps a copy of a TLP:RED bundle.
    assert stored.headers.get("cache-control") == "no-store"
    assert on_demand.headers.get("cache-control") == "no-store"
    # Only the stored bundle carries the ETag; the on-demand export carries none.
    assert "etag" in stored.headers
    assert "etag" not in on_demand.headers


# ── H. The same tag direct and behind nginx ─────────────────────────────────

def test_nginx_enables_no_gzip_so_the_bundle_tag_is_the_same():
    """#1064 criterion H: the ETag is computed by the app from the stored columns, so
    it is the same direct and behind nginx — as long as nginx does not gzip the
    response.  docker/nginx/default.conf enables no compression."""
    conf = (_ROOT / "docker" / "nginx" / "default.conf").read_text(encoding="utf-8")
    gzip = [ln.strip() for ln in conf.splitlines() if ln.strip().startswith("gzip")]
    assert gzip == [], f"nginx would gzip the bundle response: {gzip}"
