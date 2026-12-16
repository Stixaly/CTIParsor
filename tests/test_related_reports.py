"""Related reports through the public API and a real PostgreSQL job store."""
from uuid import UUID

import pytest

from api.db import transaction
from api.main import limiter


def _id(number):
    return str(UUID(int=number))


def _job(db, number, *, status="for_review", parent=None, fingerprint=None, filename="Report.pdf"):
    db.get_conn().execute(
        """INSERT INTO jobs (id, original_filename, status, parent_job_id, source_sha256, created_at, updated_at)
           VALUES (?, ?, ?, ?, ?, '2026-12-16', '2026-12-16')""",
        (_id(number), filename, status, _id(parent) if parent else None, fingerprint),
    )


def _entities(db, *rows):
    db.get_conn().executemany(
        """INSERT INTO entities (id, job_id, entity_type, value, accepted, held_reason)
           VALUES (?, ?, ?, ?, ?, ?)""",
        ((f"{job}-{kind}-{index}-{value[:30]}", _id(job), kind, value, accepted, held)
         for index, (job, kind, value, accepted, held) in enumerate(rows)),
    )


def _read(client, job=1, **params):
    response = client.get(f"/api/jobs/{_id(job)}/related", params=params)
    assert response.status_code == 200, response.text
    return response.json()


@pytest.fixture(autouse=True)
def _reset_rate_limit():
    limiter.reset()
    yield
    limiter.reset()


def test_hash_suggests_both_directions_and_deduplicates(temp_db, temp_db_client):
    _job(temp_db, 1)
    _job(temp_db, 2, filename="<img src=x onerror=alert(1)>")
    digest = "d41d8cd98f00b204e9800998ecf8427e"
    _entities(temp_db, (1, "md5", digest, None, None), (1, "md5", digest.upper(), 1, None),
              (2, "md5", digest, 1, None))
    for source, target in [(1, 2), (2, 1)]:
        hit, = _read(temp_db_client, source)["reports"]
        assert hit["job_id"] == _id(target)
        assert hit["counts"] == {"strong": 1, "medium": 0, "weak": 0}
        assert hit["evidence"] == [{"entity_type": "md5", "value": digest, "strength": "strong"}]
    assert _read(temp_db_client)["reports"][0]["filename"] == "<img src=x onerror=alert(1)>"
    temp_db.get_conn().execute("DELETE FROM jobs WHERE id = ?", (_id(2),))
    assert _read(temp_db_client)["state"] == "no_matches"


def test_benign_whole_values_and_case_sensitive_artifacts(temp_db, temp_db_client):
    for job in range(1, 5):
        _job(temp_db, job)
    rows = [(job, kind, value, 1, None) for job in (1, 2)
            for kind, value in [("domain", "google.com"), ("ipv4", "10.1.2.3")]]
    _entities(temp_db, *rows, (1, "domain", "Evil.com", 1, None), (3, "domain", "evil.com", 1, None),
              (2, "domain", "not-evil.com", 1, None), (2, "domain", "evil.com.attacker.test", 1, None),
              (1, "url", "https://evil.com/Path", 1, None), (4, "url", "https://evil.com/path", 1, None),
              (1, "command_line", "echo 'Value'", 1, None), (4, "command_line", "echo 'value'", 1, None))
    result = _read(temp_db_client)
    assert result["excluded"]["benign"] == 2
    hit, = result["reports"]
    assert hit["job_id"] == _id(3)
    assert hit["evidence"][0]["value"] == "evil.com"


@pytest.mark.parametrize("size", [10, 500])
def test_frequency_filter_preserves_small_store_only(temp_db, temp_db_client, size):
    with transaction(temp_db.get_conn()):
        for job in range(1, size + 1):
            _job(temp_db, job)
        _entities(temp_db, *((job, "domain", "shared-c2.invalid", 1, None)
                             for job in range(1, min(size, 50) + 1)),
                  (1, "domain", "rare-c2.invalid", 1, None), (2, "domain", "rare-c2.invalid", 1, None))
    page = _read(temp_db_client)
    if size == 10:
        assert page["excluded"]["common"] == 0
        assert len(page["reports"]) == 9
    else:
        assert page["excluded"]["common"] == 1
        assert [hit["job_id"] for hit in page["reports"]] == [_id(2)]


def test_aliases_are_typed_and_ambiguous_names_stay_literal(temp_db, temp_db_client):
    for job in range(1, 6):
        _job(temp_db, job)
    _entities(temp_db, (1, "threat_actor", "Snake", 1, None), (2, "malware", "snake", 1, None),
              (1, "threat_actor", "APT34", 1, None), (3, "threat_actor", "OilRig", 1, None),
              (1, "threat_actor", "UAC-0056", 1, None), (4, "threat_actor", "Saint Bear", 1, None),
              (5, "threat_actor", "uac-0056", 1, None),
              (1, "campaign", "APT34", 1, None), (2, "campaign", "OilRig", 1, None))
    hits = {hit["job_id"]: hit["evidence"][0] for hit in _read(temp_db_client)["reports"]}
    assert hits == {
        _id(3): {"entity_type": "threat_actor", "value": "OilRig", "strength": "medium"},
        _id(5): {"entity_type": "threat_actor", "value": "uac-0056", "strength": "medium"},
    }
    assert _read(temp_db_client, 3)["reports"][0]["job_id"] == _id(1)


def test_weak_evidence_alone_is_not_a_suggestion(temp_db, temp_db_client):
    for job in (1, 2):
        _job(temp_db, job)
    _entities(temp_db, *((job, kind, value, 1, None) for job in (1, 2)
                         for kind, value in [("tool", "Mimikatz"), ("ttp", "T1059"), ("location", "France")]))
    page = _read(temp_db_client)
    assert (page["state"], page["reports"], page["compared_values"]) == ("no_matches", [], 2)


def test_decisions_filter_both_reports_and_take_effect_on_next_read(temp_db, temp_db_client):
    for job in (1, 2):
        _job(temp_db, job)
    _entities(temp_db, (1, "domain", "evil.com", None, "needs review"), (2, "domain", "evil.com", 1, None),
              (1, "cve", "CVE-2021-44228", 1, None), (2, "cve", "CVE-2021-44228", 0, None))
    assert _read(temp_db_client)["reports"] == []
    change = temp_db_client.patch(f"/api/jobs/{_id(1)}/entities/1-domain-0-evil.com", json={"accepted": True})
    assert change.status_code == 200, change.text
    assert _read(temp_db_client)["reports"][0]["counts"] == {"strong": 1, "medium": 0, "weak": 0}
    assert _read(temp_db_client, 2)["reports"][0]["job_id"] == _id(1)


def test_family_cycles_deep_descendants_and_identical_imports(temp_db, temp_db_client):
    fingerprint = "a" * 64
    with transaction(temp_db.get_conn()):
        _job(temp_db, 1, parent=2, fingerprint=fingerprint)
        _job(temp_db, 2, parent=1, fingerprint=fingerprint)
        _job(temp_db, 3, fingerprint=fingerprint)
        _job(temp_db, 4)
        _job(temp_db, 5, parent=2)
        for job in range(6, 90):
            _job(temp_db, job, parent=job - 1)
        _entities(temp_db, *((job, "domain", "evil.com", 1, None) for job in [1, 2, 3, 4, 5, 89]))
    page = _read(temp_db_client)
    assert [hit["job_id"] for hit in page["reports"]] == [_id(4)]
    assert page["excluded"]["reruns"] == 3
    assert page["excluded"]["identical_imports"] == 1


def test_stable_ranking_previews_and_truncation(temp_db, temp_db_client):
    for job in range(1, 5):
        _job(temp_db, job)
    _entities(temp_db, *((job, "domain", f"match-{n}.invalid", 1, None)
                         for job in (1, 2, 4) for n in range(6)),
              (3, "domain", "match-0.invalid", 1, None))
    first = _read(temp_db_client, limit=2)
    assert first == _read(temp_db_client, limit=2)
    assert first["truncated"]
    assert [hit["job_id"] for hit in first["reports"]] == [_id(2), _id(4)]
    assert first["reports"][0]["counts"]["strong"] == 6
    preview = first["reports"][0]["evidence"]
    assert [entry["value"] for entry in preview] == [f"match-{n}.invalid" for n in range(1, 6)]


def test_auth_states_and_limit(temp_db, auth_client, make_user, sign_in):
    _job(temp_db, 1)
    _job(temp_db, 2, status="queued")
    url = f"/api/jobs/{_id(1)}/related"
    assert auth_client.get(url).status_code == 401
    headers = sign_in(make_user("reader"))
    assert auth_client.get(url, headers=headers).json()["state"] == "nothing_to_compare"
    assert auth_client.get(url, headers=headers, params={"limit": 21}).status_code == 422
    assert auth_client.get(f"/api/jobs/{_id(2)}/related", headers=headers).status_code == 409
    for invalid in ("malformed", "%00", _id(42)):
        assert auth_client.get(f"/api/jobs/{invalid}/related", headers=headers).status_code == 404


def test_socket_rate_limit(temp_db_client):
    url = f"/api/jobs/{_id(1)}/related"
    codes = [temp_db_client.get(url, headers={"X-Forwarded-For": f"10.0.0.{i}"}).status_code
             for i in range(121)]
    assert codes == [404] * 120 + [429]


def test_hostile_report_source_and_probe_caps(temp_db, temp_db_client):
    _job(temp_db, 1)
    _job(temp_db, 2)
    conn = temp_db.get_conn()
    conn.execute(
        """INSERT INTO entities (id, job_id, entity_type, value)
           SELECT 'h' || lpad(n::text, 5, '0'), ?, 'domain',
                  CASE WHEN n = 1 THEN repeat('x', 500000) ELSE 'flood.invalid' END
           FROM generate_series(1, 10000) n""", (_id(1),),
    )
    _entities(temp_db, (2, "domain", "flood.invalid", 1, None))
    page = _read(temp_db_client)
    assert page["source_limited"]
    assert page["excluded"]["oversized"] == 1
    assert page["excluded"]["probe_limited"] == 1
    assert (page["state"], page["reports"]) == ("nothing_to_compare", [])
    assert _read(temp_db_client, 2)["excluded"]["probe_limited"] == 1


def test_database_lock_times_out_as_unavailable(temp_db, temp_db_client):
    _job(temp_db, 1)
    conn = temp_db.get_conn()
    with transaction(conn):
        conn.execute("LOCK TABLE entities IN ACCESS EXCLUSIVE MODE")
        response = temp_db_client.get(f"/api/jobs/{_id(1)}/related")
        assert response.status_code == 503
    assert _read(temp_db_client)["state"] == "nothing_to_compare"
