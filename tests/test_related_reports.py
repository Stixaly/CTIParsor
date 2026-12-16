"""Related reports through the public API and a real PostgreSQL job store."""
import time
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


# ---- #694 review regressions -------------------------------------------------

def test_rerun_family_does_not_inflate_frequency(temp_db, temp_db_client):
    """Spec 6: reruns are excluded and counted apart. Nine reruns of the source carry the value with it;
    the source and its family are one document, so the value is in two documents and is not common."""
    with transaction(temp_db.get_conn()):
        _job(temp_db, 1)
        for job in range(2, 11):
            _job(temp_db, job, parent=1)
        _job(temp_db, 11)
        for job in range(12, 22):
            _job(temp_db, job)
        _entities(temp_db, *((job, "domain", "shared-c2.invalid", 1, None) for job in range(1, 12)))
    page = _read(temp_db_client)
    assert [hit["job_id"] for hit in page["reports"]] == [_id(11)]
    assert page["excluded"]["common"] == 0
    assert page["excluded"]["reruns"] == 9


def test_identical_imports_count_once_with_their_source(temp_db, temp_db_client):
    """Spec 6: identical imports (source_sha256) are one source with the source, not nine reports."""
    fingerprint = "b" * 64
    with transaction(temp_db.get_conn()):
        _job(temp_db, 1, fingerprint=fingerprint)
        for job in range(2, 11):
            _job(temp_db, job, fingerprint=fingerprint)
        _job(temp_db, 11)
        for job in range(12, 22):
            _job(temp_db, job)
        _entities(temp_db, *((job, "domain", "shared-c2.invalid", 1, None) for job in range(1, 12)))
    page = _read(temp_db_client)
    assert [hit["job_id"] for hit in page["reports"]] == [_id(11)]
    assert page["excluded"]["common"] == 0
    assert page["excluded"]["identical_imports"] == 9


def test_runs_of_one_other_report_count_as_one_document(temp_db, temp_db_client):
    """Runs of candidate B (B plus four reruns, as rerun.py creates them: each copies the parent's
    fingerprint) hold the medium value with the source: two documents, not six. B is proposed; every run
    may still be listed separately. Analysed reports: 20, so the medium floor (5) is in force."""
    fingerprint = "d" * 64
    with transaction(temp_db.get_conn()):
        _job(temp_db, 1)
        _job(temp_db, 2, fingerprint=fingerprint)
        for job in range(3, 7):
            _job(temp_db, job, parent=2, fingerprint=fingerprint)
        for job in range(7, 21):
            _job(temp_db, job)
        _entities(temp_db, *((job, "malware", "Fakeware", 1, None) for job in range(1, 7)))
    page = _read(temp_db_client)
    assert _id(2) in [hit["job_id"] for hit in page["reports"]]
    assert page["excluded"]["common"] == 0


def test_identical_imports_of_one_other_report_count_as_one_document(temp_db, temp_db_client):
    """Five identical imports of candidate B (same fingerprint, no parent link) hold the medium value with
    the source: two documents, so B is proposed."""
    fingerprint = "e" * 64
    with transaction(temp_db.get_conn()):
        _job(temp_db, 1)
        for job in range(2, 7):
            _job(temp_db, job, fingerprint=fingerprint)
        for job in range(7, 21):
            _job(temp_db, job)
        _entities(temp_db, *((job, "malware", "Fakeware", 1, None) for job in range(1, 7)))
    page = _read(temp_db_client)
    assert _id(2) in [hit["job_id"] for hit in page["reports"]]
    assert page["excluded"]["common"] == 0


@pytest.mark.parametrize("fingerprints", [
    [f"{n:064x}" for n in range(1, 6)],   # five different reports
    [None] * 5,                           # five reports without a fingerprint: never one document
])
def test_five_different_reports_still_make_a_medium_value_common(temp_db, temp_db_client, fingerprints):
    """The source and five distinct candidates (six documents) hold the medium value: it is common."""
    with transaction(temp_db.get_conn()):
        _job(temp_db, 1)
        for job, fingerprint in enumerate(fingerprints, start=2):
            _job(temp_db, job, fingerprint=fingerprint)
        for job in range(7, 21):
            _job(temp_db, job)
        _entities(temp_db, *((job, "malware", "Fakeware", 1, None) for job in range(1, 7)))
    page = _read(temp_db_client)
    assert page["excluded"]["common"] == 1
    assert page["reports"] == []


def test_excluded_runs_do_not_make_a_medium_value_common(temp_db, temp_db_client):
    """Medium floor is 5 at 20 analysed reports. The source, four reruns and three identical imports carry
    the value: eight raw rows, but three documents with reports 9 and 10. It is not common, and both
    reports are proposed."""
    fingerprint = "c" * 64
    with transaction(temp_db.get_conn()):
        _job(temp_db, 1, fingerprint=fingerprint)
        for job in range(2, 6):
            _job(temp_db, job, parent=1)
        for job in range(6, 9):
            _job(temp_db, job, fingerprint=fingerprint)
        for job in range(9, 21):
            _job(temp_db, job)
        _entities(temp_db, *((job, "malware", "Fakeware", 1, None) for job in range(1, 11)))
    page = _read(temp_db_client)
    assert sorted(hit["job_id"] for hit in page["reports"]) == [_id(9), _id(10)]
    assert page["excluded"]["common"] == 0


# Each case: analysed reports in the store, evidence strength, documents holding the value, and whether
# the value is then common. Common from max(5, 10 %) for medium and weak, max(10, 10 %) for strong, with
# the 10 % taken on min(analysed, 1000) and rounded up; disabled under 20 analysed reports.
THRESHOLD_VALUES = {
    "strong": ("domain", "shared-c2.invalid"),
    "medium": ("malware", "Fakeware"),
    "weak": ("tool", "Fake-tool"),
}
THRESHOLD_CASES = [
    (19, "strong", 19, False),
    (20, "medium", 4, False), (20, "medium", 5, True),
    (20, "weak", 4, False), (20, "weak", 5, True),
    (20, "strong", 9, False), (20, "strong", 10, True),
    (500, "medium", 49, False), (500, "medium", 50, True),
    (500, "strong", 49, False), (500, "strong", 50, True),
    (1200, "medium", 99, False), (1200, "medium", 100, True),
    (1200, "strong", 99, False), (1200, "strong", 100, True),
]


@pytest.mark.parametrize("cohort, strength, frequency, common", THRESHOLD_CASES)
def test_common_threshold_by_strength_and_cohort(temp_db, temp_db_client, cohort, strength, frequency, common):
    kind, value = THRESHOLD_VALUES[strength]
    with transaction(temp_db.get_conn()):
        for job in range(1, cohort + 1):
            _job(temp_db, job)
        _entities(temp_db, *((job, kind, value, 1, None) for job in range(1, frequency + 1)))
    page = _read(temp_db_client)
    assert page["excluded"]["common"] == (1 if common else 0)
    if strength != "weak":
        assert bool(page["reports"]) == (not common)


@pytest.mark.parametrize("first, second, linked", [
    ("http://Evil.com/a", "http://evil.com/a", True),
    ("HTTP://evil.com/a", "http://evil.com/a", True),
    ("http://evil.com:8080/a", "http://EVIL.com:8080/a", True),
    ("https://Évil.com/a", "https://évil.com/a", False),  # a non-ASCII host is compared exactly
    ("https://evil.com/A", "https://evil.com/a", False),
    ("https://evil.com/a?Q=1", "https://evil.com/a?q=1", False),
    ("https://evil.com/a#Frag", "https://evil.com/a#frag", False),
    ("https://evil.com/a%2F", "https://evil.com/a%2f", False),
    ("https://evil.com/ä", "https://evil.com/Ä", False),
    ("https://evil.com:8080/a", "https://evil.com:80/a", False),
    ("https://User@Evil.com/a", "https://User@evil.com/a", True),
    ("https://User@evil.com/a", "https://user@evil.com/a", False),
    ("https://a@b@Evil.com/x", "https://a@b@evil.com/x", True),
    ("https://A@b@evil.com/x", "https://a@b@evil.com/x", False),
    ("https://[2001:DB8::1]:8443/x", "https://[2001:db8::1]:8443/x", True),
    ("https://[2001:db8::1]/X", "https://[2001:db8::1]/x", False),
    ("https:///A", "https:///a", False),
    ("https://evil.com/a", "https://evil.com/a ", False),
    ("://Evil.com/a", "://evil.com/a", False),
])
def test_url_scheme_and_host_fold_but_the_rest_is_exact(temp_db, temp_db_client, first, second, linked):
    _job(temp_db, 1)
    _job(temp_db, 2)
    _entities(temp_db, (1, "url", first, 1, None), (2, "url", second, 1, None))
    page = _read(temp_db_client)
    assert [hit["job_id"] for hit in page["reports"]] == ([_id(2)] if linked else [])


def test_url_variants_of_one_source_count_once(temp_db, temp_db_client):
    _job(temp_db, 1)
    _job(temp_db, 2)
    _entities(temp_db, (1, "url", "http://Evil.com/a", 1, None), (1, "url", "http://evil.com/a", 1, None),
              (2, "url", "http://evil.com/a", 1, None))
    hit, = _read(temp_db_client)["reports"]
    assert hit["counts"] == {"strong": 1, "medium": 0, "weak": 0}
    assert hit["evidence"] == [{"entity_type": "url", "value": "http://evil.com/a", "strength": "strong"}]


@pytest.mark.parametrize("kind, first, second, linked", [
    ("mutex", "Global\\Mutex-A", "global\\mutex-a", False),
    ("mutex", "Global\\Mutex-A", "Global\\Mutex-A", True),
    ("command_line", "cmd /c Run", "CMD /c run", False),
    ("command_line", "cmd /c Run", "cmd /c Run", True),
])
def test_mutex_and_command_line_stay_case_sensitive(temp_db, temp_db_client, kind, first, second, linked):
    _job(temp_db, 1)
    _job(temp_db, 2)
    _entities(temp_db, (1, kind, first, 1, None), (2, kind, second, 1, None))
    page = _read(temp_db_client)
    assert [hit["job_id"] for hit in page["reports"]] == ([_id(2)] if linked else [])


def test_report_deleted_between_reads_does_not_hide_more_reports(temp_db, temp_db_client, monkeypatch):
    """Spec 5: a report deleted after the ranking must not make truncated false while others exist.
    Candidates 2, 3, 4 share one domain; limit 1 reads two ranked candidates; 2 is deleted before the
    filename read. Shown: 3 only (never more than limit). truncated: true, computed from the ranking."""
    from api.routes import related

    for job in range(1, 5):
        _job(temp_db, job)
    _entities(temp_db, *((job, "domain", "shared-x.invalid", 1, None) for job in range(1, 5)))
    real = related.get_conn()

    class DeleteBeforeFilenames:
        def __init__(self):
            self.done = False

        def execute(self, sql, params=None):
            if not self.done and "CASE WHEN length(filename)" in sql:
                self.done = True
                real.execute("DELETE FROM jobs WHERE id = ?", (_id(2),))
            return real.execute(sql, params)

        def __getattr__(self, name):
            return getattr(real, name)

    proxy = DeleteBeforeFilenames()
    monkeypatch.setattr(related, "get_conn", lambda: proxy)
    page = _read(temp_db_client, limit=1)
    assert proxy.done
    assert [hit["job_id"] for hit in page["reports"]] == [_id(3)]
    assert page["truncated"] is True


def test_deep_rerun_chain_answers_within_budget(temp_db, temp_db_client):
    """Spec D6: a deep rerun chain must not block. 5,000 reruns in one line; the source is the leaf,
    the candidate is an unrelated report sharing one domain with it."""
    depth = 5000
    with transaction(temp_db.get_conn()):
        _job(temp_db, 1)
        conn = temp_db.get_conn()
        conn.executemany(
            """INSERT INTO jobs (id, original_filename, status, parent_job_id, created_at, updated_at)
               VALUES (?, 'Chain.pdf', 'for_review', ?, '2026-12-16', '2026-12-16')""",
            ((_id(job), _id(job - 1)) for job in range(2, depth + 1)),
        )
        _job(temp_db, depth + 1)
        _entities(temp_db, (depth, "domain", "leaf-c2.invalid", 1, None),
                  (depth + 1, "domain", "leaf-c2.invalid", 1, None))
    started = time.monotonic()
    page = _read(temp_db_client, depth)
    elapsed = time.monotonic() - started
    assert [hit["job_id"] for hit in page["reports"]] == [_id(depth + 1)]
    assert elapsed < 2.0, f"deep family took {elapsed:.2f}s"



def test_large_source_starves_shared_actor_but_says_so(temp_db, temp_db_client):
    """A source with 300 strong rows reads only 257 entity rows, strong first. A medium actor shared with
    another report is then never compared, and the answer must say so (source_limited)."""
    _job(temp_db, 1)
    _job(temp_db, 2)
    _entities(temp_db, *((1, "domain", f"d{n}.invalid", 1, None) for n in range(300)),
              (1, "threat_actor", "APT28", 1, None), (2, "threat_actor", "APT28", 1, None))
    page = _read(temp_db_client)
    assert page["source_limited"] is True
    assert page["reports"] == []


def test_statement_timeout_is_transaction_local(temp_db):
    """The 750 ms budget and the custom-plan setting must not outlive the comparison on the same connection
    (set_config(..., true))."""
    from api.db import get_conn
    from api.routes import related

    _job(temp_db, 1)
    before = get_conn().execute("SHOW statement_timeout").fetchone()[0]
    plan_before = get_conn().execute("SHOW plan_cache_mode").fetchone()[0]
    related._suggest(_id(1), 10)
    after = get_conn().execute("SHOW statement_timeout").fetchone()[0]
    plan_after = get_conn().execute("SHOW plan_cache_mode").fetchone()[0]
    assert after == before
    assert plan_after == plan_before


def test_spelling_lookups_are_bounded_and_the_cut_is_counted(temp_db, temp_db_client, monkeypatch):
    """Spec point 6: a source whose actors carry many ATT&CK spellings looks up at most PROBE_SPELLINGS of
    them. Strongest values are looked up first; a value that would pass the bound is skipped and counted
    in probe_limited. Here the domain is looked up, the two actors (16 and 10 spellings) are cut."""
    from api.routes import related

    monkeypatch.setattr(related, "PROBE_SPELLINGS", 3)
    _job(temp_db, 1)
    _job(temp_db, 2)
    _entities(temp_db, (1, "threat_actor", "APT28", 1, None), (1, "threat_actor", "Turla", 1, None),
              (1, "domain", "x.invalid", 1, None), (2, "domain", "x.invalid", 1, None),
              (2, "threat_actor", "APT28", 1, None))
    page = _read(temp_db_client)
    assert page["excluded"]["probe_limited"] == 2
    assert page["compared_values"] == 1
    assert [(hit["job_id"], hit["counts"]) for hit in page["reports"]] == [
        (_id(2), {"strong": 1, "medium": 0, "weak": 0})]


def test_unreachable_database_answers_503_not_empty(temp_db, temp_db_client, monkeypatch):
    """Spec cas d'échec: a database that is down answers 503, never an empty list."""
    import api.db as db_module

    _job(temp_db, 1)
    monkeypatch.setattr(db_module, "DATABASE_URL", "postgresql://ctiparsor:x@127.0.0.1:1/ctiparsor_none")
    response = temp_db_client.get(f"/api/jobs/{_id(1)}/related")
    assert response.status_code == 503, response.text


def test_measured_latency_5000_reports(temp_db, temp_db_client):
    """Spec D9: median and p95 of 20 comparisons on 5,000 reports, 24 entities each, values drawn from
    2,000 domains. Printed; asserted only against the 750 ms statement budget, and the plans are printed."""
    from api.routes import related

    conn = temp_db.get_conn()
    conn.execute(
        """INSERT INTO jobs (id, original_filename, status, source_sha256, created_at, updated_at)
           SELECT '00000000-0000-0000-0000-' || lpad(to_hex(j), 12, '0'), 'R' || j || '.pdf', 'for_review',
                  NULL, '2026-12-16', '2026-12-16'
           FROM generate_series(1, 5000) j"""
    )
    conn.execute(
        """INSERT INTO entities (id, job_id, entity_type, value, accepted, held_reason)
           SELECT 'e' || j || '-' || k, '00000000-0000-0000-0000-' || lpad(to_hex(j), 12, '0'), 'domain',
                  'd' || ((j * 7 + k * 13) % 2000) || '.invalid', 1, NULL
           FROM generate_series(1, 5000) j, generate_series(1, 24) k"""
    )
    samples = []
    for _ in range(20):
        started = time.monotonic()
        response = temp_db_client.get(f"/api/jobs/{_id(1)}/related")
        samples.append((time.monotonic() - started) * 1000)
        assert response.status_code == 200, response.text
    samples.sort()
    print(f"\nLATENCY 5000 reports: median={samples[10]:.1f} ms p95={samples[18]:.1f} ms max={samples[-1]:.1f} ms")
    assert samples[18] < 750
    plan = conn.execute("EXPLAIN " + related._SOURCE_SQL, (
        _id(1), ["md5"], ["domain"], ["for_review"], ["md5"], 257, ["for_review"], 1000, 1024, 1024)).fetchall()
    print("PLAN SOURCE:", *(row[0] for row in plan))
    probe = ([0], ["domain"], ["d1.invalid"], [None], [None], [None], [None], [None])
    plan = conn.execute("EXPLAIN " + related._MATCH_SQL, (*probe, 257, 256, 256)).fetchall()
    print("PLAN MATCH:", *(row[0] for row in plan))
    assert any("idx_entities_value_lower" in row[0] for row in plan)


# ---- URLs and ASCII-only folding ----------------------------------------------------

def test_url_path_after_a_backslash_is_exact(temp_db, temp_db_client):
    """A backslash ends the authority: 'evil.com\\Payload.exe' and 'evil.com\\payload.exe' are different."""
    _job(temp_db, 1)
    _job(temp_db, 2)
    _entities(temp_db, (1, "url", "http://evil.com\\Payload.exe", 1, None),
              (2, "url", "http://evil.com\\payload.exe", 1, None))
    assert _read(temp_db_client)["reports"] == []


@pytest.mark.parametrize("first, second, linked", [
    ("http://EVIL.com\\x", "http://evil.com\\x", True),    # plain host folds; everything after is exact
    ("http://evil.com\\X", "http://evil.com\\x", False),
    ("http://evil.com:abc/x", "http://EVIL.com:abc/x", False),  # port is not digits: host not plain, exact
    ("http://evil.com:8080/x", "http://EVIL.com:8080/x", True),
    ("http://evil.com/a b", "http://EVIL.com/a b", True),
    ("http://evil.com/a b", "http://EVIL.com/a%20b", False),
])
def test_url_host_must_be_plain_to_fold(temp_db, temp_db_client, first, second, linked):
    _job(temp_db, 1)
    _job(temp_db, 2)
    _entities(temp_db, (1, "url", first, 1, None), (2, "url", second, 1, None))
    page = _read(temp_db_client)
    assert [hit["job_id"] for hit in page["reports"]] == ([_id(2)] if linked else [])


def test_evidence_value_fits_the_documented_1024_bytes(temp_db, temp_db_client):
    """Evidence shows the value as stored, with only ASCII letters of a URL's scheme and host lower-cased,
    so a 1,024-byte stored value is shown at 1,024 bytes."""
    value = "Ⱥ" * 512
    _job(temp_db, 1)
    _job(temp_db, 2)
    _entities(temp_db, (1, "domain", value, 1, None), (2, "domain", value, 1, None))
    shown = _read(temp_db_client)["reports"][0]["evidence"][0]["value"]
    assert len(shown.encode("utf-8")) <= 1024


@pytest.mark.parametrize("kind, first, second", [
    ("domain", "İ.invalid", "i.invalid"),
    ("domain", "i.invalid", "İ.invalid"),
    ("domain", "K.invalid", "k.invalid"),           # KELVIN SIGN lower-cases to 'k'
    ("domain", "k.invalid", "K.invalid"),
    ("email", "İ@evil.invalid", "i@evil.invalid"),
    ("email", "i@evil.invalid", "İ@evil.invalid"),
    ("registry_key", "HKCU\\İ\\Run", "HKCU\\i\\Run"),
    ("registry_key", "HKCU\\i\\Run", "HKCU\\İ\\Run"),
    ("malware", "Zq-İ-loader", "zq-i-loader"),
    ("malware", "zq-i-loader", "Zq-İ-loader"),
    ("malware", "Zq-K-loader", "zq-k-loader"),
    ("malware", "zq-k-loader", "Zq-K-loader"),
])
def test_non_ascii_letters_never_fold_into_ascii(temp_db, temp_db_client, kind, first, second):
    """Folding is ASCII only. PostgreSQL lower() maps U+0130 and U+212A to ASCII; a non-ASCII value must
    not be linked to its ASCII lookalike, in either direction."""
    _job(temp_db, 1)
    _job(temp_db, 2)
    _entities(temp_db, (1, kind, first, 1, None), (2, kind, second, 1, None))
    assert _read(temp_db_client)["reports"] == []


def test_non_ascii_values_still_link_when_identical(temp_db, temp_db_client):
    _job(temp_db, 1)
    _job(temp_db, 2)
    _entities(temp_db, (1, "domain", "İ.invalid", 1, None), (2, "domain", "İ.invalid", 1, None))
    assert [hit["job_id"] for hit in _read(temp_db_client)["reports"]] == [_id(2)]


# ---- guards: each test fails when its guard is removed ----------------------------

@pytest.mark.parametrize("rejected, linked", [(254, True), (255, False)])
def test_a_spelling_with_more_than_256_rows_is_skipped_and_counted(temp_db, temp_db_client, rejected, linked):
    """The lookup reads at most 256 rows of any type and review state. Source and candidate plus 254
    rejected rows fit; 255 rejected rows do not: the value is skipped and counted in probe_limited."""
    _job(temp_db, 1)
    _job(temp_db, 2)
    for number in range(3, 3 + rejected):
        _job(temp_db, number)
    _entities(temp_db, (1, "domain", "cap.invalid", 1, None), (2, "domain", "cap.invalid", 1, None),
              *((number, "domain", "cap.invalid", 0, None) for number in range(3, 3 + rejected)))
    page = _read(temp_db_client)
    assert [hit["job_id"] for hit in page["reports"]] == ([_id(2)] if linked else [])
    assert page["excluded"]["probe_limited"] == (0 if linked else 1)


def test_blank_values_never_link(temp_db, temp_db_client):
    _job(temp_db, 1)
    _job(temp_db, 2)
    _entities(temp_db, (1, "domain", "   ", 1, None), (2, "domain", "   ", 1, None))
    page = _read(temp_db_client)
    assert page["reports"] == []
    assert page["excluded"]["blank"] == 1


def test_custom_plan_setting_is_in_force_during_the_match(temp_db, monkeypatch):
    """The match runs in the comparison's transaction with plan_cache_mode = force_custom_plan."""
    from api.routes import related

    real = related.get_conn()
    seen = []

    class Observe:
        def execute(self, sql, params=None):
            if "unnest(" in sql:
                seen.append(real.execute("SHOW plan_cache_mode").fetchone()[0])
            return real.execute(sql, params)

        def __getattr__(self, name):
            return getattr(real, name)

    monkeypatch.setattr(related, "get_conn", lambda: Observe())
    _job(temp_db, 1)
    related._suggest(_id(1), 10)
    assert seen == ["force_custom_plan"]


@pytest.mark.parametrize("spell", [
    lambda text: text.upper(),
    lambda text: text.replace("-", ""),
    lambda text: f"urn:uuid:{text}",
])
def test_job_id_spellings_are_normalised(temp_db, temp_db_client, spell):
    """The id 0xABC has letters, so upper-casing changes it; the answer must still be the same report."""
    _job(temp_db, 0xABC)
    _job(temp_db, 0xABD)
    _entities(temp_db, (0xABC, "domain", "norm.invalid", 1, None), (0xABD, "domain", "norm.invalid", 1, None))
    response = temp_db_client.get(f"/api/jobs/{spell(_id(0xABC))}/related")
    assert response.status_code == 200, response.text
    assert [hit["job_id"] for hit in response.json()["reports"]] == [_id(0xABD)]


def test_a_rerun_sharing_only_weak_values_is_not_counted(temp_db, temp_db_client):
    """Weak values alone never propose a report, so the rerun they share is not counted as excluded."""
    _job(temp_db, 1)
    _job(temp_db, 2, parent=1)
    _entities(temp_db, (1, "tool", "Mimikatz-x", 1, None), (2, "tool", "Mimikatz-x", 1, None))
    page = _read(temp_db_client)
    assert (page["excluded"]["reruns"], page["excluded"]["identical_imports"], page["reports"]) == (0, 0, [])


def test_source_deleted_before_the_filename_read_answers_404(temp_db, temp_db_client, monkeypatch):
    from api.routes import related

    _job(temp_db, 1)
    _job(temp_db, 2)
    _entities(temp_db, (1, "domain", "gone.invalid", 1, None), (2, "domain", "gone.invalid", 1, None))
    real = related.get_conn()

    class DeleteSourceBeforeFilenames:
        def execute(self, sql, params=None):
            if "CASE WHEN length(filename)" in sql:
                real.execute("DELETE FROM jobs WHERE id = ?", (_id(1),))
            return real.execute(sql, params)

        def __getattr__(self, name):
            return getattr(real, name)

    monkeypatch.setattr(related, "get_conn", lambda: DeleteSourceBeforeFilenames())
    response = temp_db_client.get(f"/api/jobs/{_id(1)}/related")
    assert response.status_code == 404


def test_reports_not_yet_analysed_do_not_count_as_documents(temp_db, temp_db_client):
    """Source and three analysed candidates hold a medium value: four documents, under the floor of 5.
    A queued report holding it too must not make it common."""
    for number in range(1, 21):
        _job(temp_db, number)
    _job(temp_db, 21, status="queued")
    _entities(temp_db, *((number, "malware", "Fakeware", 1, None) for number in (1, 2, 3, 4, 21)))
    page = _read(temp_db_client)
    assert sorted(hit["job_id"] for hit in page["reports"]) == [_id(2), _id(3), _id(4)]
    assert page["excluded"]["common"] == 0


def test_family_cycle_answers_within_the_budget(temp_db, temp_db_client):
    """The source 1 and 2 form a two-report cycle; 3 is its own parent, so it is not in the source's family.
    Without the cycle guard (UNION) the family never ends: the answer must come quickly and be correct."""
    _job(temp_db, 1, parent=2)
    _job(temp_db, 2, parent=1)
    _job(temp_db, 3, parent=3)
    _job(temp_db, 4)
    _entities(temp_db, *((number, "domain", "cycle.invalid", 1, None) for number in (1, 2, 3, 4)))
    started = time.monotonic()
    page = _read(temp_db_client)
    assert time.monotonic() - started < 2.0
    assert [hit["job_id"] for hit in page["reports"]] == [_id(3), _id(4)]
    assert page["excluded"]["reruns"] == 1


def test_slow_comparison_is_cut_by_the_statement_timeout(temp_db, temp_db_client, monkeypatch):
    """The 750 ms statement timeout must be in force inside the comparison. The candidate read sleeps for
    five seconds: the timeout must cut it, and the answer is 503 (unavailable), not a late success."""
    from api.routes import related

    monkeypatch.setattr(related, "STATEMENT_TIMEOUT", "100ms")
    monkeypatch.setattr(related, "_CANDIDATE_SQL",
                        "SELECT ?::text AS id, 'for_review' AS status, (pg_sleep(5)::text IS NULL) AS in_family, "
                        "false AS identical FROM unnest(?::text[]) AS found(x)")
    _job(temp_db, 1)
    _job(temp_db, 2)
    _entities(temp_db, (1, "domain", "slow.invalid", 1, None), (2, "domain", "slow.invalid", 1, None))
    started = time.monotonic()
    response = temp_db_client.get(f"/api/jobs/{_id(1)}/related")
    assert response.status_code == 503
    assert time.monotonic() - started < 4.0

