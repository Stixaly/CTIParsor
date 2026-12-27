"""The PAP ceiling of an OpenCTI destination (#677)."""
import json

import psycopg
import pytest

from tests.test_opencti_export import (  # noqa: F401 - fixtures
    BUNDLE_JSON,
    _add_destination,
    _add_job,
    _reset_limiter,
    dev_allowlist,
    make_server,
    token_file,
)

_LEVELS = ["WHITE", "GREEN", "AMBER", "RED"]
_CALLS = [("export/opencti/preview", {}), ("export/opencti", {"mode": "direct"}), ("export/opencti", {"mode": "draft"})]


@pytest.fixture
def ask(temp_db, temp_db_client, token_file, dev_allowlist, make_server):  # noqa: F811
    """POST one of the three calls for a report, to a destination of the given ceiling."""
    server = make_server({"/graphql": (500, {}, b"{}")})

    def post(path, body, pap, ceiling, bundle=BUNDLE_JSON):
        job = f"j-{temp_db.get_conn().execute('SELECT count(*) FROM jobs').fetchone()[0]}"
        _add_job(temp_db, job, bundle_json=bundle, bundle_validation="validated", tlp_level="AMBER", pap_level=pap)
        _add_destination(temp_db, f"dest-{job}", server.url, "RED")
        if ceiling:
            temp_db.get_conn().execute("UPDATE export_destinations SET max_pap = ? WHERE name = ?",
                                       (ceiling, f"dest-{job}"))
        answer = temp_db_client.post(f"/api/jobs/{job}/{path}", json={"destination": f"dest-{job}", **body})
        if answer.status_code == 409:
            assert temp_db_client.get(f"/api/jobs/{job}/export").json() == []      # no trace of an export
        return answer

    post.server = server
    return post


def _refused(answer) -> bool:
    detail = answer.json().get("detail")
    return answer.status_code == 409 and isinstance(detail, dict) and detail.get("error") == "pap_too_high"


@pytest.mark.parametrize("path, body", _CALLS)
@pytest.mark.parametrize("pap", [None, *_LEVELS])
def test_each_level_against_each_ceiling(ask, monkeypatch, path, body, pap):
    monkeypatch.setattr("api.main.limiter.enabled", False)
    for ceiling in _LEVELS:
        sent = len(ask.server.hits)
        answer = ask(path, body, pap, ceiling)
        above = pap is not None and _LEVELS.index(pap) > _LEVELS.index(ceiling)
        assert _refused(answer) is above, (pap, ceiling, answer.text)
        if above or "preview" not in path:      # refused before any call; this bundle gives a preview no name to ask
            assert (len(ask.server.hits) > sent) is not above
        if above:
            assert answer.json()["detail"]["detail"] == (
                f"job PAP:{pap} is above the PAP:{ceiling} this destination accepts")


@pytest.mark.parametrize("path, body", _CALLS)
def test_a_destination_registered_before_refuses_red_only(ask, path, body):
    assert _refused(ask(path, body, "RED", None)) and not _refused(ask(path, body, "AMBER", None))


def _marked(*markings: dict, granular: bool = False) -> str:
    bundle = json.loads(BUNDLE_JSON)
    bundle["objects"].extend(markings)
    first, ref = bundle["objects"][0], markings[0]["id"]
    if granular:
        first["granular_markings"] = [{"marking_ref": ref, "selectors": ["name"]}]
    else:
        first["object_marking_refs"] = [ref]
    return json.dumps(bundle)


def _pap(name: str) -> dict:
    return {"type": "marking-definition", "spec_version": "2.1", "created": "2026-01-01T00:00:00.000Z",
            "id": "marking-definition--0b8f3b1e-2f4c-4f0e-9a55-3c1d2e7f6a90", "definition_type": "statement",
            "name": name, "definition": {"statement": name}}


@pytest.mark.parametrize("path, body", _CALLS)
def test_the_pap_written_in_the_bundle_counts(ask, path, body):
    answer = ask(path, body, "GREEN", "AMBER", _marked(_pap("PAP:RED")))
    assert _refused(answer) and answer.json()["detail"]["job_pap_level"] == "RED"
    assert not ask.server.hits


def test_a_granular_marking_and_two_definitions_of_one_id_count(ask):
    assert _refused(ask("export/opencti", {}, None, "AMBER", _marked(_pap("PAP:RED"), granular=True)))
    for names in (("PAP:RED", "PAP:GREEN"), ("PAP:GREEN", "PAP:RED")):
        assert _refused(ask("export/opencti", {}, None, "AMBER", _marked(*map(_pap, names))))
    assert not ask.server.hits


@pytest.mark.parametrize("name", ["PAP:PURPLE", "x" * 310 + " PAP:RED", "PAP\xa0:\xa0PURPLE"])
def test_a_pap_that_states_no_known_level_is_refused(ask, name):
    answer = ask("export/opencti", {}, None, "RED", _marked(_pap(name)))
    assert answer.status_code == 409 and "no known level" in answer.json()["detail"] and not ask.server.hits


@pytest.mark.parametrize("name", ["Copyright ACME. Handled under our TLP and PAP policy", "Papyrus internal",
                                  "PAP:CLEAR"])
def test_a_statement_that_is_no_pap_does_not_stop_the_export(ask, name):
    ask("export/opencti", {}, None, "WHITE", _marked(_pap(name)))
    assert ask.server.hits


def test_the_ceiling_is_chosen_at_registration(temp_db_client, monkeypatch):
    monkeypatch.setattr("api.routes.export.check_url", lambda url: None)
    body = {"url": "https://opencti.example.org", "max_tlp": "AMBER"}
    for name, given, kept in (("a", {}, "AMBER"), ("b", {"max_pap": "red"}, "RED"),
                              ("c", {"max_pap": "CLEAR"}, "WHITE")):
        answer = temp_db_client.post("/api/export/destinations", json={"name": name, **body, **given})
        assert answer.status_code == 200 and answer.json()["max_pap"] == kept
    assert temp_db_client.post("/api/export/destinations",
                               json={"name": "d", **body, "max_pap": "BLACK"}).status_code == 422
    assert [d["max_pap"] for d in temp_db_client.get("/api/export/destinations").json()] == ["AMBER", "RED", "WHITE"]


def test_the_database_refuses_an_unknown_ceiling(temp_db):
    _add_destination(temp_db)
    with pytest.raises(psycopg.errors.CheckViolation):
        temp_db.get_conn().execute("UPDATE export_destinations SET max_pap = 'BLACK'")
