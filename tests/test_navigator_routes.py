"""Navigator downloads use the job's actual stored and on-demand exports."""

import json

import pytest

from api.paths import output_dir, uploads_dir
from api.rate_limit import limiter
from api.routes import jobs
from api.routes.jobs import bundle_etag
from pipeline import attack_data, mitre_db
from pipeline.navigator_layer import DOMAIN_CHAINS

_URL = "/api/jobs/nav/navigator"
_ENTERPRISE = {"domain": "enterprise-attack"}
_FILENAME = 'Rapport é"\r\n.txt'
_NAME = '<script>alert("report")</script>'
_BUILD = json.dumps({"export_mode": "all", "manifest": {"attack": {"release": "19.2"}}})
_STORED = json.dumps({"type": "bundle", "objects": [
    {"type": "report", "id": "report--nav", "name": _NAME},
    {"type": "attack-pattern", "id": "attack-pattern--example", "description": "Quotable evidence.",
      "x_ctiparsor_review_status": "human", "x_mitre_domains": ["enterprise-attack"],
      "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "evasion"},
                            {"kill_chain_name": "mitre-attack", "phase_name": "execution"}],
     "external_references": [{"source_name": "mitre-attack", "external_id": "T1059"}]},
    {"type": "attack-pattern", "external_references": [{"source_name": "mitre-attack", "external_id": "T1086"}]},
]})


@pytest.fixture(autouse=True)
def reset_limiter():
    limiter.reset()
    yield
    limiter.reset()


def _job(db, *, bundle=_STORED, validation="validated", build=_BUILD, errors=None, filename=_FILENAME):
    with db.get_conn() as conn:
        conn.execute(
            "INSERT INTO jobs (id, original_filename, status, report_text, bundle_json, bundle_validation, "
            "bundle_build_json, bundle_validation_errors, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
            ("nav", filename, "for_review", "The report describes PowerShell and Valid Accounts.",
             bundle, validation, build, errors, db.now_iso(), db.now_iso()),
        )
        conn.commit()


def test_attachment_uses_the_stored_bundle_and_release(temp_db_client, temp_db):
    _job(temp_db)
    response = temp_db_client.get(_URL, params=_ENTERPRISE)
    assert response.status_code == 200
    assert response.headers["content-type"] == "application/json; charset=utf-8"
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["content-disposition"] == (
        'attachment; filename="Rapport_e_enterprise-attack_layer.json"; '
        "filename*=UTF-8''Rapport_%C3%A9_enterprise-attack_layer.json"
    )
    assert response.headers["x-navigator-techniques"] == "1"
    assert response.headers["x-navigator-skipped"] == "1"
    assert "x-navigator-warning" not in response.headers
    layer = response.json()
    assert layer["name"] == f"{_NAME} — enterprise-attack"
    assert layer["versions"]["attack"] == "19"
    assert "unknown domain: 1" in layer["description"]
    assert "unknown tactic: 1" in layer["description"]
    assert layer["techniques"][0]["tactic"] == "execution"


@pytest.mark.parametrize("length", [79, 80, 81, 10_000])
def test_attachment_stem_boundary(temp_db_client, temp_db, length):
    _job(temp_db, filename="A" * length + ".txt")
    response = temp_db_client.get(_URL, params=_ENTERPRISE)
    assert response.status_code == 200
    expected = "A" * min(length, 80) + "_enterprise-attack_layer.json"
    assert response.headers["content-disposition"] == f'attachment; filename="{expected}"'


def test_empty_domain_with_no_manifest(temp_db_client, temp_db):
    _job(temp_db, build=None)
    response = temp_db_client.get(_URL, params={"domain": "ics-attack"})
    assert response.status_code == 200
    assert response.headers["x-navigator-techniques"] == "0"
    assert response.headers["x-navigator-warning"] == "attack-release-unknown, attack-index-mismatch"
    assert "attack" not in response.json()["versions"]
    assert response.json()["techniques"] == []


def _index(version):
    path = attack_data.release(version).directory / "mitre_index.json"
    return json.loads(path.read_text(encoding="utf-8"))


def test_stored_release_supplies_ics_parent_and_tactics(temp_db_client, temp_db, monkeypatch):
    domain = "ics-attack"
    recorded = _index("20.0")
    current = _index("19.2")
    technique = next(item for item in recorded["techniques"] if item["id"] == "T1701.001")
    parent = technique["parent_id"]
    assert parent == "T1701"
    assert all(item["id"] != parent or item["domain"] != domain for item in current["techniques"])
    bundle = {"objects": [{
        "type": "attack-pattern", "x_mitre_domains": [domain],
        "external_references": [{"source_name": "mitre-attack", "external_id": technique["id"]}],
        "kill_chain_phases": [{"kill_chain_name": "mitre-ics-attack", "phase_name": tactic}
                              for tactic in technique["tactics"]],
    }]}
    monkeypatch.setattr(attack_data, "current", lambda: attack_data.release("19.2"))
    monkeypatch.setattr(mitre_db, "_load", lambda: current)
    _job(temp_db, bundle=json.dumps(bundle), build='{"manifest":{"attack":{"release":"20.0"}}}')

    response = temp_db_client.get(_URL, params={"domain": domain})
    assert response.status_code == 200
    layer = response.json()
    assert layer["versions"]["attack"] == "20"
    assert {item["techniqueID"] for item in layer["techniques"]} == {technique["id"], parent}
    assert {item.get("tactic") for item in layer["techniques"]} == set(technique["tactics"])
    assert "x-navigator-warning" not in response.headers


def test_unshipped_stored_release_uses_current_index_with_warning(temp_db_client, temp_db, monkeypatch):
    current = _index("19.2")
    monkeypatch.setattr(mitre_db, "_load", lambda: current)
    _job(temp_db, build='{"manifest":{"attack":{"release":"999.0"}}}')
    response = temp_db_client.get(_URL, params=_ENTERPRISE)
    assert response.status_code == 200
    assert response.headers.get("x-navigator-warning") == "attack-index-mismatch"
    assert response.json()["versions"]["attack"] == "999"
    assert response.json()["techniques"][0]["techniqueID"] == "T1059"


def test_on_demand_omits_non_numeric_current_release(temp_db_client, monkeypatch):
    current_release = attack_data.release("19.2")
    current = _index("19.2")
    monkeypatch.setattr(mitre_db, "_load", lambda: current)
    monkeypatch.setattr(attack_data, "current", lambda: attack_data.Release(
        "unknown", current_release.directory, True, {"release": "unknown"},
    ))
    row = {"original_filename": "Report.txt", "bundle_build_json": None}
    built = {"bundle_json": '{"objects":[]}', "ledger_json": "{}", "validation": "validated"}
    monkeypatch.setattr(jobs, "_select_bundle_export", lambda *_: (row, "reviewed_only", built, False))

    response = temp_db_client.get(_URL, params={**_ENTERPRISE, "mode": "reviewed_only"})
    assert response.status_code == 200
    assert "attack" not in response.json()["versions"]
    assert response.headers.get("x-navigator-warning") == "attack-release-unknown"


def test_missing_domain_tactics_returns_503(temp_db_client, temp_db, monkeypatch):
    _job(temp_db, bundle='{"objects":[]}', build=None)
    monkeypatch.setattr(mitre_db, "_load", lambda: {})
    response = temp_db_client.get(_URL, params=_ENTERPRISE)
    assert (response.status_code, response.json().get("detail")) == (503, "ATT&CK index unavailable")


@pytest.mark.parametrize("fixture", ["sample", "unindexed", "full-index"])
def test_layer_serves_emoji_comments_as_utf8(temp_db_client, temp_db, fixture):
    domain = _ENTERPRISE["domain"]
    index = _index("19.2")
    indexed_ids = {item["id"] for item in index["techniques"] if item["domain"] == domain}
    tactics = sorted(item["shortname"] for item in index["tactics"] if item["domain"] == domain)[:14]
    assert len(tactics) == 14
    if fixture == "unindexed":
        technique_ids = [f"T9999.{i:03d}" for i in range(32)]
        assert indexed_ids.isdisjoint(technique_ids)
    elif fixture == "full-index":
        technique_ids = sorted(indexed_ids)
    else:
        technique_ids = ["T1059", "T1078", "T1546"]
    assert technique_ids
    emoji = "\U0001f600"
    bundle = {"type": "bundle", "objects": [
        {"type": "attack-pattern", "id": f"attack-pattern--{technique}", "description": emoji * 500,
         "x_mitre_domains": [domain],
         "external_references": [{"source_name": "mitre-attack", "external_id": technique}],
         "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": tactic} for tactic in tactics]}
        for technique in technique_ids
    ]}
    stored = json.dumps(bundle, indent=4, ensure_ascii=False)
    _job(temp_db, bundle=stored)
    response = temp_db_client.get(_URL, params=_ENTERPRISE)
    assert response.status_code == 200
    input_size, body_size = len(stored.encode("utf-8")), len(response.content)
    print(f"Navigator UTF-8 {fixture} ({len(technique_ids)} IDs): "
          f"stored={input_size} B, body={body_size} B, ratio={body_size / input_size:.4f}x")
    assert b"\\ud83d" not in response.content
    if fixture == "unindexed":
        assert response.headers["x-navigator-techniques"] == "0"
        assert response.headers["x-navigator-skipped"] == str(len(technique_ids))
        layer = response.json()
        assert layer["techniques"] == []
        assert f"technique not in the ATT&CK index: {len(technique_ids)}" in layer["description"]
    else:
        assert response.headers["x-navigator-techniques"] == str(len(technique_ids) * len(tactics))
        assert response.headers["x-navigator-skipped"] == "0"
        assert (emoji * 500).encode("utf-8") in response.content


@pytest.mark.parametrize("bundle", ["null", "{}", '{"objects": null}', '{"objects": {}}', "{"])
def test_corrupt_bundle_is_distinct_from_empty_domain(temp_db_client, temp_db, bundle):
    _job(temp_db, bundle='{"objects":[]}')
    empty = temp_db_client.get(_URL, params=_ENTERPRISE)
    assert (empty.status_code, empty.headers["x-navigator-techniques"]) == (200, "0")
    with temp_db.get_conn() as conn:
        conn.execute("UPDATE jobs SET bundle_json=? WHERE id='nav'", (bundle,))
        conn.commit()
    malformed = temp_db_client.get(_URL, params=_ENTERPRISE)
    assert (malformed.status_code, malformed.json()["detail"]) == (500, "Bundle JSON is corrupted")


def test_malformed_objects_in_list_do_not_raise(temp_db_client, temp_db):
    bundle = '{"objects": [0, {"type": "report", "id": []}]}'
    _job(temp_db, bundle=bundle)
    response = temp_db_client.get(_URL, params=_ENTERPRISE)
    assert response.status_code == 200
    assert response.json()["techniques"] == []


def test_ambiguous_attack_id_is_counted_in_skipped_header(temp_db_client, temp_db):
    bundle = json.loads(_STORED)
    bundle["objects"][1]["external_references"].append({"source_name": "mitre-attack", "external_id": "T1053"})
    _job(temp_db, bundle=json.dumps(bundle))
    response = temp_db_client.get(_URL, params=_ENTERPRISE)
    assert response.status_code == 200
    assert response.headers["x-navigator-skipped"] == "2"
    assert "ambiguous ATT&CK ID: 1" in response.json()["description"]


@pytest.mark.parametrize(("domain", "technique"), [
    ("mobile-attack", "T1456"), ("ics-attack", "T0858"),
])
def test_domain_source_name_counts_in_the_headers(temp_db_client, temp_db, domain, technique):
    # MITRE's own Mobile/ICS bundles write source_name mitre-mobile-attack /
    # mitre-ics-attack; a baseline object ships as received (ADR-0090, #1212).
    chain = DOMAIN_CHAINS[domain]
    bundle = json.dumps({"type": "bundle", "objects": [{
        "type": "attack-pattern", "id": f"attack-pattern--{technique}",
        "x_mitre_domains": [domain],
        "kill_chain_phases": [{"kill_chain_name": chain, "phase_name": "execution"}],
        "external_references": [{"source_name": chain, "external_id": technique}],
    }]})
    _job(temp_db, bundle=bundle)
    response = temp_db_client.get(_URL, params={"domain": domain})
    assert response.status_code == 200
    assert response.headers["x-navigator-techniques"] == "1"
    assert response.headers["x-navigator-skipped"] == "0"
    assert [entry["techniqueID"] for entry in response.json()["techniques"]] == [technique]


@pytest.mark.parametrize("params", [{"domain": "bad"}, {**_ENTERPRISE, "mode": "bad"}])
def test_invalid_options_precede_bundle_lookup(temp_db_client, params):
    assert temp_db_client.get(_URL, params=params).status_code == 400


def test_missing_job_and_missing_bundle(temp_db_client, temp_db):
    missing = temp_db_client.get(_URL, params=_ENTERPRISE)
    assert missing.status_code == 404 and missing.json()["detail"] == "Job not found"
    _job(temp_db, bundle=None)
    not_built = temp_db_client.get(_URL, params=_ENTERPRISE)
    assert not_built.status_code == 404 and not_built.json()["detail"] == "Bundle not yet available"


def test_stage5_refusal_precedes_layer_projection(temp_db_client, temp_db):
    _job(temp_db, bundle="malformed", validation="invalid", errors=json.dumps(["Stage 5 refused this"]))
    bundle = temp_db_client.get("/api/jobs/nav/bundle")
    response = temp_db_client.get(_URL, params=_ENTERPRISE)
    assert response.status_code == bundle.status_code == 409
    assert response.json() == bundle.json()


def test_stix_bundle_validation_and_etag_precede_decoding(temp_db_client, temp_db):
    url = "/api/jobs/nav/bundle"
    stored_json = "{"
    assert temp_db_client.get(url, params={"mode": "bad"}).status_code == 400
    assert temp_db_client.get(url).status_code == 404
    _job(temp_db, bundle=stored_json, validation="invalid")
    invalid_etag = bundle_etag(stored_json, "invalid", "all", None)
    assert temp_db_client.get(url, headers={"If-None-Match": invalid_etag}).status_code == 409
    with temp_db.get_conn() as conn:
        conn.execute("UPDATE jobs SET bundle_validation='validated', bundle_ledger_json='{' WHERE id='nav'")
        conn.commit()
    etag = bundle_etag(stored_json, "validated", "all", "{")
    cached = temp_db_client.get(url, headers={"If-None-Match": etag})
    assert (cached.status_code, cached.content, cached.headers["cache-control"]) == (304, b"", "no-store")
    corrupted = temp_db_client.get(url)
    assert corrupted.status_code == 500
    assert corrupted.json()["detail"] == "Bundle JSON is corrupted"
    with temp_db.get_conn() as conn:
        conn.execute("UPDATE jobs SET bundle_json=? WHERE id='nav'", ('{"objects":[]}',))
        conn.commit()
    valid = temp_db_client.get(url)
    assert (valid.status_code, valid.headers["x-bundle-validation"], valid.headers["x-export-mode"]) == (
        200, "validated", "all",
    )


def test_session_required_in_local_auth_mode(auth_client, temp_db):
    _job(temp_db)
    assert auth_client.get(_URL, params=_ENTERPRISE).status_code == 401


def test_rate_limit(temp_db_client, temp_db):
    _job(temp_db)
    for _ in range(10):
        assert temp_db_client.get(_URL, params=_ENTERPRISE).status_code == 200
    assert temp_db_client.get(_URL, params=_ENTERPRISE).status_code == 429


def test_reviewed_only_uses_the_on_demand_bundle(temp_db_client, temp_db):
    current = attack_data.current().version
    stored = "20.0" if current == "19.2" else "19.2"
    build = json.dumps({"export_mode": "all", "manifest": {"attack": {"release": stored}}})
    _job(temp_db, validation="invalid", build=build)
    uploads_dir().mkdir(parents=True, exist_ok=True)
    output_dir().mkdir(parents=True, exist_ok=True)
    with temp_db.get_conn() as conn:
        conn.executemany(
            "INSERT INTO entities (id,job_id,value,entity_type,mitre_id,accepted,decision_origin,source,confidence) "
            "VALUES (?,'nav',?,'ttp',?,?,?,'llm',0.95)",
            [("t1", "PowerShell", "T1059.001", 1, "human"), ("t2", "Valid Accounts", "T1078", None, None)],
        )
        # The refused bundle is the current rows' one: a stale one would be built again (#1360).
        conn.execute("UPDATE jobs SET bundle_review_revision=review_revision WHERE id='nav'")
        conn.commit()
    # A refused stored export must not prevent a request for the other mode.
    for mode, expected_status in (("all", 409), ("reviewed_only", 200)):
        response = temp_db_client.get(_URL, params={**_ENTERPRISE, "mode": mode})
        assert response.status_code == expected_status, response.text
    scored = [entry for entry in response.json()["techniques"] if "score" in entry]
    assert {entry["techniqueID"] for entry in scored} == {"T1059.001"}
    assert all({"name": "Review status", "value": "human"} in entry["metadata"] for entry in scored)
    assert response.json()["versions"]["attack"] == current.split(".")[0]
    assert "x-navigator-warning" not in response.headers
