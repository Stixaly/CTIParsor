"""A baseline attack-pattern from MITRE's own Mobile/ICS bundles carries its
domain's source name (`mitre-mobile-attack` / `mitre-ics-attack`), not
`mitre-attack`; the Navigator layer must still count it (#1212).

ADR-0090 ships baseline objects as received, so an official MITRE
mobile-attack / ics-attack bundle reaches `build_layer` unchanged. The base
code only accepted `source_name == "mitre-attack"`, so every such pattern was
counted in `X-Navigator-Skipped` ("missing or invalid ATT&CK ID") and the
route answered `X-Navigator-Techniques: 0`.

T1400 is revoked in the shipped index, so these tests use a small index that
lists it under mobile-attack, next to T0858 under ics-attack.
"""

import json
import uuid

import pytest

from api.rate_limit import limiter
from pipeline import mitre_db
from pipeline.navigator_layer import DOMAIN_CHAINS, build_layer

_URL = "/api/jobs/nav1212/navigator"

_INDEX = {
    "tactics": [
        {"domain": "mobile-attack", "shortname": "execution"},
        {"domain": "ics-attack", "shortname": "execution"},
    ],
    "techniques": [
        {"domain": "mobile-attack", "id": "T1400"},
        {"domain": "ics-attack", "id": "T0858"},
    ],
}

_CASES = [("mobile-attack", "T1400"), ("ics-attack", "T0858")]


@pytest.fixture(autouse=True)
def reset_limiter():
    limiter.reset()
    yield
    limiter.reset()


def _pattern(domain: str, technique: str, source: str | None = None) -> dict:
    return {
        "type": "attack-pattern",
        "id": f"attack-pattern--{uuid.uuid5(uuid.NAMESPACE_URL, domain + technique)}",
        "x_mitre_domains": [domain],
        "kill_chain_phases": [{"kill_chain_name": DOMAIN_CHAINS[domain], "phase_name": "execution"}],
        "external_references": [
            {"source_name": DOMAIN_CHAINS[domain] if source is None else source, "external_id": technique},
        ],
    }


def _layer(objects, domain: str):
    return build_layer(
        {"objects": objects}, domain, "19.2", name="Report", job_id="nav1212",
        valid_tactics={t["shortname"] for t in _INDEX["tactics"] if t["domain"] == domain},
        domain_techniques={t["id"] for t in _INDEX["techniques"] if t["domain"] == domain},
    )


@pytest.mark.parametrize(("domain", "technique"), _CASES)
def test_layer_counts_a_domain_specific_source_name(domain, technique):
    layer, counts = _layer([_pattern(domain, technique)], domain)
    assert counts == {"techniques": 1, "skipped": 0, "unknown_tactics": 0}
    [entry] = layer["techniques"]
    assert (entry["techniqueID"], entry["tactic"], entry["score"]) == (technique, "execution", 1)


@pytest.mark.parametrize(("domain", "technique"), _CASES)
def test_route_headers_count_a_domain_specific_source_name(temp_db_client, temp_db, monkeypatch,
                                                           domain, technique):
    monkeypatch.setattr(mitre_db, "_load", lambda: _INDEX)
    bundle = json.dumps({"type": "bundle", "objects": [_pattern(domain, technique)]})
    with temp_db.get_conn() as conn:
        conn.execute(
            "INSERT INTO jobs (id, original_filename, status, report_text, bundle_json, bundle_validation, "
            "bundle_build_json, bundle_validation_errors, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
            ("nav1212", "report.txt", "for_review", "The report describes a mobile technique.",
             bundle, "validated", None, None, temp_db.now_iso(), temp_db.now_iso()),
        )
        conn.commit()
    response = temp_db_client.get(_URL, params={"domain": domain})
    assert response.status_code == 200
    assert response.headers["x-navigator-techniques"] == "1"
    assert response.headers["x-navigator-skipped"] == "0"
    [entry] = response.json()["techniques"]
    assert (entry["techniqueID"], entry["tactic"]) == (technique, "execution")


def test_enterprise_source_name_still_counts():
    index = {
        "tactics": [{"domain": "enterprise-attack", "shortname": "execution"}],
        "techniques": [{"domain": "enterprise-attack", "id": "T1059"}],
    }
    pattern = _pattern("enterprise-attack", "T1059", source="mitre-attack")
    layer, counts = build_layer(
        {"objects": [pattern]}, "enterprise-attack", "19.2", name="Report", job_id="nav1212",
        valid_tactics={t["shortname"] for t in index["tactics"]},
        domain_techniques={t["id"] for t in index["techniques"]},
    )
    assert counts["techniques"] == 1 and counts["skipped"] == 0
    assert [entry["techniqueID"] for entry in layer["techniques"]] == ["T1059"]


@pytest.mark.parametrize("source", ["mitre-mobile-attack-extra", "MITRE-MOBILE-ATTACK", "example.com"])
def test_an_unrecognized_source_name_is_still_skipped(source):
    layer, counts = _layer([_pattern("mobile-attack", "T1400", source=source)], "mobile-attack")
    assert not layer["techniques"]
    assert counts == {"techniques": 0, "skipped": 1, "unknown_tactics": 0}
    assert "missing or invalid ATT&CK ID: 1" in layer["description"]


def test_conflicting_ids_across_recognized_sources_are_ambiguous():
    pattern = _pattern("mobile-attack", "T1400")
    pattern["external_references"].append({"source_name": "mitre-attack", "external_id": "T1059"})
    layer, counts = _layer([pattern], "mobile-attack")
    assert not layer["techniques"]
    assert counts["skipped"] == 1
    assert "ambiguous ATT&CK ID: 1" in layer["description"]


def test_a_domain_source_pattern_stays_out_of_the_other_matrices():
    layer, counts = _layer([_pattern("mobile-attack", "T1400")], "ics-attack")
    assert not layer["techniques"]
    assert counts == {"techniques": 0, "skipped": 0, "unknown_tactics": 0}
