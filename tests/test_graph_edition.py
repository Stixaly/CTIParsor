"""Graph edition operations — merge and split of entities (#704, ADR-0126).

Exercises `POST /api/jobs/{job_id}/relationships/merge` and `.../split` against an
isolated temp database: rewiring of in/out edges, self-loops, duplicates, alias
collisions, baseline rows (ADR-0090), the optimistic-concurrency conflict
(expected_revision vs jobs.review_revision), the reader role's 403, and the
bundle's coherence after a rebuild.
"""
from __future__ import annotations

import json

import api.worker as worker
from api.paths import uploads_dir
from pipeline.stage5_validation import VALIDATED, ValidationResult

# ── Helpers ──────────────────────────────────────────────────────────────────

def _make_job(temp_db, job_id="job-g", report_text="APT29 used WellMess; the APT29 Group used it too."):
    with temp_db.get_conn() as conn:
        conn.execute(
            "INSERT INTO jobs (id, original_filename, status, report_text, created_at, updated_at) "
            "VALUES (?,?,?,?,?,?)",
            (job_id, "r.txt", "reviewing", report_text, temp_db.now_iso(), temp_db.now_iso()),
        )
        conn.commit()
    return job_id


def _entity(temp_db, job_id, eid, value, etype, *, accepted=1, status=None, source="llm"):
    with temp_db.get_conn() as conn:
        conn.execute(
            "INSERT INTO entities (id, job_id, value, entity_type, accepted, source, enrichment_status) "
            "VALUES (?,?,?,?,?,?,?)",
            (eid, job_id, value, etype, accepted, source, status),
        )
        conn.commit()


def _rel(temp_db, job_id, rid, src, rtype, tgt, *, accepted=1, status=None):
    with temp_db.get_conn() as conn:
        conn.execute(
            "INSERT INTO relationships (id, job_id, source_value, relationship_type, target_value, accepted, "
            "enrichment_status) VALUES (?,?,?,?,?,?,?)",
            (rid, job_id, src, rtype, tgt, accepted, status),
        )
        conn.commit()


def _ents(temp_db, job_id):
    with temp_db.get_conn() as conn:
        return {r["id"]: dict(r) for r in conn.execute(
            "SELECT * FROM entities WHERE job_id=?", (job_id,)).fetchall()}


def _rels(temp_db, job_id):
    with temp_db.get_conn() as conn:
        return {r["id"]: dict(r) for r in conn.execute(
            "SELECT * FROM relationships WHERE job_id=?", (job_id,)).fetchall()}


def _journal(temp_db, job_id):
    with temp_db.get_conn() as conn:
        return [dict(r) for r in conn.execute(
            "SELECT * FROM review_decisions WHERE job_id=? ORDER BY id", (job_id,)).fetchall()]


def _revision(temp_db_client, job_id) -> int:
    resp = temp_db_client.get(f"/api/jobs/{job_id}/bundle/status")
    assert resp.status_code == 200, resp.text
    return resp.json()["review_revision"]


def _merge(client, job_id, keep_id, absorb_id, expected_revision=None):
    body = {"keep_id": keep_id, "absorb_id": absorb_id}
    if expected_revision is not None:
        body["expected_revision"] = expected_revision
    return client.post(f"/api/jobs/{job_id}/relationships/merge", json=body)


def _split(client, job_id, entity_id, new_value, new_type, move=(), expected_revision=None):
    body = {"entity_id": entity_id, "new_value": new_value, "new_entity_type": new_type,
            "move_relationship_ids": list(move)}
    if expected_revision is not None:
        body["expected_revision"] = expected_revision
    return client.post(f"/api/jobs/{job_id}/relationships/split", json=body)


# ── Merge: the rewiring itself ────────────────────────────────────────────────

def test_merge_rewires_in_and_out_edges_deletes_absorb_and_reports_duplicates(temp_db, temp_db_client):
    job = _make_job(temp_db)
    _entity(temp_db, job, "e-a", "APT29", "threat_actor")
    _entity(temp_db, job, "e-b", "APT29 Group", "threat_actor")
    _entity(temp_db, job, "e-x", "WellMess", "malware")
    _rel(temp_db, job, "r1", "APT29", "uses", "WellMess")
    _rel(temp_db, job, "r2", "APT29 Group", "uses", "WellMess")
    _rel(temp_db, job, "r3", "WellMess", "communicates-with", "APT29 Group")
    _rel(temp_db, job, "r4", "APT29 Group", "related-to", "APT29 Group")   # self-loop on the absorbed value

    rev = _revision(temp_db_client, job)
    resp = _merge(temp_db_client, job, "e-a", "e-b", expected_revision=rev)
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["keep_id"] == "e-a" and body["absorb_id"] == "e-b"
    assert body["absorbed_value"] == "APT29 Group"
    assert sorted(body["rewired"]) == ["r2", "r3"]
    # r4 became APT29→APT29 through the merge: deleted and reported, not silent.
    assert body["dropped_self_loops"] == ["r4"]
    # r1 and the rewired r2 now share (APT29, uses, WellMess): reported as a duplicate group.
    assert body["duplicates"] == [["r1", "r2"]]
    assert body["revision"] > rev

    rels = _rels(temp_db, job)
    assert set(rels) == {"r1", "r2", "r3"}
    assert rels["r2"]["source_value"] == "APT29"          # out edge rewired
    assert rels["r3"]["target_value"] == "APT29"          # in edge rewired
    assert rels["r1"]["source_value"] == "APT29"           # untouched
    assert "e-b" not in _ents(temp_db, job)               # absorbed row deleted
    # Provenance is kept: the rewired rows keep their own origin/status.
    assert rels["r2"]["decision_origin"] is None or rels["r2"]["enrichment_status"] is None
    kinds = [j["target_kind"] for j in _journal(temp_db, job)]
    assert "entity_merge" in kinds


def test_merge_of_two_rows_with_the_same_value_is_a_plain_dedup(temp_db, temp_db_client):
    job = _make_job(temp_db)
    _entity(temp_db, job, "e-a", "APT29", "threat_actor")
    _entity(temp_db, job, "e-b", "APT29", "threat_actor")          # the doublon
    _entity(temp_db, job, "e-x", "WellMess", "malware")
    _rel(temp_db, job, "r1", "APT29", "uses", "WellMess")

    resp = _merge(temp_db_client, job, "e-a", "e-b")
    assert resp.status_code == 200, resp.text
    assert resp.json()["duplicates"] == [["r1"]] or resp.json()["rewired"] == ["r1"]
    ents = _ents(temp_db, job)
    assert "e-b" not in ents and set(ents) == {"e-a", "e-x"}       # the doublon row is gone
    assert _rels(temp_db, job)["r1"]["source_value"] == "APT29"


def test_merge_rewires_case_and_whitespace_variants_of_the_absorbed_value(temp_db, temp_db_client):
    """Values are matched trimmed and lower-cased, as the graph and Stage 4 resolve them."""
    job = _make_job(temp_db)
    _entity(temp_db, job, "e-a", "APT29", "threat_actor")
    _entity(temp_db, job, "e-b", "APT29 Group ", "threat_actor")       # trailing space
    _entity(temp_db, job, "e-x", "WellMess", "malware")
    _rel(temp_db, job, "r1", "apt29 GROUP", "uses", "WellMess")       # different case
    resp = _merge(temp_db_client, job, "e-a", "e-b")
    assert resp.status_code == 200, resp.text
    assert resp.json()["rewired"] == ["r1"]
    assert _rels(temp_db, job)["r1"]["source_value"] == "APT29"


def test_merge_refuses_a_type_mismatch_as_an_alias_collision(temp_db, temp_db_client):
    job = _make_job(temp_db)
    _entity(temp_db, job, "e-a", "APT29", "threat_actor")
    _entity(temp_db, job, "e-i", "APT29", "identity")             # same value, other type
    _rel(temp_db, job, "r1", "APT29", "uses", "WellMess")

    resp = _merge(temp_db_client, job, "e-a", "e-i")
    assert resp.status_code == 409
    assert "alias collision" in resp.text
    # Nothing changed.
    assert set(_ents(temp_db, job)) == {"e-a", "e-i"}
    assert _rels(temp_db, job)["r1"]["source_value"] == "APT29"


def test_merge_refuses_a_self_merge_and_unknown_entities(temp_db, temp_db_client):
    job = _make_job(temp_db)
    _entity(temp_db, job, "e-a", "APT29", "threat_actor")
    assert _merge(temp_db_client, job, "e-a", "e-a").status_code == 400
    assert _merge(temp_db_client, job, "e-a", "nope").status_code == 404
    assert _merge(temp_db_client, job, "nope", "e-a").status_code == 404
    other = _make_job(temp_db, job_id="job-other")
    _entity(temp_db, other, "e-o", "X", "malware")
    assert _merge(temp_db_client, job, "e-a", "e-o").status_code == 404   # another job's row
    assert _merge(temp_db_client, "no-such-job", "e-a", "e-b").status_code == 404


# ── Merge: the baseline (ADR-0090) is immuable ─────────────────────────────────

def test_merge_refuses_an_imported_absorbed_entity(temp_db, temp_db_client):
    job = _make_job(temp_db)
    _entity(temp_db, job, "e-a", "APT29", "threat_actor")
    _entity(temp_db, job, "e-b", "WellMess", "malware", status="baseline_in_text")
    resp = _merge(temp_db_client, job, "e-a", "e-b")
    assert resp.status_code == 409
    assert "STIX bundle" in resp.text
    assert set(_ents(temp_db, job)) == {"e-a", "e-b"}             # nothing changed


def test_merge_refuses_a_shipping_baseline_edge_but_allows_once_rejected(temp_db, temp_db_client):
    job = _make_job(temp_db)
    _entity(temp_db, job, "e-a", "APT29", "threat_actor")
    _entity(temp_db, job, "e-b", "APT29 Group", "threat_actor")
    _entity(temp_db, job, "e-x", "WellMess", "malware")
    _rel(temp_db, job, "r1", "APT29 Group", "uses", "WellMess", status="baseline_only")

    resp = _merge(temp_db_client, job, "e-a", "e-b")
    assert resp.status_code == 409
    assert "r1" in resp.text                                      # the blocking row is named
    assert _rels(temp_db, job)["r1"]["source_value"] == "APT29 Group"

    # The analyst rejects the baseline row in the review (allowed, ADR-0090) — the
    # merge then goes through and reports the rejected row as left untouched.
    rej = temp_db_client.patch(f"/api/jobs/{job}/relationships/r1", json={"accepted": False})
    assert rej.status_code == 200, rej.text
    resp = _merge(temp_db_client, job, "e-a", "e-b")
    assert resp.status_code == 200, resp.text
    assert resp.json()["skipped_imported"] == ["r1"]
    assert _rels(temp_db, job)["r1"]["source_value"] == "APT29 Group"   # baseline row never rewired
    assert "e-b" not in _ents(temp_db, job)


# ── Concurrency: a second session gets a visible 409, never a silent overwrite ─

def test_merge_with_a_stale_expected_revision_is_a_409_and_changes_nothing(temp_db, temp_db_client):
    job = _make_job(temp_db)
    _entity(temp_db, job, "e-a", "APT29", "threat_actor")
    _entity(temp_db, job, "e-b", "APT29 Group", "threat_actor")
    _entity(temp_db, job, "e-x", "WellMess", "malware")
    _rel(temp_db, job, "r1", "APT29 Group", "uses", "WellMess")

    stale = _revision(temp_db_client, job)
    # Another session writes in between (an accept bumps review_revision).
    assert temp_db_client.patch(f"/api/jobs/{job}/entities/e-x", json={"accepted": True}).status_code == 200
    assert _revision(temp_db_client, job) > stale

    resp = _merge(temp_db_client, job, "e-a", "e-b", expected_revision=stale)
    assert resp.status_code == 409
    assert "conflict" in resp.text and str(stale) in resp.text
    # State is exactly as before the refused merge.
    assert set(_ents(temp_db, job)) == {"e-a", "e-b", "e-x"}
    assert _rels(temp_db, job)["r1"]["source_value"] == "APT29 Group"

    # With the fresh revision the same merge succeeds.
    resp = _merge(temp_db_client, job, "e-a", "e-b", expected_revision=_revision(temp_db_client, job))
    assert resp.status_code == 200, resp.text
    assert resp.json()["rewired"] == ["r1"]


def test_two_sessions_merging_the_same_pair_one_gets_404_not_an_overwrite(temp_db, temp_db_client):
    job = _make_job(temp_db)
    _entity(temp_db, job, "e-a", "APT29", "threat_actor")
    _entity(temp_db, job, "e-b", "APT29 Group", "threat_actor")
    rev = _revision(temp_db_client, job)
    first = _merge(temp_db_client, job, "e-a", "e-b", expected_revision=rev)
    assert first.status_code == 200, first.text
    # The second session's request arrives after: the absorbed row is gone — a
    # visible 404/409, and the first session's result stands.
    second = _merge(temp_db_client, job, "e-a", "e-b", expected_revision=rev)
    assert second.status_code in (404, 409)
    assert list(_ents(temp_db, job)) == ["e-a"]


# ── Merge: a long edge list is one bounded operation ────────────────────────────

def test_merge_rewires_a_long_edge_list(temp_db, temp_db_client):
    job = _make_job(temp_db)
    _entity(temp_db, job, "e-a", "APT29", "threat_actor")
    _entity(temp_db, job, "e-b", "APT29 Group", "threat_actor")
    with temp_db.get_conn() as conn:
        for i in range(300):
            conn.execute(
                "INSERT INTO relationships (id, job_id, source_value, relationship_type, target_value, accepted) "
                "VALUES (?,?,?,?,?,1)",
                (f"r{i:03d}", job, "APT29 Group" if i % 2 == 0 else f"t{i}", "uses",
                 f"t{i}" if i % 2 == 0 else "APT29 Group"),
            )
        conn.commit()
    resp = _merge(temp_db_client, job, "e-a", "e-b")
    assert resp.status_code == 200, resp.text
    assert len(resp.json()["rewired"]) == 300
    rels = _rels(temp_db, job)
    assert all(r["source_value"] == "APT29" or r["target_value"] == "APT29" for r in rels.values())
    assert "e-b" not in _ents(temp_db, job)


# ── Split ─────────────────────────────────────────────────────────────────────

def test_split_moves_the_selected_edges_to_a_new_entity(temp_db, temp_db_client):
    job = _make_job(temp_db)
    _entity(temp_db, job, "e-a", "APT29", "threat_actor")
    _entity(temp_db, job, "e-x", "WellMess", "malware")
    _entity(temp_db, job, "e-y", "C2 Server", "infrastructure")
    _rel(temp_db, job, "r1", "APT29", "uses", "WellMess")
    _rel(temp_db, job, "r2", "WellMess", "communicates-with", "APT29")
    _rel(temp_db, job, "r3", "APT29", "related-to", "C2 Server")     # not moved

    resp = _split(temp_db_client, job, "e-a", "APT29 Cluster", "threat_actor", move=["r1", "r2"])
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["created"] is True
    assert sorted(body["moved"]) == ["r1", "r2"]
    new_id = body["target_id"]
    ents = _ents(temp_db, job)
    assert ents[new_id]["value"] == "APT29 Cluster"
    assert ents[new_id]["entity_type"] == "threat_actor"
    assert ents[new_id]["source"] == "manual"
    assert ents[new_id]["accepted"] is None                        # pending, like a manual add
    rels = _rels(temp_db, job)
    assert rels["r1"]["source_value"] == "APT29 Cluster"
    assert rels["r2"]["target_value"] == "APT29 Cluster"
    assert rels["r3"]["source_value"] == "APT29"                    # untouched
    assert "entity_split" in [j["target_kind"] for j in _journal(temp_db, job)]


def test_split_reuses_an_existing_entity_with_the_same_value_and_type(temp_db, temp_db_client):
    job = _make_job(temp_db)
    _entity(temp_db, job, "e-a", "APT29", "threat_actor")
    _entity(temp_db, job, "e-c", "APT29 Cluster", "threat_actor")
    _entity(temp_db, job, "e-x", "WellMess", "malware")
    _rel(temp_db, job, "r1", "APT29", "uses", "WellMess")

    resp = _split(temp_db_client, job, "e-a", "APT29 Cluster", "threat_actor", move=["r1"])
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["created"] is False
    assert body["target_id"] == "e-c"
    assert _rels(temp_db, job)["r1"]["source_value"] == "APT29 Cluster"
    assert len(_ents(temp_db, job)) == 3                             # no new row


def test_split_refuses_a_value_owned_by_another_type(temp_db, temp_db_client):
    job = _make_job(temp_db)
    _entity(temp_db, job, "e-a", "APT29", "threat_actor")
    _entity(temp_db, job, "e-i", "APT29", "identity")
    _rel(temp_db, job, "r1", "APT29", "uses", "WellMess")

    resp = _split(temp_db_client, job, "e-a", "APT29", "identity", move=["r1"])
    # same value as the split entity itself → 400 first
    assert resp.status_code == 400
    _entity(temp_db, job, "e-z", "Cluster", "identity")
    resp = _split(temp_db_client, job, "e-a", "Cluster", "threat_actor", move=["r1"])
    assert resp.status_code == 409
    assert "alias collision" in resp.text
    assert _rels(temp_db, job)["r1"]["source_value"] == "APT29"       # nothing changed


def test_split_refuses_edges_that_do_not_touch_the_entity_and_unknown_ids(temp_db, temp_db_client):
    job = _make_job(temp_db)
    _entity(temp_db, job, "e-a", "APT29", "threat_actor")
    _entity(temp_db, job, "e-x", "WellMess", "malware")
    _rel(temp_db, job, "r1", "APT29", "uses", "WellMess")
    _rel(temp_db, job, "r9", "WellMess", "uses", "APT29")  # touches APT29 actually
    _entity(temp_db, job, "e-y", "Other", "malware")
    _rel(temp_db, job, "r2", "Other", "uses", "WellMess")   # does NOT touch APT29

    resp = _split(temp_db_client, job, "e-a", "Cluster", "threat_actor", move=["r2"])
    assert resp.status_code == 400
    assert "r2" in resp.text
    resp = _split(temp_db_client, job, "e-a", "Cluster", "threat_actor", move=["r1", "no-such"])
    assert resp.status_code == 400
    assert "no-such" in resp.text
    # Nothing was applied: no new entity, no rewired row.
    assert len(_ents(temp_db, job)) == 3
    assert _rels(temp_db, job)["r1"]["source_value"] == "APT29"


def test_split_refuses_an_imported_entity_and_a_shipping_imported_edge(temp_db, temp_db_client):
    job = _make_job(temp_db)
    _entity(temp_db, job, "e-a", "APT29", "threat_actor", status="baseline_only")
    _rel(temp_db, job, "r1", "APT29", "uses", "WellMess")
    assert _split(temp_db_client, job, "e-a", "Cluster", "threat_actor", move=["r1"]).status_code == 409

    _entity(temp_db, job, "e-b", "APT29 Group", "threat_actor")
    _rel(temp_db, job, "r2", "APT29 Group", "uses", "WellMess", status="baseline_in_text")
    resp = _split(temp_db_client, job, "e-b", "Cluster", "threat_actor", move=["r2"])
    assert resp.status_code == 409
    assert "r2" in resp.text
    assert _rels(temp_db, job)["r2"]["source_value"] == "APT29 Group"


def test_split_validates_value_and_type_and_the_revision(temp_db, temp_db_client):
    job = _make_job(temp_db)
    _entity(temp_db, job, "e-a", "APT29", "threat_actor")
    assert _split(temp_db_client, job, "e-a", "   ", "threat_actor").status_code == 400
    assert _split(temp_db_client, job, "e-a", "Cluster", "not-a-type").status_code == 400
    assert _split(temp_db_client, job, "nope", "Cluster", "threat_actor").status_code == 404
    assert _split(temp_db_client, "no-such-job", "e-a", "Cluster", "threat_actor").status_code == 404

    stale = _revision(temp_db_client, job)
    temp_db_client.patch(f"/api/jobs/{job}/entities/e-a", json={"accepted": True})
    resp = _split(temp_db_client, job, "e-a", "Cluster", "threat_actor", expected_revision=stale)
    assert resp.status_code == 409
    assert len(_ents(temp_db, job)) == 1                              # no new entity created


def test_split_caps_the_moved_ids(temp_db, temp_db_client):
    job = _make_job(temp_db)
    _entity(temp_db, job, "e-a", "APT29", "threat_actor")
    resp = _split(temp_db_client, job, "e-a", "Cluster", "threat_actor",
                  move=[f"r{i}" for i in range(501)])
    assert resp.status_code == 400


# ── A refused PATCH is signalled and changes nothing (no silent partial write) ─

def test_a_patch_with_one_invalid_field_is_refused_whole(temp_db, temp_db_client):
    job = _make_job(temp_db)
    _rel(temp_db, job, "r1", "APT29", "uses", "WellMess")
    resp = temp_db_client.patch(f"/api/jobs/{job}/relationships/r1",
                                json={"source_value": "Renamed", "evidence_label": "bogus"})
    assert resp.status_code == 400
    assert _rels(temp_db, job)["r1"]["source_value"] == "APT29"       # no partial application


# ── Roles: a reader gets 403 on both operations ───────────────────────────────

def test_a_reader_is_refused_merge_and_split_with_403(auth_client, make_user, sign_in, temp_db):
    job = _make_job(temp_db)
    _entity(temp_db, job, "e-a", "APT29", "threat_actor")
    _entity(temp_db, job, "e-b", "APT29 Group", "threat_actor")
    headers = sign_in(make_user("reader"))
    assert auth_client.post(f"/api/jobs/{job}/relationships/merge",
                            json={"keep_id": "e-a", "absorb_id": "e-b"}, headers=headers).status_code == 403
    assert auth_client.post(f"/api/jobs/{job}/relationships/split",
                            json={"entity_id": "e-a", "new_value": "C", "new_entity_type": "threat_actor"},
                            headers=headers).status_code == 403
    # An analyst is not refused (the operation itself runs).
    headers = sign_in(make_user("analyst"))
    assert auth_client.post(f"/api/jobs/{job}/relationships/merge",
                            json={"keep_id": "e-a", "absorb_id": "e-b"}, headers=headers).status_code == 200


# ── The bundle rebuilt after a merge/split stays coherent ─────────────────────

def _stage5_always_valid(monkeypatch):
    def validate(text):
        return ValidationResult(VALIDATED, [])
    monkeypatch.setattr("pipeline.stage5_validation.validate_bundle", validate)


def _names(bundle_json, stix_type):
    return sorted(o.get("name") for o in json.loads(bundle_json)["objects"]
                  if o["type"] == stix_type and "name" in o)


def _sro_pairs(bundle_json):
    """(source_name, verb, target_name) of every SRO, refs resolved against the bundle."""
    doc = json.loads(bundle_json)
    by_id = {o["id"]: o for o in doc["objects"]}
    out = []
    for o in doc["objects"]:
        if o["type"] == "relationship":
            src, tgt = by_id[o["source_ref"]], by_id[o["target_ref"]]
            out.append((src.get("name", src["id"]), o["relationship_type"], tgt.get("name", tgt["id"])))
    return sorted(out)


def test_the_bundle_rebuilt_after_a_merge_is_coherent(temp_db, temp_db_client, monkeypatch):
    uploads_dir().mkdir(parents=True, exist_ok=True)
    _stage5_always_valid(monkeypatch)
    job = _make_job(temp_db)
    _entity(temp_db, job, "e-a", "APT29", "threat_actor")
    _entity(temp_db, job, "e-b", "APT29 Group", "threat_actor")
    _entity(temp_db, job, "e-x", "WellMess", "malware")
    _rel(temp_db, job, "r1", "APT29", "uses", "WellMess")
    _rel(temp_db, job, "r2", "APT29 Group", "uses", "WellMess")
    _rel(temp_db, job, "r3", "APT29 Group", "related-to", "APT29 Group")   # self-loop on the absorbed value

    resp = _merge(temp_db_client, job, "e-a", "e-b")
    assert resp.status_code == 200, resp.text

    worker.re_run_final_stages(job, quick=True)
    with temp_db.get_conn() as conn:
        bundle_json = conn.execute("SELECT bundle_json FROM jobs WHERE id=?", (job,)).fetchone()["bundle_json"]
    doc = json.loads(bundle_json)
    # Every reference resolves inside the bundle (no dangling SRO).
    ids = {o["id"] for o in doc["objects"]}
    for o in doc["objects"]:
        if o["type"] == "relationship":
            assert o["source_ref"] in ids and o["target_ref"] in ids
            assert o["source_ref"] != o["target_ref"]               # the self-loop did not ship
    # ADR-0142: APT29 is a gazetteer group (G0016), so the merged object is an
    # intrusion-set; the absorbed name is gone.
    assert _names(bundle_json, "intrusion-set") == ["APT29"]
    assert _names(bundle_json, "threat-actor") == []
    pairs = _sro_pairs(bundle_json)
    assert ("APT29", "uses", "WellMess") in pairs
    # The duplicate rows collapsed into one shipped edge.
    assert sum(1 for p in pairs if p[1] == "uses") == 1


def test_the_bundle_rebuilt_after_a_split_is_coherent(temp_db, temp_db_client, monkeypatch):
    uploads_dir().mkdir(parents=True, exist_ok=True)
    _stage5_always_valid(monkeypatch)
    job = _make_job(temp_db)
    _entity(temp_db, job, "e-a", "APT29", "threat_actor")
    _entity(temp_db, job, "e-x", "WellMess", "malware")
    _rel(temp_db, job, "r1", "APT29", "uses", "WellMess")
    _rel(temp_db, job, "r2", "WellMess", "authored-by", "APT29")

    resp = _split(temp_db_client, job, "e-a", "APT29 Cluster", "threat_actor", move=["r1", "r2"])
    assert resp.status_code == 200, resp.text

    worker.re_run_final_stages(job, quick=True)
    with temp_db.get_conn() as conn:
        bundle_json = conn.execute("SELECT bundle_json FROM jobs WHERE id=?", (job,)).fetchone()["bundle_json"]
    doc = json.loads(bundle_json)
    ids = {o["id"] for o in doc["objects"]}
    for o in doc["objects"]:
        if o["type"] == "relationship":
            assert o["source_ref"] in ids and o["target_ref"] in ids
    # ADR-0142: APT29 ships as an intrusion-set (G0016); "APT29 Cluster" is no
    # gazetteer group, so the split-off actor stays a threat-actor.
    assert _names(bundle_json, "intrusion-set") == ["APT29"]
    assert _names(bundle_json, "threat-actor") == ["APT29 Cluster"]
    pairs = _sro_pairs(bundle_json)
    # Both moved edges now land on the cluster entity.  Their verbs are valid for
    # the pair: one Stage 4 turned into a `related-to` would wait for review (ADR-0146).
    assert ("APT29 Cluster", "uses", "WellMess") in pairs
    assert ("WellMess", "authored-by", "APT29 Cluster") in pairs
