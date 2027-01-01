"""Decision provenance (ADR-0058): every write of `accepted` says who made it.

Against an isolated PostgreSQL schema (`temp_db`), because `decisions.record`
is one PostgreSQL statement (CTE + UPDATE ... RETURNING + INSERT ... SELECT).
"""
from uuid import uuid4

import pytest

from pipeline import calibration as cal
from pipeline import decisions, promotion


def _job(db, job_id="job-dec"):
    with db.get_conn() as conn:
        conn.execute(
            "INSERT INTO jobs (id, original_filename, status, report_text, created_at, updated_at) "
            "VALUES (?,?,?,?,?,?)",
            (job_id, "r.txt", "for_review", "APT29 used WellMess.", db.now_iso(), db.now_iso()),
        )
        conn.commit()
    return job_id


def _entity(db, job_id, *, value="WellMess", etype="malware", conf=0.5, accepted=None,
            origin=None, source="gliner"):
    eid = str(uuid4())
    with db.get_conn() as conn:
        conn.execute(
            "INSERT INTO entities (id, job_id, value, entity_type, context, confidence, accepted, "
            "source, decision_origin) VALUES (?,?,?,?,?,?,?,?,?)",
            (eid, job_id, value, etype, "", conf, accepted, source, origin),
        )
        conn.commit()
    return eid


def _row(db, eid, table="entities"):
    return db.get_conn().execute(f"SELECT * FROM {table} WHERE id=?", (eid,)).fetchone()


def _journal(db, target_id):
    return db.get_conn().execute(
        "SELECT * FROM review_decisions WHERE target_id=? ORDER BY id", (target_id,),
    ).fetchall()


# ── Migration ────────────────────────────────────────────────────────────────

def test_rows_decided_before_the_column_existed_become_legacy(temp_db):
    # A database deployed before ADR-0058: schema version 5, no decision_origin
    # column, no record of its version (ADR-0077 recognises it at the start).
    from api import migrations as history
    conn = temp_db.get_conn()
    conn.execute_script(f'DROP SCHEMA "{temp_db._PG_SCHEMA}" CASCADE')
    conn.execute_script(f'CREATE SCHEMA "{temp_db._PG_SCHEMA}"')
    for mg in history.load()[:5]:
        for statement in mg.statements:
            conn.execute_script(statement)
    job = _job(temp_db)
    decided, pending = str(uuid4()), str(uuid4())
    for eid, accepted in ((decided, 1), (pending, None)):
        conn.execute("INSERT INTO entities (id, job_id, value, entity_type, accepted) VALUES (?,?,?,?,?)",
                     (eid, job, "WellMess", "malware", accepted))

    temp_db.init_db()   # the start applies version 6 and its backfill, once

    how = {r["version"]: r["how"] for r in conn.execute("SELECT version, how FROM schema_migrations").fetchall()}
    assert {v for v, h in how.items() if h == "recognised"} == {1, 2, 3, 4, 5}
    assert how[6] == "applied"
    assert _row(temp_db, decided)["decision_origin"] == "legacy"
    assert _row(temp_db, pending)["decision_origin"] is None


# ── Entity routes ────────────────────────────────────────────────────────────

def test_patch_accepted_is_a_human_decision_and_is_journaled(temp_db, temp_db_client):
    job = _job(temp_db)
    eid = _entity(temp_db, job)

    resp = temp_db_client.patch(f"/api/jobs/{job}/entities/{eid}", json={"accepted": True})
    assert resp.status_code == 200, resp.text
    assert resp.json()["decision_origin"] == "human"

    row = _row(temp_db, eid)
    assert row["accepted"] == 1 and row["decision_origin"] == "human" and row["decided_at"]
    [line] = _journal(temp_db, eid)
    assert (line["previous"], line["accepted"], line["origin"], line["target_kind"]) == (
        None, 1, "human", "entity")


def test_patch_can_say_bulk_but_never_claim_an_automatic_origin(temp_db, temp_db_client):
    job = _job(temp_db)
    eid = _entity(temp_db, job)

    ok = temp_db_client.patch(f"/api/jobs/{job}/entities/{eid}",
                              json={"accepted": False, "decision_origin": "human_bulk"})
    assert ok.status_code == 200 and _row(temp_db, eid)["decision_origin"] == "human_bulk"

    for origin in ("auto_policy", "default", "legacy", "anything"):
        bad = temp_db_client.patch(f"/api/jobs/{job}/entities/{eid}",
                                   json={"accepted": True, "decision_origin": origin})
        assert bad.status_code == 400, origin
    assert _row(temp_db, eid)["accepted"] == 0


def test_editing_the_value_alone_is_not_a_decision(temp_db, temp_db_client):
    job = _job(temp_db)
    eid = _entity(temp_db, job)
    resp = temp_db_client.patch(f"/api/jobs/{job}/entities/{eid}", json={"value": "WellMail"})
    assert resp.status_code == 200
    row = _row(temp_db, eid)
    assert row["value"] == "WellMail" and row["decision_origin"] is None
    assert _journal(temp_db, eid) == []


def test_patch_on_a_missing_entity_is_404_and_journals_nothing(temp_db, temp_db_client):
    job = _job(temp_db)
    resp = temp_db_client.patch(f"/api/jobs/{job}/entities/nope", json={"accepted": True})
    assert resp.status_code == 404
    assert temp_db.get_conn().execute("SELECT COUNT(*) AS n FROM review_decisions").fetchone()["n"] == 0


def test_accept_pending_and_bulk_are_bulk_decisions(temp_db, temp_db_client):
    job = _job(temp_db)
    a = _entity(temp_db, job, etype="malware")
    b = _entity(temp_db, job, etype="tool")
    c = _entity(temp_db, job, etype="tool")

    resp = temp_db_client.post(f"/api/jobs/{job}/entities/bulk",
                               json={"entity_type": "tool", "action": "reject"})
    assert resp.json()["updated"] == 2
    resp = temp_db_client.post(f"/api/jobs/{job}/entities/accept-pending")
    assert resp.json()["accepted"] == 1

    assert (_row(temp_db, a)["accepted"], _row(temp_db, a)["decision_origin"]) == (1, "human_bulk")
    for eid in (b, c):
        assert (_row(temp_db, eid)["accepted"], _row(temp_db, eid)["decision_origin"]) == (0, "human_bulk")
    assert len(_journal(temp_db, a)) == len(_journal(temp_db, b)) == 1


# ── Auto-accept ──────────────────────────────────────────────────────────────

def test_auto_accept_takes_undecided_rows_at_the_level_and_records_the_policy(temp_db):
    job = _job(temp_db)
    high = _entity(temp_db, job, conf=0.95)
    exact = _entity(temp_db, job, conf=0.90)
    low = _entity(temp_db, job, conf=0.89)
    conn = temp_db.get_conn()

    counts = decisions.apply_auto_accept(conn, job, temp_db.now_iso(), rate=0.0)

    assert counts == {"accepted": 2, "control_sample": 0}
    for eid in (high, exact):
        row = _row(temp_db, eid)
        assert (row["accepted"], row["decision_origin"]) == (1, "auto_policy")
        assert row["policy_version"] == "auto-accept/1 level=0.90 control=0.00"
        [line] = _journal(temp_db, eid)
        assert line["origin"] == "auto_policy" and line["policy_version"] == row["policy_version"]
    assert _row(temp_db, low)["accepted"] is None


def test_auto_accept_never_overrides_an_analyst_reset(temp_db, temp_db_client):
    job = _job(temp_db)
    eid = _entity(temp_db, job, conf=0.99)
    temp_db_client.patch(f"/api/jobs/{job}/entities/{eid}", json={"accepted": None})

    counts = decisions.apply_auto_accept(temp_db.get_conn(), job, temp_db.now_iso(), rate=0.0)

    assert counts["accepted"] == 0
    row = _row(temp_db, eid)
    assert row["accepted"] is None and row["decision_origin"] == "human"


def test_the_control_sample_is_left_pending_and_flagged(temp_db):
    job = _job(temp_db)
    ids = [_entity(temp_db, job, value=f"m{i}", conf=0.95) for i in range(40)]
    conn = temp_db.get_conn()

    counts = decisions.apply_auto_accept(conn, job, temp_db.now_iso(), rate=0.25)

    sampled = [e for e in ids if decisions.in_control_sample(e, 0.25)]
    assert counts == {"accepted": 40 - len(sampled), "control_sample": len(sampled)}
    for eid in ids:
        row = _row(temp_db, eid)
        if eid in sampled:
            assert (row["accepted"], row["control_sample"], row["decision_origin"]) == (None, 1, None)
        else:
            assert (row["accepted"], row["control_sample"]) == (1, 0)

    # A second run changes nothing: sampled rows stay pending, accepted stay accepted.
    assert decisions.apply_auto_accept(conn, job, temp_db.now_iso(), rate=0.25) == {
        "accepted": 0, "control_sample": 0}


def test_control_sample_draw_is_deterministic_and_respects_the_edges():
    ids = [str(uuid4()) for _ in range(2000)]
    assert [decisions.in_control_sample(i, 0.1) for i in ids] == [
        decisions.in_control_sample(i, 0.1) for i in ids]
    share = sum(decisions.in_control_sample(i, 0.1) for i in ids) / len(ids)
    assert 0.07 < share < 0.13
    assert not any(decisions.in_control_sample(i, 0.0) for i in ids)
    assert all(decisions.in_control_sample(i, 1.0) for i in ids)


def test_control_sample_rate_reads_and_clamps_the_environment(monkeypatch):
    monkeypatch.setenv("REVIEW_CONTROL_SAMPLE_RATE", "0.3")
    assert decisions.control_sample_rate() == 0.3
    monkeypatch.setenv("REVIEW_CONTROL_SAMPLE_RATE", "7")
    assert decisions.control_sample_rate() == 1.0
    monkeypatch.setenv("REVIEW_CONTROL_SAMPLE_RATE", "-1")
    assert decisions.control_sample_rate() == 0.0


def test_the_audit_measures_auto_accept_from_confirmed_control_rows(temp_db, temp_db_client):
    job = _job(temp_db)
    ids = [_entity(temp_db, job, value=f"m{i}", conf=0.95, source="cyner") for i in range(4)]
    decisions.apply_auto_accept(temp_db.get_conn(), job, temp_db.now_iso(), rate=1.0)
    temp_db_client.patch(f"/api/jobs/{job}/entities/{ids[0]}", json={"accepted": True})
    temp_db_client.patch(f"/api/jobs/{job}/entities/{ids[1]}", json={"accepted": True})
    temp_db_client.patch(f"/api/jobs/{job}/entities/{ids[2]}", json={"accepted": False})

    data = temp_db_client.get("/api/thresholds").json()

    assert data["auto_accept_audit"] == [{
        "source": "cyner", "entity_type": "malware",
        "sampled": 4, "decided": 3, "confirmed": 2, "precision": 0.6667,
    }]
    assert "control_sample_rate" in data


# ── Readers of decisions ─────────────────────────────────────────────────────

def _seed_curve(db, job, origin):
    """300 gliner/malware decisions whose accept rate rises with the score."""
    rows = []
    for i in range(300):
        conf = 0.40 + 0.5 * i / 300
        rows.append((conf, 1 if i % 10 < (i // 30) else 0))
    with db.get_conn() as conn:
        conn.executemany(
            "INSERT INTO entities (id, job_id, value, entity_type, context, confidence, accepted, "
            "source, decision_origin) VALUES (?,?,?,?,?,?,?,?,?)",
            [(str(uuid4()), job, f"e{i}", "malware", "", c, a, "gliner", origin)
             for i, (c, a) in enumerate(rows)],
        )
        conn.commit()


def test_calibration_ignores_automatic_bulk_and_legacy_decisions(temp_db):
    job = _job(temp_db)
    _seed_curve(temp_db, job, "human")
    conn = temp_db.get_conn()
    [before] = cal.calibrate(conn, target_precision=0.9, min_samples=100)

    # The page's old behaviour: a flood of accepts above 0.9, labelled every way
    # a non-analyst accept can be.
    for origin in ("auto_policy", "human_bulk", "legacy", "default"):
        for i in range(200):
            _entity(temp_db, job, value=f"{origin}{i}", conf=0.95, accepted=1, origin=origin)
    [after] = cal.calibrate(conn, target_precision=0.9, min_samples=100)

    assert after.as_dict() == before.as_dict()
    assert cal.excluded_decisions(conn) == {
        "auto_policy": 200, "human_bulk": 200, "legacy": 200, "default": 200}

    widened = cal.calibrate(conn, target_precision=0.9, min_samples=100,
                            origins=cal.decision_origins(include_bulk=True))
    assert widened[0].sample_size == before.sample_size + 200


def test_recalibrate_route_reports_what_it_set_aside(temp_db, temp_db_client):
    job = _job(temp_db)
    _seed_curve(temp_db, job, "human")
    _entity(temp_db, job, conf=0.95, accepted=1, origin="auto_policy")

    data = temp_db_client.post("/api/thresholds/recalibrate", json={}).json()

    assert data["origins"] == ["human"]
    assert data["excluded_by_origin"] == {"auto_policy": 1}
    both = temp_db_client.post("/api/thresholds/recalibrate",
                               json={"include_bulk": True, "include_legacy": True}).json()
    assert both["origins"] == ["human", "human_bulk", "legacy"]


@pytest.mark.parametrize(("origin", "counts"), [
    ("human", True), ("human_bulk", True),
    ("auto_policy", False), ("legacy", False), ("default", False), ("propagated", False),
])
def test_only_analyst_accepts_count_toward_promotion(temp_db, origin, counts):
    for j in ("j1", "j2", "j3"):
        _job(temp_db, j)
        _entity(temp_db, j, value="Sunspotter", etype="malware", conf=0.9, accepted=1,
                origin=origin, source="llm")

    decided = promotion.load_decisions(temp_db.get_conn())

    assert (len(decided) == 3) is counts


def test_a_legacy_reject_still_counts_toward_deny(temp_db):
    for j in ("j1", "j2", "j3"):
        _job(temp_db, j)
        _entity(temp_db, j, value="Microsoft", etype="threat_actor", accepted=0, origin="legacy",
                source="cyner")
    [c] = promotion.compute_candidates(promotion.load_decisions(temp_db.get_conn()))
    assert (c.action, c.rejected_count) == ("deny", 3)


# ── Relationships and the worker's own writes ────────────────────────────────

def test_relationship_create_and_patch_are_human_decisions(temp_db, temp_db_client):
    job = _job(temp_db)
    created = temp_db_client.post(
        f"/api/jobs/{job}/relationships",
        json={"source_value": "APT29", "relationship_type": "uses", "target_value": "WellMess"},
    ).json()
    assert created["decision_origin"] == "human"
    assert [line["accepted"] for line in _journal(temp_db, created["id"])] == [1]

    resp = temp_db_client.patch(f"/api/jobs/{job}/relationships/{created['id']}",
                                json={"accepted": False})
    assert resp.status_code == 200 and resp.json()["decision_origin"] == "human"
    assert [(line["previous"], line["accepted"]) for line in _journal(temp_db, created["id"])] == [
        (None, 1), (1, 0)]
    assert temp_db_client.patch(
        f"/api/jobs/{job}/relationships/{created['id']}",
        json={"accepted": True, "decision_origin": "auto_policy"},
    ).status_code == 400


def test_pipeline_relationships_are_accepted_by_default_not_by_anyone(temp_db):
    from api import worker
    from models.schemas import EvidenceLabel
    from pipeline.stage3_llm import LLMEnrichmentResult, RelationshipExtracted

    job = _job(temp_db)
    worker._save_entities(job, [], LLMEnrichmentResult(relationships=[RelationshipExtracted(
        source_value="APT29", relationship_type="uses", target_value="WellMess",
        confidence=0.9, evidence_text="APT29 used WellMess.", evidence_label=EvidenceLabel.OBSERVED,
    )]))

    row = temp_db.get_conn().execute(
        "SELECT accepted, decision_origin FROM relationships WHERE job_id=?", (job,)).fetchone()
    assert (row["accepted"], row["decision_origin"]) == (1, "default")


def test_worker_auto_accept_hook_never_fails_the_job(temp_db, monkeypatch):
    from api import worker

    def boom(*a, **k):
        raise RuntimeError("store down")

    monkeypatch.setattr("pipeline.decisions.apply_auto_accept", boom)
    worker._apply_auto_accept("no-such-job")   # logs, does not raise


def test_a_reset_to_pending_is_not_a_verdict_in_the_audit(temp_db, temp_db_client):
    """Accept one control row, reset another to pending: the only verdict is
    positive, so precision is 1.0 over 1 decided row, not 0.5 over 2."""
    job = _job(temp_db)
    a = _entity(temp_db, job, value="m1", conf=0.95, source="cyner")
    b = _entity(temp_db, job, value="m2", conf=0.95, source="cyner")
    decisions.apply_auto_accept(temp_db.get_conn(), job, temp_db.now_iso(), rate=1.0)
    temp_db_client.patch(f"/api/jobs/{job}/entities/{a}", json={"accepted": True})
    temp_db_client.patch(f"/api/jobs/{job}/entities/{b}", json={"accepted": True})
    temp_db_client.patch(f"/api/jobs/{job}/entities/{b}", json={"accepted": None})

    [row] = decisions.auto_accept_audit(temp_db.get_conn())
    assert (row["sampled"], row["decided"], row["confirmed"], row["precision"]) == (2, 1, 1, 1.0)


def test_deleting_a_report_keeps_its_decision_journal(temp_db, temp_db_client):
    job = _job(temp_db)
    eid = _entity(temp_db, job)
    temp_db_client.patch(f"/api/jobs/{job}/entities/{eid}", json={"accepted": True})
    with temp_db.get_conn() as conn:
        conn.execute("DELETE FROM jobs WHERE id=?", (job,))
        conn.commit()
    assert _row(temp_db, eid) is None                  # the entity went with the job
    assert [line["origin"] for line in _journal(temp_db, eid)] == ["human"]   # its history did not


def test_the_llms_names_wait_for_an_analyst(temp_db):
    """Audit B 8.3.6: the LLM's names were stored at 0.9, the auto-accept level,
    so each was accepted as if 90 % sure without anything measuring it.  They
    now stay pending (and ship, as pending rows do); a detector's name at its
    own confidence is still accepted."""
    from api import worker
    from models.schemas import EntityType, RawEntity
    from pipeline.stage3_llm import LLMEnrichmentResult

    job = _job(temp_db)
    gazetteer = RawEntity(value="WellMess", entity_type=EntityType.MALWARE, confidence=0.92,
                          source="gazetteer")
    worker._save_entities(job, [gazetteer], LLMEnrichmentResult(
        malware_families=["BlackLoader"], threat_actors=["APT29"], tools=["Rclone"],
        campaign_name="Operation Example"))
    conn = temp_db.get_conn()
    decisions.apply_auto_accept(conn, job, temp_db.now_iso(), rate=0.0)
    rows = {r["value"]: (r["source"], r["confidence"], r["accepted"]) for r in conn.execute(
        "SELECT value, source, confidence, accepted FROM entities WHERE job_id=?", (job,))}
    for name in ("BlackLoader", "APT29", "Rclone", "Operation Example"):
        assert rows[name] == ("llm", worker.LLM_NAME_CONFIDENCE, None), name
    assert worker.LLM_NAME_CONFIDENCE < decisions.AUTO_ACCEPT_LEVEL
    assert rows["WellMess"][2] == 1
    shipped = {r["value"] for r in conn.execute(
        f"SELECT value FROM entities WHERE job_id=? AND {decisions.SHIPS}", (job,))}
    assert {"BlackLoader", "APT29", "Rclone", "Operation Example", "WellMess"} <= shipped


def test_a_non_finite_control_sample_rate_is_the_default_issue_886(monkeypatch):
    for raw in ("nan", "inf"):
        monkeypatch.setenv("REVIEW_CONTROL_SAMPLE_RATE", raw)
        assert decisions.control_sample_rate() == 0.10


def test_a_failed_record_rolls_back_the_control_marks_issue_887(temp_db, monkeypatch):
    # The control sample is marked before record() runs: when record() fails,
    # the marks go too, so no row stays flagged as a sample it never was (#887).
    from api import worker
    monkeypatch.setenv("REVIEW_CONTROL_SAMPLE_RATE", "1.0")
    job = _job(temp_db, "job-887")
    eid = _entity(temp_db, job, value="m1", conf=0.95, source="cyner")

    def boom(*a, **k):
        raise RuntimeError("journal down")

    monkeypatch.setattr(decisions, "record", boom)
    worker._apply_auto_accept(job)   # logs, does not raise
    assert _row(temp_db, eid)["control_sample"] == 0


def test_a_3t_held_entity_row_is_pending_held_and_ships_only_once_accepted(temp_db):
    """Issue #949 / ADR-0082: a named-entity candidate Stage 3t could not type
    with a citation is stored by the worker as a pending row with its
    held_reason.  It does not ship (decisions.SHIPS), auto-accept skips it,
    and only a one-card human accept ships it."""
    from api import worker
    from pipeline.stage3_llm import EntityTypeReview, LLMEnrichmentResult

    job = _job(temp_db, "job-949")
    result = LLMEnrichmentResult(
        malware_families=["WellMess"],                      # verified, ships as pending
        entity_review=[EntityTypeReview(name="Flarbul", entity_type="malware",
                                        source="llm", reason="quote not found in the text",
                                        quote="Flarbul is described elsewhere.")],
    )
    worker._save_entities(job, [], result)
    conn = temp_db.get_conn()
    rows = {r["value"]: r for r in conn.execute(
        "SELECT value, accepted, held_reason, decision_origin FROM entities WHERE job_id=?", (job,))}
    assert set(rows) == {"WellMess", "Flarbul"}
    assert rows["Flarbul"]["held_reason"] == "quote not found in the text"
    assert rows["Flarbul"]["accepted"] is None and rows["Flarbul"]["decision_origin"] is None

    shipped = {r["value"] for r in conn.execute(
        f"SELECT value FROM entities WHERE job_id=? AND {decisions.SHIPS}", (job,))}
    withheld = {r["value"] for r in conn.execute(
        f"SELECT value FROM entities WHERE job_id=? AND {decisions.WITHHELD}", (job,))}
    assert "WellMess" in shipped and "Flarbul" not in shipped
    assert "Flarbul" in withheld

    # Auto-accept never touches a held row, whatever its confidence.
    decisions.apply_auto_accept(conn, job, temp_db.now_iso(), rate=0.0)
    assert _row_by_value(temp_db, job, "Flarbul")["accepted"] is None

    # One card at a time: a human accept ships it (ADR-0082 §5).
    eid = _row_by_value(temp_db, job, "Flarbul")["id"]
    n = decisions.record(conn, "entity", "id=?", (eid,), accepted=True,
                         origin=decisions.HUMAN, decided_at=temp_db.now_iso())
    conn.commit()
    assert n == 1
    shipped = {r["value"] for r in conn.execute(
        f"SELECT value FROM entities WHERE job_id=? AND {decisions.SHIPS}", (job,))}
    assert "Flarbul" in shipped


def _row_by_value(db, job_id, value):
    return db.get_conn().execute(
        "SELECT * FROM entities WHERE job_id=? AND value=?", (job_id, value)).fetchone()


# ── No-op writes and bulk scope="all" origin preservation (#1875) ────────────

def _mark_bundle_fresh(db, job_id):
    """Set bundle_review_revision to the current review_revision so bundle_stale starts False."""
    with db.get_conn() as conn:
        rev = conn.execute("SELECT review_revision FROM jobs WHERE id=?", (job_id,)).fetchone()["review_revision"]
        conn.execute("UPDATE jobs SET bundle_review_revision=? WHERE id=?", (rev, job_id))
        conn.commit()
    return rev


def _relationship(db, job_id, *, src="APT29", rel="uses", tgt="WellMess", accepted=1, origin="default"):
    rid = str(uuid4())
    with db.get_conn() as conn:
        conn.execute(
            "INSERT INTO relationships (id, job_id, source_value, relationship_type, target_value, "
            "confidence, accepted, decision_origin) VALUES (?,?,?,?,?,?,?,?)",
            (rid, job_id, src, rel, tgt, 0.9, accepted, origin),
        )
        conn.commit()
    return rid


def test_patch_noop_writes_no_journal_row_and_keeps_bundle_fresh_issue_1875(temp_db, temp_db_client):
    job = _job(temp_db, "job-1875-noop")
    eid = _entity(temp_db, job, value="WellMess", accepted=1, origin="human")
    rev = _mark_bundle_fresh(temp_db, job)

    resp = temp_db_client.patch(f"/api/jobs/{job}/entities/{eid}", json={"accepted": True})
    assert resp.status_code == 200, resp.text
    assert resp.json()["accepted"] is True and resp.json()["decision_origin"] == "human"
    assert _journal(temp_db, eid) == []

    status = temp_db_client.get(f"/api/jobs/{job}/bundle/status").json()
    assert status["review_revision"] == rev
    assert status["bundle_stale"] is False

    # A single-card human_bulk PATCH with unchanged accepted also leaves human origin alone.
    resp_bulk = temp_db_client.patch(
        f"/api/jobs/{job}/entities/{eid}",
        json={"accepted": True, "decision_origin": "human_bulk"},
    )
    assert resp_bulk.status_code == 200, resp_bulk.text
    row = _row(temp_db, eid)
    assert (row["accepted"], row["decision_origin"]) == (1, "human")
    assert _journal(temp_db, eid) == []
    assert temp_db_client.get(f"/api/jobs/{job}/bundle/status").json()["review_revision"] == rev


def test_single_patch_confirms_auto_policy_once_then_noop_issue_1875(temp_db, temp_db_client):
    job = _job(temp_db, "job-1875-auto")
    eid = _entity(temp_db, job, value="WellMess", conf=0.95)
    decisions.apply_auto_accept(temp_db.get_conn(), job, temp_db.now_iso(), rate=0.0)
    assert len(_journal(temp_db, eid)) == 1
    assert _row(temp_db, eid)["decision_origin"] == "auto_policy"

    # A single-card human_bulk PATCH with unchanged accepted must not overwrite auto_policy.
    rev_before = _mark_bundle_fresh(temp_db, job)
    skipped = temp_db_client.patch(
        f"/api/jobs/{job}/entities/{eid}",
        json={"accepted": True, "decision_origin": "human_bulk"},
    )
    assert skipped.status_code == 200, skipped.text
    assert _row(temp_db, eid)["decision_origin"] == "auto_policy"
    assert len(_journal(temp_db, eid)) == 1
    assert temp_db_client.get(f"/api/jobs/{job}/bundle/status").json()["review_revision"] == rev_before

    # Explicit single-card human confirmation records once (auto_policy -> human).
    first = temp_db_client.patch(f"/api/jobs/{job}/entities/{eid}", json={"accepted": True})
    assert first.status_code == 200, first.text
    row = _row(temp_db, eid)
    assert (row["accepted"], row["decision_origin"], row["policy_version"]) == (1, "human", None)
    assert len(_journal(temp_db, eid)) == 2
    rev_after = _mark_bundle_fresh(temp_db, job)
    assert rev_after > rev_before

    # Repeating the identical human confirmation is a no-op.
    second = temp_db_client.patch(f"/api/jobs/{job}/entities/{eid}", json={"accepted": True})
    assert second.status_code == 200, second.text
    assert len(_journal(temp_db, eid)) == 2
    status = temp_db_client.get(f"/api/jobs/{job}/bundle/status").json()
    assert status["review_revision"] == rev_after
    assert status["bundle_stale"] is False


def test_bulk_entities_scope_all_accept_preserves_existing_origins_issue_1875(temp_db, temp_db_client):
    job = _job(temp_db, "job-1875-bulk-accept")
    e1 = _entity(temp_db, job, value="M1", etype="malware", accepted=1, origin="human")
    e2 = _entity(temp_db, job, value="M2", etype="malware", accepted=1, origin="auto_policy")
    e3 = _entity(temp_db, job, value="M3", etype="malware", accepted=0, origin="human")
    e4 = _entity(temp_db, job, value="M4", etype="malware", accepted=None, origin=None)
    _mark_bundle_fresh(temp_db, job)

    resp = temp_db_client.post(
        f"/api/jobs/{job}/entities/bulk",
        json={"entity_type": "malware", "action": "accept", "scope": "all"},
    )
    assert resp.status_code == 200, resp.text
    assert resp.json()["updated"] == 2

    r1, r2, r3, r4 = (_row(temp_db, eid) for eid in (e1, e2, e3, e4))
    assert (r1["accepted"], r1["decision_origin"]) == (1, "human")
    assert (r2["accepted"], r2["decision_origin"]) == (1, "auto_policy")
    assert decisions.review_class(r2) == decisions.REVIEW_AUTOMATIC
    assert (r3["accepted"], r3["decision_origin"]) == (1, "human_bulk")
    assert (r4["accepted"], r4["decision_origin"]) == (1, "human_bulk")
    assert _journal(temp_db, e1) == []
    assert _journal(temp_db, e2) == []
    assert len(_journal(temp_db, e3)) == 1
    assert len(_journal(temp_db, e4)) == 1

    # HUMAN_ONLY export predicate must still exclude e2 (auto_policy).
    human_only_ids = {
        r["id"]
        for r in temp_db.get_conn().execute(
            f"SELECT id FROM entities WHERE job_id=? AND {decisions.HUMAN_ONLY}", (job,)
        ).fetchall()
    }
    assert e2 not in human_only_ids
    assert {e1, e3, e4} == human_only_ids

    # Repeating bulk accept scope="all" is a pure no-op and keeps the bundle fresh.
    rev = _mark_bundle_fresh(temp_db, job)
    again = temp_db_client.post(
        f"/api/jobs/{job}/entities/bulk",
        json={"entity_type": "malware", "action": "accept", "scope": "all"},
    )
    assert again.status_code == 200, again.text
    assert again.json()["updated"] == 0
    assert len(_journal(temp_db, e1)) == 0
    assert len(_journal(temp_db, e2)) == 0
    assert len(_journal(temp_db, e3)) == 1
    assert len(_journal(temp_db, e4)) == 1
    status = temp_db_client.get(f"/api/jobs/{job}/bundle/status").json()
    assert status["review_revision"] == rev
    assert status["bundle_stale"] is False


def test_bulk_entities_scope_all_reject_and_reset_noop_issue_1875(temp_db, temp_db_client):
    job = _job(temp_db, "job-1875-bulk-rr")
    rej_h = _entity(temp_db, job, value="R1", etype="tool", accepted=0, origin="human")
    rej_a = _entity(temp_db, job, value="R2", etype="tool", accepted=0, origin="auto_policy")
    rev = _mark_bundle_fresh(temp_db, job)

    # Already-rejected rows are untouched by bulk reject scope="all".
    r_rej = temp_db_client.post(
        f"/api/jobs/{job}/entities/bulk",
        json={"entity_type": "tool", "action": "reject", "scope": "all"},
    )
    assert r_rej.status_code == 200 and r_rej.json()["updated"] == 0
    assert (_row(temp_db, rej_h)["decision_origin"], _row(temp_db, rej_a)["decision_origin"]) == (
        "human", "auto_policy",
    )
    assert _journal(temp_db, rej_h) == [] and _journal(temp_db, rej_a) == []
    assert temp_db_client.get(f"/api/jobs/{job}/bundle/status").json()["review_revision"] == rev

    # Already-pending rows (including analyst reset) are untouched by bulk reset scope="all".
    pen_u = _entity(temp_db, job, value="P1", etype="campaign", accepted=None, origin=None)
    pen_h = _entity(temp_db, job, value="P2", etype="campaign", accepted=None, origin="human")
    rev_p = _mark_bundle_fresh(temp_db, job)

    r_rst = temp_db_client.post(
        f"/api/jobs/{job}/entities/bulk",
        json={"entity_type": "campaign", "action": "reset", "scope": "all"},
    )
    assert r_rst.status_code == 200 and r_rst.json()["updated"] == 0
    assert (_row(temp_db, pen_u)["decision_origin"], _row(temp_db, pen_h)["decision_origin"]) == (
        None, "human",
    )
    assert _journal(temp_db, pen_u) == [] and _journal(temp_db, pen_h) == []
    assert temp_db_client.get(f"/api/jobs/{job}/bundle/status").json()["review_revision"] == rev_p


def test_relationship_patch_noop_and_bulk_preserves_human_issue_1875(temp_db, temp_db_client):
    job = _job(temp_db, "job-1875-rel")
    r_human = _relationship(temp_db, job, src="APT29", tgt="M1", accepted=1, origin="human")
    r_default = _relationship(temp_db, job, src="APT29", tgt="M2", accepted=1, origin="default")
    r_bulk = _relationship(temp_db, job, src="APT29", tgt="M3", accepted=1, origin="human_bulk")
    rev = _mark_bundle_fresh(temp_db, job)

    # Single-card human PATCH no-op returns 200, writes no journal row, keeps bundle fresh.
    resp = temp_db_client.patch(f"/api/jobs/{job}/relationships/{r_human}", json={"accepted": True})
    assert resp.status_code == 200, resp.text
    assert _journal(temp_db, r_human) == []
    status = temp_db_client.get(f"/api/jobs/{job}/bundle/status").json()
    assert status["review_revision"] == rev and status["bundle_stale"] is False

    # Single-card human_bulk PATCH with unchanged accepted keeps human origin.
    resp_hb = temp_db_client.patch(
        f"/api/jobs/{job}/relationships/{r_human}",
        json={"accepted": True, "decision_origin": "human_bulk"},
    )
    assert resp_hb.status_code == 200, resp_hb.text
    assert _row(temp_db, r_human, table="relationships")["decision_origin"] == "human"
    assert _journal(temp_db, r_human) == []
    assert temp_db_client.get(f"/api/jobs/{job}/bundle/status").json()["review_revision"] == rev

    # Bulk accept preserves human and skips human_bulk, while still converting default -> human_bulk.
    bulk = temp_db_client.post(
        f"/api/jobs/{job}/relationships/bulk",
        json={"ids": [r_human, r_default, r_bulk], "action": "accept"},
    )
    assert bulk.status_code == 200, bulk.text
    assert bulk.json()["updated"] == 1
    assert _row(temp_db, r_human, table="relationships")["decision_origin"] == "human"
    assert _row(temp_db, r_bulk, table="relationships")["decision_origin"] == "human_bulk"
    assert _row(temp_db, r_default, table="relationships")["decision_origin"] == "human_bulk"
    assert _journal(temp_db, r_human) == []
    assert _journal(temp_db, r_bulk) == []
    assert len(_journal(temp_db, r_default)) == 1

