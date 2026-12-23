"""A generic `related-to` nobody decided waits for an analyst (#1153, ADR-0146)."""
import json

import pytest

from pipeline import decisions
from pipeline.generic_relations import ASKED, HELD_REASONS, NOT_SUGGESTED, UNKNOWN_VERB, GenericReview, is_generic_hold
from pipeline.stage3_llm import LLMEnrichmentResult, RelationshipExtracted
from pipeline.stage4_stix_mapping import build_stix_bundle
from pipeline.stage4b_graph_completion import InferredEdge

_TEXT = "FooRat is linked to BarLoader. FooRat delivers BazTool. APT99 uses FooRat."


def _llm(*rels) -> LLMEnrichmentResult:
    return LLMEnrichmentResult(
        malware_families=["FooRat", "BarLoader"], tools=["BazTool"], threat_actors=["APT99"],
        relationships=[RelationshipExtracted(source_value=s, relationship_type=v, target_value=t,
                                             evidence_text=_TEXT.split(". ")[0]) for s, v, t in rels])


def _pin(src: str, verb: str, tgt: str) -> dict:
    return {"version": 1, "global": "enforce",
            "rules": [{"src": src, "verb": verb, "tgt": tgt, "mode": "pin", "enabled": True}]}


def _verbs(bundle) -> list[str]:
    return sorted(o.relationship_type for o in bundle.objects if o.type == "relationship")


@pytest.mark.parametrize("verb, origin", [
    ("related-to", ASKED), ("befriends", UNKNOWN_VERB), ("attributed-to", NOT_SUGGESTED)])
def test_each_origin_is_held_with_its_own_reason(verb, origin):
    review = GenericReview()
    bundle = build_stix_bundle([], _llm(("FooRat", verb, "BarLoader"), ("APT99", "uses", "FooRat")), "r",
                               report_text=_TEXT, generic_review=review)
    assert review.held == {0: HELD_REASONS[origin]}
    assert review.shipped == {1}
    assert _verbs(bundle) == ["uses"]


def test_the_three_reasons_are_distinct_and_recognised():
    assert len(set(HELD_REASONS.values())) == 3
    assert all(is_generic_hold(r) for r in HELD_REASONS.values())
    assert not any(is_generic_hold(r) for r in (*decisions.REL_HELD_REASONS, None, ""))


def test_the_ledger_records_each_hold():
    from pipeline.bundle_ledger import MappingLedger
    ledger = MappingLedger()
    build_stix_bundle([], _llm(("FooRat", "related-to", "BarLoader")), "r", report_text=_TEXT,
                      ledger=ledger, generic_review=GenericReview())
    (row,) = ledger.to_dict()["relationships"]
    assert (row["outcome"], row["reason"], row["detail"]) == ("dropped", "held_for_review", HELD_REASONS[ASKED])
    assert row["source_ref"].startswith("malware--") and row["target_ref"].startswith("malware--")


def test_a_decided_row_ships_and_carries_its_undecided_double():
    review = GenericReview(decided=frozenset({1}))
    bundle = build_stix_bundle([], _llm(("FooRat", "related-to", "BarLoader"), ("FooRat", "related-to", "BarLoader")),
                               "r", report_text=_TEXT, generic_review=review)
    assert review.held == {} and _verbs(bundle) == ["related-to"]


@pytest.mark.parametrize("pinned, shipped", [("related-to", "related-to"), ("drops", "drops")])
def test_a_rule_of_the_policy_decides(pinned, shipped):
    review = GenericReview()
    bundle = build_stix_bundle([], _llm(("FooRat", "related-to", "BarLoader")), "r", report_text=_TEXT,
                               relationship_policy=_pin("malware", pinned, "malware"), generic_review=review)
    assert review.held == {} and shipped in _verbs(bundle)


def test_a_disabled_rule_decides_nothing():
    policy = _pin("malware", "related-to", "malware")
    policy["rules"][0]["enabled"] = False
    review = GenericReview()
    build_stix_bundle([], _llm(("FooRat", "related-to", "BarLoader")), "r", report_text=_TEXT,
                      relationship_policy=policy, generic_review=review)
    assert list(review.held) == [0]


@pytest.mark.parametrize("review, expected", [(GenericReview(), 0), (None, 1)])
def test_the_long_distance_model_proposes_no_generic_link(review, expected):
    def infer(src, tgt, _text):
        return InferredEdge(src.id, "related-to", tgt.id, 0.9, _TEXT)
    bundle = build_stix_bundle([], _llm(("APT99", "uses", "FooRat")), "r", report_text=_TEXT,
                               relationship_policy={"completion": {"long_distance": True}},
                               long_distance_infer=infer, generic_review=review)
    found = _verbs(bundle).count("related-to")
    assert found == 0 if expected == 0 else found >= 1


def test_without_a_review_every_row_ships():
    assert _verbs(build_stix_bundle([], _llm(("FooRat", "related-to", "BarLoader")), "r", report_text=_TEXT)) == [
        "related-to"]


# ── Stored rows and rebuilds ─────────────────────────────────────────────────
def _job(db, rows, job_id="job-generic", status="for_review"):
    """A job whose relationships are `rows`: (source, verb, target, accepted, origin, held_reason)."""
    from api.worker import _save_entities
    with db.get_conn() as conn:
        conn.execute("INSERT INTO jobs (id, original_filename, status, report_text, created_at, updated_at) "
                     "VALUES (?,?,?,?,?,?)", (job_id, "r.txt", status, _TEXT, db.now_iso(), db.now_iso()))
        conn.commit()
    _save_entities(job_id, [], _llm(), report_text=_TEXT)
    with db.get_conn() as conn:
        for i, (s, v, t, accepted, origin, held) in enumerate(rows):
            conn.execute("INSERT INTO relationships (id,job_id,source_value,relationship_type,target_value,confidence,"
                         "accepted,evidence_label,decision_origin,held_reason) VALUES (?,?,?,?,?,0.8,?,'reported',?,?)",
                         (f"r{i}", job_id, s, v, t, accepted, origin, held))
        conn.commit()
    return job_id


def _rows(db, job):
    with db.get_conn() as conn:
        return {r["id"]: (r["accepted"], r["decision_origin"], r["held_reason"]) for r in conn.execute(
            "SELECT id, accepted, decision_origin, held_reason FROM relationships WHERE job_id=?", (job,)).fetchall()}


def _built(job, **kwargs):
    from api.worker import re_run_final_stages
    doc = json.loads(re_run_final_stages(job, quick=True, **kwargs))
    return doc, sorted(o["relationship_type"] for o in doc["objects"] if o["type"] == "relationship")


_GENERIC = ("FooRat", "related-to", "BarLoader")


def test_a_rebuild_holds_what_an_earlier_version_shipped(temp_db):
    job = _job(temp_db, [(*_GENERIC, 1, "default", None), ("APT99", "uses", "FooRat", 1, "default", None),
                         ("FooRat", "attributed-to", "BarLoader", 1, "auto_policy", None)])
    doc, verbs = _built(job)
    assert verbs == ["uses"]
    assert _rows(temp_db, job) == {"r0": (None, None, HELD_REASONS[ASKED]), "r1": (1, "default", None),
                                   "r2": (None, None, HELD_REASONS[NOT_SUGGESTED])}
    report = next(o for o in doc["objects"] if o["type"] == "report")
    assert report["x_ctiparsor_review_summary"]["relationships"] == {
        "accepted": 1, "rejected": 0, "pending": 0, "held": 2}
    with temp_db.get_conn() as conn:
        row = conn.execute("SELECT review_revision, bundle_review_revision FROM jobs WHERE id=?", (job,)).fetchone()
    assert row["review_revision"] == row["bundle_review_revision"]   # the bundle is not stale
    # A second build changes nothing more.
    assert _built(job)[1] == ["uses"]


@pytest.mark.parametrize("origin", ["human", "human_bulk", "baseline_stix", "legacy", "inherited"])
def test_a_decided_row_survives_every_rebuild(temp_db, origin):
    job = _job(temp_db, [(*_GENERIC, 1, origin, None)])
    for _ in range(2):
        assert _built(job)[1] == ["related-to"]
    assert _rows(temp_db, job)["r0"] == (1, origin, None)


def test_an_export_on_demand_leaves_the_rows_alone(temp_db):
    from api.worker import build_export_bundle
    job = _job(temp_db, [(*_GENERIC, 1, "default", None)])
    doc = json.loads(build_export_bundle(job, "all")["bundle_json"])
    assert not [o for o in doc["objects"] if o["type"] == "relationship"]
    assert _rows(temp_db, job)["r0"] == (1, "default", None)


@pytest.mark.parametrize("mode", ["reviewed_only", "human_only"])
def test_the_other_export_modes_hold_it_too(temp_db, mode):
    from api.worker import build_export_bundle
    job = _job(temp_db, [(*_GENERIC, 1, "default", None)])
    built = build_export_bundle(job, mode)
    assert "related-to" not in built["bundle_json"]


def test_a_rule_written_later_releases_the_row(temp_db, monkeypatch):
    job = _job(temp_db, [(*_GENERIC, 1, "default", None)])
    assert _built(job)[1] == []
    monkeypatch.setattr("api.worker._load_policy", lambda: _pin("malware", "drops", "malware"))
    assert "drops" in _built(job)[1]
    assert _rows(temp_db, job)["r0"] == (1, "default", None)


def test_a_hold_of_another_stage_is_not_released(temp_db, monkeypatch):
    reason = decisions.REL_HELD_REASONS[0]
    job = _job(temp_db, [(*_GENERIC, None, None, reason)])
    monkeypatch.setattr("api.worker._load_policy", lambda: _pin("malware", "drops", "malware"))
    _built(job)
    assert _rows(temp_db, job)["r0"] == (None, None, reason)


def test_accepting_the_card_ships_the_link(temp_db, temp_db_client):
    job = _job(temp_db, [(*_GENERIC, None, None, HELD_REASONS[ASKED])])
    assert temp_db_client.patch(f"/api/jobs/{job}/relationships/r0", json={"accepted": True}).status_code == 200
    assert _built(job)[1] == ["related-to"]


def test_naming_the_link_is_one_gesture(temp_db, temp_db_client):
    job = _job(temp_db, [(*_GENERIC, None, None, HELD_REASONS[ASKED])])
    answer = temp_db_client.patch(f"/api/jobs/{job}/relationships/r0", json={"relationship_type": "drops"})
    assert answer.status_code == 200 and answer.json()["accepted"] is True
    assert _rows(temp_db, job)["r0"][:2] == (1, "human_bulk")
    assert _built(job)[1] == ["drops"]


@pytest.mark.parametrize("accepted, origin, held, verb", [
    (None, None, decisions.REL_HELD_REASONS[0], "drops"),      # held because the verifier failed
    (0, "human", HELD_REASONS[ASKED], "drops"),                # rejected
    (None, None, HELD_REASONS[UNKNOWN_VERB], "related-to"),    # still no name
])
def test_a_new_verb_decides_nothing_else(temp_db, temp_db_client, accepted, origin, held, verb):
    source, _, target = _GENERIC
    job = _job(temp_db, [(source, "befriends", target, accepted, origin, held)])
    assert temp_db_client.patch(f"/api/jobs/{job}/relationships/r0",
                                json={"relationship_type": verb}).status_code == 200
    assert _rows(temp_db, job)["r0"][:2] == (accepted, origin)


def test_a_group_can_be_rejected_at_once_but_not_accepted(temp_db, temp_db_client):
    held = HELD_REASONS[ASKED]
    job = _job(temp_db, [(*_GENERIC, None, None, held), ("BarLoader", "related-to", "BazTool", None, None, held)])
    url = f"/api/jobs/{job}/relationships/bulk"
    assert temp_db_client.post(url, json={"ids": ["r0", "r1"], "action": "accept"}).json()["updated"] == 0
    assert temp_db_client.post(url, json={"ids": ["r0", "r1"], "action": "reject"}).json()["updated"] == 2


def test_a_run_stores_what_it_held_with_its_bundle(temp_db):
    from api.worker import _finalize_job
    job = _job(temp_db, [(*_GENERIC, 1, "default", None), ("APT99", "uses", "FooRat", 1, "default", None)],
               status="processing")
    held = [(*_GENERIC, HELD_REASONS[ASKED])]
    assert _finalize_job(job, "for_review", None, bundle_json="{}", ledger_json="{}", validation="validated",
                         generic_held=held)
    assert _rows(temp_db, job) == {"r0": (None, None, HELD_REASONS[ASKED]), "r1": (1, "default", None)}
    with temp_db.get_conn() as conn:
        row = conn.execute("SELECT review_revision, bundle_review_revision FROM jobs WHERE id=?", (job,)).fetchone()
    assert row["review_revision"] == row["bundle_review_revision"]


def test_a_discarded_result_holds_nothing(temp_db):
    from api.worker import _finalize_job
    job = _job(temp_db, [(*_GENERIC, 1, "default", None)], status="processing")
    assert not _finalize_job(job, "for_review", "another-worker", bundle_json="{}",
                             generic_held=[(*_GENERIC, HELD_REASONS[ASKED])])
    assert _rows(temp_db, job)["r0"] == (1, "default", None)


def test_a_decision_taken_meanwhile_stands(temp_db):
    from api.worker import _finalize_job
    job = _job(temp_db, [(*_GENERIC, 1, "human", None)], status="processing")
    _finalize_job(job, "for_review", None, bundle_json="{}", generic_held=[(*_GENERIC, HELD_REASONS[ASKED])])
    assert _rows(temp_db, job)["r0"] == (1, "human", None)


@pytest.mark.parametrize("origin, ships", [("inherited", True), ("human", True), ("default", False), (None, False)])
def test_a_run_ships_what_somebody_already_decided(temp_db, mock_llm, sample_cti_text, origin, ships):
    """The run builds its bundle from memory: a decision inherited from the parent report is only in the rows."""
    from api.worker import _WorkerHooks
    from pipeline import orchestrator
    job = _job(temp_db, [(*_GENERIC, 1, origin, None)], status="processing")
    hooks = object.__new__(_WorkerHooks)
    hooks.job_id = job
    assert hooks.decided_relationships() == ({_GENERIC} if ships else set())

    class _Hooks(orchestrator.Hooks):
        def decided_relationships(self):
            return hooks.decided_relationships()

    answer = _llm(_GENERIC)
    answer.relationships[0].evidence_text = _TEXT.split(". ")[0] + "."
    mock_llm.return_value = answer.model_dump_json()
    result = orchestrator.run_document(
        orchestrator.Document(text=f"{_TEXT} {sample_cti_text}", tlp_level="white"),
        orchestrator.RunOptions(disabled=frozenset({"2f"}), verify_relationships=False, verify_ttps=False,
                                consensus=False, document_relations=False, llm_parallelism=1), hooks=_Hooks())
    assert ("related-to" in _verbs(result.bundle)) is ships
    assert bool(result.generic_held) is not ships


def test_the_run_moves_the_held_rows_to_the_review_list():
    from types import SimpleNamespace

    from pipeline.orchestrator import _Run
    result = SimpleNamespace(llm_result=_llm(_GENERIC, ("APT99", "uses", "FooRat")), generic_held=[])
    _Run._hold_generic(SimpleNamespace(r=result), {0: HELD_REASONS[ASKED]})
    assert [r.relationship_type for r in result.llm_result.relationships] == ["uses"]
    assert [(r.source_value, r.reason) for r in result.llm_result.rel_review] == [("FooRat", HELD_REASONS[ASKED])]
    assert result.generic_held == result.llm_result.rel_review
