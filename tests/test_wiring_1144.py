"""Stage 3i in a run: the exported relationship carries its evidence, the unsupported one waits (#1144)."""
from __future__ import annotations

import json

import pytest

from pipeline import orchestrator
from pipeline.funnel import stage_volumes
from pipeline.ioc_attribution import UNSUPPORTED
from pipeline.stage3_llm import (
    IoCAssociation,
    LLMEnrichmentResult,
    extraction_response_schema,
    extraction_response_schema_no_rels,
)

MD5, MD5_B = "0c245b2700e9417c0e1cbfd0f8d1aa70", "9ec8468dd4a81b0b35c499b31e67375e"


@pytest.fixture
def run(mock_llm, sample_cti_text):
    def _run(**options):
        mock_llm.return_value = LLMEnrichmentResult(
            malware_families=["FooRat", "BarLoader"],
            ioc_associations=[IoCAssociation(ioc_value=MD5, malware_name="FooRat"),
                              IoCAssociation(ioc_value=MD5_B, malware_name="BarLoader", evidence_basis="row",
                                             evidence_text="invented by the model", evidence_line=1)],
        ).model_dump_json()
        text = (f"{sample_cti_text}\n\nFooRat and BarLoader ran on the same servers.\n\n"
                f"{MD5} FooRat\n\nHashes\n{MD5_B}\n")
        opts = {"disabled": frozenset({"2f"}), "verify_relationships": False, "verify_ttps": False,
                "consensus": False, "document_relations": False, "llm_parallelism": 1, **options}
        return orchestrator.run_document(orchestrator.Document(text=text, tlp_level="white"),
                                         orchestrator.RunOptions(**opts))
    return _run


def _indicates(result) -> dict[str, object]:
    names = {o.id: o.name for o in result.bundle.objects if o.type in ("malware", "indicator")}
    return {names[o.source_ref].rsplit(" ", 1)[-1]: o for o in result.bundle.objects
            if o.type == "relationship" and o.relationship_type == "indicates"}


def test_the_exported_link_carries_its_row_and_the_unsupported_one_is_held(run):
    result = run()
    edges = _indicates(result)
    assert edges[MD5].x_evidence_text == f"{MD5} FooRat" and edges[MD5].x_evidence_label == "reported"
    assert MD5_B not in edges
    held = [(h.source_value, h.target_value, h.reason) for h in result.llm_result.rel_review]
    assert held == [(MD5_B, "BarLoader", UNSUPPORTED)]
    assert any(o.type == "indicator" and MD5_B in o.pattern for o in result.bundle.objects), "the value still ships"
    info = result.ledger["objects"][edges[MD5].id] if isinstance(result.ledger, dict) \
        else result.ledger.to_dict()["objects"][edges[MD5].id]
    assert info["basis"] == "row" and info["evidence_line"] > 1
    stage = next(s for s in result.stage_report() if s["stage"] == "3i")
    assert stage["status"] == "ran" and stage["counts"]["held"] == 1


def test_with_the_stage_off_the_associations_ship_as_before(run):
    edges = _indicates(run(disabled=frozenset({"2f", "3i"})))
    assert {MD5, MD5_B} <= set(edges) and "x_evidence_text" not in edges[MD5]


@pytest.mark.parametrize("schema", [extraction_response_schema, extraction_response_schema_no_rels])
def test_the_model_is_never_asked_for_the_evidence(schema):
    item = schema()["properties"]["ioc_associations"]["items"]
    assert not {"evidence_basis", "evidence_text", "evidence_line"} & {*item["properties"], *item.get("required", [])}


def test_the_funnel_counts_what_the_stage_held(run):
    row = next(r for r in stage_volumes(run().stage_report()) if r["stage"] == "3i")
    assert row["removed"] == {"held_for_review": 1}


@pytest.mark.parametrize("accepted, ships", [(None, False), (0, False), (1, True)])
def test_a_rebuild_ships_the_held_link_only_once_accepted(run, temp_db, accepted, ships):
    from api.worker import _save_entities, re_run_final_stages

    result = run()
    with temp_db.get_conn() as conn:
        conn.execute("INSERT INTO jobs (id, original_filename, status, report_text, llm_result_json, created_at, "
                     "updated_at) VALUES ('job-3i', 'r.txt', 'for_review', ?, ?, ?, ?)",
                     (result.text, result.llm_result.model_dump_json(), temp_db.now_iso(), temp_db.now_iso()))
        conn.commit()
    _save_entities("job-3i", result.entities, result.llm_result, report_text=result.text)
    with temp_db.get_conn() as conn:
        rows = conn.execute("SELECT id, accepted, held_reason FROM relationships WHERE job_id='job-3i'").fetchall()
        assert [(r["accepted"], r["held_reason"]) for r in rows] == [(None, UNSUPPORTED)]
        if accepted is not None:
            conn.execute("UPDATE relationships SET accepted=?, decision_origin='human' WHERE id=?",
                         (accepted, rows[0]["id"]))
        conn.commit()
    bundle = json.loads(re_run_final_stages("job-3i", quick=True))
    kinds = {o["id"]: o for o in bundle["objects"]}
    links = [(kinds[o["source_ref"]], kinds[o["target_ref"]]["name"], o) for o in bundle["objects"]
             if o["type"] == "relationship" and o["relationship_type"] == "indicates"]
    by_hash = {MD5 if MD5 in s["pattern"] else MD5_B: (name, rel) for s, name, rel in links if s["type"] == "indicator"}
    assert len(links) == len(by_hash) and (MD5_B in by_hash) is ships
    assert by_hash[MD5][1]["x_evidence_text"] == f"{MD5} FooRat", "the evidence survives the rebuild"
    assert any(o["type"] == "indicator" and MD5_B in o["pattern"] for o in bundle["objects"])
