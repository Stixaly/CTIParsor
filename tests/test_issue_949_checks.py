"""The citation of a named entity that Stage 3t kept: ledger, stored row, rebuild (#949)."""
import json

import pytest

from pipeline.stage3_llm import EntityTypeCheck, LLMEnrichmentResult, _parse_llm_response
from tests.test_stage3b_type_citation import _apply, _raw

_QUOTE = "Flarbul is a custom backdoor."


def test_a_kept_and_a_retyped_entity_have_their_citation():
    result = _apply([_raw("Flarbul", "malware"), _raw("Foo", "malware"), _raw("Bar", "tool")],
                    {("Flarbul", "malware"): ("malware", _QUOTE),
                     ("Foo", "malware"): ("tool", "Foo is an administration tool."),
                     ("Bar", "tool"): ("tool", "not in the report")})
    assert [(c.name, c.claimed_type, c.entity_type, c.quote) for c in result.llm_result.entity_checks] == [
        ("Flarbul", "malware", "malware", _QUOTE), ("Foo", "malware", "tool", "Foo is an administration tool.")]
    assert [h.name for h in result.llm_result.entity_review] == ["Bar"]


def test_the_model_cannot_write_a_check_itself():
    answer = _parse_llm_response(json.dumps({"malware_families": ["Flarbul"], "entity_checks": [
        {"name": "Flarbul", "claimed_type": "malware", "entity_type": "malware", "quote": "made up"}]}))
    assert answer.entity_checks == [] and answer.malware_families == ["Flarbul"]


@pytest.fixture
def job(temp_db, temp_db_client):
    from api import worker
    from tests.test_opencti_export import _add_job
    text = f"{_QUOTE} Zorglub deployed it."
    result = LLMEnrichmentResult(malware_families=["Flarbul"], threat_actors=["Zorglub"], entity_checks=[
        EntityTypeCheck(name="Flarbul", claimed_type="tool", entity_type="malware", quote=_QUOTE)])
    _add_job(temp_db, "j1", report_text=text, llm_result_json=result.model_dump_json())
    worker._save_entities("j1", [], result, report_text=text)
    return temp_db_client


def _rows(client):
    return {e["value"]: e for e in client.get("/api/jobs/j1/entities").json()}


def _checks(temp_db):
    from api import worker
    worker.re_run_final_stages("j1", quick=True)
    with temp_db.get_conn() as conn:
        return json.loads(conn.execute("SELECT bundle_ledger_json FROM jobs WHERE id='j1'").fetchone()[0])


def test_the_row_and_the_rebuilt_ledger_hold_the_citation(temp_db, job):
    rows = _rows(job)
    assert rows["Flarbul"]["type_quote"] == _QUOTE and rows["Zorglub"]["type_quote"] is None
    ledger = _checks(temp_db)
    assert ledger["type_checks"] == [{"name": "Flarbul", "claimed_type": "tool", "entity_type": "malware",
                                      "source": "llm", "quote": _QUOTE}]
    assert not any("changes" in e for e in ledger["entities"])
    assert job.get("/api/jobs/j1/bundle/ledger").json()["type_checks"][0]["quote"] == _QUOTE


def test_a_technique_retyped_as_a_malware_does_not_bring_its_sentence(temp_db, job):
    entity = job.post("/api/jobs/j1/entities", json={"value": "Phishing", "entity_type": "ttp"}).json()
    with temp_db.get_conn() as conn:
        conn.execute("UPDATE entities SET evidence_text='T1566 Phishing' WHERE id=?", (entity["id"],))
        conn.commit()
    retyped = job.patch(f"/api/jobs/j1/entities/{entity['id']}", json={"entity_type": "malware"}).json()
    assert retyped["entity_type"] == "malware" and retyped["type_quote"] is None


@pytest.mark.parametrize("patch", [{"entity_type": "tool"}, {"value": "Flarbul2"}])
def test_the_citation_does_not_follow_a_name_or_a_type_the_analyst_changed(temp_db, job, patch):
    entity = _rows(job)["Flarbul"]
    assert job.patch(f"/api/jobs/j1/entities/{entity['id']}", json={"accepted": True}).json()["type_quote"] == _QUOTE
    assert job.patch(f"/api/jobs/j1/entities/{entity['id']}", json=patch).json()["type_quote"] is None
    assert "type_checks" not in _checks(temp_db)
