"""From the text of a report to the bundle: a relationship that rests on "the group" (#951, #1332, asked by #960).

Stage 3 and Stage 3d run for real, with an answer written here in place of the model's.  Then the worker stores the
result and builds the bundle again from the database, as after a review."""
import json

from models.schemas import EntityType, RawEntity
from pipeline import decisions, stage3_llm

QUOTE = "The group deployed Flarbul against ministries."
ONE = f"APT29 is a threat actor. {QUOTE}"
TWO = f"APT29 and Turla are threat actors. {QUOTE}"
JOB = "j1"


def _actors(*names):
    return [*(RawEntity(value=n, entity_type=EntityType.THREAT_ACTOR, source="gazetteer") for n in names),
            RawEntity(value="Flarbul", entity_type=EntityType.MALWARE, source="gazetteer")]


def _chain(db, monkeypatch, text, actors):
    """(prompts of 3d, rows of the database, relationships of the rebuilt bundle)."""
    from api import worker
    from api.paths import output_dir, uploads_dir
    asked = []

    def llm(system, user, *args, **kwargs):
        if "verified=true" in system:
            asked.append(system + user)
            return json.dumps([{"n": 1, "verified": True, "quote": QUOTE, "context": "statement"}])
        return json.dumps({"threat_actors": list(actors), "malware_families": ["Flarbul"], "relationships": [
            {"source_value": "APT29", "relationship_type": "uses", "target_value": "Flarbul", "confidence": 0.95,
             "evidence_text": QUOTE, "evidence_label": "observed"}]})

    monkeypatch.setenv("COREF_RESOLUTION", "local")
    monkeypatch.setattr(stage3_llm, "_provider_ready", lambda *a, **k: True)
    monkeypatch.setattr(stage3_llm, "_call_llm", llm)
    result = stage3_llm.enrich_chunk(text, [], gazetteer_entities=_actors(*actors), verify_rels=True,
                                        verify_ttps_on=False)
    uploads_dir().mkdir(parents=True)
    output_dir().mkdir(parents=True)
    ts = db.now_iso()
    with db.get_conn() as conn:
        conn.execute("INSERT INTO jobs (id, original_filename, status, report_text, created_at, updated_at) "
                     "VALUES (?,?,?,?,?,?)", (JOB, "report.txt", "for_review", text, ts, ts))
        conn.commit()
    worker._save_entities(JOB, _actors(*actors), result, report_text=text)
    with db.get_conn() as conn:
        rows = [dict(r) for r in conn.execute("SELECT * FROM relationships WHERE job_id=?", (JOB,)).fetchall()]
    objects = json.loads(worker.re_run_final_stages(JOB, quick=True, publish=False))["objects"]
    return asked, rows, [o for o in objects if o["type"] == "relationship" and o["relationship_type"] == "uses"]


def test_one_possible_group_is_told_to_3d_stored_and_shipped(temp_db, monkeypatch):
    asked, [row], [edge] = _chain(temp_db, monkeypatch, ONE, ["APT29"])
    assert len(asked) == 1 and '- "the group" = "APT29"' in asked[0]
    assert not row["held_reason"]
    [note] = json.loads(row["coref_chain_json"])
    assert (note["surface"], note["resolves_to"]) == ("The group", "APT29")
    [shipped] = edge["x_coref_chain"]
    assert (shipped["surface"], shipped["resolves_to"], edge["x_evidence_text"]) == ("The group", "APT29", QUOTE)


def test_two_possible_groups_wait_for_a_person_although_3d_said_yes(temp_db, monkeypatch):
    asked, [row], edges = _chain(temp_db, monkeypatch, TWO, ["APT29", "Turla"])
    assert len(asked) == 1 and '- "the group" = "APT29"' not in asked[0]
    assert row["held_reason"] == decisions.AMBIGUOUS_REFERENCE_REASON and row["accepted"] is None
    [note] = json.loads(row["coref_chain_json"])
    assert not note["resolves_to"] and set(note["candidates"]) == {"APT29", "Turla"}
    assert edges == []
