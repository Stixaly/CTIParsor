"""score_after_review: the entity layer after review scores the types the layer
annotates, as evaluation.inhouse.score does, so an accepted IoC is not a false
positive of the entities layer (#1583)."""
from types import SimpleNamespace
from uuid import uuid4

from evaluation import review_effort


def _job(db, job_id="job-1583"):
    with db.get_conn() as conn:
        conn.execute(
            "INSERT INTO jobs (id, original_filename, status, report_text, created_at, updated_at) "
            "VALUES (?,?,?,?,?,?)",
            (job_id, "rapport-1583.txt", "for_review", "APT29 used WellMess.", db.now_iso(), db.now_iso()),
        )
        conn.commit()
    return job_id


def _entity(db, job_id, value, etype):
    with db.get_conn() as conn:
        conn.execute(
            "INSERT INTO entities (id, job_id, value, entity_type, context, confidence, accepted, "
            "source, decision_origin) VALUES (?,?,?,?,?,?,?,?,?)",
            (str(uuid4()), job_id, value, etype, "", 0.5, 1, "gliner", None),
        )
        conn.commit()


def test_an_accepted_ioc_is_not_a_false_positive_of_the_entities_layer(temp_db):
    job = _job(temp_db)
    _entity(temp_db, job, "WellMess", "malware")
    _entity(temp_db, job, "192.0.2.1", "ipv4")
    doc = SimpleNamespace(doc_id="rapport-1583", layers=frozenset({"entities"}),
                          gold={"entities": [{"type": "malware", "value": "WellMess"}]})
    with temp_db.get_conn() as conn:
        scored = review_effort.score_after_review(conn, job, doc)
    assert (scored["entities"].tp, scored["entities"].fp, scored["entities"].fn) == (1, 0, 0)
