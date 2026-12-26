"""The chosen passage under a canonical name (#1396), and the races of a review write (#1568, #1572)."""
from __future__ import annotations

import threading
import time
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

import api.db as db
from pipeline.aliases import canonical_name

REPORT = (
    "OilRig was seen in May. Snake was named too.\n\n"
    "Later the crew came back. The group known as OilRig used Snake again in June.\n\n"
    "Snake left in July."
)


@pytest.fixture()
def client(temp_db):
    from api.main import app

    with TestClient(app) as c:
        yield c


@pytest.fixture()
def job(temp_db) -> str:
    job_id, now = str(uuid4()), db.now_iso()
    with db.get_conn() as conn:
        conn.execute("INSERT INTO jobs (id, original_filename, status, report_text, created_at, updated_at) "
                     "VALUES (?, 'r.txt', 'for_review', ?, ?, ?)", (job_id, REPORT, now, now))
    return job_id


def _create(client, job: str, value: str, etype: str, text: str, nth: int) -> tuple[int, int]:
    """An accepted entity made from the nth occurrence of `text`; the span it was read at."""
    start = -1
    for _ in range(nth + 1):
        start = REPORT.index(text, start + 1)
    made = client.post(f"/api/jobs/{job}/entities", json={
        "value": value, "entity_type": etype, "selection": {"start": start, "end": start + len(text), "text": text}})
    assert made.status_code == 200, made.text
    url = f"/api/jobs/{job}/entities/{made.json()['id']}"
    assert client.patch(url, json={"accepted": True}).status_code == 200
    return start, start + len(text)


def _spans(client, job: str) -> dict[tuple[str, str], list[tuple[int, int]]]:
    from api.worker import re_run_final_stages

    re_run_final_stages(job, quick=True)
    objects = client.get(f"/api/jobs/{job}/bundle").json()["objects"]
    return {(o["type"], o["name"]): [(m["start"], m["end"]) for m in o["x_ctiparsor_mentions"]]
            for o in objects if "x_ctiparsor_mentions" in o}


def test_an_alias_keeps_the_passage_the_analyst_chose(client, job):
    alias = next(n for n in ("OilRig", "APT34") if canonical_name(n, "intrusion-set") != n)
    chosen = _create(client, job, alias, "threat_actor", "OilRig", 1)
    spans = _spans(client, job)["intrusion-set", canonical_name(alias, "intrusion-set")]
    assert spans[0] == chosen
    assert len(spans) == len(set(spans))


def test_two_entities_of_one_name_keep_their_own_passages(client, job):
    actor = _create(client, job, "Snake", "threat_actor", "Snake", 1)
    malware = _create(client, job, "Snake", "malware", "Snake", 2)
    spans = _spans(client, job)
    assert spans["intrusion-set", canonical_name("Snake", "intrusion-set")][0] == actor
    assert spans["malware", canonical_name("Snake", "malware")][0] == malware


def test_two_aliases_of_one_actor_both_keep_their_passage(client, job):
    first = _create(client, job, "OilRig", "threat_actor", "OilRig", 1)
    second = _create(client, job, "APT34", "threat_actor", "the crew", 0)
    [spans] = [s for (stix_type, _), s in _spans(client, job).items() if stix_type == "intrusion-set"]
    assert set(spans[:2]) >= {first} and second in spans


def _row(job: str, value: str, etype: str = "malware", **columns) -> str:
    eid = str(uuid4())
    names = ["id", "job_id", "value", "entity_type", *columns]
    with db.get_conn() as conn:
        conn.execute(f"INSERT INTO entities ({', '.join(names)}) VALUES ({', '.join('?' * len(names))})",
                     (eid, job, value, etype, *columns.values()))
    return eid


def _while_the_row_is_held(eid: str, change: str, request) -> list:
    """What `request` answers when it arrives while another process is changing the row by `change`."""
    answers: list = []
    with db.get_conn() as conn:
        conn.execute("BEGIN")
        conn.execute(change, (eid,))
        waiting = threading.Thread(target=lambda: answers.append(request()))
        waiting.start()
        time.sleep(0.5)
        assert not answers          # it waits for the row instead of judging what it read before
        conn.commit()
    waiting.join(30)
    return answers


def test_a_rename_starts_from_the_name_the_row_has_when_it_is_written(client, job):
    eid = _row(job, "Alpha")
    with db.get_conn() as conn:
        conn.execute("INSERT INTO relationships (id, job_id, source_value, relationship_type, target_value) "
                     "VALUES ('r1', ?, 'Bravo', 'uses', 'Alpha tool')", (job,))
    [answer] = _while_the_row_is_held(
        eid, "UPDATE entities SET value='Bravo' WHERE id=?",
        lambda: client.patch(f"/api/jobs/{job}/entities/{eid}", json={"value": "Charlie"}))
    assert answer.status_code == 200 and answer.json()["value"] == "Charlie"
    with db.get_conn() as conn:
        assert conn.execute("SELECT source_value FROM relationships WHERE id='r1'").fetchone()[0] == "Charlie"


def test_a_grouped_accept_does_not_take_a_row_held_meanwhile(client, job):
    eid = _row(job, "Alpha")
    [answer] = _while_the_row_is_held(
        eid, "UPDATE entities SET held_reason='type_unverified' WHERE id=?",
        lambda: client.patch(f"/api/jobs/{job}/entities/{eid}",
                             json={"accepted": True, "decision_origin": "human_bulk"}))
    assert answer.status_code == 409 and "type_unverified" in answer.text
    with db.get_conn() as conn:
        assert conn.execute("SELECT accepted FROM entities WHERE id=?", (eid,)).fetchone()[0] is None


@pytest.mark.parametrize("count", [4999, 5000, 5001])
def test_the_relationship_list_says_when_it_is_cut(client, job, count):
    with db.get_conn() as conn:
        conn.executemany("INSERT INTO relationships (id, job_id, source_value, relationship_type, target_value) "
                         "VALUES (?, ?, 'A', 'uses', ?)", [(f"r{i:05d}", job, f"t{i}") for i in range(count)])
    answer = client.get(f"/api/jobs/{job}/relationships")
    assert len(answer.json()) == min(count, 5000)
    assert (answer.headers.get("X-Truncated") == "true") == (count > 5000)
    # The total the page compares with is not cut.
    counts = client.get(f"/api/jobs/{job}/bundle/meta").json()["counts"]["relationships"]
    assert sum(counts.values()) == count


def test_a_group_accept_leaves_the_held_relationships(client, job):
    with db.get_conn() as conn:
        conn.executemany("INSERT INTO relationships (id, job_id, source_value, relationship_type, target_value, "
                         "accepted, held_reason) VALUES (?, ?, 'A', 'uses', 'B', NULL, ?)",
                         [("r1", job, None), ("r2", job, "quote_not_found")])
    answer = client.post(f"/api/jobs/{job}/relationships/bulk", json={"ids": ["r1", "r2"], "action": "accept"})
    assert answer.json()["updated"] == 1
    with db.get_conn() as conn:
        rows = conn.execute("SELECT id, accepted FROM relationships WHERE job_id=? ORDER BY id", (job,)).fetchall()
    assert [(r["id"], r["accepted"]) for r in rows] == [("r1", True), ("r2", None)]


def test_a_chosen_passage_goes_to_the_indicator_of_its_value():
    """A domain and a URL without its scheme are one observable with two Indicators."""
    from models.schemas import EntityType, Mention, RawEntity
    from pipeline.stage3_llm import LLMEnrichmentResult
    from pipeline.stage4_stix_mapping import build_stix_bundle

    text = "It calls evil.com every hour. Then evil.com/gate.php answers. Then evil.com/gate.php again."
    domain, first, chosen = text.index("evil.com"), text.index("evil.com/gate.php"), text.rindex("evil.com/gate.php")

    def entity(etype: EntityType, value: str, start: int) -> RawEntity:
        return RawEntity(value=value, entity_type=etype, context="", mentions=[
            Mention(start=start, end=start + len(value), sentence="s")])

    rows = [entity(EntityType.DOMAIN, "evil.com", domain), entity(EntityType.URL, "evil.com/gate.php", first),
            entity(EntityType.URL, "evil.com/gate.php", chosen)]
    bundle = build_stix_bundle(rows, LLMEnrichmentResult(), "r", report_text=text,
                               chosen_mentions={"url:evil.com/gate.php": rows[2].mentions})
    spans = {o["name"]: [m["start"] for m in o["x_ctiparsor_mentions"]]
             for o in bundle.objects if o["type"] == "indicator"}
    assert spans == {"Indicator: evil.com": [domain], "Indicator: evil.com/gate.php": [chosen, first]}
