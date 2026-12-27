"""#954: what the report says of a link is still readable at the end of the chain, for each status.

Each case goes through the verification (its model is a stub), the store, the API of the review page and two
rebuilds.  `CTIPARSOR_ASSERTION_BUNDLE=file.json` writes the bundle: docs/eval/assertion-status-readback-2026-12.md
says what OpenCTI and a TAXII server keep of it.
"""
import json
import os
from pathlib import Path

import pytest

import api.worker as worker
import pipeline.stage3d_verify as verify
from api.paths import output_dir, uploads_dir
from pipeline.stage3_llm import LLMEnrichmentResult, RelationshipExtracted

ACTOR = "Alder Wolf"
PLAIN = {"polarity": "affirmed", "modality": "certain", "epoch": "current", "source": "report"}

#: malware -> (the sentence of the report, what differs from a plain claim, the words of the description)
CASES = {
    "Plainrat": ("Alder Wolf uses Plainrat against banks.", {}, None),
    "Denyrat": ("We found no evidence that Alder Wolf used Denyrat.", {"polarity": "denied"},
                "The report **denies** this link."),
    "Likelyrat": ("Alder Wolf likely uses Likelyrat.", {"modality": "probable", "modality_word": "likely"},
                  "The report gives it as probable, not certain."),
    "Mayberat": ("Alder Wolf may be linked to Mayberat.", {"modality": "hypothetical", "modality_word": "may"},
                 "The report gives it as a hypothesis, not a fact."),
    "Oldrat": ("In 2019, Alder Wolf used Oldrat.", {"epoch": "past"}, "The report places it in the past."),
    "Vendorrat": ("Vendor Zeta attributes Vendorrat to Alder Wolf.",
                  {"source": "named_third_party", "source_name": "Vendor Zeta"},
                  "The report attributes it to a third party."),
    "Mixedrat": ("Vendor Zeta says that Alder Wolf may have used Mixedrat in 2018.",
                 {"modality": "hypothetical", "modality_word": "may", "epoch": "past",
                  "source": "named_third_party", "source_name": "Vendor Zeta"},
                 "The report gives it as a hypothesis, not a fact; the report places it in the past; "
                 "the report attributes it to a third party."),
}
#: The verification may quote a sentence that is in the report and says nothing of the link.
OFF_TOPIC = "The campaign was seen in May."
REPORT = "\n".join([*(sentence for sentence, _, _ in CASES.values()), OFF_TOPIC])


def _claims(*malware):
    return LLMEnrichmentResult(threat_actors=[ACTOR], malware_families=list(malware), relationships=[
        RelationshipExtracted(source_value=ACTOR, relationship_type="uses", target_value=name, confidence=0.9,
                              evidence_text=CASES.get(name, (REPORT.split("\n")[0],))[0]) for name in malware])


def _verified(result, verdicts, monkeypatch):
    monkeypatch.setattr(verify, "_VERIFY_MIN_RELS", 1)
    answer = json.dumps([{"n": n, "verified": True, **verdict} for n, verdict in enumerate(verdicts, 1)])
    return verify.verify_relationships(REPORT, result, lambda system, user: answer, enabled=True)


@pytest.fixture()
def job(temp_db):
    uploads_dir().mkdir(parents=True, exist_ok=True)
    output_dir().mkdir(parents=True, exist_ok=True)
    now = temp_db.now_iso()
    with temp_db.get_conn() as conn:
        conn.execute("INSERT INTO jobs (id, original_filename, status, report_text, tlp_level, created_at, updated_at) "
                     "VALUES (?,?,?,?,?,?,?)", ("j954", "statuses.txt", "for_review", REPORT, "green", now, now))
        conn.commit()
    return "j954"


def _links(bundle):
    names = {o["id"]: o.get("name") for o in bundle["objects"]}
    return {names[o["target_ref"]]: o for o in bundle["objects"]
            if o["type"] == "relationship" and names.get(o["source_ref"]) == ACTOR}


def test_each_status_is_readable_from_the_quote_to_the_rebuilt_bundle(job, temp_db_client, monkeypatch):
    result = _verified(_claims(*CASES), [{"quote": sentence, "assertion": {**PLAIN, **status}}
                                         for sentence, status, _ in CASES.values()], monkeypatch)
    assert [r.target_value for r in result.relationships] == list(CASES)
    worker._save_entities(job, [], result, report_text=REPORT)

    review = {r["target_value"]: r for r in temp_db_client.get(f"/api/jobs/{job}/relationships").json()}
    for name, (sentence, status, _) in CASES.items():
        card = review[name]
        assert card["evidence_text"] == sentence and sentence in REPORT
        assert {k: card["assertion"][k] for k in {**PLAIN, **status}} == {**PLAIN, **status}, name

    first = _links(json.loads(worker.re_run_final_stages(job, quick=True, publish=False)))
    text = worker.re_run_final_stages(job, quick=True, publish=False)
    second = _links(json.loads(text))
    for name, (sentence, status, claim) in CASES.items():
        link = second[name]
        assert {k: link[f"x_assertion_{k}"] for k in PLAIN} == {k: {**PLAIN, **status}[k] for k in PLAIN}, name
        assert f"> {sentence}" in link["description"]
        if claim is None:
            assert "**Claim:**" not in link["description"]
        else:
            assert f"**Claim:** {claim}" in link["description"]
        assert link["description"] == first[name]["description"]
        assert link["confidence"] == second["Plainrat"]["confidence"]      # no ceiling yet: #1047
    if target := os.getenv("CTIPARSOR_ASSERTION_BUNDLE"):
        Path(target).write_text(text, encoding="utf-8")


def test_a_true_sentence_that_does_not_carry_the_status_word_is_not_enough(monkeypatch):
    """A quote of the report that says nothing of the link: the word that makes it uncertain has to be in it."""
    word_elsewhere = {"quote": CASES["Plainrat"][0], "assertion": {**PLAIN, **CASES["Mayberat"][1]}}
    held = _verified(_claims("Mayberat"), [word_elsewhere], monkeypatch)
    assert not held.relationships and [r.target_value for r in held.rel_review] == ["Mayberat"]


def test_a_true_but_unrelated_quote_still_ships_the_link(monkeypatch):
    """The known limit: the code checks that the quote is in the report, not that it speaks of the link."""
    kept = _verified(_claims("Mayberat"), [{"quote": OFF_TOPIC, "assertion": PLAIN}], monkeypatch)
    assert [(r.target_value, r.evidence_text) for r in kept.relationships] == [("Mayberat", OFF_TOPIC)]
    assert not kept.rel_review
    invented = _verified(_claims("Mayberat"), [{"quote": "Alder Wolf runs Mayberat.", "assertion": PLAIN}], monkeypatch)
    assert not invented.relationships and [r.target_value for r in invented.rel_review] == ["Mayberat"]
