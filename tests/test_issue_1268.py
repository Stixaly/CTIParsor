"""Issue #1268 — CorefResolution.attach matches anaphors globally (no offsets),
duplicate claims in resolve_llm append duplicate notes and a 3-way conflict
keeps only 2 candidates, and `coref_chain` is never persisted nor emitted as
`x_coref_chain` on the SROs.

Regression tests:

- `attach(evidence_text, span=(start, end))` keeps only the notes whose
  document offsets fall inside the located quote span — an identical anaphor
  ("It") in another paragraph never leaks into the quote.
- `_attach_coref(result, coref_res, text)` locates each quote in the document
  and passes that span.
- `resolve_llm`: the same entity claiming the same span twice yields ONE note;
  three entities claiming one span yield ONE ambiguous note holding ALL the
  candidates (no duplicate, no lost candidate).
- `x_coref_chain` is emitted on the relationship SRO by Stage 4, and the worker
  path persists the chain (`relationships.coref_chain_json`, migration v0033 —
  simulated here by an ALTER on the disposable test schema) and the finalize
  rebuild ships it on the SRO.

Run:
    SKIP_HEAVY_MODELS=1 CTIPARSOR_TEST_DATABASE_URL=postgresql://... \
        pytest -q tests/test_issue_1268.py
"""
from __future__ import annotations

import json

import pytest

from models.schemas import EntityType, RawEntity
from pipeline.coref import CorefNote, resolve_llm, resolve_local
from pipeline.stage3_llm import LLMEnrichmentResult, RelationshipExtracted, _attach_coref

# Two paragraphs, the SAME anaphor "It" in each: paragraph 1's "It" resolves
# to APT29, paragraph 2's "It" to FIN7.
TEXT = "APT29 operates from abroad. It dropped Nightbell.\n\nFIN7 targets banks. It steals cards."

REPORT = "APT29 used Nightbell against banks. It moved on to Europe."


def _ents(*pairs: tuple[str, EntityType]) -> list[RawEntity]:
    return [RawEntity(value=v, entity_type=t, source="gazetteer") for v, t in pairs]


def _ents_3() -> list[RawEntity]:
    return _ents(("APT29", EntityType.THREAT_ACTOR),
                 ("Nightbell", EntityType.MALWARE),
                 ("FIN7", EntityType.THREAT_ACTOR))


# ── attach() with offsets (#1268 core fix) ───────────────────────────────────


class TestAttachSpan:
    def test_span_filters_out_the_other_paragraphs_anaphor(self):
        res = resolve_local(TEXT, _ents_3())
        quote = "It steals cards."
        q = TEXT.index(quote)
        notes = res.attach(quote, span=(q, q + len(quote)))
        # only paragraph 2's "It" — the one inside the quote span
        assert len(notes) == 1
        assert notes[0].resolves_to == "FIN7"
        assert notes[0].start == TEXT.index("It", TEXT.index("FIN7"))
        assert notes[0].end == notes[0].start + 2

    def test_without_span_the_surface_match_leaks_both_paragraphs(self):
        # documents the BASE behaviour the span fixes: without a document span,
        # the surface-only match attaches paragraph 1's "It" too
        res = resolve_local(TEXT, _ents_3())
        leaked = res.attach("It steals cards.")
        assert len(leaked) == 2
        assert {n.resolves_to for n in leaked} == {"APT29", "FIN7"}

    def test_span_with_no_note_inside_returns_empty(self):
        res = resolve_local(TEXT, _ents_3())
        quote = "FIN7 targets banks."
        q = TEXT.index(quote)
        assert res.attach(quote, span=(q, q + len(quote))) == []

    def test_empty_evidence_and_none_span_are_safe(self):
        res = resolve_local(TEXT, _ents_3())
        assert res.attach("") == []
        assert res.attach("", span=(0, 10)) == []
        # legacy call (no span) still works — #951 direct callers
        assert res.attach("It steals cards.")


# ── Stage 3 attach uses the located span ─────────────────────────────────────


class TestAttachCorefUsesDocumentText:
    def test_only_the_quote_paragraph_chain_is_attached(self):
        coref_res = resolve_local(TEXT, _ents_3())
        rel = RelationshipExtracted(
            source_value="FIN7", relationship_type="targets", target_value="banks",
            confidence=0.9, evidence_text="It steals cards.",
        )
        out = _attach_coref(LLMEnrichmentResult(relationships=[rel]), coref_res, TEXT)
        chain = out.relationships[0].coref_chain
        assert len(chain) == 1
        assert chain[0].resolves_to == "FIN7"

    def test_legacy_two_argument_call_still_works(self):
        coref_res = resolve_local(TEXT, _ents_3())
        rel = RelationshipExtracted(
            source_value="FIN7", relationship_type="targets", target_value="banks",
            confidence=0.9, evidence_text="It steals cards.",
        )
        out = _attach_coref(LLMEnrichmentResult(relationships=[rel]), coref_res)
        assert out.relationships[0].coref_chain  # surface-only fallback


# ── resolve_llm: duplicates and 3-way conflicts ──────────────────────────────


def _llm_chains(text: str, surface: str, claimants: list[str]) -> str:
    s = text.index(surface)
    chains = [{"entity": c, "mentions": [{"surface": surface, "start": s, "end": s + len(surface)}]}
              for c in claimants]
    return json.dumps({"chains": chains})


class TestResolveLlmDuplicates:
    def test_same_entity_claiming_a_span_twice_is_one_note(self):
        text = "APT29 hit A. It moved on."
        s = text.index("It")
        answer = json.dumps({"chains": [{"entity": "APT29", "mentions": [
            {"surface": "It", "start": s, "end": s + 2},
            {"surface": "It", "start": s, "end": s + 2},   # duplicate claim, same span
        ]}]})
        res = resolve_llm(text, _ents(("APT29", EntityType.THREAT_ACTOR)),
                          lambda _s, _u: answer)
        its = [n for n in res.notes if n.surface.lower() == "it"]
        assert len(its) == 1                      # BASE appends 2
        assert its[0].resolves_to == "APT29"

    def test_three_entities_claiming_one_span_merge_all_candidates(self):
        text = "APT29 and FIN7 and Lazarus Group hit banks. It moved on."
        answer = _llm_chains(text, "It", ["APT29", "FIN7", "Lazarus Group"])
        res = resolve_llm(text, _ents(("APT29", EntityType.THREAT_ACTOR),
                                       ("FIN7", EntityType.THREAT_ACTOR),
                                       ("Lazarus Group", EntityType.THREAT_ACTOR)),
                          lambda _s, _u: answer)
        # nothing is resolved on a contested span
        assert not [n for n in res.notes if n.surface.lower() == "it"]
        amb = [n for n in res.ambiguous if n.surface.lower() == "it"]
        assert len(amb) == 1                      # BASE appends 2 notes
        assert set(amb[0].candidates) == {"APT29", "FIN7", "Lazarus Group"}  # BASE keeps only 2
        assert amb[0].resolves_to == "" and amb[0].via == "ambiguous"

    def test_two_way_conflict_still_withdraws_the_first_assignment(self):
        text = "APT29 and FIN7 hit banks. It moved on."
        answer = _llm_chains(text, "It", ["APT29", "FIN7"])
        res = resolve_llm(text, _ents(("APT29", EntityType.THREAT_ACTOR),
                                       ("FIN7", EntityType.THREAT_ACTOR)),
                          lambda _s, _u: answer)
        assert not [n for n in res.notes if n.surface.lower() == "it"]
        amb = [n for n in res.ambiguous if n.surface.lower() == "it"]
        assert len(amb) == 1
        assert set(amb[0].candidates) == {"APT29", "FIN7"}


# ── coref_chain JSON helpers (worker persistence) ────────────────────────────


class TestCorefChainJson:
    def test_round_trip(self):
        from pipeline.coref import coref_chain_from_json, coref_chain_to_json
        chain = [CorefNote(surface="It", start=71, end=73, resolves_to="FIN7",
                           entity_type="threat_actor", via="local"),
                 CorefNote(surface="the group", start=1, end=10, resolves_to="",
                           via="ambiguous", candidates=["APT29", "FIN7"])]
        raw = coref_chain_to_json(chain)
        assert isinstance(raw, str)
        assert coref_chain_from_json(raw) == chain

    def test_edge_cases(self):
        from pipeline.coref import coref_chain_from_json, coref_chain_to_json
        assert coref_chain_to_json([]) is None
        assert coref_chain_to_json(None) is None
        assert coref_chain_from_json(None) == []
        assert coref_chain_from_json("") == []
        assert coref_chain_from_json("{not json") == []
        assert coref_chain_from_json('{"a": 1}') == []
        assert coref_chain_from_json('[{"surface": "It"}]') == []   # invalid note dropped
        assert coref_chain_from_json('[{"surface": "It", "start": 1, "end": 3, '
                                     '"resolves_to": "APT29"}]') == [
            CorefNote(surface="It", start=1, end=3, resolves_to="APT29")]


# ── Stage 4: x_coref_chain on the SRO ────────────────────────────────────────


class TestStage4EmitsXCorefChain:
    def test_coref_chain_prop(self):
        from pipeline.stage4_stix_mapping import _coref_chain_prop
        rel = RelationshipExtracted(
            source_value="FIN7", relationship_type="targets", target_value="banks",
            confidence=0.9, evidence_text="It steals cards.",
            coref_chain=[CorefNote(surface="It", start=71, end=73, resolves_to="FIN7",
                                   entity_type="threat_actor", via="local")],
        )
        prop = _coref_chain_prop(rel)
        assert prop == [{"surface": "It", "start": 71, "end": 73, "resolves_to": "FIN7",
                         "entity_type": "threat_actor", "via": "local", "candidates": []}]
        # no chain → no property
        plain = RelationshipExtracted(source_value="A", relationship_type="uses",
                                      target_value="B", confidence=0.5)
        assert _coref_chain_prop(plain) is None
        assert _coref_chain_prop(object()) is None

    def test_stix_sro_carries_and_edge_justification_reads_it(self):
        import stix2

        from pipeline.edge_justification import justify
        from pipeline.stage4_stix_mapping import _coref_chain_prop
        rel = RelationshipExtracted(
            source_value="FIN7", relationship_type="targets", target_value="banks",
            confidence=0.9, evidence_text="It steals cards.",
            coref_chain=[CorefNote(surface="It", start=71, end=73, resolves_to="FIN7",
                                   entity_type="threat_actor", via="local")],
        )
        prop = _coref_chain_prop(rel)
        sro = stix2.Relationship(
            relationship_type="targets",
            source_ref="threat-actor--11111111-1111-4111-8111-111111111111",
            target_ref="identity--22222222-2222-4222-8222-222222222222",
            confidence=90, allow_custom=True,
            x_evidence_text="It steals cards.",
            x_coref_chain=prop,
        )
        dumped = json.loads(sro.serialize())
        assert dumped["x_coref_chain"][0]["resolves_to"] == "FIN7"
        text = justify(dumped, {"origin": "extracted"}, {})
        assert "Coreference" in text and "FIN7" in text


# ── Worker path: persist coref_chain_json, finalize rebuild emits x_coref_chain


@pytest.fixture()
def db(temp_db):
    from api.paths import output_dir, uploads_dir
    uploads_dir().mkdir(parents=True)        # under tmp_path (conftest)
    output_dir().mkdir(parents=True)
    return temp_db


def _job(db, job_id: str = "j1") -> str:
    ts = db.now_iso()
    with db.get_conn() as conn:
        conn.execute(
            "INSERT INTO jobs (id, original_filename, status, report_text, created_at, updated_at) "
            "VALUES (?,?,?,?,?,?)",
            (job_id, "APT report.txt", "for_review", REPORT, ts, ts),
        )
        conn.commit()
    return job_id


def _rel_rows(db, job_id: str = "j1") -> list[dict]:
    with db.get_conn() as conn:
        return [dict(r) for r in conn.execute(
            "SELECT * FROM relationships WHERE job_id=?", (job_id,)).fetchall()]


def _sros(bundle_json: str) -> list[dict]:
    return [o for o in json.loads(bundle_json)["objects"] if o.get("type") == "relationship"]


def _llm_result_with_chain() -> LLMEnrichmentResult:
    it = REPORT.index("It")
    return LLMEnrichmentResult(
        threat_actors=["APT29"],
        malware_families=["Nightbell"],
        relationships=[RelationshipExtracted(
            source_value="APT29", relationship_type="uses", target_value="Nightbell",
            confidence=0.95, evidence_text=REPORT,
            coref_chain=[CorefNote(surface="It", start=it, end=it + 2,
                                   resolves_to="APT29", entity_type="threat_actor",
                                   via="local")],
        )],
    )


def test_save_entities_works_without_the_coref_column(db):
    """Limit case: before migration v0033 lands, the INSERT is unchanged and
    the job still persists (the chain simply is not stored yet).  Simulated
    here by dropping the column v0033 adds."""
    import api.worker as worker
    _job(db)
    with db.get_conn() as conn:
        conn.execute("ALTER TABLE relationships DROP COLUMN IF EXISTS coref_chain_json")
        conn.commit()
    worker._save_entities("j1", [], _llm_result_with_chain(), report_text=REPORT)
    (row,) = _rel_rows(db)
    assert row["evidence_text"] == REPORT
    assert "coref_chain_json" not in row or row["coref_chain_json"] is None


def test_chain_persisted_and_shipped_as_x_coref_chain_on_the_rebuilt_sro(db):
    """End to end: _save_entities → relationships.coref_chain_json → finalize
    rebuild → SRO with x_coref_chain.  The column is added here by hand: it is
    what migration v0033 (reserved by the orchestrator, NOT created by this
    change) will add."""
    import api.worker as worker
    from pipeline.coref import coref_chain_from_json
    _job(db)
    with db.get_conn() as conn:
        conn.execute("ALTER TABLE relationships ADD COLUMN IF NOT EXISTS coref_chain_json TEXT")
        conn.commit()

    worker._save_entities("j1", [], _llm_result_with_chain(), report_text=REPORT)
    (row,) = _rel_rows(db)
    assert row["coref_chain_json"] is not None            # BASE stores nothing
    chain = coref_chain_from_json(row["coref_chain_json"])
    assert len(chain) == 1 and chain[0].resolves_to == "APT29" and chain[0].surface == "It"

    bundle = worker.re_run_final_stages("j1", quick=True, publish=False)
    (sro,) = _sros(bundle)
    assert sro["relationship_type"] == "uses"
    assert "x_coref_chain" in sro                          # BASE never emits it
    assert sro["x_coref_chain"][0]["resolves_to"] == "APT29"
    assert sro["x_coref_chain"][0]["surface"] == "It"
