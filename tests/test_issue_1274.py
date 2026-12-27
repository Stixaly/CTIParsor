"""Issue #1274 — four extraction/schema defects, one regression file.

1. `pipeline/object_properties.py`: when an object matches several
   `primary_motivation` values (e.g. financial-gain AND espionage), the
   secondary filter removed EVERY primary key from `secondary_motivations`
   (`v not in primary`), so the losing primary — with its citation — was
   silently dropped (`applied_secondary=None`).  Only the WINNING primary
   value may be excluded.
2. `pipeline/stage3_llm.py`: the internal review-queue fields
   (`ttp_review`, `rel_review`, `entity_review`) leaked into the extraction
   wire schemas and were accepted verbatim by `_parse_llm_response`.  They are
   filled by the Stage 3d/3f/3t code after the answer (like `coref_chain`,
   #951), so they leave the schemas and are ignored on parse.
3. `pipeline/stage2_extraction.py` + `pipeline/orchestrator.py` (#958 item 4):
   a figure block split at a chunk boundary loses its opening sentinel in the
   later chunk, so an observable transcribed only there fell back to
   `source="ioc"`, confidence 1.0.  The figure/mention context is rebuilt on
   the FULL report text after the chunks are merged
   (`attach_report_mention_context`), and the document-level host artifacts —
   extracted outside `extract_entities` — get the same pass.

Run: SKIP_HEAVY_MODELS=1 pytest -q tests/test_issue_1274.py
"""
from __future__ import annotations

import inspect
import json

import pytest

from models.schemas import EntityType
from pipeline import ioc_role, orchestrator, stage2_extraction
from pipeline.host_artifacts import extract_host_artifacts
from pipeline.object_properties import (
    CITATIONS_PROPERTY,
    apply_to_object,
    collect_object_properties,
)
from pipeline.stage1_ingestion import chunk_text
from pipeline.stage1f_figures import render_block
from pipeline.stage3_llm import (
    _parse_llm_response,
    doc_relations_response_schema,
    extraction_response_schema,
    extraction_response_schema_no_rels,
)
from pipeline.vlm import FigureRead


@pytest.fixture(autouse=True)
def every_property_on(monkeypatch):
    """These tests are about how a value is written.  Without a published measure it is off by default (#975)."""
    from models.schemas import GOVERNED_PROPERTIES

    for prop in GOVERNED_PROPERTIES:
        monkeypatch.setenv(f"OBJECT_PROPERTY_{prop.upper()}", "true")



REVIEW_FIELDS = ("ttp_review", "rel_review", "entity_review")


# ── 1. primary_motivation vs secondary_motivations ────────────────────────────

MOTIVATION_REPORT = (
    "APT4 is financially motivated and conducts espionage operations "
    "against European ministries."
)
ACTOR = {
    "id": "threat-actor--11111111-1111-4111-8111-111111111111",
    "type": "threat-actor",
    "name": "APT4",
}


def _collect(report: str, actor: dict = ACTOR) -> dict:
    collected = collect_object_properties([actor], report, None,
                                           mention_sentences={actor["id"]: [report]})
    return collected[actor["id"]]


def test_two_primary_motivations_keep_the_losing_one_as_secondary_with_citations():
    props = _collect(MOTIVATION_REPORT)
    # both values are collected as primary candidates, each with its citation
    assert set(props["primary_motivation"]) == {"financial-gain", "espionage"}
    # #1274: only the WINNING primary (the first, the one apply_to_object
    # writes) is excluded from the secondaries — espionage survives there.
    assert set(props.get("secondary_motivations", {})) == {"espionage"}

    d = {"id": ACTOR["id"], "type": "threat-actor", "name": "APT4"}
    apply_to_object(d, props)
    assert d["primary_motivation"] == "financial-gain"
    assert d["secondary_motivations"] == ["espionage"]
    cites = d[CITATIONS_PROPERTY]
    assert cites["primary_motivation"]["financial-gain"] == MOTIVATION_REPORT
    assert cites["secondary_motivations"]["espionage"] == MOTIVATION_REPORT


def test_single_primary_is_still_excluded_from_secondary():
    # edge case: one primary value only — the secondary copy of that same
    # value is still dropped (a motivation is not repeated as its own
    # secondary), and nothing else changes.
    report = "APT4 is financially motivated and nothing else is stated here."
    props = _collect(report)
    assert set(props["primary_motivation"]) == {"financial-gain"}
    assert "secondary_motivations" not in props       # emptied -> deleted, not shipped as []
    d = {"id": ACTOR["id"], "type": "threat-actor", "name": "APT4"}
    apply_to_object(d, props)
    assert d["primary_motivation"] == "financial-gain"
    assert "secondary_motivations" not in d


def test_three_motivations_keep_the_two_losing_ones_as_secondaries():
    # edge case: three primary candidates — the winning one is excluded from
    # the secondaries, the other two survive with their citations.
    report = ("APT4 is financially motivated, conducts espionage operations, "
              "and acts out of revenge on its rivals.")
    props = _collect(report)
    assert set(props["primary_motivation"]) == {"financial-gain", "espionage", "revenge"}
    assert set(props.get("secondary_motivations", {})) == {"espionage", "revenge"}
    d = {"id": ACTOR["id"], "type": "threat-actor", "name": "APT4"}
    apply_to_object(d, props)
    assert d["primary_motivation"] == "financial-gain"
    assert sorted(d["secondary_motivations"]) == ["espionage", "revenge"]
    assert set(d[CITATIONS_PROPERTY]["secondary_motivations"]) == {"espionage", "revenge"}


# ── 2. internal *_review fields out of the wire schemas and the parse ──────────

def test_extraction_wire_schemas_omit_internal_review_fields():
    for schema in (extraction_response_schema(), extraction_response_schema_no_rels(),
                   doc_relations_response_schema()):
        for field in REVIEW_FIELDS:
            assert field not in schema["properties"], field
            assert field not in (schema.get("required") or []), field


def test_parse_ignores_review_fields_emitted_by_the_model_anyway():
    raw = json.dumps({
        "threat_actors": ["APT4"],
        "ttp_review": [{"attack_id": "T1059", "reason": "low confidence"}],
        "rel_review": [{"source_value": "APT4", "relationship_type": "uses",
                        "target_value": "SUNBURST", "reason": "no quote in text"}],
        "entity_review": [{"name": "APT4", "entity_type": "threat-actor",
                           "reason": "no citation"}],
    })
    result = _parse_llm_response(raw)
    assert result is not None
    assert result.threat_actors == ["APT4"]           # the real answer survives
    # #1274: the internal review-queue fields are the code's to fill, never
    # accepted from the model's answer.
    assert result.ttp_review == []
    assert result.rel_review == []
    assert result.entity_review == []


# ── 3. figure block split across chunks + host artifacts (#958 item 4) ────────

TAIL_IOC = "tail-ioc-958.com"


def _split_figure_report() -> str:
    body = [f"padding line {i:03d} of the transcribed table with content" for i in range(40)]
    body.append(TAIL_IOC)
    fig = render_block(1, FigureRead(kind="table", verbatim_text=body, edges=[],
                                     iocs=[TAIL_IOC], provider="vllm", model="test",
                                     elapsed_s=0.0))
    return ("# Report\n\nIntro paragraph one about the campaign, the malware beacons "
            "to 45.77.12.9.\n\nMore prose here to have several paragraphs.\n\n" + fig + "\n")


def _merge_chunks_like_orchestrator(text: str) -> dict:
    """Stage 2 of the orchestrator: extract per chunk, dedup by (value, type)
    keeping the highest confidence."""
    best: dict[tuple, object] = {}
    chunks = chunk_text(text, max_chars=300, overlap=50)
    assert len(chunks) >= 2, "the figure block must span several chunks"
    for c in chunks:
        for e in stage2_extraction.extract_entities(c, host_artifacts=False):
            key = (e.value.lower(), e.entity_type)
            if key not in best or e.confidence > best[key].confidence:
                best[key] = e
    return best


def _document_attach():
    """The document-level pass the orchestrator must run after merging the
    chunks (#1274).  Absent on the base commit: pytest.fail says why."""
    attach = getattr(stage2_extraction, "attach_report_mention_context", None)
    if attach is None:
        pytest.fail("#1274: no document-level figure re-attach — a figure split across "
                    "chunks leaves its tail observables at source='ioc', confidence 1.0")
    return attach


def test_figure_split_across_chunks_keeps_figure_source_after_merge():
    text = _split_figure_report()
    best = _merge_chunks_like_orchestrator(text)
    tail = best[(TAIL_IOC, EntityType.DOMAIN)]
    # chunk-level symptom (before AND after the fix): the last chunk holds the
    # tail IoC but not the figure's opening sentinel, so the per-chunk pass
    # cannot see the figure and falls back to the regex default.
    assert tail.source == "ioc"
    assert tail.confidence == pytest.approx(1.0)
    # after the merge, the pipeline rebuilds the context on the FULL report
    # text, where the sentinel pair is intact:
    _document_attach()(text, list(best.values()))
    assert tail.source == "figure:1"
    assert tail.confidence == pytest.approx(ioc_role.FIGURE_OBSERVABLE_CONFIDENCE)
    assert tail.confidence < 1.0
    # control: an observable cited in the report's own prose keeps the text read
    beacon = best[("45.77.12.9", EntityType.IPV4)]
    assert beacon.source == "ioc"
    assert beacon.confidence == pytest.approx(1.0)


def test_host_entities_read_only_in_a_figure_get_figure_source():
    fig = render_block(1, FigureRead(kind="screenshot",
                                     verbatim_text=["powershell.exe -enc SQBFAFgA"],
                                     edges=[], iocs=[], provider="vllm", model="test",
                                     elapsed_s=0.0))
    text = "# IOCs\nProse without any command line here.\n\n" + fig + "\n"
    host_entities, _refused = extract_host_artifacts(text)
    [cmd] = [e for e in host_entities if e.entity_type == EntityType.COMMAND_LINE]
    # symptom: the host-artifact pass runs at document level, outside
    # extract_entities, so nothing marked it (source stays the default).
    assert cmd.source == "ioc"
    assert cmd.confidence == pytest.approx(1.0)
    # #1274 item 4: the orchestrator extends the mention/figure context pass
    # to the host entities too.
    _document_attach()(text, host_entities)
    assert cmd.source == "figure:1"
    assert cmd.confidence == pytest.approx(ioc_role.FIGURE_OBSERVABLE_CONFIDENCE)


def test_orchestrator_runs_the_document_level_pass():
    # wiring guard: the orchestrator must call the document-level pass for the
    # merged chunk entities and the host entities, not only per chunk.
    src = inspect.getsource(orchestrator)
    assert "attach_report_mention_context" in src
    assert src.count("attach_report_mention_context") >= 3   # import + chunk merge + host
