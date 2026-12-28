"""#974 — the two rows that give one value stay readable after the deduplication, the storage and a rebuild."""
from __future__ import annotations

import pytest

from models.schemas import EntityType, RawEntity
from pipeline.host_artifacts import extract_host_artifacts
from pipeline.object_mentions import mentions_from_json, mentions_to_json
from pipeline.stage2_extraction import _deduplicate
from pipeline.stage3_llm import LLMEnrichmentResult
from pipeline.stage4_stix_mapping import build_stix_bundle

ROWS = {
    EntityType.MUTEX: ("Global\\Shared", "name"),
    EntityType.COMMAND_LINE: ("cmd /c whoami", "command_line"),
}


@pytest.mark.parametrize("kind", ROWS)
def test_both_rows_of_a_value_reach_the_rebuilt_bundle(kind, monkeypatch):
    value, field = ROWS[kind]
    cell = value if kind is EntityType.MUTEX else f"`{value}`"
    label = "Mutex" if kind is EntityType.MUTEX else "Command"
    text = (f"| Type | Value | Seen in |\n|---|---|---|\n| {label} | {cell} | the loader |\n\n"
            f"| Kind | Name | Role |\n|---|---|---|\n| {label} | {cell} | the wiper |\n")
    entity, = _deduplicate([e for e in extract_host_artifacts(text)[0] if e.entity_type is kind])
    # what the database keeps of the row, and gives back to a rebuild
    stored = RawEntity(entity_type=kind, value=entity.value, context=entity.context,
                       mentions=mentions_from_json(mentions_to_json(entity.mentions)))
    monkeypatch.setenv("STIX_MENTIONS", "true")
    bundle = build_stix_bundle([stored], LLMEnrichmentResult(), "r", graph_completion=False, report_text=text)
    obj, = [o for o in bundle.objects if getattr(o, field, None) == value and o.type in ("mutex", "process")]
    sentences = [m["sentence"] for m in obj["x_ctiparsor_mentions"]]
    assert sentences == [
        f"| Type | Value | Seen in |\n| {label} | {cell} | the loader |",
        f"| Kind | Name | Role |\n| {label} | {cell} | the wiper |"]
