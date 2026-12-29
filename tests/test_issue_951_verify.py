"""The resolved anaphors in the 3d prompt, and the ambiguous ones in review (#951)."""
import json

import pytest

from models.schemas import EntityType, RawEntity
from pipeline import decisions
from pipeline.coref import CorefResolution, references_to, resolve_local
from pipeline.stage3_llm import LLMEnrichmentResult, RelationshipExtracted, _attach_coref
from pipeline.stage3d_verify import _REFERENCES_NOTE, verify_relationships

_ONE = "APT29 is a threat actor. The group deployed Flarbul against ministries."
_TWO = "APT29 and Turla are threat actors. The group deployed Flarbul against ministries."


def _entities(*actors):
    return [*(RawEntity(value=a, entity_type=EntityType.THREAT_ACTOR, source="gazetteer") for a in actors),
            RawEntity(value="Flarbul", entity_type=EntityType.MALWARE, source="cyner")]


def _result(quote="The group deployed Flarbul against ministries.", source="APT29"):
    return LLMEnrichmentResult(relationships=[RelationshipExtracted(
        source_value=source, relationship_type="uses", target_value="Flarbul", evidence_text=quote)])


def _prompt(text, coref, **options):
    seen = []

    def llm(system, user):
        seen.append(f"{system}\n{user}")
        return json.dumps([{"n": 1, "verified": True, "quote": "The group deployed Flarbul against ministries."}])
    result = verify_relationships(text, _result(), llm, enabled=True, coref=coref, **options)
    return seen, result


def test_the_prompt_names_the_entity_the_group_refers_to():
    prompts, result = _prompt(_ONE, resolve_local(_ONE, _entities("APT29")))
    assert _REFERENCES_NOTE in prompts[0] and '- "the group" = "APT29"' in prompts[0]
    assert len(result.relationships) == 1


@pytest.mark.parametrize("coref", [None, CorefResolution(), resolve_local(_TWO, _entities("APT29", "Turla"))])
def test_without_a_resolved_anaphor_the_prompt_does_not_change(coref):
    assert _prompt(_TWO, coref)[0] == _prompt(_TWO, None)[0]


@pytest.mark.parametrize("more", ["Turla is another one. The group left.",      # another entity
                                  "The group behind this wave is unknown.",       # no entity
                                  "APT29 and Turla met. The group left."])        # ambiguous
def test_an_anaphor_that_does_not_always_mean_the_entity_is_listed_by_position(more):
    text = f"{_ONE}\n\n{more}"
    coref = resolve_local(text, _entities("APT29", "Turla"))
    start = text.index("The group")
    assert references_to(coref, ["APT29", "Flarbul"], text) == [f'- "The group" (chars {start}-{start + 9}) = "APT29"']
    assert references_to(coref, ["APT29", "Flarbul"], text, passage=_ONE) == []    # its positions would be wrong


def test_an_anaphor_of_other_entities_is_not_listed():
    assert references_to(resolve_local(_ONE, _entities("APT29")), ["Turla"], _ONE) == []


def test_a_relationship_on_an_ambiguous_anaphor_waits_for_review_with_its_chain():
    out = _attach_coref(_result(), resolve_local(_TWO, _entities("APT29", "Turla")), _TWO)
    held, = out.rel_review
    assert out.relationships == [] and held.reason == decisions.AMBIGUOUS_REFERENCE_REASON
    assert set(held.coref_chain[0].candidates) == {"APT29", "Turla"}


@pytest.mark.parametrize("text, actors, quote", [
    (_ONE, ["APT29"], None),                                                       # one possible group
    (_TWO.replace("The group", "The group, APT29,"), ["APT29", "Turla"],           # the quote names it
     "The group, APT29, deployed Flarbul against ministries."),
    (_TWO, ["APT29", "Turla"], "a quote that is not in the report, by the group"),
])
def test_the_other_relationships_are_not_held(text, actors, quote):
    result = _result(quote) if quote else _result()
    out = _attach_coref(result, resolve_local(text, _entities(*actors)), text)
    assert len(out.relationships) == 1 and out.rel_review == []
