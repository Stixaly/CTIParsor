"""The 3d prompt asks what the quote IS (`context`, #670) only when the answer is read:
with STIX_VERIFY_HOLD_NON_STATEMENT off, neither the prompt nor the schema speak of it (#1551)."""
import hashlib
import importlib
import json

import pytest

import pipeline.stage3d_verify as v
from pipeline.stage3_llm import LLMEnrichmentResult, RelationshipExtracted
from pipeline.stage3d_verify import response_schema_ctx

TEXT = "APT29 used SUNBURST in 2020."
FORMS = [{}, {"cite_first": True}, {"multiclass": True}, {"cite_first": True, "multiclass": True}]


def _sent(**kw) -> tuple[str, str, str]:
    seen = []

    def llm_fn(system: str, user: str) -> str:
        seen.append((system, user, json.dumps(response_schema_ctx.get())))
        return "[]"
    rels = [RelationshipExtracted(source_value="APT29", relationship_type="uses", target_value="SUNBURST")]
    v.verify_relationships(TEXT, LLMEnrichmentResult(relationships=rels), llm_fn, enabled=True, **kw)
    return seen[0]


@pytest.mark.parametrize("document", [False, True])
@pytest.mark.parametrize("form", FORMS)
def test_context_is_asked_only_with_the_rule_that_reads_it(form, document):
    for part in _sent(hold_non_statement=False, document=document, **form):
        assert '"context"' not in part and "partial_negation" not in part
    system, _user, schema = _sent(hold_non_statement=True, document=document, **form)
    assert '"context"' in system and "partial_negation" in system and '"context"' in schema
    # Everything else is the same text: the last rule still closes the list.
    assert "Return ONLY valid JSON" in _sent(hold_non_statement=False, document=document, **form)[0]


def _digest(*texts: str) -> str:
    return hashlib.sha256("\0".join(texts).encode()).hexdigest()[:16]


# A change of these texts changes what 3d answers: measure it (docs/eval/verify-context-1551.md),
# give it a line in pipeline/bundle_revisions.py, then update the digest.
@pytest.mark.parametrize(("context", "digest"), [(False, "c99ca2e6adc3b3ef"), (True, "dc28118f9f51271b")])
def test_the_prompts_are_frozen_in_both_states(context, digest):
    assert _digest(*(v.prompt_form(p, context=context) for p in (
        v._VERIFY_SYSTEM_BASE, v._VERIFY_SYSTEM_DOCUMENT_BASE, v._VERIFY_USER_TEMPLATE_BASE))) == digest


def test_the_extraction_and_both_checks_define_past_alike():
    """The date of the activity, or a verb in the past tense, is not "past" (#954)."""
    from pipeline.stage3_llm import _ASSERTION_RULE

    for prompt in (_ASSERTION_RULE, v._VERIFY_SYSTEM_BASE, v._VERIFY_SYSTEM_DOCUMENT_BASE):
        words = " ".join(prompt.split())
        assert "over before the activity it reports" in words
        assert "date of the activity itself" in words and "(\"in 2019, ...\" is past)" not in words


def test_the_fingerprint_follows_the_prompt_sent(monkeypatch):
    from pipeline.stage3_llm import all_prompts_fingerprint

    monkeypatch.setenv("STIX_VERIFY_HOLD_NON_STATEMENT", "false")
    importlib.reload(v)
    off = all_prompts_fingerprint()
    monkeypatch.setenv("STIX_VERIFY_HOLD_NON_STATEMENT", "true")
    importlib.reload(v)
    try:
        assert '"context"' in v._VERIFY_SYSTEM and all_prompts_fingerprint() != off
    finally:
        monkeypatch.undo()
        importlib.reload(v)
