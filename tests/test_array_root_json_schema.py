"""An array at the root of a per-call JSON schema (3d and 3t answer a list)
is never sent as an OpenAI-compatible `response_format`.

A server that requires an object at the root refuses the whole call with a
400 ("response_format schema must have type object at its root"); before this
fix every 3d and 3t call failed there.  Those answers are parsed and repaired
as before #955.  Objects keep their constraint, and Anthropic keeps its own.
"""
from __future__ import annotations

from types import SimpleNamespace

import pytest

from pipeline import llm_parse, stage3_llm
from pipeline.stage3_llm import _call_llm
from pipeline.stage3d_verify import verify_response_schema

OPENAI_COMPATIBLE = ["vllm", "ollama", "lmstudio", "mistral", "gemini"]


def _array_schemas():
    return [
        stage3_llm.type_verify_response_schema(),
        verify_response_schema(3),
        verify_response_schema(3, blind=True),
    ]


def test_the_3d_and_3t_schemas_have_an_array_root():
    assert all(s["type"] == "array" for s in _array_schemas())


@pytest.mark.parametrize("prov", OPENAI_COMPATIBLE)
def test_openai_compatible_providers_get_no_constraint_for_an_array_root(prov):
    for schema in _array_schemas():
        fields, path = llm_parse.provider_json_constraint(prov, schema["title"], schema)
        assert fields == {} and path == "none", (prov, schema["title"])
    assert llm_parse.array_root_constrained(prov) is False


@pytest.mark.parametrize("prov", OPENAI_COMPATIBLE)
def test_openai_compatible_providers_keep_the_object_constraint(prov):
    schema = stage3_llm.extraction_response_schema()
    fields, path = llm_parse.provider_json_constraint(prov, "extraction", schema)
    assert path == "response_format.json_schema"
    assert fields["response_format"]["json_schema"]["name"] == "extraction"
    # the path recorded for the run is unchanged
    assert llm_parse.json_constraint_path(prov) == "response_format.json_schema"


def test_anthropic_keeps_its_constraint_for_an_array_root():
    schema = stage3_llm.type_verify_response_schema()
    fields, path = llm_parse.provider_json_constraint("anthropic", schema["title"], schema)
    assert path == "output_config.format"
    assert fields["output_config"]["format"]["schema"] == schema
    assert llm_parse.array_root_constrained("anthropic") is True


class _FakeCompletions:
    def __init__(self):
        self.kwargs: dict = {}

    def create(self, **kwargs):
        self.kwargs = kwargs
        msg = SimpleNamespace(content='[{"n": 1, "type": "threat_actor", "quote": "x"}]')
        return SimpleNamespace(choices=[SimpleNamespace(message=msg, finish_reason="stop")],
                               usage=None)


def test_the_3t_call_to_vllm_sends_no_response_format(monkeypatch):
    monkeypatch.delenv("LLM_JSON_SCHEMA", raising=False)
    completions = _FakeCompletions()
    monkeypatch.setattr("pipeline.stage3_llm._get_vllm_client",
                        lambda: SimpleNamespace(chat=SimpleNamespace(completions=completions)))
    out = _call_llm("s", "u", provider="vllm",
                    response_schema=stage3_llm.type_verify_response_schema())
    assert out.startswith("[")
    assert completions.kwargs.get("response_format") is None
    # the vLLM thinking switch is still sent
    assert completions.kwargs["extra_body"] == {"chat_template_kwargs": {"enable_thinking": False}}


@pytest.mark.parametrize("prov,listed", [("vllm", False), ("anthropic", True)])
def test_stage3_settings_lists_the_array_calls_only_where_constrained(monkeypatch, prov, listed):
    monkeypatch.setattr("pipeline.stage3_llm._PROVIDER", prov)
    monkeypatch.delenv("LLM_JSON_SCHEMA", raising=False)
    calls = stage3_llm.stage3_settings(consensus=False, verify_rels=True,
                                       verify_ttps=True)["json_schema"]["calls"]
    assert ("verify_3d" in calls) is listed and ("type_3t" in calls) is listed
    assert {"extraction", "doc_relations", "select_3f"} <= set(calls)
