"""The journal of evaluation.llm_schema_955: what is recorded of an answer, before any repair (#955)."""
import json

import pytest

from evaluation import llm_schema_955 as study
from pipeline import llm_stats
from pipeline.llm_parse import response_schema_ctx

SCHEMA = {"title": "ttp_selection", "type": "object", "properties": {"selected": {"type": "array"}},
          "required": ["selected"], "additionalProperties": False}


@pytest.mark.parametrize(("raw", "kind"), [
    ('{"selected": []}', "whole"),
    ("[]", "whole"),
    ('```json\n{"selected": []}\n```', "wrapped"),
    ('Here it is: {"selected": []}', "wrapped"),
    ('Claim [1] holds.\n\n```json\n[{"id": 1}]\n```', "wrapped"),       # a bracket in the sentence before the answer
    ('{\n  "selected": [\n    {"id": "T1566"},\n    {"id": "T15', "broken"),
    ('{"selected": [{"id": "T10', "broken"),
    ('{"selected": [\n{"id": "T1566"},\n{"id": "T15', "broken"),          # cut: an inner object is not the answer
    ("No technique is described.", "broken"),
    ("  \n", "empty"),
])
def test_an_answer_is_classed_as_it_came_back(raw, kind):
    assert study.read_answer(raw)[0] == kind


def _call(tmp_path, monkeypatch, answer: str, switch: str, provider: str = "vllm") -> dict:
    monkeypatch.setenv("LLM_JSON_SCHEMA", switch)

    def dispatch(*_args):
        llm_stats.bump("provider_completion_tokens", 7)
        llm_stats.record_call(at_ceiling=False)
        return answer

    path = tmp_path / "calls.jsonl"
    call = study.journalled(dispatch, path, {"doc_id": "d1"})
    token = response_schema_ctx.set(SCHEMA)
    try:
        assert call(provider, "s", "user", {}, None) == answer
    finally:
        response_schema_ctx.reset(token)
    return json.loads(path.read_text(encoding="utf-8").splitlines()[-1])


def test_the_step_is_named_with_the_schema_off_too(tmp_path, monkeypatch):
    on = _call(tmp_path, monkeypatch, '{"selected": []}', "true")
    off = _call(tmp_path, monkeypatch, '{"chosen": []}', "false")
    assert (on["step"], on["constrained"], on["conform"], on["tokens"]) == ("ttp_selection", True, True, 7)
    assert (off["step"], off["constrained"], off["conform"]) == ("ttp_selection", False, False)
    assert off["raw"] == '{"chosen": []}'


def test_a_provider_without_a_structured_output_is_not_counted_as_constrained(tmp_path, monkeypatch):
    assert _call(tmp_path, monkeypatch, "{}", "true", provider="other")["constrained"] is False


def test_the_report_adds_up(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(study, "OUT", tmp_path)
    run = tmp_path / "inhouse-runs" / "r"
    run.mkdir(parents=True)
    line = {"doc_id": "d", "constrained": False, "at_ceiling": False, "failed": False, "conform": False,
            "seconds": 2.0, "tokens": 10}
    (run / "calls.jsonl").write_text(
        json.dumps({**line, "step": "a", "kind": "broken", "at_ceiling": True}) + "\n"
        + json.dumps({**line, "step": "b", "kind": "whole", "conform": True}) + "\n", encoding="utf-8")
    out = tmp_path / "out.json"
    assert study.main(["report", "r", "--json", str(out)]) == 0
    got = json.loads(out.read_text(encoding="utf-8"))["r"]
    assert (got["a"]["broken"], got["a"]["at_ceiling"], got["b"]["conform"]) == (1, 1, 1)
    assert (got["all"]["calls"], got["all"]["tokens_per_second"]) == (2, 5.0)
    assert "| all | 2 |" in capsys.readouterr().out


def test_the_control_adds_a_blank_line_and_nothing_else():
    seen = []
    study.with_blank_line(lambda *args: seen.append(args) or "x")("vllm", "sys", "user", {"seed": 1}, 9)
    assert seen == [("vllm", "sys", "user\n\n", {"seed": 1}, 9)]


def _line(step: str, raw: str, conform: bool = False) -> dict:
    return {"step": step, "raw": raw, "kind": study.read_answer(raw)[0], "conform": conform}


@pytest.mark.parametrize(("step", "raw", "conform", "path"), [
    ("extraction", '{"malware_families": ["Emotet"]}', True, None),
    ("extraction", '{"ttps": [{"id": "T1566", "name": "Phishing"}]}', False, "off_schema"),
    ("extraction", '{"malware_families": ["Emotet"], "tools": ["PsE', False, "closed"),
    ("extraction", "nothing to report", False, "unreadable"),
    ("ttp_selection", '{"selected": [{"id": "T1566"}]}', True, None),
    ("ttp_selection", '{"selected": [{"id": "T1566"}, {"id": "T15', False, "selection_salvaged"),
    ("ttp_selection", "none of them", False, "unreadable"),
])
def test_each_repair_path_is_counted(step, raw, conform, path):
    counts = study.repairs([_line(step, raw, conform)])
    assert {k for k, v in counts.items() if v and k != "answers"} == ({path} if path else set())


@pytest.mark.parametrize(("extra", "folder"), [([], "inhouse-runs"), (["--annoctr", "dev"], "runs")])
def test_a_run_names_the_report_of_each_call(tmp_path, monkeypatch, extra, folder):
    from evaluation import __main__ as main
    from pipeline import orchestrator, stage3_llm

    def dispatch(*_args):
        llm_stats.record_call(at_ceiling=False)
        return "{}"

    monkeypatch.setattr(study, "OUT", tmp_path)
    monkeypatch.setattr(stage3_llm, "_dispatch_llm", dispatch)
    monkeypatch.setattr(orchestrator, "run_document", lambda *_a: stage3_llm._dispatch_llm("vllm", "s", "u", {}, None))
    monkeypatch.setattr(main, "_run_file", lambda *_a: stage3_llm._dispatch_llm("vllm", "s", "u", {}, None))
    seen = {}

    def annoctr_run(args):
        seen["split"] = args.split
        orchestrator.run_document(orchestrator.Document(text="x", original_filename="report-1.txt"), None)

    monkeypatch.setattr(main, "cmd_run", annoctr_run)
    monkeypatch.setattr(study, "cmd_inhouse_run",
                        lambda _args: main._run_file(tmp_path / "report-1" / "source.pdf"))
    assert study.main(["run", "--name", "r", *extra]) == 0
    assert (tmp_path / folder / "r" / "calls.jsonl").exists()
    assert [c["doc_id"] for c in study.journal("r")] == ["report-1"]
    assert seen == ({"split": "dev"} if extra else {})


def test_the_annoctr_command_itself_is_journalled_and_resumes(tmp_path, monkeypatch):
    """Through the real `evaluation run`: a report that fails keeps its calls, and a report done again has them once."""
    from types import SimpleNamespace

    from api import run_config
    from evaluation import __main__ as main
    from pipeline import orchestrator, stage3_llm

    def dispatch(*_args):
        llm_stats.record_call(at_ceiling=False)
        return "{}"

    def run_document(document, _options):
        stage3_llm._dispatch_llm("vllm", "s", "u", {}, None)
        if document.original_filename == "bad.txt":
            raise ValueError("unreadable")
        return SimpleNamespace(stage_report=dict)

    monkeypatch.setenv("TTP_RETRIEVAL_EXCLUDE_CITED", "unused")
    for module in (study, main):
        monkeypatch.setattr(module, "OUT", tmp_path)
    monkeypatch.setattr(main, "_stay_on_the_release", lambda *_a: None)
    monkeypatch.setattr(main, "_embedding_in_use", lambda *_a: {})
    monkeypatch.setattr(main, "_docs", lambda *_a: [SimpleNamespace(doc_id=i, text="x") for i in ("good", "bad")])
    monkeypatch.setattr(main, "_predictions", lambda _r: {"ttp_ids": []})
    monkeypatch.setattr(run_config, "build_manifest", dict)

    docs = tmp_path / "runs" / "r" / "docs"
    for _ in range(2):
        monkeypatch.setattr(stage3_llm, "_dispatch_llm", dispatch)
        monkeypatch.setattr(orchestrator, "run_document", run_document)
        assert study.main(["run", "--name", "r", "--annoctr", "dev"]) == 0
        assert [c["doc_id"] for c in study.journal("r")] == ["good", "bad"]
        assert "unreadable" in json.loads((docs / "bad.json").read_text(encoding="utf-8"))["error"]
        (docs / "bad.json").unlink()   # done again on the second pass; "good" is not


def test_a_name_used_by_both_sets_is_refused(tmp_path, monkeypatch):
    monkeypatch.setattr(study, "OUT", tmp_path)
    for folder in ("inhouse-runs", "runs"):
        (tmp_path / folder / "r").mkdir(parents=True)
        (tmp_path / folder / "r" / "calls.jsonl").write_text("", encoding="utf-8")
    with pytest.raises(SystemExit, match="rename one"):
        study.main(["report", "r"])


def test_a_run_without_a_journal_is_refused(tmp_path, monkeypatch):
    monkeypatch.setattr(study, "OUT", tmp_path)
    with pytest.raises(SystemExit, match="no calls.jsonl"):
        study.main(["report", "absent"])
