"""scripts/measure_default_provider.py (ADR-0094 item 11, amended by ADR-0100 and ADR-0159):
the refusals, the dry run, the spread, the summary and the cost estimate. The
measurement is of the qualified configuration (a local server of
`mistral-5-nano`) by default; `--provider anthropic` keeps the
billed option. No subprocess runs: the runner is replaced, and no LLM is called."""
from __future__ import annotations

import io
import json
import re
from types import SimpleNamespace

import pytest

from scripts import measure_default_provider as measure

ANTHROPIC_ENV = {"ANTHROPIC_API_KEY": "test-key-not-real", "LLM_TEMPERATURE": "0"}
# A documentation address (TEST-NET-1), not the maintainer's server.
QUALIFIED_ENV = {
    "LLM_PROVIDER": "vllm",
    "VLLM_BASE_URL": "http://192.0.2.10:8000",
    "VLLM_MODEL": "mistral-5-nano",
    "VLLM_ENABLE_THINKING": "true",
    "LLM_TIMEOUT": "600",
    "LLM_TEMPERATURE": "0.6",
    "LLM_SEED": "13",
    "LLM_MAX_OUTPUT_TOKENS": "16384",
    "LLM_MAX_RESPONSE_LENGTH": "100000",
    "LLM_PARALLELISM": "4",
    "VISION_TIMEOUT_S": "600",
    "VISION_CONCURRENCY": "4",
    "VISION_PROVIDER": "vllm",
}


@pytest.fixture
def eval_dir(tmp_path, monkeypatch):
    path = tmp_path / "eval"
    monkeypatch.setattr(measure, "EVAL", path)
    monkeypatch.setattr(measure, "git_head", lambda: "0" * 40)
    return path


def _problems(environ: dict, dotenv: dict | None = None, provider: str = "vllm") -> list[str]:
    return measure.check(environ, dotenv or {}, provider)[1]


# ── a candidate, before it is qualified (#944) ───────────────────────────────

CANDIDATE = "Org/Qwen4_35B-a3b"
CANDIDATE_ENV = {**{k: v for k, v in QUALIFIED_ENV.items() if k not in measure.QUALIFIED_VLLM_LIMITS},
                 "VLLM_MODEL": CANDIDATE, "VLLM_ENABLE_THINKING": "true", "LLM_TEMPERATURE": "0.60",
                 "LLM_MAX_OUTPUT_TOKENS": "16384", "LLM_MAX_RESPONSE_LENGTH": "100000"}
CANDIDATE_RUNS = ("candidate-org-qwen4-35b-a3b-inhouse-1", "candidate-org-qwen4-35b-a3b-inhouse-2")


def test_a_candidate_runs_twice_on_the_inhouse_set_and_never_reads_annoctr_test(eval_dir):
    assert measure.run_names("vllm", CANDIDATE) == {"inhouse": CANDIDATE_RUNS}
    commands = [" ".join(argv) for _, argv, _ in measure.plan("python", "vllm", CANDIDATE)]
    assert len(commands) == 5 and not any("--split" in c or " compare " in c for c in commands)
    assert [c for c in commands if "inhouse-run" in c.split()] == [
        f"python -m evaluation inhouse-run --name {n}" for n in CANDIDATE_RUNS]


def test_a_candidate_sets_its_own_thinking_and_temperature_and_nothing_else(eval_dir):
    environ = {**CANDIDATE_ENV, "LLM_PARALLELISM": "4"}
    settings, problems = measure.check(environ, {}, "vllm", CANDIDATE)
    assert problems == []
    child = measure.child_environment(settings, {})
    assert (child["VLLM_MODEL"], child["VLLM_ENABLE_THINKING"], child["LLM_TEMPERATURE"]) == (CANDIDATE, "true", "0.6")
    limits = {"LLM_MAX_OUTPUT_TOKENS": "16384", "LLM_MAX_RESPONSE_LENGTH": "100000", "LLM_PARALLELISM": "4"}
    assert limits.items() <= child.items()
    assert settings == {**measure.check(QUALIFIED_ENV, {})[0], "model": CANDIDATE, "candidate": CANDIDATE,
                        "thinking": "true", "temperature": "0.6", "limits": limits, "other_settings": {
                            "LLM_SEED": "13", "LLM_TEMPERATURE": "0.60", "LLM_TIMEOUT": "600"}}
    for key, value in (("VLLM_ENABLE_THINKING", ""), ("LLM_TEMPERATURE", "warm"), ("LLM_TEMPERATURE", "3"),
                       ("LLM_MAX_OUTPUT_TOKENS", ""), ("LLM_MAX_RESPONSE_LENGTH", "0"), ("LLM_PARALLELISM", "many"),
                       ("VISION_MODEL", "another-model")):
        assert any(key in p for p in measure.check({**environ, key: value}, {}, "vllm", CANDIDATE)[1])
    # The qualified configuration keeps both fixed.
    other = {**QUALIFIED_ENV, "VLLM_ENABLE_THINKING": "false", "LLM_TEMPERATURE": "0"}
    assert len(measure.check(other, {})[1]) == 2
    assert any("the candidate is" in p for p in measure.check(QUALIFIED_ENV, {}, "vllm", CANDIDATE)[1])
    assert any("LLM_SEED" in p for p in measure.check({**environ, "LLM_SEED": "1"}, {}, "vllm", CANDIDATE)[1])
    (eval_dir / "inhouse-runs" / CANDIDATE_RUNS[1]).mkdir(parents=True)
    assert any("already exists" in p for p in measure.check(environ, {}, "vllm", CANDIDATE)[1])


@pytest.mark.parametrize("key, value", [
    ("LLM_PARALLELISM", "64"), ("LLM_MAX_OUTPUT_TOKENS", "2000000"), ("LLM_MAX_RESPONSE_LENGTH", "50"),
    ("TTP_SELECT_MAX_OUTPUT_TOKENS", "32768"),       # above LLM_MAX_OUTPUT_TOKENS
    ("VLLM_BASE_URL", "http://192.0.2.10:8000/v1/"),
])
def test_a_setting_the_pipeline_would_not_apply_as_written_is_refused(eval_dir, key, value):
    problems = measure.check({**CANDIDATE_ENV, key: value}, {}, "vllm", CANDIDATE)[1]
    assert len(problems) == 1 and key in problems[0]


def test_the_other_settings_that_change_the_result_are_recorded_without_address_or_key(eval_dir):
    dotenv = {"ENABLE_CONSENSUS": "false", "TTP_MODE": "retrieve", "LLM_LOCAL_HOSTS": "secret-host",
              "VLLM_API_KEY": "secret-key", "STIX_VERIFY_MIN_RELS": ""}
    settings = measure.check({**CANDIDATE_ENV, "TTP_MODE": "select", "TTP_SELECT_MAX_OUTPUT_TOKENS": "4096"},
                             dotenv, "vllm", CANDIDATE)[0]
    assert settings["limits"]["TTP_SELECT_MAX_OUTPUT_TOKENS"] == "4096"
    assert {k: v for k, v in settings["other_settings"].items() if not k.startswith("LLM_")} == {
        "ENABLE_CONSENSUS": "false", "TTP_MODE": "select"}
    assert "secret" not in str(settings)


def test_the_figures_of_the_qualified_model_are_read_by_it_too(eval_dir):
    assert any("VISION_MODEL" in p for p in _problems({**QUALIFIED_ENV, "VISION_MODEL": "another-model"}))
    assert _problems({**QUALIFIED_ENV, "VISION_MODEL": QUALIFIED_ENV["VLLM_MODEL"]}) == []


def test_the_summary_of_a_candidate_says_that_nothing_is_decided(eval_dir):
    seeds = {}

    def runner(argv, **kwargs):
        if "inhouse-run" in argv:
            seeds[argv[argv.index("--name") + 1]] = int(kwargs["env"]["LLM_SEED"])
        if "inhouse-score" in argv:
            path = eval_dir / "inhouse-runs" / argv[argv.index("--name") + 1] / "score-bundle.json"
            path.parent.mkdir(parents=True)
            path.write_text(json.dumps({"documents": 8, "micro": {"iocs": {"precision": 0.5, "recall": 1, "f1": 0.7}}}))
        return SimpleNamespace(returncode=0, stdout='{"layers": {}}')
    settings = measure.check(CANDIDATE_ENV, {}, "vllm", CANDIDATE)[0] | {"served_model": {"id": CANDIDATE}}
    assert measure.measure(measure.plan("python", "vllm", CANDIDATE), settings, {}, runner) == 0
    assert not list(eval_dir.glob("default-provider-*.json"))
    summary = json.loads(next(eval_dir.glob("candidate-org-qwen4-35b-a3b-*.json")).read_text())
    assert summary["decision"].startswith("none yet") and summary["model"] == CANDIDATE
    assert (summary["llm_temperature"], summary["thinking"], summary["sampled"]) == (0.6, True, True)
    assert summary["limits"] == {"LLM_MAX_OUTPUT_TOKENS": "16384", "LLM_MAX_RESPONSE_LENGTH": "100000"}
    assert summary["served_model"] == {"id": CANDIDATE}
    assert summary["other_settings"]["LLM_TIMEOUT"] == "600"
    assert any("cannot be reproduced" in n for n in summary["notes"])
    assert "annoctr_test" not in summary
    assert summary["llm_seed"] == seeds == dict(zip(CANDIDATE_RUNS, (13, 14), strict=True))
    same = measure.run_seeds(settings | {"temperature": "0"})
    assert set(same.values()) == {"13"}                       # at 0 the spread is what the server does not repeat
    assert summary["inhouse"]["spread_micro"]["iocs"]["f1"]["difference"] == 0


@pytest.mark.parametrize("argv", [
    ["--provider", "anthropic", "--candidate", CANDIDATE],
    ["--candidate", ""],                             # an empty shell variable must not measure the qualified model
    ["--candidate", " / "],
    ["--candidate", "mistral-5-nano"],
])
def test_what_is_not_a_candidate_is_refused(eval_dir, argv):
    with pytest.raises(SystemExit):
        measure.main([*argv, "--dry-run"], environ=dict(QUALIFIED_ENV), dotenv={})


def test_the_dry_run_of_a_candidate_asks_the_server_nothing(eval_dir, capsys, monkeypatch):
    def boom(*a, **k):
        raise AssertionError("a dry run runs nothing")
    monkeypatch.setattr(measure, "served_model", boom)
    monkeypatch.setattr(measure, "measure", boom)
    assert measure.main(["--candidate", CANDIDATE, "--dry-run"], environ=dict(CANDIDATE_ENV), dotenv={}) == 0
    out = capsys.readouterr().out
    assert CANDIDATE_RUNS[0] in out and "annoctr" not in out and "192.0.2.10" not in out


def test_a_candidate_the_server_does_not_list_is_not_measured(eval_dir, capsys, monkeypatch):
    body = {"data": [{"id": CANDIDATE, "reasoning": {"default_effort": "low"}, "owned_by": "x"}]}
    asked = []

    def urlopen(request, timeout):
        asked.append((request.full_url, request.get_header("Authorization")))
        return io.BytesIO(json.dumps(body).encode())
    monkeypatch.setattr(measure.urllib.request, "urlopen", urlopen)
    seen = []
    monkeypatch.setattr(measure, "measure", lambda steps, settings, environ: seen.append(settings["served_model"]) or 0)
    argv = ["--candidate", CANDIDATE]
    assert measure.main(argv, environ={**CANDIDATE_ENV, "VLLM_BASE_URL": "http://192.0.2.10:8000/"},
                        dotenv={"VLLM_API_KEY": "k"}) == 0
    assert asked == [("http://192.0.2.10:8000/v1/models", "Bearer k")]
    assert seen == [{"id": CANDIDATE, "reasoning": {"default_effort": "low"}}]
    body["data"][0]["id"] = "another-model"
    assert measure.main(argv, environ=dict(CANDIDATE_ENV), dotenv={}) == 1
    body.clear()
    assert measure.main(argv, environ=dict(CANDIDATE_ENV), dotenv={}) == 1
    assert asked[-1][1] is None                      # no header without a key
    assert len(seen) == 1 and capsys.readouterr().err.count("refused:") == 2


def test_an_address_that_cannot_be_parsed_is_not_shown():
    entry, problem = measure.served_model("http://user:s3cret@192.0.2.10", CANDIDATE)
    assert entry is None and "InvalidURL" in problem and "s3cret" not in problem


# ── the qualified configuration (ADR-0159) ───────────────────────────────────

def test_qualified_vllm_configuration_is_accepted_by_dry_run(eval_dir, capsys, monkeypatch):
    """Reproducer for the refusal of any provider but anthropic: on the
    unchanged script this exits 1 with 'LLM_PROVIDER is 'vllm''."""
    def boom(*a, **k):
        raise AssertionError("a dry run runs nothing")
    monkeypatch.setattr(measure, "subprocess", SimpleNamespace(run=boom))
    assert measure.main(["--dry-run"], environ=dict(QUALIFIED_ENV), dotenv={}) == 0
    assert "qualified-mistral-5-nano-annoctr-1" in capsys.readouterr().out


def test_qualified_configuration_is_the_default_provider(eval_dir):
    settings, problems = measure.check(dict(QUALIFIED_ENV), {"CYNER_ENABLED": "true"})
    assert problems == []
    other = settings.pop("other_settings")
    assert other["CYNER_ENABLED"] == "true" and "VLLM_BASE_URL" not in other
    assert settings == {"provider": "vllm", "temperature": "0.6", "seed": "13", "thinking": "true",
                        "timeout": "600", "vision_provider": "vllm", "model": "mistral-5-nano",
                        "limits": {"LLM_MAX_OUTPUT_TOKENS": "16384", "LLM_MAX_RESPONSE_LENGTH": "100000",
                                   "LLM_PARALLELISM": "4", "VISION_TIMEOUT_S": "600", "VISION_CONCURRENCY": "4"}}


def test_vllm_needs_no_api_key(eval_dir):
    assert "ANTHROPIC_API_KEY" not in " ".join(_problems(dict(QUALIFIED_ENV)))


def test_base_url_read_from_dotenv_is_enough(eval_dir):
    env = {k: v for k, v in QUALIFIED_ENV.items() if k != "VLLM_BASE_URL"}
    assert _problems(env, {"VLLM_BASE_URL": "http://192.0.2.10:8000"}) == []


def test_missing_base_url_is_refused(eval_dir):
    env = {k: v for k, v in QUALIFIED_ENV.items() if k != "VLLM_BASE_URL"}
    assert any("VLLM_BASE_URL" in p for p in _problems(env))


@pytest.mark.parametrize("key, value", [
    ("VLLM_MODEL", "vllm-model"),
    ("VLLM_MODEL", "Inferact/Qwen3.8-27B-NVFP4"),    # the model of ADR-0100, whose server is gone
    ("VLLM_ENABLE_THINKING", "false"),
    ("LLM_TIMEOUT", "120"),
    ("LLM_SEED", "7"),
    ("LLM_TEMPERATURE", "0"),
    ("LLM_MAX_OUTPUT_TOKENS", "8192"),
    ("LLM_PARALLELISM", "1"),
    ("TTP_SELECT_MAX_OUTPUT_TOKENS", "4096"),
    ("VLLM_BASE_URL", "http://192.0.2.10:8000/v1"),
])
def test_other_vllm_setting_is_refused(eval_dir, key, value):
    problems = _problems({**QUALIFIED_ENV, key: value})
    assert any(key in p for p in problems), problems


@pytest.mark.parametrize("key", ["VLLM_ENABLE_THINKING", "LLM_TIMEOUT", "LLM_SEED", "LLM_TEMPERATURE",
                                 *measure.QUALIFIED_VLLM_LIMITS])
def test_unset_qualified_setting_is_refused(eval_dir, key):
    env = {k: v for k, v in QUALIFIED_ENV.items() if k != key}
    assert any(key in p for p in _problems(env)), key


def test_anthropic_provider_is_refused_while_measuring_vllm(eval_dir):
    problems = _problems({**QUALIFIED_ENV, "LLM_PROVIDER": "anthropic"})
    assert any("LLM_PROVIDER" in p for p in problems)


def test_unset_provider_is_refused_while_measuring_vllm(eval_dir):
    env = {k: v for k, v in QUALIFIED_ENV.items() if k != "LLM_PROVIDER"}
    assert any("LLM_PROVIDER" in p for p in _problems(env))


@pytest.mark.parametrize("value", ["", "auto", "vllm"])
def test_vision_vllm_or_default_is_accepted(eval_dir, value):
    assert _problems({**QUALIFIED_ENV, "VISION_PROVIDER": value}) == []


@pytest.mark.parametrize("value", ["none", "anthropic", "gemini"])
def test_vision_elsewhere_is_refused_for_vllm(eval_dir, value):
    assert any("VISION_PROVIDER" in p for p in _problems({**QUALIFIED_ENV, "VISION_PROVIDER": value}))


def test_vllm_run_names_are_not_the_anthropic_ones(eval_dir):
    assert measure.run_names("vllm")["annoctr"][0] != measure.run_names("anthropic")["annoctr"][0]


def test_child_environment_sets_the_qualified_values(eval_dir):
    settings = measure.check(dict(QUALIFIED_ENV), {})[0]
    env = measure.child_environment(settings, {"PATH": "/bin"})
    assert env["LLM_PROVIDER"] == "vllm"
    assert env["VISION_PROVIDER"] == "vllm"
    assert env["VLLM_ENABLE_THINKING"] == "true"
    assert env["LLM_TIMEOUT"] == "600" and env["LLM_SEED"] == "13"
    assert env["LLM_TEMPERATURE"] == "0.6"
    assert env["VLLM_MODEL"] == "mistral-5-nano"
    assert measure.QUALIFIED_VLLM_LIMITS.items() <= env.items()


def test_the_two_runs_of_each_set_take_different_seeds(eval_dir):
    """At a temperature above 0, one seed twice gives the same answers twice: no spread to publish."""
    names = measure.run_names("vllm")
    seeds = measure.run_seeds(measure.check(dict(QUALIFIED_ENV), {})[0])
    assert [seeds[n] for n in names["annoctr"] + names["inhouse"]] == ["13", "14", "13", "14"]
    assert measure.run_seeds(measure.check(dict(ANTHROPIC_ENV), {}, "anthropic")[0]) == {}


# ── defaults kept equal to the code ──────────────────────────────────────────

def test_defaults_match_stage3_source():
    source = (measure.REPO / "pipeline" / "stage3_llm.py").read_text(encoding="utf-8")
    assert f'os.environ.get("LLM_PROVIDER", "{measure.DEFAULT_PROVIDER}")' in source
    providers = (measure.REPO / "pipeline" / "llm_providers.py").read_text(encoding="utf-8")
    model = re.search(r'^DEFAULT_ANTHROPIC_MODEL = "([^"]+)"', providers, re.MULTILINE).group(1)
    assert model == measure.DEFAULT_MODEL


# ── the anthropic option (ADR-0094 item 11, not qualified) ───────────────────

def test_anthropic_configuration_is_accepted(eval_dir):
    settings, problems = measure.check(dict(ANTHROPIC_ENV), {}, "anthropic")
    assert problems == []
    assert settings == {"provider": "anthropic", "temperature": "0",
                        "vision_provider": "auto", "model": measure.DEFAULT_MODEL}


def test_missing_api_key_is_refused(eval_dir):
    problems = _problems({"LLM_TEMPERATURE": "0"}, provider="anthropic")
    assert any("ANTHROPIC_API_KEY" in p for p in problems)


def test_api_key_read_from_dotenv_is_enough(eval_dir):
    assert _problems({"LLM_TEMPERATURE": "0"}, {"ANTHROPIC_API_KEY": "k"}, "anthropic") == []


@pytest.mark.parametrize("environ, dotenv", [
    ({}, {"LLM_PROVIDER": "vllm"}),          # .env says another provider
    ({"LLM_PROVIDER": "gemini"}, {}),        # the environment says another one
    ({"LLM_PROVIDER": ""}, {}),              # empty is not the default
])
def test_other_provider_is_refused_for_anthropic(eval_dir, environ, dotenv):
    problems = _problems({**ANTHROPIC_ENV, **environ}, dotenv, "anthropic")
    assert any("LLM_PROVIDER" in p for p in problems)


def test_unset_provider_means_the_default_and_is_accepted(eval_dir):
    assert _problems(dict(ANTHROPIC_ENV), {}, "anthropic") == []


def test_environment_overrides_dotenv(eval_dir):
    # python -m evaluation does not override a variable already set: the
    # environment's value is the one that counts.
    problems = _problems({**ANTHROPIC_ENV, "LLM_PROVIDER": "anthropic"},
                         {"LLM_PROVIDER": "vllm"}, "anthropic")
    assert problems == []


@pytest.mark.parametrize("value", [None, "", "0.2", "1", "zero"])
def test_temperature_other_than_zero_is_refused(eval_dir, value):
    environ = {"ANTHROPIC_API_KEY": "k"}
    if value is not None:
        environ["LLM_TEMPERATURE"] = value
    problems = _problems(environ, provider="anthropic")
    assert any("LLM_TEMPERATURE" in p for p in problems)


@pytest.mark.parametrize("value", ["0", "0.0"])
def test_temperature_zero_is_accepted(eval_dir, value):
    assert _problems({"ANTHROPIC_API_KEY": "k", "LLM_TEMPERATURE": value}, provider="anthropic") == []


def test_vision_none_is_refused(eval_dir):
    problems = _problems({**ANTHROPIC_ENV, "VISION_PROVIDER": "none"}, provider="anthropic")
    assert any("VISION_PROVIDER=none" in p for p in problems)


@pytest.mark.parametrize("value", ["lmstudio", "gemini", "ollama"])
def test_vision_on_another_provider_is_refused(eval_dir, value):
    problems = _problems({**ANTHROPIC_ENV, "VISION_PROVIDER": value}, provider="anthropic")
    assert any("VISION_PROVIDER" in p for p in problems)


@pytest.mark.parametrize("value", ["", "auto", "anthropic"])
def test_vision_default_or_anthropic_is_accepted(eval_dir, value):
    assert _problems({**ANTHROPIC_ENV, "VISION_PROVIDER": value}, provider="anthropic") == []


def test_other_model_is_refused(eval_dir):
    problems = _problems({**ANTHROPIC_ENV, "ANTHROPIC_MODEL": "claude-haiku-4-5"}, provider="anthropic")
    assert any("ANTHROPIC_MODEL" in p for p in problems)


def test_existing_run_name_is_refused(eval_dir):
    (eval_dir / "runs" / "qualified-mistral-5-nano-annoctr-2").mkdir(parents=True)
    problems = _problems(dict(QUALIFIED_ENV))
    assert any("qualified-mistral-5-nano-annoctr-2" in p and "already exists" in p for p in problems)


def test_existing_anthropic_run_name_is_refused(eval_dir):
    (eval_dir / "inhouse-runs" / "default-provider-inhouse-1").mkdir(parents=True)
    assert any("default-provider-inhouse-1" in p for p in _problems(dict(ANTHROPIC_ENV), provider="anthropic"))


def test_refusal_exits_before_any_step(eval_dir, capsys, monkeypatch):
    def boom(*a, **k):
        raise AssertionError("no step may start")
    monkeypatch.setattr(measure, "subprocess", SimpleNamespace(run=boom))
    code = measure.main(["--provider", "anthropic"], environ={"LLM_TEMPERATURE": "0"}, dotenv={})
    assert code == 1
    assert "ANTHROPIC_API_KEY" in capsys.readouterr().err


def test_read_dotenv_handles_comments_export_quotes(tmp_path):
    env = tmp_path / ".env"
    env.write_text("# a comment\nexport LLM_PROVIDER=anthropic\n"
                   "ANTHROPIC_API_KEY=\"quoted-value\"\n"
                   "LLM_TEMPERATURE=0 # inline comment\n\n", encoding="utf-8")
    assert measure.read_dotenv(env) == {"LLM_PROVIDER": "anthropic",
                                        "ANTHROPIC_API_KEY": "quoted-value",
                                        "LLM_TEMPERATURE": "0"}
    assert measure.read_dotenv(tmp_path / "missing") == {}


# ── dry run ──────────────────────────────────────────────────────────────────

def test_dry_run_prints_the_expected_commands(eval_dir, capsys, monkeypatch):
    def boom(*a, **k):
        raise AssertionError("a dry run runs nothing")
    monkeypatch.setattr(measure, "subprocess", SimpleNamespace(run=boom))
    assert measure.main(["--dry-run"], environ=dict(QUALIFIED_ENV), dotenv={}) == 0
    out = capsys.readouterr().out
    assert "run --split test --name qualified-mistral-5-nano-annoctr-1" in out
    assert "run --split test --name qualified-mistral-5-nano-annoctr-2" in out
    assert "inhouse-run --name qualified-mistral-5-nano-inhouse-1" in out
    assert "inhouse-score --name qualified-mistral-5-nano-inhouse-2 --from bundle" in out
    assert "compare --a qualified-mistral-5-nano-annoctr-1 --b qualified-mistral-5-nano-annoctr-2 --task ttp" in out
    assert "inhouse-compare" in out
    assert not (eval_dir / "runs").exists()


def test_anthropic_dry_run_uses_its_own_names(eval_dir, capsys, monkeypatch):
    def boom(*a, **k):
        raise AssertionError("a dry run runs nothing")
    monkeypatch.setattr(measure, "subprocess", SimpleNamespace(run=boom))
    assert measure.main(["--dry-run", "--provider", "anthropic"], environ=dict(ANTHROPIC_ENV), dotenv={}) == 0
    out = capsys.readouterr().out
    assert "run --split test --name default-provider-annoctr-1" in out
    assert "inhouse-run --name default-provider-inhouse-2" in out


@pytest.mark.parametrize("provider", ["vllm", "anthropic"])
def test_plan_runs_two_annoctr_and_two_inhouse_runs(provider):
    labels = [label for label, _, _ in measure.plan("python", provider)]
    assert sum(label.startswith("run ") for label in labels) == 2
    assert sum(label.startswith("inhouse-run ") for label in labels) == 2


# ── the measurement: a fake runner writes the files a real run would ─────────

def _fake_runner(eval_dir, calls, provider, fail_on=None):
    annoctr_1, annoctr_2 = measure.run_names(provider)["annoctr"]
    micro = {
        annoctr_1: {"precision": 0.5, "recall": 0.4, "f1": 0.44},
        annoctr_2: {"precision": 0.52, "recall": 0.4, "f1": 0.45},
    }

    def runner(argv, cwd, env, check, capture_output, text):
        command = argv[3]
        calls.append(argv)
        assert env["LLM_PROVIDER"] == provider and env["LLM_TEMPERATURE"] == ("0.6" if provider == "vllm" else "0")
        if provider == "vllm" and command in ("run", "inhouse-run"):
            assert env["LLM_SEED"] == ("13" if argv[argv.index("--name") + 1].endswith("1") else "14")
        if command == fail_on:
            return SimpleNamespace(returncode=3, stdout="")
        name = argv[argv.index("--name") + 1] if "--name" in argv else None
        if command == "score":
            target = eval_dir / "runs" / name / "score.json"
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(json.dumps({"documents_scored": 2, "documents_failed": [],
                                          "ttp": {"technique_micro": micro[name]},
                                          "seconds_per_document": 3.5, "llm": {"model": "m"}}))
        if command == "inhouse-score":
            target = eval_dir / "inhouse-runs" / name / "score-bundle.json"
            target.parent.mkdir(parents=True, exist_ok=True)
            value = 0.6 if name.endswith("1") else 0.65
            target.write_text(json.dumps({"documents": 8, "micro": {
                "techniques": {"precision": 0.5, "recall": 0.5, "f1": value}}}))
        if command == "inhouse-compare":
            return SimpleNamespace(returncode=0, stdout=json.dumps({"micro": {}}))
        return SimpleNamespace(returncode=0, stdout="")
    return runner


@pytest.mark.parametrize("provider", ["vllm", "anthropic"])
def test_measurement_writes_summary_with_spreads(eval_dir, provider):
    calls = []
    environ = dict(QUALIFIED_ENV if provider == "vllm" else ANTHROPIC_ENV)
    settings = measure.check(environ, {}, provider)[0]
    code = measure.measure(measure.plan("python", provider), settings, environ,
                           runner=_fake_runner(eval_dir, calls, provider))
    assert code == 0
    assert len(calls) == len(measure.plan("python", provider))
    summaries = list(eval_dir.glob("default-provider-*.json"))
    assert len(summaries) == 1
    summary = json.loads(summaries[0].read_text(encoding="utf-8"))
    assert summary["commit"] == "0" * 40
    assert summary["provider"] == provider
    if provider == "vllm":
        assert summary["llm_temperature"] == 0.6 and summary["thinking"] is True
        assert set(summary["llm_seed"].values()) == {13, 14} and summary["limits"] == measure.QUALIFIED_VLLM_LIMITS
    else:
        assert summary["llm_temperature"] == 0 and summary["llm_seed"] is None and summary["limits"] is None
    assert summary["billed"] is (provider == "anthropic")
    f1 = summary["annoctr_test"]["spread_technique_micro"]["f1"]
    assert f1 == {"run_1": 0.44, "run_2": 0.45, "difference": 0.01}
    layer = summary["inhouse"]["spread_micro"]["techniques"]["f1"]
    assert layer["difference"] == pytest.approx(0.05)
    assert summary["inhouse"]["compare"] == {"micro": {}}


def test_failed_step_stops_and_writes_no_summary(eval_dir):
    calls = []
    environ = dict(QUALIFIED_ENV)
    settings = measure.check(environ, {})[0]
    code = measure.measure(measure.plan("python", "vllm"), settings, environ,
                           runner=_fake_runner(eval_dir, calls, "vllm", fail_on="score"))
    assert code == 3
    assert [c[3] for c in calls] == ["run", "score"]
    assert not list(eval_dir.glob("default-provider-*.json"))


def test_spread_of_two_equal_runs_is_zero():
    values = {"precision": 0.5, "recall": 0.25, "f1": 0.3333}
    assert all(v["difference"] == 0 for v in measure.spread(values, dict(values)).values())


def test_spread_with_a_missing_value_is_none():
    out = measure.spread({"f1": 0.4}, {"f1": None})
    assert out["f1"]["difference"] is None


# ── estimate ─────────────────────────────────────────────────────────────────

def _write_run(eval_dir, name, docs):
    for doc_id, record in docs.items():
        target = eval_dir / "runs" / name / "docs" / f"{doc_id}.json"
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(record), encoding="utf-8")


RECORD = {
    "doc_id": "d1",
    "stages": [
        {"stage": "1", "status": "ran", "reason": "", "seconds": 0.1, "counts": {"chars": 4000, "chunks": 2}},
        {"stage": "3", "status": "ran", "reason": "", "seconds": 9.0,
         "counts": {"llm_calls": 4, "provider_calls": 5}},
        {"stage": "3d", "status": "ran", "reason": "", "seconds": 1.0,
         "counts": {"ok": 1, "unparsed": 0, "failed": 0}},
        {"stage": "3f", "status": "ran", "reason": "", "seconds": 2.0,
         "counts": {"ok": 2, "unparsed": 0, "failed": 1, "truncated": 0}},
    ],
}


def test_estimate_counts_requests_and_estimates_tokens(eval_dir):
    _write_run(eval_dir, "default-provider-annoctr-1", {"d1": RECORD})
    result = measure.estimate("default-provider-annoctr-1", None)
    doc = result["runs"][0]["documents"][0]
    assert doc["chars"] == 4000
    assert doc["llm_calls"] == {"3": 5, "3d": 1, "3f": 3}
    assert doc["llm_requests"] == 9
    assert doc["input_tokens_estimated"] == 1000
    assert doc["output_tokens_estimated"] is None


def test_estimate_prices_are_arguments(eval_dir):
    _write_run(eval_dir, "default-provider-annoctr-1", {"d1": RECORD})
    runs = measure.estimate("default-provider-annoctr-1", 100)["runs"]
    total = measure.price_total(runs, 3.0, 15.0)
    assert total["input_tokens_estimated"] == 1000
    assert total["output_tokens_estimated"] == 900
    assert total["cost_usd"] == 0.0165
    no_out = measure.price_total(measure.estimate("default-provider-annoctr-1", None)["runs"], 3.0, None)
    assert no_out["cost_usd"] == 0.003 and no_out["output_tokens_estimated"] is None


def test_estimate_of_an_unknown_run_fails(eval_dir, capsys):
    assert measure.main(["--estimate", "nope"]) == 1
    assert "no run named" in capsys.readouterr().err


def test_estimate_through_main_prints_the_total(eval_dir, capsys):
    _write_run(eval_dir, "default-provider-inhouse-1", {"d1": RECORD})
    assert measure.main(["--estimate", "default-provider-inhouse-1", "--provider", "anthropic",
                         "--price-in", "3"]) == 0
    out = capsys.readouterr().out
    assert "input_tokens_estimated: 1000" in out
    assert "cost_usd: 0.003" in out
    assert "output tokens are not recorded" in out


def test_estimate_of_a_vllm_run_states_that_no_cost_is_billed(eval_dir, capsys):
    _write_run(eval_dir, "qualified-mistral-5-nano-inhouse-1", {"d1": RECORD})
    assert measure.main(["--estimate", "qualified-mistral-5-nano-inhouse-1", "--price-in", "3"]) == 0
    out = capsys.readouterr().out
    assert "input_tokens_estimated: 1000" in out
    assert "cost_usd: None" in out
    assert "not billed" in out
