"""Issue #1246 — numeric settings read without a range or a finiteness check.

`TTP_MEDIUM_THRESHOLD=nan` made every `score < medium` comparison false, so
Stage 2c emitted its best candidate for every sentence; `LLM_PARALLELISM`
had no ceiling; `CYNER_CHUNK_CHARS=0` / `GLINER_CHUNK_CHARS=0` read zero chunks
and the stage was still recorded `ran` with 0 entities; a negative
`LLM_MAX_PROMPT_LENGTH` cut the END of the prompt (`text[:max_length]`); and a
rerun's `run_config_overrides` accepted `"nan"`, `"-1"`, `"100000"` as clean
scalars.

The fix: one range table (`pipeline.env_flags.ENV_NUMBER_BOUNDS`, finite and
[lo, hi]) applied where the numbers are read (`env_bounded_int` /
`env_bounded_float`: out of range -> warning + default, never applied
silently) and where a rerun's overrides are validated (400 naming the key and
its range), plus a Stage 2d/2e guard: a loaded model that read NO chunk of a
non-empty text is an explicit stage failure, not an empty success.

Every behavioral test below fails on e487f02d for that reason and passes after.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from uuid import uuid4

import pytest

from api.run_config_overrides import (
    OverridesRejected,
    parse_stored_overrides,
    validate_run_config_overrides,
)
from pipeline import stage2c_ttp_semantic as s2c
from pipeline import stage2d_cyner as cyner
from pipeline import stage2e_gliner as gliner

REPO = Path(__file__).resolve().parent.parent


# ── Stage 2c: TTP thresholds must be finite and in [0, 1] ────────────────────

@pytest.mark.parametrize("name", ["TTP_HIGH_THRESHOLD", "TTP_MEDIUM_THRESHOLD"])
@pytest.mark.parametrize("raw", ["nan", "inf", "-inf", "2"])
def test_a_non_finite_or_out_of_range_threshold_warns_and_keeps_the_default(
        monkeypatch, caplog, name, raw):
    """`float("nan")` used to succeed: the threshold became nan, `score < nan`
    is always false and every sentence emitted its best candidate (#1246)."""
    monkeypatch.delenv("TTP_HIGH_THRESHOLD", raising=False)
    monkeypatch.delenv("TTP_MEDIUM_THRESHOLD", raising=False)
    monkeypatch.setattr(s2c, "_logged_threshold_warnings", set())
    base = s2c._base_thresholds()
    monkeypatch.setenv(name, raw)
    with caplog.at_level("WARNING"):
        assert s2c._thresholds() == base, f"{name}={raw} was applied"
    assert name in caplog.text and raw in caplog.text, "the warning must name the variable and the value"
    assert any(name in sentence and raw in sentence for sentence in s2c.threshold_warnings())


def test_an_in_range_threshold_still_applies(monkeypatch):
    monkeypatch.delenv("TTP_HIGH_THRESHOLD", raising=False)
    monkeypatch.setenv("TTP_MEDIUM_THRESHOLD", "0.55")
    assert s2c._thresholds()[1] == 0.55
    monkeypatch.setenv("TTP_MEDIUM_THRESHOLD", "1")     # the range is inclusive
    assert s2c._thresholds()[1] == 1.0


# ── Rerun overrides: out of range -> rejected, key and range named ────────────

@pytest.mark.parametrize("override, range_text", [
    ({"LLM_PARALLELISM": "1000"}, "[1, 32]"),
    ({"LLM_PARALLELISM": 1000}, "[1, 32]"),
    ({"LLM_PARALLELISM": "0"}, "[1, 32]"),
    ({"CYNER_CHUNK_CHARS": "0"}, "[1, 20000]"),
    ({"GLINER_CHUNK_CHARS": 0}, "[1, 20000]"),
    ({"CYNER_CHUNK_CHARS": "-3"}, "[1, 20000]"),
    ({"TTP_MEDIUM_THRESHOLD": "nan"}, "[0, 1]"),
    ({"TTP_HIGH_THRESHOLD": "inf"}, "[0, 1]"),
    ({"TTP_MEDIUM_THRESHOLD": "1.5"}, "[0, 1]"),
    ({"LLM_TIMEOUT": "0"}, "[10, 600]"),
    ({"LLM_TIMEOUT": "99999"}, "[10, 600]"),
    ({"LLM_MAX_OUTPUT_TOKENS": "-1"}, "[1, 1000000]"),
    ({"LLM_MAX_PROMPT_LENGTH": "0"}, "[1000, 2000000]"),
    ({"LLM_TEMPERATURE": "5"}, "[0, 2]"),
    ({"LLM_TEMPERATURE": "nan"}, "[0, 2]"),
    ({"CHUNK_MAX_CHARS": "10"}, "[500, 20000]"),
    ({"GLINER_THRESHOLD": "1.2"}, "[0, 1]"),
    ({"FIGURES_MAX_READ": "-1"}, "[0, 100000]"),
])
def test_an_out_of_range_rerun_override_is_rejected_and_names_the_range(override, range_text):
    with pytest.raises(OverridesRejected) as caught:
        validate_run_config_overrides(override)
    key = next(iter(override))
    assert caught.value.rejected == [key]
    assert key in caught.value.reason
    assert range_text in caught.value.reason, f"the 400's reason must name the allowed range: {caught.value.reason}"


def test_a_rerun_override_that_is_not_a_number_is_rejected_too():
    with pytest.raises(OverridesRejected) as caught:
        validate_run_config_overrides({"LLM_PARALLELISM": "abc"})
    assert caught.value.rejected == ["LLM_PARALLELISM"]
    with pytest.raises(OverridesRejected):
        validate_run_config_overrides({"LLM_PARALLELISM": "3.5"})   # an integer knob


def test_in_range_overrides_are_still_accepted():
    """Including the values other tests rely on: TTP_HINT_CHARS=0 and
    TTP_DEFINITION_CHARS=400 mean something (#935/#981), GLINER_THRESHOLD 0.5."""
    assert validate_run_config_overrides({
        "LLM_PARALLELISM": "1", "CHECKPOINT_EVERY": "10",
        "CYNER_CHUNK_CHARS": "1600", "GLINER_CHUNK_CHARS": "1200",
        "TTP_MEDIUM_THRESHOLD": "0.5", "TTP_HIGH_THRESHOLD": "0.62",
        "LLM_TEMPERATURE": 0.7, "LLM_TIMEOUT": "300",
        "TTP_HINT_CHARS": "0", "TTP_DEFINITION_CHARS": 400,
        "TTP_MODE": "verify", "CYNER_ENABLED": False,
        "GLINER_THRESHOLD": 0.5,
    }) == {"LLM_PARALLELISM": "1", "CHECKPOINT_EVERY": "10",
           "CYNER_CHUNK_CHARS": "1600", "GLINER_CHUNK_CHARS": "1200",
           "TTP_MEDIUM_THRESHOLD": "0.5", "TTP_HIGH_THRESHOLD": "0.62", "LLM_TEMPERATURE": "0.7",
           "LLM_TIMEOUT": "300", "TTP_HINT_CHARS": "0", "TTP_DEFINITION_CHARS": "400",
           "TTP_MODE": "verify", "CYNER_ENABLED": "0", "GLINER_THRESHOLD": "0.5"}


def test_a_stored_out_of_range_override_is_refused_again_on_the_worker_read():
    """`parse_stored_overrides` re-validates what the worker reads back from
    `jobs.run_config_overrides_json`: a row written by anything else must not
    reach the environment either."""
    with pytest.raises(OverridesRejected):
        parse_stored_overrides(json.dumps({"LLM_PARALLELISM": "1000"}))
    with pytest.raises(OverridesRejected):
        parse_stored_overrides(json.dumps({"CYNER_CHUNK_CHARS": "0"}))
    assert parse_stored_overrides(json.dumps({"GLINER_THRESHOLD": "0.50"})) == {"GLINER_THRESHOLD": "0.50"}


# ── Rerun API: the 400 names the key and its range ───────────────────────────

@pytest.fixture()
def db(temp_db):
    from api.paths import uploads_dir
    uploads_dir().mkdir(parents=True, exist_ok=True)
    return temp_db


def _add_job(db) -> str:
    from api.paths import uploads_dir
    job_id = str(uuid4())
    ts = db.now_iso()
    fields = {"id": job_id, "original_filename": "apt-report.txt", "status": "completed",
              "report_text": "APT29 used SUNBURST against SolarWinds.", "bundle_json": None,
              "bundle_validation": "validated", "tlp_level": "AMBER", "pap_level": "GREEN",
              "pipeline_mode": "full", "created_at": ts, "updated_at": ts}
    with db.get_conn() as conn:
        conn.execute(f"INSERT INTO jobs ({', '.join(fields)}) VALUES ({', '.join('?' for _ in fields)})",
                     tuple(fields.values()))
        conn.commit()
    (uploads_dir() / f"{job_id}.txt").write_text("APT29 used SUNBURST against SolarWinds.",
                                                 encoding="utf-8")
    return job_id


@pytest.mark.parametrize("override, range_text", [
    ({"LLM_PARALLELISM": "1000"}, "[1, 32]"),
    ({"CYNER_CHUNK_CHARS": "0"}, "[1, 20000]"),
])
def test_rerun_api_answers_400_naming_the_key_and_its_range(db, temp_db_client, override, range_text):
    parent = _add_job(db)
    resp = temp_db_client.post(f"/api/jobs/{parent}/rerun", json={"run_config_overrides": override})
    assert resp.status_code == 400, resp.text
    detail = resp.json()["detail"]
    key = next(iter(override))
    assert detail["rejected_keys"] == [key]
    assert key in detail["reason"] and range_text in detail["reason"], detail["reason"]
    # Nothing was created: no child job, no copied file.
    from api.paths import uploads_dir
    with db.get_conn() as conn:
        assert conn.execute("SELECT COUNT(*) FROM jobs").fetchone()[0] == 1
    assert list(uploads_dir().glob("*.txt")) == [uploads_dir() / f"{parent}.txt"]


# ── LLM_PARALLELISM: bounded at read AND clamped when used ────────────────────

def test_llm_parallelism_is_bounded(monkeypatch, caplog):
    from pipeline.orchestrator import RunOptions
    monkeypatch.setenv("LLM_PARALLELISM", "100000")
    with caplog.at_level("WARNING"):
        opts = RunOptions.from_env()
    assert opts.llm_parallelism == 3, "out of range -> warning + default, never applied"
    assert "LLM_PARALLELISM" in caplog.text
    # A directly-built RunOptions (not from the env) is clamped at construction
    # and at the use site, so no path can open hundreds of parallel calls.
    assert RunOptions(llm_parallelism=1000).llm_parallelism == 32
    assert RunOptions(llm_parallelism=-4).llm_parallelism == 1
    monkeypatch.setenv("LLM_PARALLELISM", "8")
    assert RunOptions.from_env().llm_parallelism == 8


# ── Stage 3: the module-level numeric reads are bounded ───────────────────────

def test_stage3_reads_hostile_env_values_as_the_defaults():
    """A subprocess reads the env before import, so the module-level constants
    show what an unbounded read applies: -5, -1, 0, 9.0 are all applied as-is
    on the base commit."""
    env = {**os.environ, "SKIP_HEAVY_MODELS": "1",
           "LLM_MAX_PROMPT_LENGTH": "-5", "LLM_DOC_MAX_PROMPT_LENGTH": "-5",
           "LLM_MAX_RESPONSE_LENGTH": "-1", "LLM_MAX_OUTPUT_TOKENS": "-1",
           "LLM_TIMEOUT": "0", "LLM_TEMPERATURE": "9", "LLM_SEED": "-2",
           "LLM_RETRY_MAX_DELAY": "-1"}
    code = (
        "import json\n"
        "import pipeline.stage3_llm as s3\n"
        "print('RESULT', json.dumps({\n"
        "    'prompt': s3._MAX_PROMPT_LENGTH, 'doc_prompt': s3._DOC_MAX_PROMPT_LENGTH,\n"
        "    'response': s3._MAX_RESPONSE_LENGTH, 'out_tokens': s3._MAX_OUTPUT_TOKENS,\n"
        "    'timeout': s3._LLM_TIMEOUT, 'retry_delay': s3._RETRY_MAX_DELAY,\n"
        "    'sampling': s3.sampling_options()}))\n"
    )
    proc = subprocess.run([sys.executable, "-c", code], cwd=REPO, env=env,
                          capture_output=True, text=True, timeout=300)
    assert proc.returncode == 0, proc.stderr[-2000:]
    line = next((ln for ln in proc.stdout.splitlines() if ln.startswith("RESULT ")), "")
    got = json.loads(line.split(" ", 1)[1])
    assert got == {"prompt": 32000, "doc_prompt": 300000, "response": 48000,
                   "out_tokens": 8192, "timeout": 120, "retry_delay": 360,
                   "sampling": {"temperature": 0.0, "seed": 0}}, got


# ── env_bounded_*: the read-side helpers (table-driven) ──────────────────────

def test_env_bounded_helpers_enforce_the_table(monkeypatch, caplog):
    from pipeline.env_flags import env_bounded_float, env_bounded_int
    # in range, boundaries included
    monkeypatch.setenv("LLM_PARALLELISM", "1")
    assert env_bounded_int("LLM_PARALLELISM", default=3) == 1
    monkeypatch.setenv("LLM_PARALLELISM", "32")
    assert env_bounded_int("LLM_PARALLELISM", default=3) == 32
    # out of range / non finite / wrong type -> warning + default
    for raw in ("0", "33", "100000", "-1", "nan", "inf", "3.5", "abc"):
        monkeypatch.setenv("LLM_PARALLELISM", raw)
        with caplog.at_level("WARNING"):
            assert env_bounded_int("LLM_PARALLELISM", default=3) == 3, raw
        assert "LLM_PARALLELISM" in caplog.text
        caplog.clear()
    # float knob
    monkeypatch.setenv("TTP_MEDIUM_THRESHOLD", "0.5")
    assert env_bounded_float("TTP_MEDIUM_THRESHOLD", default=0.48) == 0.5
    for raw in ("nan", "inf", "-inf", "1.5", "-0.1"):
        monkeypatch.setenv("TTP_MEDIUM_THRESHOLD", raw)
        with caplog.at_level("WARNING"):
            assert env_bounded_float("TTP_MEDIUM_THRESHOLD", default=0.48) == 0.48, raw
        assert "TTP_MEDIUM_THRESHOLD" in caplog.text
        caplog.clear()
    # chunk sizes: 0 and negatives are refused, the default applies
    for name in ("CYNER_CHUNK_CHARS", "GLINER_CHUNK_CHARS"):
        monkeypatch.setenv(name, "0")
        with caplog.at_level("WARNING"):
            assert env_bounded_int(name, default=1600) == 1600
        assert name in caplog.text
        caplog.clear()
        monkeypatch.setenv(name, "-3")
        assert env_bounded_int(name, default=1600) == 1600
        monkeypatch.setenv(name, "1600")
        assert env_bounded_int(name, default=1600) == 1600
        caplog.clear()
    # unset / blank -> the default, silently (no warning)
    monkeypatch.delenv("LLM_PARALLELISM", raising=False)
    with caplog.at_level("WARNING"):
        assert env_bounded_int("LLM_PARALLELISM", default=3) == 3
    monkeypatch.setenv("LLM_PARALLELISM", "   ")
    with caplog.at_level("WARNING"):
        assert env_bounded_int("LLM_PARALLELISM", default=3) == 3
    assert caplog.text == ""


# ── Stages 2d/2e: a loaded model that read NO chunk is an explicit failure ────

class _FakeGLiNER:
    def inference(self, texts, labels, **kw):
        return [[] for _ in texts]

    def predict_entities(self, text, labels, **kw):
        return []


def _patch_gliner(monkeypatch, chunk_chars):
    monkeypatch.setattr(gliner, "_load_gliner", lambda: _FakeGLiNER())
    monkeypatch.setattr(gliner, "get_threshold", lambda source, etype, default: default)
    monkeypatch.setattr(gliner, "_GLINER_LABELS", list(gliner._LABEL_MAP))
    monkeypatch.setattr(gliner, "_CHUNK_CHARS", chunk_chars)
    monkeypatch.setattr(gliner, "_MIN_CHUNK_CHARS", chunk_chars // 4)


def test_gliner_chunk_size_zero_reads_no_chunk_and_fails_the_stage(monkeypatch):
    """GLINER_CHUNK_CHARS=0 reached the chunker as 0 on the base commit: every
    window came back empty, was filtered, and the stage was recorded `ran` with
    0 entities.  Now it is an explicit failure of step 2e."""
    _patch_gliner(monkeypatch, 0)
    run = gliner.run_gliner("Emotet hit the healthcare sector in 2024.")
    assert (run.loaded, run.chunks, run.answered) == (True, 0, 0)
    assert run.failure() != "", "zero chunks read of a non-empty text must fail the stage"
    assert "chunk" in run.failure().lower()


def test_gliner_whitespace_text_is_still_not_a_failure(monkeypatch):
    """A text with nothing to read is a run, not a failure — only a chunk size
    that reads nothing of a NON-empty text is (#1246)."""
    _patch_gliner(monkeypatch, 1600)
    run = gliner.run_gliner("   \n ")
    assert (run.loaded, run.chunks) == (True, 0)
    assert run.failure() == ""


def test_cyner_chunk_size_zero_reads_no_chunk_and_fails_the_stage(monkeypatch):
    monkeypatch.setattr(cyner, "_load_pipeline",
                        lambda: (lambda inputs, **kw: [[] for _ in inputs]))
    monkeypatch.setattr(cyner, "get_threshold", lambda source, etype, default: default)
    monkeypatch.setattr(cyner, "_CHUNK_CHARS", 0)
    monkeypatch.setattr(cyner, "_MIN_CHUNK_CHARS", 0)
    run = cyner.run_cyner("Emotet dropped a loader on the host. " * 20)
    assert (run.loaded, run.chunks, run.answered) == (True, 0, 0)
    assert run.failure() != "", "zero chunks read of a non-empty text must fail the stage"
    assert "chunk" in run.failure().lower()


# ── Every setting of the table is read with its range ─────────────────────────

# Left to do: these two files had other work in progress.  The Stage 3 fingerprint only records
# TTP_VERIFY_MIN (the check itself reads it bounded); the text cap of spaCy is applied as it is.
_UNBOUNDED_READS = {("stage3_llm.py", "TTP_VERIFY_MIN"), ("stage2_extraction.py", "SPACY_MAX_TEXT_CHARS")}


def test_no_setting_of_the_table_is_read_without_its_range():
    import ast

    from pipeline.env_flags import ENV_NUMBER_BOUNDS

    found = set()
    for path in (Path(__file__).parent.parent / "pipeline").rglob("*.py"):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if (isinstance(node, ast.Call) and getattr(node.func, "id", "") in ("env_int", "env_float") and node.args
                    and isinstance(node.args[0], ast.Constant) and node.args[0].value in ENV_NUMBER_BOUNDS):
                found.add((path.name, node.args[0].value))
    assert found <= _UNBOUNDED_READS


def test_an_out_of_range_verification_setting_is_its_default(monkeypatch, caplog):
    from pipeline import stage3d_verify, stage3f_ttp_select, ttp_retrieval

    monkeypatch.setenv("STIX_VERIFY_MIN_RELS", "0")
    monkeypatch.setenv("TTP_CANDIDATES_PER_PASSAGE", "-5")
    monkeypatch.setenv("TTP_CANDIDATES_PER_CHUNK", "0")
    monkeypatch.setenv("TTP_HINT_CHARS", "-1")          # a negative value keeps its meaning, the ceiling
    with caplog.at_level("WARNING"):
        assert stage3d_verify.min_rels() == 1
        settings = ttp_retrieval.retrieval_settings()
        assert (settings["k_per_passage"], settings["max_per_chunk"]) == (10, 40)
        assert stage3f_ttp_select.hint_chars() == stage3f_ttp_select._MAX_HINT_CHARS
    for name in ("STIX_VERIFY_MIN_RELS", "TTP_CANDIDATES_PER_PASSAGE", "TTP_CANDIDATES_PER_CHUNK"):
        assert name in caplog.text


def test_gliner_chunk_chars_zero_in_the_environment_is_the_default_with_a_warning():
    """The variable, not the constant: 0 is refused where the setting is read, so Stage 2e runs."""
    done = subprocess.run(
        [sys.executable, "-c", "import pipeline.stage2e_gliner as g; print('chars', g._CHUNK_CHARS)"],
        cwd=Path(__file__).parent.parent, env={**os.environ, "GLINER_CHUNK_CHARS": "0"},
        capture_output=True, text=True, timeout=120)
    assert "chars 1600" in done.stdout, done.stderr
    assert "GLINER_CHUNK_CHARS" in done.stdout + done.stderr
