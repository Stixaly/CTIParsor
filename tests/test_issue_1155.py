"""The Stage 4 replay harness (#1155, lot 0): capture, replay and diff on one small case.

The harness is a script, so each step runs in a subprocess, as a person would run it.
"""
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "stage4_replay.py"

# One real call to build_stix_bundle: an empty report with one actor and one country.
CALL = '''
from pipeline.bundle_ledger import MappingLedger
from pipeline.stage3_llm import LLMEnrichmentResult
from pipeline.stage4_stix_mapping import build_stix_bundle

build_stix_bundle([], LLMEnrichmentResult(threat_actors=["APT29"], targeted_countries=["France"]),
                  "report", report_text="APT29 targeted France.", ledger=MappingLedger())
'''


def _harness(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, str(SCRIPT), *args], cwd=ROOT, capture_output=True, text=True)


def _replay(inputs: Path, out: Path, hashseed: int = 0) -> None:
    done = _harness("replay", "--inputs", str(inputs), "--out", str(out), "--hashseed", str(hashseed))
    assert done.returncode == 0, done.stderr[-2000:]


def _only_case(directory: Path) -> Path:
    """The one case file of a replay directory: its name comes from the test id when captured under pytest."""
    (case,) = [p for p in directory.glob("*.json") if p.name != "timings.json"]
    return case


def _captured(tmp_path: Path) -> Path:
    """Capture the one call above into tmp_path/inputs and return that directory."""
    script = tmp_path / "call.py"
    script.write_text(CALL, encoding="utf-8")
    inputs = tmp_path / "inputs"
    done = _harness("capture", "--out", str(inputs), "script", str(script))
    assert done.returncode == 0, done.stderr[-2000:]
    assert len(list(inputs.glob("*.pkl"))) == 1
    return inputs


def test_replay_is_identical_across_runs_and_hash_seeds(tmp_path):
    inputs = _captured(tmp_path)
    first, second = tmp_path / "first", tmp_path / "second"
    _replay(inputs, first, hashseed=0)
    _replay(inputs, second, hashseed=5)
    case = json.loads(_only_case(first).read_text(encoding="utf-8"))
    assert case["error"] is None and case["bundle"]["objects"]
    assert case["ledger"] is not None
    assert (first / "timings.json").is_file()
    done = _harness("diff", str(first), str(second))
    assert done.returncode == 0, done.stdout
    assert "identical: 1 cases" in done.stdout


def test_a_changed_value_is_reported_with_its_path(tmp_path):
    inputs = _captured(tmp_path)
    first, changed = tmp_path / "first", tmp_path / "changed"
    _replay(inputs, first)
    _replay(inputs, changed)
    path = _only_case(changed)
    case = json.loads(path.read_text(encoding="utf-8"))
    case["bundle"]["objects"][0]["name"] = "Someone else"
    path.write_text(json.dumps(case, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    done = _harness("diff", str(first), str(changed))
    assert done.returncode == 1
    assert f"DIFF {path.name}" in done.stdout
    assert "$.bundle.objects[0].name" in done.stdout


def test_empty_directories_and_different_case_lists_are_refused(tmp_path):
    inputs = _captured(tmp_path)
    first = tmp_path / "first"
    _replay(inputs, first)
    empty = tmp_path / "empty"
    empty.mkdir()
    assert _harness("diff", str(first), str(empty)).returncode == 2
    extra = tmp_path / "extra"
    extra.mkdir()
    (extra / "00002_script.json").write_text("{}\n", encoding="utf-8")
    done = _harness("diff", str(first), str(extra))
    assert done.returncode == 2
    assert "the case lists differ" in done.stdout
