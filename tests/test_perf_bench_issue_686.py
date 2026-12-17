"""Issue #686: measured growth and portable error reporting."""

import getpass
import json
import socket
import subprocess
import sys
from contextlib import nullcontext
from pathlib import Path

import pytest

from scripts import perf_bench as bench


@pytest.fixture(autouse=True)
def _no_analyst_overrides(monkeypatch):
    monkeypatch.setenv("ENTITY_OVERRIDES_ENABLED", "0")


def _cli(*args):
    return subprocess.run(
        [sys.executable, str(bench.ROOT / "scripts/perf_bench.py"), *map(str, args)],
        cwd=bench.ROOT, capture_output=True, text=True, timeout=30, check=False,
    )


@pytest.mark.parametrize("name", bench.SIZES)
def test_cpu_growth(name):
    limit = bench.read_json(bench.BASELINE)["cases"][name]["limit"]
    bench.check_growth(lambda: bench.growth(name), limit)


def test_versioned_reference_has_no_machine_key_and_uses_recorded_ratios():
    reference = bench.read_json(bench.BASELINE)
    assert "machine" not in reference["metadata"]
    for name, case in reference["cases"].items():
        ratios = [round_["ratio"] for rounds in case["observations"].values() for round_ in rounds]
        assert case["limit"] == bench.growth_limit(name, min(ratios), max(ratios))


def test_calibrate_refuses_noise_that_reaches_the_limit(tmp_path, monkeypatch, capsys):
    # Observed peak 4, minimum 8/3: peak plus three observed ranges equals 8.
    rounds = iter({"html_to_text": {"ratio": ratio}} for ratio in (4, 8 / 3, 4, 4))
    monkeypatch.setattr(bench, "_worker", lambda _: next(rounds))
    monkeypatch.setattr(bench, "metadata", dict)
    monkeypatch.setattr(bench, "cpu_load", nullcontext)
    out = tmp_path / "baseline.json"
    assert bench.main(["calibrate", "--rounds", "2", "--out", str(out)]) == 2
    assert "html_to_text: calibration is too noisy" in capsys.readouterr().err
    assert not out.exists()


def test_quadratic_regression_is_detected():
    name = "html_to_text"
    limit = bench.read_json(bench.BASELINE)["cases"][name]["limit"]
    case = bench.CASES[name]

    def quadratic(size):
        prepare, verify = case(size)

        def prepare_slow():
            action = prepare()

            def slow():
                # Extra work proportional to the number of ordered paragraph pairs.
                for _ in range(size):
                    sum(range(size * 24))
                return action()

            return slow

        return prepare_slow, verify

    with pytest.raises(AssertionError, match="retry"):
        bench.check_growth(lambda: bench.growth(name, quadratic), limit)


def test_growth_retries_one_above_limit_observation():
    ratios = iter((6, 4))
    bench.check_growth(ratios.__next__, 5)
    assert next(ratios, None) is None


def _run_from_clock(samples):
    """Supply elapsed intervals to the real timer, without relying on scheduling."""
    measurements = []
    for elapsed in samples:
        ticks = iter((0., 0., elapsed, elapsed))
        measurements.append(bench.measure(
            (lambda: lambda: "ok", lambda result: result == "ok"), ticks.__next__, ticks.__next__,
        ))
    name = "html_to_text"
    return {
        "kind": "microbench", "schema": bench.SCHEMA, "metadata": {"machine": "same"},
        "cases": {name: {str(size): {"cold": measurements[0], **bench.series(measurements)}
                         for size in bench.SIZES[name]}},
    }


def _compare(tmp_path, left, right):
    files = [tmp_path / "before.json", tmp_path / "after.json"]
    for path, data in zip(files, (left, right), strict=True):
        bench.write_json(path, data)
    return bench.main(["compare", *map(str, files)])


def test_constant_regression_is_detected(tmp_path, capsys):
    assert _compare(tmp_path, _run_from_clock([1] * 5), _run_from_clock([2] * 5)) == 1
    assert "slower" in capsys.readouterr().out


@pytest.mark.parametrize("samples", [[1] * 5, [1.01, 1, 200, 1.01, 1]])
def test_clock_noise_is_not_a_regression(tmp_path, capsys, samples):
    assert _compare(tmp_path, _run_from_clock([1, 0.99, 1.01, 1, 1]), _run_from_clock(samples)) == 0
    assert "no measurable difference" in capsys.readouterr().out


def test_compare_uses_both_runs_dispersion(tmp_path, capsys):
    before = _run_from_clock([0.2, 0.6, 1, 1.4, 1.8])
    after = _run_from_clock([1.01, 1.21, 1.5, 1.8, 2])
    assert _compare(tmp_path, before, after) == 0
    assert "no measurable difference" in capsys.readouterr().out


@pytest.mark.parametrize("difference", ["machine", "schema", "sizes", "cases", "empty"])
def test_incompatible_runs_are_refused(tmp_path, capsys, difference):
    left = _run_from_clock([1] * 5)
    right = _run_from_clock([1] * 5)
    name = "html_to_text"
    sizes = right["cases"][name]
    if difference == "machine":
        right["metadata"]["machine"] = "different"
    elif difference == "schema":
        right["schema"] += 1
    elif difference == "sizes":
        sizes.pop(next(iter(sizes)))
    elif difference == "cases":
        right["cases"]["other"] = right["cases"].pop(name)
    else:
        sizes[next(iter(sizes))]["cpu"]["samples"] = []

    assert _compare(tmp_path, left, right) == 2
    assert "not comparable" in capsys.readouterr().err


def test_missing_and_invalid_file_are_refused(tmp_path, capsys):
    good = tmp_path / "good.json"
    bench.write_json(good, _run_from_clock([1] * 5))
    bad = tmp_path / "bad.json"
    for invalid in (None, "{", "null", '{"schema": 1}'):
        if invalid is not None:
            bad.write_text(invalid, encoding="utf-8")
        assert bench.main(["compare", str(good), str(bad)]) == 2
        assert "not comparable" in capsys.readouterr().err


@pytest.mark.parametrize("reason", [
    r"model missing: C:\Users\Alice Test\models\x", "model missing: /home/alice test/models (offline)",
])
def test_a_local_path_is_not_recorded_in_a_skip_reason(reason):
    assert bench._PATH.sub("<local path>", reason) == "model missing: <local path>"


def test_a_failed_child_is_one_line_without_a_traceback(monkeypatch):
    failed = subprocess.CompletedProcess(
        [], 1, stdout="",
        stderr="Traceback (most recent call last):\n  File '/home/x/a.py'\nValueError: size 4: no result\n")
    monkeypatch.setattr(bench.subprocess, "run", lambda *_a, **_k: failed)
    with pytest.raises(ValueError) as refused:
        bench._worker("_run_size")
    assert str(refused.value) == "ValueError: size 4: no result"


def test_standalone_run_and_private_metadata(tmp_path):
    assert _cli("--help").returncode == 0
    out = tmp_path / "metrics.json"
    # Fail if the standalone process tries to borrow fixtures from the test suite.
    code = """
import runpy
import sys

def audit(event, args):
    if event == 'import' and args[0].split('.')[0] in ('tests', 'pytest'):
        raise RuntimeError('standalone benchmark imported the test suite')

sys.addaudithook(audit)
sys.argv = sys.argv[1:]
runpy.run_path(sys.argv[0], run_name='__main__')
"""
    result = subprocess.run(
        [sys.executable, "-c", code, "scripts/perf_bench.py", "run", "--case",
         "lint_bundle", "--repeat", "1", "--out", str(out)],
        cwd=bench.ROOT, capture_output=True, text=True, timeout=30, check=False,
    )
    assert result.returncode == 0, result.stderr
    raw = out.read_text(encoding="utf-8")
    data = json.loads(raw)
    assert set(data["cases"]) == {"lint_bundle"}
    for private in (socket.gethostname(), getpass.getuser(), str(Path.home()), str(bench.ROOT)):
        assert private.casefold() not in raw.casefold()
    for series in data["cases"]["lint_bundle"].values():
        for metric in ("cpu", "wall"):
            assert series["cold"][metric] > 0
            assert len(series[metric]["samples"]) == 1


def test_pipeline_runs_cli_and_records_skips_offline(tmp_path, monkeypatch):
    fake = tmp_path / "main.py"
    fake.write_text(
        "import os, sys\n"
        "from pathlib import Path\n"
        "assert os.environ['PYTHON_DOTENV_DISABLED'] == '1'\n"
        "assert os.environ['HF_HUB_OFFLINE'] == '1'\n"
        "assert 'ANTHROPIC_API_KEY' not in os.environ\n"
        "assert '--no-llm' in sys.argv\n"
        "Path(sys.argv[sys.argv.index('--output') + 1]).write_text('{}')\n"
        "print('  Étapes :')\n"
        "for sid, status, reason in [('1', 'ran', ''), ('2', 'ran', ''), "
        "('3', 'skipped', 'disabled'), ('4', 'ran', ''), ('5', 'ran', '')]:\n"
        "    print(f'    {sid:<5}{\"label\":<27}{status:<9}{reason}')\n"
        "print('\\n  [OK] synthetic')\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(bench, "PIPELINE_CLI", fake)
    monkeypatch.setenv("ANTHROPIC_API_KEY", "unused")
    report = tmp_path / "synthetic.txt"
    report.touch()
    out = tmp_path / "result.json"
    assert bench.main(["pipeline", "--report", str(report), "--repeat", "1", "--out", str(out)]) == 0
    data = bench.read_json(out)
    assert data["status"] == "incomplete"
    assert data["llm_provider"] == "none"
    for sample in [data["cold"], *data["warm"]]:
        assert sample["wall_seconds"] > 0
        assert sample["peak_child_rss_kib"] > 0
        assert {"stage": "3", "status": "skipped", "reason": "disabled"} in sample["unavailable"]
