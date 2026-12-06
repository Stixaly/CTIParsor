"""CTIPARSOR_REQUIRE_TEST_DEPS=1 makes a missing test dependency fail the run.

tests/conftest.py turns a skip for a missing import into a failure.  At
collection it once did so too late: pytest printed "1 error" for a module-level
importorskip and still exited 0, so the fast CI job passed with
tests/test_stage3_retry_issue_968.py never run.  These tests run pytest in a
subprocess on a throwaway directory whose conftest takes its hooks from
tests/conftest.py, and look at the exit status, which is what CI reads.
"""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

_REPO = Path(__file__).resolve().parent.parent
_MISSING = "ctiparsor_no_such_module_for_this_test"
_REPORT_HOOKS = ("pytest_make_collect_report", "pytest_collectreport", "pytest_runtest_makereport")


def _run(tmp_path: Path, files: dict[str, str], require: bool) -> subprocess.CompletedProcess:
    (tmp_path / "pytest.ini").write_text("[pytest]\n")
    # Whichever of the report hooks tests/conftest.py defines, and nothing else.
    (tmp_path / "conftest.py").write_text(
        "from tests import conftest as _c\n"
        f"globals().update({{n: getattr(_c, n) for n in {_REPORT_HOOKS!r} if hasattr(_c, n)}})\n")
    for name, body in files.items():
        (tmp_path / name).write_text(body)
    env = {k: v for k, v in os.environ.items()
           if k not in ("PYTEST_ADDOPTS", "CTIPARSOR_REQUIRE_TEST_DEPS")}
    env["PYTHONPATH"] = os.pathsep.join(filter(None, [str(_REPO), env.get("PYTHONPATH")]))
    if require:
        env["CTIPARSOR_REQUIRE_TEST_DEPS"] = "1"
    return subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", str(tmp_path)],
        cwd=tmp_path, env=env, capture_output=True, text=True, timeout=300)


_MODULE_LEVEL = {
    "test_needs_missing.py": f'import pytest\n{_MISSING} = pytest.importorskip("{_MISSING}")\n\n'
                             "def test_never_runs():\n    pass\n",
    "test_fine.py": "def test_fine():\n    pass\n",
}

_IN_TEST = {
    "test_needs_missing.py": "import pytest\n\ndef test_needs_it():\n"
                             f'    pytest.importorskip("{_MISSING}")\n',
    "test_fine.py": "def test_fine():\n    pass\n",
}


def test_module_level_importorskip_fails_the_run_when_required(tmp_path):
    result = _run(tmp_path, _MODULE_LEVEL, require=True)
    assert result.returncode == pytest.ExitCode.INTERRUPTED, result.stdout + result.stderr
    assert "1 error" in result.stdout


def test_module_level_importorskip_only_skips_when_not_required(tmp_path):
    result = _run(tmp_path, _MODULE_LEVEL, require=False)
    assert result.returncode == pytest.ExitCode.OK, result.stdout + result.stderr
    assert "1 skipped" in result.stdout


def test_importorskip_inside_a_test_fails_the_run_when_required(tmp_path):
    result = _run(tmp_path, _IN_TEST, require=True)
    assert result.returncode == pytest.ExitCode.TESTS_FAILED, result.stdout + result.stderr
    assert "1 failed" in result.stdout


def test_an_ordinary_skip_stays_a_skip_when_required(tmp_path):
    result = _run(tmp_path, {"test_skip.py": "import pytest\n\n@pytest.mark.skip(reason='later')\n"
                                             "def test_later():\n    pass\n",
                             "test_fine.py": "def test_fine():\n    pass\n"}, require=True)
    assert result.returncode == pytest.ExitCode.OK, result.stdout + result.stderr
    assert "1 skipped" in result.stdout
