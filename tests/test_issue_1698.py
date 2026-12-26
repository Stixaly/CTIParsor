"""#1698: importing the package logs to stderr, so a script's stdout holds only its result;
the entry points that call setup_logging() themselves keep logging to stdout."""
from __future__ import annotations

import json
import multiprocessing
import os
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent


def _run(code: str) -> subprocess.CompletedProcess[str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("LOG_")}
    env.update({"SKIP_HEAVY_MODELS": "1", "PYTHONPATH": str(REPO)})
    proc = subprocess.run([sys.executable, "-c", code], cwd=REPO, env=env,
                          capture_output=True, text=True, timeout=300)
    assert proc.returncode == 0, proc.stderr[-2000:]
    return proc


def test_a_script_that_imports_the_package_prints_only_its_result():
    proc = _run("import json\n"
                "from api.logging_config import get_logger\n"
                "get_logger('cti.script').warning('model not found')\n"
                "print(json.dumps({'passed': 3}))\n")
    assert json.loads(proc.stdout) == {"passed": 3}
    assert "model not found" in proc.stderr


def test_an_entry_point_that_sets_logging_up_logs_to_stdout():
    proc = _run("from api.logging_config import get_logger, setup_logging\n"
                "setup_logging()\n"
                "get_logger('cti.server').warning('server line')\n")
    assert "server line" in proc.stdout
    assert "server line" not in proc.stderr


def _logs_from_run_job() -> None:
    from api import job_process

    def refuse(job_id: str) -> None:
        raise ValueError("no settings here")

    def entry(*args: object) -> None:
        job_process.get_logger("cti.job").warning("job line")

    job_process.apply_job_settings = refuse  # type: ignore[assignment]
    import api.worker
    api.worker._subprocess_entry = entry  # type: ignore[assignment]
    job_process.run_job("job-1", "report.txt", "report.txt")


def test_the_isolated_job_process_logs_to_stdout(capfd):
    process = multiprocessing.get_context("spawn").Process(target=_logs_from_run_job)
    process.start()
    process.join(120)
    assert process.exitcode == 0
    out, err = capfd.readouterr()
    assert "job line" in out
    assert "job line" not in err
