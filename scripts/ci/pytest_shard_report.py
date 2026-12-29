"""pytest plugin: write what this session collected and ran, for scripts/ci/shard_plan.py verify.

Loaded with `-p pytest_shard_report` (scripts/ci on PYTHONPATH).  It does
nothing unless CTIPARSOR_SHARD_REPORT names the JSON file to write.  The
report holds the shard index (CTIPARSOR_SHARD_INDEX), the plan's sha256
(CTIPARSOR_SHARD_PLAN), the collected test ids, the ids that produced a result,
the counts of pytest's summary line, the exit status and the duration.  It is
written last, atomically: a session that dies before the end leaves no report,
which `verify` counts as a missing shard, never as a pass.
"""
from __future__ import annotations

import json
import os
import tempfile
import time
from pathlib import Path

import pytest

_KEYS = ("failed", "passed", "skipped", "deselected", "xfailed", "xpassed", "warnings", "error")


class _Recorder:
    def __init__(self, target: Path) -> None:
        self.target = target
        self.start = time.monotonic()
        self.collected: list[str] = []
        self.ran: set[str] = set()

    @pytest.hookimpl(trylast=True)
    def pytest_collection_finish(self, session: pytest.Session) -> None:
        self.collected = [item.nodeid for item in session.items]

    def pytest_runtest_logreport(self, report: pytest.TestReport) -> None:
        if report.when == "call" or (report.when == "setup" and not report.passed):
            self.ran.add(report.nodeid)

    @pytest.hookimpl(trylast=True)
    def pytest_sessionfinish(self, session: pytest.Session, exitstatus: int) -> None:
        config = session.config
        terminal = config.pluginmanager.get_plugin("terminalreporter")
        stats: dict[str, int] = {}
        if terminal is not None:
            for key in _KEYS:
                reports = terminal.stats.get(key, [])
                count = sum(1 for r in reports if getattr(r, "count_towards_summary", True))
                if count:
                    stats[key] = count
        index = os.environ.get("CTIPARSOR_SHARD_INDEX", "")
        report = {
            "shard": int(index) if index.isdigit() else None,
            "plan_sha256": os.environ.get("CTIPARSOR_SHARD_PLAN") or None,
            "collect_only": bool(config.option.collectonly),
            "finished": True,
            "exitstatus": int(exitstatus),
            "duration": round(time.monotonic() - self.start, 2),
            "stats": stats,
            "collected": self.collected,
            "ran": sorted(self.ran),
        }
        self.target.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(prefix=f".{self.target.name}.", dir=self.target.parent)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(report, fh)
        os.replace(tmp, self.target)


def pytest_configure(config: pytest.Config) -> None:
    target = os.environ.get("CTIPARSOR_SHARD_REPORT")
    if target:
        config.pluginmanager.register(_Recorder(Path(target)), "ctiparsor_shard_recorder")
