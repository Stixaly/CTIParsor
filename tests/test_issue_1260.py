"""scripts/check_stages.py (issue #1260): the stage report must be role-aware.

Since the two-image split (#1067, ADR-0133) the `app` compose service runs the
slim `api` Docker target (requirements-api.txt: no sentence-transformers, no
transformers) while `worker` runs the full `worker` target (no Playwright
Chromium under /ms-playwright).  scripts/check_stages.py therefore reads
CTIPARSOR_ROLE the way api.queue_loop.role() does: role=api skips the ML checks,
role=worker skips chk_browser(), and role=all (empty/unknown, a host install)
runs every check.

On the base revision the role is never read, so the first tests fail for the
right reason: the ML package checks (or the Chromium launch) still run and
main() exits 1 even though every dependency of the active role is present.
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts import check_stages as cs  # noqa: E402

ML_PACKAGES = ("sentence_transformers", "transformers")
TTP_ROW = "Stage 2c — Semantic TTP detection"
CYNER_ROW = "Stage 2d — CyNER NER"
INGEST = "Ingest    — URL capture (Playwright)"


def _mock_role_env(
    monkeypatch,
    role: str | None,
    *,
    missing: tuple[str, ...] = (),
    browser_ok: bool = True,
    imports_seen: list[str] | None = None,
    browser_calls: list[int] | None = None,
) -> None:
    """Simulate the container of `role` whose venv lacks the `missing` packages.

    chk_file and the detection store are stubbed: only the role gating of the
    package/browser rows is under test here.
    """
    if role is None:
        monkeypatch.delenv("CTIPARSOR_ROLE", raising=False)
    else:
        monkeypatch.setenv("CTIPARSOR_ROLE", role)

    def fake_chk_import(name: str) -> bool:
        if imports_seen is not None:
            imports_seen.append(name)
        return name not in missing

    def fake_chk_browser() -> bool:
        if browser_calls is not None:
            browser_calls.append(1)
        return browser_ok

    monkeypatch.setattr(cs, "chk_import", fake_chk_import)
    monkeypatch.setattr(cs, "chk_file", lambda path: True)
    monkeypatch.setattr(cs, "chk_browser", fake_chk_browser)
    monkeypatch.setattr(cs, "detection_store", lambda: (10, 0))


def test_role_api_exits_0_without_the_ml_stack(monkeypatch, capsys):  # (#1260)
    """The slim api image has no sentence-transformers/transformers (#1067):
    the ML rows must be skipped, not failed — main() exits 0 when the API-side
    dependencies (incl. the URL-capture Chromium) are present."""
    _mock_role_env(monkeypatch, "api", missing=ML_PACKAGES, browser_ok=True)

    assert cs.main() == 0

    out = capsys.readouterr().out
    assert "All pipeline stages available." in out
    # the ML rows are reported (as skipped), the capture row is checked and ticked
    assert TTP_ROW in out and CYNER_ROW in out
    assert "✔" in next(line for line in out.splitlines() if INGEST in line)


def test_role_worker_exits_0_without_chromium(monkeypatch, capsys):  # (#1260)
    """The worker image has the ML stack but no /ms-playwright: the browser row
    must be skipped, not failed, and chk_browser() must not even be called
    (launching Chromium there is slow and always fails)."""
    browser_calls: list[int] = []
    _mock_role_env(monkeypatch, "worker", missing=(), browser_ok=False, browser_calls=browser_calls)

    assert cs.main() == 0
    assert browser_calls == []

    out = capsys.readouterr().out
    assert "All pipeline stages available." in out
    assert INGEST in out  # reported as skipped


def test_role_api_never_imports_the_ml_packages(monkeypatch):  # (#1260)
    """role=api must not even probe sentence_transformers/transformers: in the
    api image those imports would fail (that is the point of skipping them)."""
    seen: list[str] = []
    _mock_role_env(monkeypatch, "api", missing=ML_PACKAGES, browser_ok=True, imports_seen=seen)

    assert cs.main() == 0
    assert not set(seen) & set(ML_PACKAGES)


def test_role_all_runs_every_check(monkeypatch):  # (#1260)
    """No CTIPARSOR_ROLE (a host install) keeps the historical behaviour: every
    check runs, so a missing ML package or a missing browser fails the report."""
    _mock_role_env(monkeypatch, None, missing=ML_PACKAGES, browser_ok=False)
    assert cs.main() == 1

    _mock_role_env(monkeypatch, "all", missing=(), browser_ok=True)
    assert cs.main() == 0


def test_role_is_trimmed_and_case_insensitive(monkeypatch):  # (#1260)
    _mock_role_env(monkeypatch, "  API ", missing=ML_PACKAGES, browser_ok=True)
    assert cs.main() == 0


def test_unknown_role_falls_back_to_all(monkeypatch):  # (#1260)
    """An unknown CTIPARSOR_ROLE keeps the safe default: every check runs."""
    _mock_role_env(monkeypatch, "bogus", missing=ML_PACKAGES, browser_ok=False)
    assert cs.main() == 1
