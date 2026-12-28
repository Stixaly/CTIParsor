# SPDX-FileCopyrightText: CTIParsor contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""Tests for the AST-based ``pipeline/`` -> ``api/`` coupling audit harness (#1154)."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from evaluation.pipeline_api_coupling_audit import (
    LOT_1,
    LOT_2,
    LOT_3,
    SCOPE_FUNCTION,
    SCOPE_MODULE,
    SCOPE_TYPE_CHECKING,
    check_no_new_coupling,
    classify_lot,
    format_markdown,
    format_summary,
    load_baseline_edges,
    scan_repository,
)
from scripts.audit_pipeline_api_coupling import main as cli_main

REPO_ROOT = Path(__file__).resolve().parent.parent


def _write_module(root: Path, rel_path: str, content: str) -> Path:
    """Create a synthetic Python module inside ``root``."""
    target = root / rel_path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")
    return target


def _build_synthetic_repo(root: Path) -> Path:
    """Populate a small synthetic repository exercising all lots, scopes, and cycles."""
    _write_module(root, "pipeline/__init__.py", '"""Synthetic pipeline package."""\n')
    _write_module(root, "api/__init__.py", '"""Synthetic api package."""\n')
    _write_module(
        root,
        "api/logging_config.py",
        (
            '"""Synthetic logging config."""\n'
            "from pipeline.env_flags import env_int\n"
            "def get_logger(name: str):\n"
            '    """Return logger."""\n'
            "    return name\n"
        ),
    )
    _write_module(
        root,
        "api/db_backend.py",
        (
            '"""Synthetic db backend."""\n'
            "class DBConnection:\n"
            '    """Connection placeholder."""\n'
            "def open_raw():\n"
            '    """Raw opener."""\n'
            "    return None\n"
        ),
    )
    _write_module(
        root,
        "api/db.py",
        (
            '"""Synthetic db module."""\n'
            "DB_ERRORS = (RuntimeError,)\n"
            "def now_iso() -> str:\n"
            '    """Timestamp."""\n'
            '    return "2026-01-01T00:00:00Z"\n'
            "def transaction():\n"
            '    """Transaction."""\n'
            "    return None\n"
        ),
    )
    _write_module(
        root,
        "api/worker.py",
        (
            '"""Synthetic worker module."""\n'
            "from pipeline.orchestrator import run_job\n"
            "class JobCancelled(Exception):\n"
            '    """Cancelled."""\n'
        ),
    )
    _write_module(
        root,
        "api/bridge.py",
        (
            '"""Synthetic bridge module for multi-hop cycle."""\n'
            "from pipeline.hop_b import step_b\n"
        ),
    )
    _write_module(
        root,
        "api/bridge_back.py",
        (
            '"""Synthetic reverse bridge module."""\n'
            "from pipeline.hop_a import step_a\n"
        ),
    )
    _write_module(
        root,
        "pipeline/env_flags.py",
        (
            '"""Synthetic env flags."""\n'
            "def env_int(name: str, default: int = 0) -> int:\n"
            '    """Read int."""\n'
            "    return default\n"
        ),
    )
    _write_module(
        root,
        "pipeline/orchestrator.py",
        (
            '"""Synthetic orchestrator."""\n'
            "from typing import TYPE_CHECKING\n"
            "import typing\n"
            "from api.logging_config import get_logger\n"
            "from api.db import now_iso, transaction\n"
            "from api import db as db_mod\n"
            "if TYPE_CHECKING:\n"
            "    from api.db_backend import DBConnection\n"
            "if not typing.TYPE_CHECKING:\n"
            "    from api.db_backend import open_raw\n"
            "else:\n"
            "    from api.db import DB_ERRORS\n"
            "def run_job():\n"
            '    """Run job."""\n'
            "    from api.worker import JobCancelled\n"
            "    return (get_logger, now_iso, transaction, db_mod, JobCancelled)\n"
        ),
    )
    _write_module(
        root,
        "pipeline/hop_a.py",
        (
            '"""Synthetic hop A."""\n'
            "from api.bridge import step_b\n"
            "async def step_a():\n"
            '    """Async step."""\n'
            "    import importlib\n"
            '    return importlib.import_module("api.db")\n'
        ),
    )
    _write_module(
        root,
        "pipeline/hop_b.py",
        (
            '"""Synthetic hop B."""\n'
            "from api.bridge_back import step_a\n"
            "def step_b():\n"
            '    """Step B."""\n'
            "    return step_a\n"
        ),
    )
    _write_module(
        root,
        "pipeline/opencti_snort/ignored.py",
        '"""Vendored file that must be excluded."""\nfrom api.db import transaction\n',
    )
    return root


def test_classify_lot_rules() -> None:
    """Lot classification distinguishes logging, neutral helpers, and DB/runtime coupling."""
    assert classify_lot("api.logging_config", "get_logger") == LOT_1
    assert classify_lot("api.logging_config.extra", None) == LOT_1
    assert classify_lot("api.db_backend", "DBConnection") == LOT_2
    assert classify_lot("api.db", "now_iso") == LOT_2
    assert classify_lot("api.db", "transaction") == LOT_3
    assert classify_lot("api.db", "DB_ERRORS") == LOT_3
    assert classify_lot("api.db", None) == LOT_3
    assert classify_lot("api.db_backend", "open_raw") == LOT_3
    assert classify_lot("api.worker", "JobCancelled") == LOT_3
    assert classify_lot("api.llm_choice", "withdrawn") == LOT_3


def test_scan_synthetic_repo_scopes_lots_and_cycles(tmp_path: Path) -> None:
    """Synthetic scan tracks scopes, lot counts, module normalization, dynamic imports, and cycles."""
    root = _build_synthetic_repo(tmp_path)
    report = scan_repository(root, top_n=5)

    assert report.parse_errors == ()
    # opencti_snort/ is excluded by default.
    assert "pipeline/opencti_snort/ignored.py" not in report.pipeline_files_importing_api
    assert report.pipeline_module_count == 5
    assert report.api_module_count == 7

    edge_map = {(e.source_module, e.target_module, e.symbol, e.scope): e for e in report.pipeline_to_api_edges}

    assert edge_map[("pipeline.orchestrator", "api.logging_config", "get_logger", SCOPE_MODULE)].lot == LOT_1
    assert edge_map[("pipeline.orchestrator", "api.db", "now_iso", SCOPE_MODULE)].lot == LOT_2
    assert edge_map[("pipeline.orchestrator", "api.db", "transaction", SCOPE_MODULE)].lot == LOT_3
    # `from api import db` normalizes to whole-module `api.db` (symbol=None).
    assert edge_map[("pipeline.orchestrator", "api.db", None, SCOPE_MODULE)].lot == LOT_3
    # `if TYPE_CHECKING:` body -> type_checking scope.
    assert edge_map[("pipeline.orchestrator", "api.db_backend", "DBConnection", SCOPE_TYPE_CHECKING)].lot == LOT_2
    # `if not typing.TYPE_CHECKING:` body -> module scope; its else -> type_checking scope.
    assert edge_map[("pipeline.orchestrator", "api.db_backend", "open_raw", SCOPE_MODULE)].lot == LOT_3
    assert edge_map[("pipeline.orchestrator", "api.db", "DB_ERRORS", SCOPE_TYPE_CHECKING)].lot == LOT_3
    # Function-local import inside def.
    assert edge_map[("pipeline.orchestrator", "api.worker", "JobCancelled", SCOPE_FUNCTION)].lot == LOT_3
    # Dynamic import inside async def.
    dyn_edge = edge_map[("pipeline.hop_a", "api.db", None, SCOPE_FUNCTION)]
    assert dyn_edge.import_kind == "dynamic"
    assert dyn_edge.lot == LOT_3

    assert sum(report.lot_counts.values()) == len(report.pipeline_to_api_edges)
    assert sum(report.scope_counts_p2a.values()) == len(report.pipeline_to_api_edges)
    assert sum(report.scope_counts_a2p.values()) == len(report.api_to_pipeline_edges)

    assert ("pipeline.orchestrator", "api.worker") in report.direct_cycles
    assert ("api.bridge", "api.bridge_back", "pipeline.hop_a", "pipeline.hop_b") in report.cross_boundary_sccs
    assert len(report.reverse_logging_edges) == 1
    assert report.reverse_logging_edges[0].target_module == "pipeline.env_flags"


def test_ratchet_rejects_new_and_allows_shrink(tmp_path: Path) -> None:
    """Baseline ratchet rejects new runtime/function/type-checking edges and allows removals."""
    root = _build_synthetic_repo(tmp_path)
    base_report = scan_repository(root)
    baseline = base_report.baseline_edges

    clean = check_no_new_coupling(base_report, baseline)
    assert clean.ok is True
    assert clean.added == ()
    assert clean.removed == ()

    # Adding a new function-local import must fail the ratchet.
    _write_module(
        root,
        "pipeline/hop_b.py",
        (
            '"""Synthetic hop B with new function-local import."""\n'
            "from api.bridge_back import step_a\n"
            "def step_b():\n"
            '    """Step B."""\n'
            "    from api.db import transaction\n"
            "    return (step_a, transaction)\n"
        ),
    )
    func_report = scan_repository(root)
    func_ratchet = check_no_new_coupling(func_report, baseline)
    assert func_ratchet.ok is False
    assert func_ratchet.added == ("pipeline.hop_b->api.db:transaction[function]",)

    # Adding a TYPE_CHECKING import is tracked distinctly from runtime imports.
    _write_module(
        root,
        "pipeline/hop_b.py",
        (
            '"""Synthetic hop B with TYPE_CHECKING import."""\n'
            "from typing import TYPE_CHECKING\n"
            "from api.bridge_back import step_a\n"
            "if TYPE_CHECKING:\n"
            "    from api.db_backend import DBConnection\n"
            "def step_b():\n"
            '    """Step B."""\n'
            "    return step_a\n"
        ),
    )
    tc_report = scan_repository(root)
    tc_ratchet = check_no_new_coupling(tc_report, baseline)
    assert tc_ratchet.ok is False
    assert tc_ratchet.added == ("pipeline.hop_b->api.db_backend:DBConnection[type_checking]",)

    # Moving an existing TYPE_CHECKING import to module scope fails the ratchet.
    _write_module(
        root,
        "pipeline/orchestrator.py",
        (
            '"""Synthetic orchestrator with promoted import."""\n'
            "import typing\n"
            "from api.logging_config import get_logger\n"
            "from api.db import now_iso, transaction\n"
            "from api import db as db_mod\n"
            "from api.db_backend import DBConnection\n"
            "if not typing.TYPE_CHECKING:\n"
            "    from api.db_backend import open_raw\n"
            "else:\n"
            "    from api.db import DB_ERRORS\n"
            "def run_job():\n"
            '    """Run job."""\n'
            "    from api.worker import JobCancelled\n"
            "    return (get_logger, now_iso, transaction, db_mod, DBConnection, JobCancelled)\n"
        ),
    )
    _write_module(
        root,
        "pipeline/hop_b.py",
        (
            '"""Synthetic hop B."""\n'
            "from api.bridge_back import step_a\n"
            "def step_b():\n"
            '    """Step B."""\n'
            "    return step_a\n"
        ),
    )
    promoted_ratchet = check_no_new_coupling(scan_repository(root), baseline)
    assert promoted_ratchet.ok is False
    assert "pipeline.orchestrator->api.db_backend:DBConnection[module]" in promoted_ratchet.added
    assert "pipeline.orchestrator->api.db_backend:DBConnection[type_checking]" in promoted_ratchet.removed

    # Removing an import succeeds and reports monotonic shrink.
    _write_module(
        root,
        "pipeline/orchestrator.py",
        '"""Synthetic orchestrator reduced."""\nfrom api.logging_config import get_logger\n',
    )
    shrunk_ratchet = check_no_new_coupling(scan_repository(root), baseline)
    assert shrunk_ratchet.ok is True
    assert shrunk_ratchet.added == ()
    assert shrunk_ratchet.current_count < shrunk_ratchet.baseline_count
    assert len(shrunk_ratchet.removed) > 0


def test_load_baseline_edges_formats(tmp_path: Path) -> None:
    """Baseline loader supports report dicts, JSON lists, comment-aware text, and rejects junk."""
    report_json = tmp_path / "report.json"
    report_json.write_text(json.dumps({"baseline_edges": ["b->c:x[module]", "a->b:y[function]"]}), encoding="utf-8")
    assert load_baseline_edges(report_json) == ("a->b:y[function]", "b->c:x[module]")

    array_json = tmp_path / "list.json"
    array_json.write_text(json.dumps(["a->b:y[function]", "a->b:y[function]"]), encoding="utf-8")
    assert load_baseline_edges(array_json) == ("a->b:y[function]",)

    text_file = tmp_path / "edges.txt"
    text_file.write_text("# comment\n\nb->c:x[module]\na->b:y[function]\n", encoding="utf-8")
    assert load_baseline_edges(text_file) == ("a->b:y[function]", "b->c:x[module]")

    bad_json = tmp_path / "bad.json"
    bad_json.write_text("{not valid", encoding="utf-8")
    with pytest.raises(ValueError, match="Invalid JSON"):
        load_baseline_edges(bad_json)


def test_cli_outputs_and_exit_codes(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """CLI supports JSON/Markdown outputs, ratchet pass/fail exit 0/1, and invalid input exit 2."""
    repo = _build_synthetic_repo(tmp_path / "repo")
    json_out = tmp_path / "out" / "report.json"
    md_out = tmp_path / "out" / "report.md"

    code = cli_main(["--root", str(repo), "--json-out", str(json_out), "--markdown-out", str(md_out)])
    assert code == 0
    payload = json.loads(json_out.read_text(encoding="utf-8"))
    assert payload["summary"]["pipeline_to_api_edge_count"] >= 1
    assert md_out.read_text(encoding="utf-8").startswith("# Pipeline-to-API Coupling Audit (#1154)")
    captured = capsys.readouterr()
    assert "pipeline/ -> api/:" in captured.out

    # Passing baseline check returns 0.
    assert cli_main(["--root", str(repo), "--check-baseline", "--baseline-in", str(json_out), "--json"]) == 0
    json_stdout = json.loads(capsys.readouterr().out)
    assert json_stdout["ratchet"]["ok"] is True

    # Adding a new import causes exit code 1.
    _write_module(repo, "pipeline/extra.py", '"""Extra coupling."""\nfrom api.db import transaction\n')
    assert cli_main(["--root", str(repo), "--check-baseline", "--baseline-in", str(json_out)]) == 1
    assert "ratchet: FAIL" in capsys.readouterr().out

    # Invalid inputs return exit code 2.
    assert cli_main(["--root", str(tmp_path / "missing")]) == 2
    assert cli_main(["--root", str(repo), "--check-baseline"]) == 2
    assert cli_main(["--root", str(repo), "--top", "0"]) == 2
    empty_dir = tmp_path / "empty"
    empty_dir.mkdir()
    assert cli_main(["--root", str(empty_dir)]) == 2


def test_real_repository_scan_invariants() -> None:
    """Real checkout scan succeeds cleanly and satisfies structural invariants without brittle counts."""
    report = scan_repository(REPO_ROOT)

    assert report.parse_errors == ()
    assert report.pipeline_module_count > 50
    assert report.api_module_count > 50
    assert len(report.pipeline_files_importing_api) <= report.pipeline_module_count
    assert len(report.api_files_importing_pipeline) <= report.api_module_count
    assert sum(report.lot_counts.values()) == len(report.pipeline_to_api_edges)
    assert sum(report.scope_counts_p2a.values()) == len(report.pipeline_to_api_edges)
    assert sum(report.scope_counts_a2p.values()) == len(report.api_to_pipeline_edges)
    assert check_no_new_coupling(report, report.baseline_edges).ok is True

    serialized = json.loads(json.dumps(report.to_dict()))
    assert serialized["summary"]["parse_error_count"] == 0
    assert len(serialized["baseline_edges"]) == len(report.baseline_edges)

    assert "# Pipeline-to-API Coupling Audit (#1154)" in format_markdown(report)
    assert "pipeline/ modules:" in format_summary(report)
