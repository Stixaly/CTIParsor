"""The consistency report stored with the bundle it describes (#963, migration 43).

The statements that publish a bundle write the report with it, NULL included: a new bundle never keeps
the report of the one before.
"""
from __future__ import annotations

import json
from typing import Any

from api.logging_config import error_text, get_logger, one_line
from pipeline.bundle_lint import LintResult, lint_bundle

logger = get_logger(__name__)

#: Raised when a rule changes its answer: a report stored under another version is computed again.
LINT_VERSION = 1


def _rules() -> list[str]:
    return sorted(lint_bundle({"objects": []}, None)["counts"])


def report_columns(job_id: str, bundle_json: str | None, ledger_json: str | None) -> tuple[str | None, str | None]:
    """`bundle_lint_json` and `bundle_lint_counts` of this bundle.  A check that fails never stops a
    publication: both are then NULL, and the report is computed when it is asked for."""
    if bundle_json is None:
        return None, None
    try:
        report = lint_bundle(json.loads(bundle_json), json.loads(ledger_json) if ledger_json else None)
        return json.dumps({"version": LINT_VERSION, "report": report}), json.dumps(report["counts"])
    except Exception as exc:
        logger.warning(f"[lint] job {one_line(job_id)}: consistency report not stored: {error_text(exc)}")
        return None, None


def stored_report(raw: str | None) -> LintResult | None:
    """The stored report, None when there is none or when the rules changed since."""
    if not raw:
        return None
    try:
        stored: Any = json.loads(raw)
        if stored["version"] == LINT_VERSION and sorted(stored["report"]["counts"]) == _rules():
            return stored["report"]
    except (ValueError, RecursionError, KeyError, TypeError):
        pass
    return None
