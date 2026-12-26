"""scripts/audit_store_invariants.py (#1686): a long figure span hides the short
spans nested in it, so every overlap is counted, not only the first."""
from __future__ import annotations

from typing import cast

from api.db_backend import DBConnection
from scripts.audit_store_invariants import check_figure_span_overlap


def _check(conn):
    return check_figure_span_overlap(cast(DBConnection, conn))


class _Result:
    def __init__(self, rows):
        self._rows = rows

    def fetchone(self):
        return ("report_figures",)

    def fetchall(self):
        return self._rows


class _Conn:
    def __init__(self, spans):
        self._spans = spans

    def execute(self, sql, *args):
        if "information_schema" in sql:
            return _Result([])
        return _Result([{"job_id": job, "char_start": s, "char_end": e} for job, s, e in self._spans])


def test_a_long_span_overlapping_two_nested_spans_counts_both():
    finding = _check(_Conn([("job", 0, 100), ("job", 10, 20), ("job", 30, 40)]))

    assert (finding.status, finding.count) == ("FAIL", 2)


def test_spans_of_different_jobs_do_not_overlap():
    finding = _check(_Conn([("job-a", 0, 100), ("job-b", 10, 20)]))

    assert finding.status == "OK"


def test_adjacent_spans_do_not_overlap():
    finding = _check(_Conn([("job", 0, 10), ("job", 10, 20), ("job", 20, 30)]))

    assert finding.status == "OK"
