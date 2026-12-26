"""migrate_jobs_to_postgres --append: a source row dropped because it conflicts with
another row of the target is reported, even when the target holds as many rows as
the source (#1691)."""
from __future__ import annotations

import sqlite3

import psycopg
import pytest

from scripts import migrate_jobs_to_postgres as migrate
from tests.test_migrate_jobs_backfill_issue_466 import pg_target  # noqa: F401

_FIGURE = ("INSERT INTO report_figures (id, job_id, ordinal, page, bbox, kind, char_start, char_end) "
           "VALUES ('{}', '{}', {}, 1, '[]', 'image', 0, 1)")


def _source(path, figure_id):
    con = sqlite3.connect(path)
    con.executescript(
        "CREATE TABLE jobs (id TEXT PRIMARY KEY, original_filename TEXT NOT NULL, status TEXT,"
        " created_at TEXT NOT NULL, updated_at TEXT NOT NULL);"
        "CREATE TABLE report_figures (id TEXT PRIMARY KEY, job_id TEXT, ordinal INTEGER, page INTEGER,"
        " bbox TEXT, kind TEXT, char_start INTEGER, char_end INTEGER);"
        "CREATE TABLE progress_events (id INTEGER PRIMARY KEY, job_id TEXT, event_type TEXT, data TEXT,"
        " created_at TEXT);"
        "INSERT INTO jobs VALUES ('job-1', 'report.txt', 'completed', '2026-01-01', '2026-01-01');"
        + _FIGURE.format(figure_id, "job-1", 0) + ";"
    )
    con.commit()
    con.close()
    return str(path)


@pytest.mark.parametrize(("second_id", "code"), [
    ("fig-other", 1),     # same (job_id, ordinal), another id: the row is lost
    ("fig-1", 0),         # the same row again: nothing is lost
])
def test_append_reports_a_row_lost_on_another_unique_key(pg_target, tmp_path, capsys, second_id, code):  # noqa: F811
    url, schema = pg_target
    assert migrate.main(["--sqlite", _source(tmp_path / "a.db", "fig-1"), "--postgres", url]) == 0
    with psycopg.connect(url, options=f"-c search_path={schema}") as conn:
        conn.execute(_FIGURE.format("fig-2", "job-1", 1))      # the counts alone look fine
    capsys.readouterr()

    assert migrate.main(["--sqlite", _source(tmp_path / "b.db", second_id), "--postgres", url, "--append"]) == code
    assert ("report_figures: 1 source row(s) absent from the target" in capsys.readouterr().err) is bool(code)


def test_missing_rows_reads_an_integer_key(pg_target, tmp_path):  # noqa: F811
    url, schema = pg_target
    con = sqlite3.connect(tmp_path / "c.db")
    con.executescript("CREATE TABLE t (id INTEGER PRIMARY KEY); INSERT INTO t VALUES (1), (2), (3);")
    with psycopg.connect(url, options=f"-c search_path={schema}") as conn:
        cur = conn.cursor()
        cur.execute("CREATE TABLE t (id BIGINT PRIMARY KEY)")
        cur.execute("INSERT INTO t VALUES (1), (3)")
        assert migrate.missing_rows(con, cur, "t", "", batch=2) == 1
    con.close()


def test_append_reports_an_event_whose_number_another_job_uses(pg_target, tmp_path, capsys):  # noqa: F811
    url, schema = pg_target
    assert migrate.main(["--sqlite", _source(tmp_path / "a.db", "fig-1"), "--postgres", url]) == 0
    with psycopg.connect(url, options=f"-c search_path={schema}") as conn:
        conn.execute("INSERT INTO progress_events (job_id, event_type, data, created_at)"
                     " VALUES ('pg-job', 'stage', '{}', '2026-01-01')")
        number = conn.execute("SELECT id FROM progress_events").fetchone()[0]
    source = _source(tmp_path / "b.db", "fig-1")
    con = sqlite3.connect(source)
    con.execute("INSERT INTO progress_events VALUES (?, 'job-1', 'stage', '{}', '2026-01-01')", (number,))
    con.commit()
    con.close()
    capsys.readouterr()

    assert migrate.main(["--sqlite", source, "--postgres", url, "--append"]) == 1
    assert "progress_events: 1 source row(s) absent from the target" in capsys.readouterr().err
