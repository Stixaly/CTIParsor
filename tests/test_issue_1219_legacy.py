"""#1219 point 4 — deleting a job removes a legacy (not job-scoped) bundle file
only when that file is attached to the job.

Before the fix, `_job_file_paths` added output/{report_name}_bundle.json and
_bundle_invalid.json unconditionally, so deleting one job erased the legacy
bundle of another job with the same report name.  A legacy name carries no job
id, so the attachment is the content: the worker publishes a job's bundle by
storing the same string in `jobs.bundle_json` and writing it to the export
file, so a legacy file whose content is the job's stored bundle is that job's."""
from __future__ import annotations

from pathlib import Path

import pytest

from api.paths import output_dir, uploads_dir
from api.routes import jobs as jobs_routes


@pytest.fixture()
def dirs():
    """uploads/ and output/, both under tmp_path (tests/conftest.py)."""
    uploads, output = uploads_dir(), output_dir()
    uploads.mkdir(parents=True, exist_ok=True)
    output.mkdir(parents=True, exist_ok=True)
    (uploads / "meta").mkdir(exist_ok=True)
    return uploads, output


def _add_job(db, job_id: str, *, filename: str = "APT report.pdf",
             bundle_json: str | None = None) -> None:
    ts = db.now_iso()
    with db.get_conn() as conn:
        conn.execute(
            "INSERT INTO jobs (id, original_filename, status, bundle_json, created_at, updated_at) "
            "VALUES (?,?,?,?,?,?)",
            (job_id, filename, "for_review", bundle_json, ts, ts),
        )
        conn.commit()


def _legacy(output: Path, content: str) -> Path:
    path = output / "APT_report_bundle.json"
    path.write_text(content)
    return path


def test_a_legacy_bundle_of_another_same_named_job_is_not_planned(temp_db, dirs):
    """j1 and j2 share the report name; the legacy file holds j2's bundle (its
    `bundle_json`): j1's plan must not name it."""
    _, output = dirs
    legacy = _legacy(output, '{"bundle": "of j2"}')
    _add_job(temp_db, "j1", bundle_json='{"bundle": "of j1"}')
    _add_job(temp_db, "j2", bundle_json='{"bundle": "of j2"}')

    planned = jobs_routes._job_file_paths("j1", "APT report.pdf")

    assert legacy.resolve() not in planned


def test_a_legacy_bundle_matching_the_job_bundle_json_is_planned(temp_db, dirs):
    _, output = dirs
    legacy = _legacy(output, '{"bundle": "of j1"}')
    _add_job(temp_db, "j1", bundle_json='{"bundle": "of j1"}')

    planned = jobs_routes._job_file_paths("j1", "APT report.pdf")

    assert legacy.resolve() in planned


def test_a_legacy_bundle_claimed_by_no_other_job_is_still_planned(temp_db, dirs):
    """Fallback: the legacy name is this job's report name and nothing in base
    attributes the file to another same-named job, so it is still planned
    (the pre-#1219 best-effort removal, kept when no `bundle_json` claims it)."""
    _, output = dirs
    legacy = _legacy(output, '{"bundle": "of j1"}')
    _add_job(temp_db, "j1", bundle_json=None)

    planned = jobs_routes._job_file_paths("j1", "APT report.pdf")

    assert legacy.resolve() in planned


def test_a_legacy_bundle_claimed_by_another_job_is_not_planned_even_without_own_bundle(temp_db, dirs):
    """j1 has no stored bundle, but the file's content is j2's `bundle_json`: the
    legacy file is j2's, so j1's plan must not name it."""
    _, output = dirs
    legacy = _legacy(output, '{"bundle": "of j2"}')
    _add_job(temp_db, "j1", bundle_json=None)
    _add_job(temp_db, "j2", bundle_json='{"bundle": "of j2"}')

    planned = jobs_routes._job_file_paths("j1", "APT report.pdf")

    assert legacy.resolve() not in planned


def test_an_unreadable_legacy_bundle_is_not_planned(temp_db, dirs, monkeypatch):
    _, output = dirs
    legacy = _legacy(output, '{"bundle": "of j1"}')
    _add_job(temp_db, "j1", bundle_json='{"bundle": "of j1"}')

    real_read_text = Path.read_text

    def unreadable(self, *args, **kwargs):
        if self == legacy:
            raise OSError("cannot read")
        return real_read_text(self, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", unreadable)
    planned = jobs_routes._job_file_paths("j1", "APT report.pdf")
    monkeypatch.undo()

    assert legacy.resolve() not in planned


def test_deleting_one_job_leaves_the_other_same_named_jobs_legacy_bundle_on_disk(temp_db, dirs):
    """The end-to-end defect: DELETE j1 must not unlink the legacy bundle that
    belongs to j2."""
    _, output = dirs
    legacy = _legacy(output, '{"bundle": "of j2"}')
    _add_job(temp_db, "j1", bundle_json='{"bundle": "of j1"}')
    _add_job(temp_db, "j2", bundle_json='{"bundle": "of j2"}')

    assert jobs_routes._delete_job("j1") is True

    assert legacy.exists() and legacy.read_text() == '{"bundle": "of j2"}'
    with temp_db.get_conn() as conn:
        assert conn.execute("SELECT COUNT(*) FROM jobs WHERE id='j2'").fetchone()[0] == 1
