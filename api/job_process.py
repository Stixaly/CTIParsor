"""The target of the isolated pipeline subprocess (#1447).

multiprocessing imports the module of the target before it calls it, and
api.worker imports pipeline.orchestrator, which loads pipeline.stage3_llm.  That
module reads LLM_TIMEOUT and the four length ceilings into constants at import,
so a job's settings applied after the import would never reach them.  This
module imports nothing of api.worker or of pipeline.stage* at module level: it
applies the job's revision of the administrable settings (api/admin_settings.py)
and the rerun's overrides (api/run_config_overrides.py) to the environment, and
only then imports api.worker and calls its _subprocess_entry with the same
arguments.
"""
from __future__ import annotations

import multiprocessing

from api.admin_settings import apply_job_settings
from api.logging_config import get_logger, setup_logging
from api.run_config_overrides import apply_run_overrides

logger = get_logger(__name__)

#: Why the settings could not be applied before the import, or None.  The pipeline's
#: constants then hold the deployment's values, so _run_pipeline fails the job with it.
settings_error: Exception | None = None


def raise_settings_error() -> None:
    """Raise what stopped run_job from applying the job's settings; nothing when they were applied."""
    if settings_error is not None:
        raise settings_error


def run_job(job_id: str, file_path: str, original_filename: str, owner_worker_id: str | None = None) -> None:
    """Apply the job's settings, then run the job's subprocess entry point (api.worker._subprocess_entry).

    A settings error is logged by its type only (never its text: a stored value can be a report setting or a
    value that must not reach a log) and kept in `settings_error`: _run_pipeline raises it, so the job fails with
    the reason.  Applying the settings a second time there would not do: the import below has frozen the constants,
    and a passing second try would record a revision the run did not use.
    """
    global settings_error
    if multiprocessing.parent_process() is not None:
        setup_logging()          # a fresh process: log to stdout, as the worker that started it
    try:
        apply_job_settings(job_id)
        apply_run_overrides(job_id)
    except Exception as exc:  # noqa: BLE001 — _run_pipeline raises it and fails the job
        settings_error = exc
        logger.error(f"[settings] job {job_id}: settings not applied before the pipeline import "
                     f"({type(exc).__name__}); the job fails")
    from api.worker import _subprocess_entry

    _subprocess_entry(job_id, file_path, original_filename, owner_worker_id)
