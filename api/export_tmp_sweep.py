"""Sweep aged orphan `.ctiparsor-export-<16 hex>.tmp` files from `output_dir()` (#1089).

`api/worker.py` stages a finalize export into `output/.ctiparsor-export-<16 hex>.tmp`
before its publication transaction (`os.replace`, then `finally: unlink`). A `SIGKILL`
or OOM kill between staging and `os.replace` leaves the temp file behind (up to ~20 MiB).
This module deletes only regular files at the top level of `output_dir()` whose name
matches `EXPORT_TMP_RE` and whose age strictly exceeds `MIN_AGE_S`, without following
symlinks or touching the job store.
"""
from __future__ import annotations

import math
import os
import stat
import time
from pathlib import Path

from api.logging_config import get_logger
from api.paths import output_dir
from pipeline.stage5_validation import EXPORT_TMP_RE

logger = get_logger(__name__)

# Minimum age before an orphan `.ctiparsor-export-<16 hex>.tmp` may be removed (seconds).
# Strictly greater than:
#   1. WORKER_JOB_TIMEOUT default (1800 s in api/worker.py);
#   2. the measured finalize duration on the largest admitted bundle (~20 MiB), measured
#      on 2026-12-15 against local PostgreSQL 17.11 (cti-pg-test):
#      - end-to-end `re_run_final_stages` on a 19.81 MiB / 4,831-object STIX baseline
#        (21,399,422 bytes exported): 12.173 s total (`stage_export` = 0.0148 s,
#        temp file lifetime `stage_export` -> `os.replace` = 0.1466 s);
#      - standalone 19.68 MiB / 4,700-object non-baseline STIX bundle through real
#        Stage 5 schema validation (`validate_without_trusted`): 46.754 s validation +
#        0.175 s `stage_export` + PG `UPDATE` + `os.replace` (temp lifetime = 0.1463 s).
# 3600 s (1 hour) is 2x WORKER_JOB_TIMEOUT and > 20,000x the measured temp lifetime.
MIN_AGE_S = 3600


def sweep_orphan_export_temps(
    min_age_s: float = MIN_AGE_S,
    *,
    now: float | None = None,
) -> tuple[int, int]:
    """Remove aged orphan export temp files directly inside `output_dir()`.

    Scans only the top level of `output_dir()` (`os.scandir`, `follow_symlinks=False`)
    and removes regular files matching `EXPORT_TMP_RE` whose `now - st_mtime > min_age_s`.
    Logs removed count and every filesystem failure under `[cleanup]`.
    Returns `(removed, failures)` and never raises on missing/unreadable directories or
    per-file filesystem errors.
    """
    if math.isnan(min_age_s) or min_age_s < 0:
        raise ValueError(f"min_age_s must be non-negative, got {min_age_s!r}")

    out_dir = output_dir()
    now_ts = time.time() if now is None else now
    removed = 0
    failures = 0

    try:
        with os.scandir(out_dir) as entries:
            for entry in entries:
                if not EXPORT_TMP_RE.fullmatch(entry.name):
                    continue
                try:
                    st = entry.stat(follow_symlinks=False)
                except FileNotFoundError:
                    # Vanished between readdir and lstat (e.g. a concurrent finalize finished).
                    continue
                except OSError as exc:
                    failures += 1
                    logger.error(f"[cleanup] could not stat orphan export temp {entry.path}: {exc}")
                    continue

                if not stat.S_ISREG(st.st_mode):
                    continue
                if now_ts - st.st_mtime <= min_age_s:
                    continue

                try:
                    Path(entry.path).unlink()
                except FileNotFoundError:
                    # Vanished between lstat and unlink (e.g. another sweep or rename).
                    continue
                except OSError as exc:
                    failures += 1
                    logger.error(f"[cleanup] could not remove orphan export temp {entry.path}: {exc}")
                    continue

                removed += 1
    except FileNotFoundError:
        return 0, 0
    except OSError as exc:
        failures += 1
        logger.error(f"[cleanup] could not scan {out_dir} for orphan export temp files: {exc}")

    if removed:
        logger.info(f"[cleanup] removed {removed} orphan export temp file(s) from {out_dir}")
    return removed, failures
