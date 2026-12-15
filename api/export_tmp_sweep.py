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
# `.tmp` files are only created in `api/worker.py:re_run_final_stages` AFTER Stage 5
# validation, by `stage_export`, and are unlinked right after `os.replace` once the
# publication transaction commits. Measured on 2026-12-15 against local PostgreSQL
# 17.11 (cti-pg-test) on ~20 MiB bundles (the largest admitted size):
#   - end-to-end `re_run_final_stages` on a 19.81 MiB (20,767,426 B, 4,831-object)
#     baseline -> 21,399,422 B exported: 10.400 s total (`stage_export` = 0.0160 s,
#     temp-file lifetime `stage_export` -> `os.replace` = 0.1325 s);
#   - standalone 19.68 MiB (20,634,509 B, 4,700-object) non-baseline bundle: Stage 5
#     `validate_without_trusted` = 48.400 s (before `.tmp` creation), then
#     `stage_export` + PG `UPDATE` + `os.replace` = 0.213 s (temp lifetime = 0.1604 s).
# 3600 s (1 hour) gives a > 20,000x margin over the ~0.16 s measured temp lifetime.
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
    if not math.isfinite(min_age_s) or min_age_s < 0:
        raise ValueError(f"min_age_s must be finite and non-negative, got {min_age_s!r}")
    if now is not None and not math.isfinite(now):
        raise ValueError(f"now must be finite, got {now!r}")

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
                if not (now_ts - st.st_mtime > min_age_s):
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
