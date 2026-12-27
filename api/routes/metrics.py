"""Prometheus metrics at GET /metrics (ADR-0097 item 18, ADR-0048 reversed).

Text format 0.0.4, rendered here with the standard library only: no
`prometheus_client`. The route is left out of the OpenAPI schema.

Access: a client on loopback (127.0.0.0/8 or ::1) gets the metrics, unless the
request carries a proxy header (X-Forwarded-For, X-Real-IP, Forwarded). Any
other client gets 403, unless METRICS_TOKEN is set and it sends that token as a
bearer (see `_may_read`). Work item 14 adds the admin token next to it. See
docs/operations.md (*Monitoring and alerts*).

The endpoint answers when the database is down: `ctiparsor_database_up` is 0
and the metrics that need the database are left out. The backup metrics come
from the status file the `backup` service writes (BACKUP_STATUS_FILE); when
that file is missing or unreadable they are left out too.
"""

from __future__ import annotations

import hmac
import ipaddress
import json
import math
import os
import shutil
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import get_args

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

from api.db import get_conn
from api.logging_config import error_text, get_logger
from api.paths import state_dir
from api.response_models.jobs import JobStatus
from api.routes.queue import _seconds_since, load_workers, waiting_by_priority
from pipeline import overrides as pipeline_overrides
from pipeline.bundle_lint import lint_bundle
from pipeline.orchestrator import STAGES

router = APIRouter(tags=["metrics"])
logger = get_logger(__name__)

CONTENT_TYPE = "text/plain; version=0.0.4; charset=utf-8"
BACKUP_STATUS_ENV = "BACKUP_STATUS_FILE"
METRICS_TOKEN_ENV = "METRICS_TOKEN"  # noqa: S105 - the name of the setting, not a secret
DEFAULT_BACKUP_STATUS_FILE = "/app/backup-status/status.json"
# Headers a reverse proxy adds. Their presence means the client address may come from the header.
PROXY_HEADERS = ("X-Forwarded-For", "X-Real-IP", "Forwarded")

# Every status a job can hold (api/response_models/jobs.py). Emitted even at 0,
# so a series does not disappear when its count falls to zero.
JOB_STATUSES: tuple[str, ...] = get_args(JobStatus)
WORKER_STATES = ("busy", "idle", "stale")
# Every verdict a stored bundle can carry (ADR-0111, #930): Stage 5's three,
# plus `unknown` for a NULL `bundle_validation`.
BUNDLE_VALIDATIONS: tuple[str, ...] = ("validated", "unverified", "unknown", "invalid")


@dataclass
class Family:
    """One metric: its HELP text, its type, and its samples (labels, value)."""

    name: str
    help: str
    kind: str = "gauge"
    samples: list[tuple[dict[str, str], float]] = field(default_factory=list)

    def add(self, value: float, **labels: str) -> None:
        """Add one sample to the metric: its value and its labels."""
        self.samples.append((labels, value))


def _escape_label(value: str) -> str:
    return value.replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')


def _escape_help(text: str) -> str:
    return text.replace("\\", "\\\\").replace("\n", "\\n")


def _format_value(value: float) -> str:
    if math.isnan(value):
        return "NaN"
    if math.isinf(value):
        return "+Inf" if value > 0 else "-Inf"
    if float(value).is_integer():
        return str(int(value))
    return repr(float(value))


def render(families: list[Family]) -> str:
    """The exposition text: HELP and TYPE lines, then one line per sample."""
    lines: list[str] = []
    for family in families:
        lines.append(f"# HELP {family.name} {_escape_help(family.help)}")
        lines.append(f"# TYPE {family.name} {family.kind}")
        for labels, value in family.samples:
            if labels:
                inner = ",".join(f'{key}="{_escape_label(val)}"' for key, val in labels.items())
                lines.append(f"{family.name}{{{inner}}} {_format_value(value)}")
            else:
                lines.append(f"{family.name} {_format_value(value)}")
    return "\n".join(lines) + "\n"


def _is_loopback(host: str | None) -> bool:
    """True for a client address on loopback. A host name such as "testclient" is not."""
    if not host:
        return False
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return False
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    return address.is_loopback


def _job_families(conn) -> list[Family]:
    counts = {status: 0 for status in JOB_STATUSES}
    for row in conn.execute("SELECT status, COUNT(*) AS n FROM jobs GROUP BY status").fetchall():
        counts[row["status"]] = row["n"]

    jobs = Family("ctiparsor_jobs", "Jobs by status.")
    for status in JOB_STATUSES:
        jobs.add(counts[status], status=status)
    # The failed total is its own metric, for the alert on failures over time.
    failed = Family("ctiparsor_failed_jobs", "Jobs currently in status failed.")
    failed.add(counts["failed"])

    # The stage report (ADR-0059) sits in run_config_json, a TEXT column. The rows are picked with LIKE and read
    # in Python: a `::jsonb` cast would fail the whole scrape on one unreadable value (#982).
    stage_rows = conn.execute(
        "SELECT run_config_json FROM jobs "
        "WHERE run_config_json LIKE ? OR run_config_json LIKE ? OR run_config_json LIKE ?",
        # json.dumps writes `"status": "failed"`; a bare `"failed"` would also pick
        # every 3d/3f counter named failed, and read nearly every job.  The stage
        # report writes `partial_reads` only when a bound cut (#940): `[]` never appears.
        ('%"status": "degraded"%', '%"status": "failed"%', '%"partial_reads": [%'),
    ).fetchall()
    stage_statuses = [_stage_statuses(row["run_config_json"]) for row in stage_rows]
    degraded_stages = Family(
        "ctiparsor_jobs_with_degraded_stages", "Jobs whose stage report holds a degraded stage (#982)."
    )
    degraded_stages.add(sum("degraded" in statuses for statuses in stage_statuses))
    failed_stages = Family("ctiparsor_jobs_with_failed_stages", "Jobs whose stage report holds a failed stage.")
    failed_stages.add(sum("failed" in statuses for statuses in stage_statuses))
    # #940 (ADR-0110): jobs whose stage report says a stage read the document only
    # in part, counted once per stage, one sample per known stage id (0 included, so
    # a series does not disappear when its count falls to zero).
    cut_stages = {stage: 0 for stage in STAGES}
    for row in stage_rows:
        for stage in _partial_read_stages(row["run_config_json"]):
            cut_stages[stage] = cut_stages.get(stage, 0) + 1
    partial_reads = Family(
        "ctiparsor_jobs_with_partial_reads",
        "Jobs whose stage report records a document read in part, by stage (#940, ADR-0110).",
    )
    for stage in STAGES:
        partial_reads.add(cut_stages.get(stage, 0), stage=stage)

    oldest = conn.execute(
        "SELECT created_at FROM jobs WHERE status='queued' ORDER BY created_at ASC LIMIT 1"
    ).fetchone()
    oldest_age = Family(
        "ctiparsor_oldest_queued_job_age_seconds",
        "Seconds since the oldest queued job was created; 0 when the queue is empty.",
    )
    age = _seconds_since(oldest["created_at"]) if oldest else None
    oldest_age.add(age or 0.0)

    waiting = Family("ctiparsor_queued_jobs", "Jobs in the queue, by priority.")
    waiting_age = Family(
        "ctiparsor_oldest_queued_job_age_by_priority_seconds",
        "Seconds since the oldest queued job of the priority was created; 0 when there is none.",
    )
    for label, group in waiting_by_priority(conn).items():
        waiting.add(group["depth"], priority=label)
        waiting_age.add(group["oldest_seconds"] or 0.0, priority=label)

    workers = load_workers(conn)
    worker_family = Family(
        "ctiparsor_workers", "Worker loops by state: busy, idle, or stale (no heartbeat within the lease)."
    )
    for state in WORKER_STATES:
        worker_family.add(sum(1 for w in workers if w["state"] == state), state=state)

    # Stored bundles by Stage 5's verdict (ADR-0111, #930): every label is
    # emitted even at 0, so an installation whose JSON schemas are missing
    # sees its `unverified` series instead of an absent metric.
    bundle_counts = {verdict: 0 for verdict in BUNDLE_VALIDATIONS}
    for row in conn.execute(
        "SELECT COALESCE(bundle_validation, 'unknown') AS verdict, COUNT(*) AS n "
        "FROM jobs WHERE bundle_json IS NOT NULL GROUP BY 1"
    ).fetchall():
        if row["verdict"] in bundle_counts:
            bundle_counts[row["verdict"]] = row["n"]
    bundles = Family(
        "ctiparsor_bundles",
        "Stored STIX bundles by Stage 5 verdict: validated, unverified (JSON schemas missing), "
        "unknown (no verdict stored) or invalid (refused, not served).",
    )
    for verdict in BUNDLE_VALIDATIONS:
        bundles.add(bundle_counts[verdict], validation=verdict)

    # The consistency findings of the bundles served, per rule (#963).  Counts only: no name, no id.
    lint_counts = dict.fromkeys(lint_bundle({"objects": []}, None)["counts"], 0)
    linted = 0
    for row in conn.execute(
        "SELECT c.key AS rule, SUM(c.value::bigint) AS findings, COUNT(*) AS bundles "
        "FROM jobs, jsonb_each_text(CASE jsonb_typeof(bundle_lint_counts) WHEN 'object' "
        "THEN bundle_lint_counts END) AS c "
        "WHERE bundle_json IS NOT NULL AND bundle_validation IS DISTINCT FROM 'invalid' GROUP BY c.key"
    ).fetchall():
        if row["rule"] in lint_counts:
            lint_counts[row["rule"]] = int(row["findings"])
            linted = max(linted, row["bundles"])
    lint_findings = Family("ctiparsor_bundle_lint_findings",
                           "Consistency findings of the stored bundles, by rule (GET /api/jobs/{id}/bundle/lint).")
    for rule, count in lint_counts.items():
        lint_findings.add(count, rule=rule)
    lint_bundles = Family("ctiparsor_bundles_linted",
                          "Stored bundles whose consistency report was written with them.")
    lint_bundles.add(linted)

    return [jobs, failed, degraded_stages, failed_stages, partial_reads, oldest_age, waiting, waiting_age,
            worker_family, bundles, lint_findings, lint_bundles]


def _stage_report(run_config_json: str | None) -> list:
    """The stage report held in a job's run config; empty when there is none or it does not parse."""
    if not run_config_json:
        return []
    try:
        report = json.loads(run_config_json).get("stage_report")
    except (ValueError, AttributeError):
        return []
    return report if isinstance(report, list) else []


def _stage_statuses(run_config_json: str | None) -> set[str]:
    """The statuses in a job's stage report; empty when the run config holds no readable report."""
    return {str(entry.get("status")) for entry in _stage_report(run_config_json) if isinstance(entry, dict)}


def _partial_read_stages(run_config_json: str | None) -> set[str]:
    """The stage ids whose entry of a job's stage report holds a `partial_reads` list (#940)."""
    return {str(entry.get("stage")) for entry in _stage_report(run_config_json)
            if isinstance(entry, dict) and entry.get("partial_reads")}


def _existing_directory(path: Path) -> Path | None:
    """The directory itself, or its nearest existing ancestor (a fresh install has no state dir yet)."""
    for candidate in (path, *path.parents):
        if candidate.is_dir():
            return candidate
    return None


def _disk_families() -> list[Family]:
    try:
        target = _existing_directory(state_dir())
        if target is None:
            return []
        usage = shutil.disk_usage(target)
    except OSError as exc:
        logger.warning(f"[metrics] free disk of the state directory unknown: {exc}")
        return []
    free = Family("ctiparsor_state_dir_free_bytes", "Free bytes on the filesystem holding the state directory.")
    free.add(usage.free)
    total = Family("ctiparsor_state_dir_total_bytes", "Size in bytes of the filesystem holding the state directory.")
    total.add(usage.total)
    return [free, total]


def _parse_timestamp(text: object) -> float | None:
    if not isinstance(text, str) or not text:
        return None
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc).timestamp()


def _backup_families() -> list[Family]:
    """The backup metrics from the status file the `backup` service writes.

    A missing file means no backup is known, so the metrics are absent (the
    alert rules treat an absent metric as a missing backup). A file that does
    not parse is logged and treated the same way.
    """
    path = Path(os.environ.get(BACKUP_STATUS_ENV) or DEFAULT_BACKUP_STATUS_FILE)
    try:
        status = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return []
    except (OSError, ValueError) as exc:
        logger.warning(f"[metrics] backup status file unreadable: {exc}")
        return []
    if not isinstance(status, dict) or not isinstance(status.get("ok"), bool):
        logger.warning("[metrics] backup status file has no boolean 'ok'")
        return []

    families: list[Family] = []
    attempt = Family(
        "ctiparsor_backup_last_attempt_ok",
        "1 when the last backup attempt succeeded, 0 when it failed.",
    )
    attempt.add(1 if status["ok"] else 0)
    families.append(attempt)

    success_at = _parse_timestamp(status.get("last_success"))
    if success_at is not None:
        success = Family(
            "ctiparsor_backup_last_success_timestamp_seconds",
            "Unix time of the last successful backup.",
        )
        success.add(success_at)
        families.append(success)
    return families


def _overrides_families() -> list[Family]:
    """#1198: reads of the entity_overrides list that failed on a configured store,
    counted in this process (fail-soft made no deny row act).  Process-local like
    every counter, so it needs no database and is emitted even when the store is down."""
    failures = Family(
        "ctiparsor_overrides_read_failures_total",
        "Reads of the entity_overrides list that failed on a configured store, this process (#1198).",
        kind="counter",
    )
    failures.add(pipeline_overrides.read_failure_count())
    return [failures]


def _collect() -> list[Family]:
    families: list[Family] = []
    database = Family("ctiparsor_database_up", "1 when PostgreSQL answers SELECT 1, 0 when it does not.")
    try:
        with get_conn() as conn:
            conn.execute("SELECT 1").fetchone()
            job_families = _job_families(conn)
        database.add(1)
        families.extend(job_families)
    except Exception as exc:  # the endpoint still answers: that is the point of it
        logger.warning(f"[metrics] job store unreachable: "
                       f"{error_text(exc)}")
        database.add(0)
    families.insert(0, database)
    families.extend(_overrides_families())
    families.extend(_disk_families())
    families.extend(_backup_families())
    return families


def _bearer_credential(request: Request) -> str | None:
    """The token of an `Authorization: Bearer <token>` header, or None."""
    scheme, _, credential = request.headers.get("authorization", "").partition(" ")
    if scheme.lower() != "bearer":
        return None
    return credential.strip()


def _through_a_proxy(request: Request) -> bool:
    """True when the request carries a proxy header, so its client address is not proof of anything."""
    return any(name in request.headers for name in PROXY_HEADERS)


def _may_read(request: Request) -> bool:
    """Loopback without a proxy header; any address with the METRICS_TOKEN bearer.

    METRICS_TOKEN empty (the default) keeps the loopback rule alone, and the
    Authorization header is ignored. Once it is set, a bearer that does not
    match is refused from every address, even loopback. The comparison is in
    constant time. The token is never logged or put in a response.

    A request with X-Forwarded-For, X-Real-IP or Forwarded came through a proxy.
    With FORWARDED_ALLOW_IPS=* uvicorn takes its client address from that header,
    so a container on the frontend network could send `X-Forwarded-For: 127.0.0.1`
    straight to the app. Such a request gets the endpoint only with the token.
    Behind nginx (docker/nginx/default.conf sets X-Forwarded-For on every request)
    that means the token, even from the host.
    Work item 14 adds the admin token next to this one.
    """
    expected = os.environ.get(METRICS_TOKEN_ENV, "")
    if expected:
        credential = _bearer_credential(request)
        if credential is not None:
            return hmac.compare_digest(credential.encode("utf-8"), expected.encode("utf-8"))
    if _through_a_proxy(request):
        return False
    client = request.client.host if request.client else None
    return _is_loopback(client)


@router.get("/metrics", include_in_schema=False)
def get_metrics(request: Request):
    """Prometheus text format. Loopback clients without a proxy header, or a client with METRICS_TOKEN."""
    if not _may_read(request):
        return JSONResponse(
            {"detail": "metrics are served to loopback clients or with the metrics token"}, status_code=403
        )
    return PlainTextResponse(render(_collect()), media_type=CONTENT_TYPE)
