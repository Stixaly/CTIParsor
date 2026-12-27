#!/usr/bin/env python3
"""Service benchmark: job claim, finalize, bundle delivery and rebuild on synthetic data (#686).

    python scripts/service_bench.py run --out before.json
    python scripts/service_bench.py compare before.json after.json [--tolerance 0.1]

`run` needs CTIPARSOR_BENCH_DATABASE_URL, a postgresql:// URL of a server that
holds nothing you need. It never reads DATABASE_URL. It creates a schema named
bench_<12 hex>, loads a synthetic dataset into it, times five steps and drops
the schema, also when a step fails. It starts no queue loop and no worker, and
it makes no network or LLM call. Exported files go to a temporary directory.

The five measures, in seconds: one cold call, then REPEAT warm calls, each
timed alone:
- claim: api.queue_loop.claim_next_queued on a queued job with its upload file.
- finalize: api.worker.re_run_final_stages(job, quick=False) on a report of
  --job-entities entities.
- bundle_get: GET /api/jobs/<id>/bundle through the test client. Its size in
  bytes goes to bundle_bytes.
- bundle_304: the same GET with If-None-Match, which must answer 304 with no body.
- rebuild: api.queue_loop.claim_next_rebuild then run_rebuild (quick=True), the
  path a queued rebuild takes in the queue.

`compare` exits 1 when a measure is slower. A measure is slower when its median
rises by more than the two MAD values added together and by more than
--tolerance times the before median. It exits 2 when the two results cannot be
compared: different machine, dataset, PostgreSQL version, schema or kind.

Exit codes: 0 ok (or no slowdown), 1 a measure is slower, 2 refused or failed.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import random
import sys
import tempfile
import time
import uuid
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:  # run as a script: scripts/ is on sys.path, the checkout is not
    sys.path.insert(0, str(ROOT))

from scripts.perf_bench import _machine_key, _stats, metadata, read_json, write_json  # noqa: E402

KIND = "service_bench"
SCHEMA = 1
SEED = 686
REPEAT = 5
TOLERANCE = 0.10
DEFAULTS = {"entities": 10_000, "reports": 500, "text_mb": 40, "job_entities": 500}
MEASURES = ("claim", "finalize", "bundle_get", "bundle_304", "rebuild")
URL_VARIABLE = "CTIPARSOR_BENCH_DATABASE_URL"
# The settings of tests/conftest.py: a loopback API (the start guard needs the bind address), the host
# name of the test client allowed (api.main reads API_ALLOWED_HOSTS at import, so this must be set first),
# no authentication, no vision, no heavy models. The timed steps never reach the LLM stage (Stage 3).
_OVERRIDES = {"AUTH_MODE": "off", "API_HOST": "127.0.0.1", "API_PUBLISHED_HOST": None,
              "API_ALLOWED_HOSTS": "testserver,localhost,127.0.0.1,[::1]",
              "VISION_PROVIDER": "none", "SKIP_HEAVY_MODELS": "1"}
_NAMESPACE = uuid.uuid5(uuid.NAMESPACE_URL, "ctiparsor:service-bench:686")
_EPOCH = datetime(2026, 1, 1, tzinfo=timezone.utc)
_CLAIM_OFFSET = 1_000  # seconds after the epoch: the queued jobs are created after the reports
# RFC 5737 documentation ranges: never routed, never a real host.
_DOCUMENTATION_BLOCKS = ("192.0.2", "198.51.100", "203.0.113")
_ENTITY_TYPES = ("ipv4", "domain", "malware", "threat_actor")


class Dataset:
    """The synthetic rows: reports (with their text), the measured report and the entities."""

    def __init__(self, params, sha256, jobs, entities, measure_job):
        self.params = params
        self.sha256 = sha256
        self.jobs = jobs          # (id, original_filename, status, report_text, created_at)
        self.entities = entities  # (id, job_id, value, entity_type)
        self.measure_job = measure_job

    def describe(self) -> dict:
        return {**self.params, "sha256": self.sha256}


def _uid(kind: str, number: int) -> str:
    return str(uuid.uuid5(_NAMESPACE, f"{kind}:{number}"))


def _stamp(second: int) -> str:
    return (_EPOCH + timedelta(seconds=second)).isoformat()


def _value(rng: random.Random, number: int) -> tuple[str, str]:
    kind = _ENTITY_TYPES[number % len(_ENTITY_TYPES)]
    if kind == "ipv4":
        return f"{_DOCUMENTATION_BLOCKS[number % 3]}.{rng.randrange(1, 255)}", kind
    if kind == "domain":
        return f"host-{number}.bench.example", kind
    if kind == "malware":
        return f"Synthetic family {number}", kind
    return f"Synthetic group {number}", kind


def _report_text(rng: random.Random, lines: list[str], size: int) -> str:
    """The entity lines, then filler observations, cut to `size` characters (all ASCII)."""
    length = sum(len(line) + 1 for line in lines)
    filler = 0
    while length < size:
        line = f"Observation {filler}: station {rng.randrange(10**7):07d} recorded a transfer."
        lines.append(line)
        length += len(line) + 1
        filler += 1
    return "\n".join(lines)[:size]


def build_dataset(*, entities: int, reports: int, text_mb: float, job_entities: int) -> Dataset:
    """The same arguments always give the same rows, so the same sha256."""
    text_bytes = int(text_mb * 1024 * 1024)
    if text_bytes < reports:
        raise ValueError("--text-mb is too small for --reports: every report needs some text")
    params = {"entities": entities, "reports": reports, "text_mb": text_mb,
              "job_entities": job_entities, "text_bytes": text_bytes}
    rng = random.Random(SEED)
    per_report: list[list[str]] = [[] for _ in range(reports)]
    rows = []
    for number in range(entities):
        value, kind = _value(rng, number)
        report = number % reports
        rows.append((_uid("entity", number), _uid("report", report), value, kind))
        per_report[report].append(f"Observed {value} in report {report}.")
    jobs = [(_uid("report", report), f"synthetic-report-{report:04d}.txt", "for_review",
             _report_text(rng, per_report[report], text_bytes // reports), _stamp(report))
            for report in range(reports)]

    measured = [_value(rng, number) for number in range(job_entities)]
    measure_id = _uid("measure", 0)
    measure_text = _report_text(rng, [f"Observed {value} in the measured report." for value, _ in measured],
                                text_bytes // reports)
    measure_job = (measure_id, "service-bench-measure.txt", "for_review", measure_text, _stamp(reports))
    measure_rows = [(_uid("measure-entity", number), measure_id, value, kind)
                    for number, (value, kind) in enumerate(measured)]

    digest = hashlib.sha256(json.dumps({"seed": SEED, **params}, sort_keys=True).encode("utf-8"))
    for row in (*jobs, measure_job, *rows, *measure_rows):
        digest.update(json.dumps(row).encode("utf-8"))
    return Dataset(params, digest.hexdigest(), [*jobs, measure_job], [*rows, *measure_rows], measure_id)


def _database_url() -> str:
    url = (os.environ.get(URL_VARIABLE) or "").strip()
    if not url:
        raise ValueError(f"{URL_VARIABLE} is required: a PostgreSQL server whose data you do not need")
    if not url.startswith("postgresql://"):
        raise ValueError(f"{URL_VARIABLE} must be a postgresql:// URL")
    return url


def _redact(message: str) -> str:
    """The message without the bench URL or its password, in case a server echoed them."""
    url = (os.environ.get(URL_VARIABLE) or "").strip()
    secrets = [url]
    try:
        secrets.append(urlsplit(url).password if url else None)
    except ValueError:
        pass
    for secret in secrets:
        if secret:
            message = message.replace(secret, "<redacted>")
    return message


@contextmanager
def _environment(directory: Path):
    """The settings of _OVERRIDES (None means unset) and the three data directories, in `directory`; restored after."""
    values = {**_OVERRIDES, "CTIPARSOR_UPLOADS_DIR": str(directory / "uploads"),
              "CTIPARSOR_OUTPUT_DIR": str(directory / "output"), "CTIPARSOR_STATE_DIR": str(directory / "state")}
    for name in ("uploads", "output", "state"):
        (directory / name).mkdir(parents=True, exist_ok=True)
    saved = {key: os.environ.get(key) for key in values}
    for key, value in values.items():
        if value is None:
            os.environ.pop(key, None)
        else:
            os.environ[key] = value
    try:
        yield
    finally:
        for key, old in saved.items():
            if old is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = old


@contextmanager
def _rate_limit_off():
    """The route rate limits (10 bundle reads a minute) would answer 429 inside a measure."""
    from api.rate_limit import limiter

    saved = limiter.enabled
    limiter.enabled = False
    try:
        yield
    finally:
        limiter.enabled = saved


@contextmanager
def _scratch_schema(url: str):
    """A new schema on the bench server, initialised with the current migrations; dropped on exit."""
    import psycopg

    import api.db as db

    schema = "bench_" + uuid.uuid4().hex[:12]
    admin = psycopg.connect(url, autocommit=True)
    saved = (db.DATABASE_URL, db._PG_SCHEMA)
    try:
        admin.execute(f'CREATE SCHEMA "{schema}"')
        db.DATABASE_URL, db._PG_SCHEMA = url, schema
        db.reset_connections()
        db.init_db()
        yield db
    finally:
        db.reset_connections()
        db.DATABASE_URL, db._PG_SCHEMA = saved
        try:
            admin.execute(f'DROP SCHEMA IF EXISTS "{schema}" CASCADE')
        finally:
            admin.close()


def _load(db, dataset: Dataset) -> None:
    with db.get_conn() as conn:
        conn.executemany(
            "INSERT INTO jobs (id, original_filename, status, report_text, created_at, updated_at) "
            "VALUES (?,?,?,?,?,?)",
            [(job_id, name, status, text, created, created) for job_id, name, status, text, created in dataset.jobs],
        )
        conn.executemany(
            "INSERT INTO entities (id, job_id, value, entity_type, accepted, source) VALUES (?,?,?,?,1,'llm')",
            dataset.entities,
        )
        conn.commit()


def _queue_claims(db, count: int) -> list[str]:
    """Queued jobs, oldest first, each with the upload file the claim looks for."""
    from api.paths import uploads_dir

    ids = [_uid("claim", number) for number in range(count)]
    with db.get_conn() as conn:
        conn.executemany(
            "INSERT INTO jobs (id, original_filename, status, created_at, updated_at) VALUES (?,?,?,?,?)",
            [(job_id, f"service-bench-claim-{number:04d}.txt", "queued", _stamp(_CLAIM_OFFSET + number),
              _stamp(_CLAIM_OFFSET + number)) for number, job_id in enumerate(ids)],
        )
        conn.commit()
    for number, job_id in enumerate(ids):
        (uploads_dir() / f"{job_id}.txt").write_text(f"Synthetic queued report {number}.\n", encoding="utf-8")
    return ids


def _series(repeat: int, action, check=None, prepare=None) -> dict:
    """One cold call, then `repeat` warm ones. `prepare` runs before the timer, `check` after it."""
    seconds = []
    for index in range(repeat + 1):
        if prepare is not None:
            prepare(index)
        start = time.perf_counter()
        result = action(index)
        seconds.append(time.perf_counter() - start)
        if check is not None:
            check(index, result)
    return {"cold": seconds[0], **_stats(seconds[1:])}


def _measure_all(db, dataset: Dataset, repeat: int) -> dict:
    from fastapi.testclient import TestClient

    import api.main
    from api import queue_loop, worker

    job = dataset.measure_job
    measures = {}
    claim_ids = _queue_claims(db, repeat + 1)

    def claim(index):
        return queue_loop.claim_next_queued()

    def check_claim(index, claimed):
        if claimed is None or claimed[0] != claim_ids[index]:
            raise ValueError("the claim did not take the oldest queued job")

    measures["claim"] = _series(repeat, claim, check_claim)

    def finalize(_):
        return worker.re_run_final_stages(job, quick=False)

    def check_finalize(_, text):
        if not text or '"ipv4-addr"' not in text:
            raise ValueError("the finalize did not publish a bundle with IPv4 observables")

    measures["finalize"] = _series(repeat, finalize, check_finalize)

    seen = {}
    url = f"/api/jobs/{job}/bundle"
    # The lifespan is entered as temp_db_client does it: no queue loop, no worker, no startup schema work.
    with patch("api.main.init_db"), patch("api.queue_loop.start_embedded"):
        with TestClient(api.main.app, raise_server_exceptions=True) as client:

            def get_bundle(_):
                return client.get(url)

            def check_bundle(_, response):
                if response.status_code != 200 or "etag" not in response.headers:
                    raise ValueError(f"the bundle read answered {response.status_code}")
                seen.setdefault("etag", response.headers["etag"])
                seen.setdefault("bytes", len(response.content))

            measures["bundle_get"] = _series(repeat, get_bundle, check_bundle)

            def get_not_modified(_):
                return client.get(url, headers={"If-None-Match": seen["etag"]})

            def check_not_modified(_, response):
                if response.status_code != 304 or response.content:
                    raise ValueError(f"a matching If-None-Match answered {response.status_code}, not 304")

            measures["bundle_304"] = _series(repeat, get_not_modified, check_not_modified)

    def prepare_rebuild(_):
        with db.get_conn() as conn:
            revision = conn.execute("SELECT review_revision FROM jobs WHERE id=?", (job,)).fetchone()[0]
            conn.execute("DELETE FROM rebuild_jobs WHERE job_id=?", (job,))
            conn.execute(
                "INSERT INTO rebuild_jobs (job_id, requested_revision, status, created_at, quick) "
                "VALUES (?, ?, 'pending', ?, 1)",
                (job, revision, db.now_iso()),
            )
            conn.commit()

    def rebuild(_):
        claimed = queue_loop.claim_next_rebuild()
        if claimed is None:
            raise ValueError("the queued rebuild was not claimed")
        job_id, requested_revision, quick, mode = claimed
        return queue_loop.run_rebuild(job_id, requested_revision, quick, mode)

    def check_rebuild(_, result):
        if result != "published":
            raise ValueError(f"the rebuild ended as {result!r}, not as published")

    measures["rebuild"] = _series(repeat, rebuild, check_rebuild, prepare_rebuild)
    version = db.get_conn().execute("SELECT current_setting('server_version')").fetchone()[0]
    return {"measures": measures, "bundle_bytes": seen["bytes"], "postgresql": version}


def run(*, entities: int, reports: int, text_mb: float, job_entities: int, repeat: int) -> dict:
    if repeat < 1:
        raise ValueError("repeat must be at least 1")
    url = _database_url()
    dataset = build_dataset(entities=entities, reports=reports, text_mb=text_mb, job_entities=job_entities)
    host = {**metadata(), "machine": _machine_key()}
    with tempfile.TemporaryDirectory(prefix="ctiparsor-service-bench-") as scratch:
        with _environment(Path(scratch)), _rate_limit_off(), _scratch_schema(url) as db:
            _load(db, dataset)
            measured = _measure_all(db, dataset, repeat)
    return {"kind": KIND, "schema": SCHEMA, "metadata": host, "postgresql": measured["postgresql"],
            "dataset": dataset.describe(), "repeat": repeat, "bundle_bytes": measured["bundle_bytes"],
            "measures": measured["measures"]}


def _measure_of(result: dict, name: str) -> dict:
    measure = result["measures"][name]
    for key in ("median", "mad"):
        value = measure[key]
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or value < 0:
            raise ValueError(f"{name}: {key} is not a valid duration")
    if measure["median"] <= 0:
        raise ValueError(f"{name}: median is not a valid duration")
    return measure


def compare(before: dict, after: dict, tolerance: float) -> list[tuple]:
    """One row per measure: (name, before median, after median, change, limit, slower).

    The limit is the larger of the two MADs added together and tolerance x the before median.
    Raises ValueError when the two results cannot be compared.
    """
    for result in (before, after):
        if result.get("kind") != KIND or result.get("schema") != SCHEMA:
            raise ValueError("not a service bench result of this schema")
    machine = before["metadata"].get("machine")
    if not machine or machine != after["metadata"].get("machine"):
        raise ValueError("the two results come from different machines")
    if before["dataset"] != after["dataset"]:
        raise ValueError("the two results use different datasets")
    if before["postgresql"] != after["postgresql"]:
        raise ValueError("the two results use different PostgreSQL versions")
    rows = []
    for name in MEASURES:
        first = _measure_of(before, name)
        second = _measure_of(after, name)
        noise = first["mad"] + second["mad"]
        allowed = tolerance * first["median"]
        change = second["median"] - first["median"]
        rows.append((name, first["median"], second["median"], change, max(noise, allowed),
                     change > noise and change > allowed))
    return rows


def _positive(value: str) -> int:
    number = int(value)
    if number < 1:
        raise argparse.ArgumentTypeError("must be positive")
    return number


def _positive_float(value: str) -> float:
    number = float(value)
    if not math.isfinite(number) or number <= 0:
        raise argparse.ArgumentTypeError("must be a positive number")
    return number


def _fraction(value: str) -> float:
    number = float(value)
    if not math.isfinite(number) or number < 0:
        raise argparse.ArgumentTypeError("must be zero or a positive number")
    return number


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    bench = commands.add_parser("run", help="measure the service on a synthetic dataset")
    bench.add_argument("--entities", type=_positive, default=DEFAULTS["entities"])
    bench.add_argument("--reports", type=_positive, default=DEFAULTS["reports"])
    bench.add_argument("--text-mb", type=_positive_float, default=DEFAULTS["text_mb"])
    bench.add_argument("--job-entities", type=_positive, default=DEFAULTS["job_entities"])
    bench.add_argument("--repeat", type=_positive, default=REPEAT)
    bench.add_argument("--out", type=Path, required=True)
    comparison = commands.add_parser("compare", help="compare two service bench results")
    comparison.add_argument("before", type=Path)
    comparison.add_argument("after", type=Path)
    comparison.add_argument("--tolerance", type=_fraction, default=TOLERANCE,
                            help="the smallest change that counts, as a fraction of the before median (0.1 = 10%%)")

    args = parser.parse_args(argv)
    label = "run" if args.command == "run" else "not comparable"
    try:
        if args.command == "compare":
            rows = compare(read_json(args.before), read_json(args.after), args.tolerance)
            for name, first, second, change, limit, slower in rows:
                status = "slower" if slower else "no measurable difference"
                print(f"{name}: {status}; median {first:.6f} s -> {second:.6f} s "
                      f"({change / first:+.1%}, limit {limit / first:+.1%})")
            return int(any(row[-1] for row in rows))
        data = run(entities=args.entities, reports=args.reports, text_mb=args.text_mb,
                   job_entities=args.job_entities, repeat=args.repeat)
        write_json(args.out, data)
        for name in MEASURES:
            measure = data["measures"][name]
            print(f"{name}: cold {measure['cold']:.6f} s, median {measure['median']:.6f} s, "
                  f"MAD {measure['mad']:.6f} s")
        print(f"bundle: {data['bundle_bytes']} bytes; PostgreSQL {data['postgresql']}")
        return 0
    except Exception as exc:  # noqa: BLE001 - one line, with the bench URL and password removed
        print(f"{label}: {_redact(str(exc) or type(exc).__name__)}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
