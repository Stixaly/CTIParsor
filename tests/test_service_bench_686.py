"""Issue #686: the service bench times the four steps, keeps its schema out of the main database, and compares runs.

The `run` tests use a real PostgreSQL server (CTIPARSOR_TEST_DATABASE_URL, as temp_db does) and small sizes.
Every change to the environment or to api.db is undone by monkeypatch, since the suite shares one process.
"""

import json
import os

import pytest

from scripts import service_bench as bench

SMALL = {"entities": 40, "reports": 4, "text_mb": 0.02, "job_entities": 8}


@pytest.fixture()
def bench_url(monkeypatch):
    url = (os.getenv("CTIPARSOR_TEST_DATABASE_URL") or "").strip()
    if not url:
        pytest.fail("CTIPARSOR_TEST_DATABASE_URL is required (ADR-0053): a disposable PostgreSQL server")
    monkeypatch.setenv(bench.URL_VARIABLE, url)
    return url


def _bench_schemas(url):
    import psycopg

    with psycopg.connect(url, autocommit=True) as conn:
        rows = conn.execute("SELECT nspname FROM pg_namespace WHERE nspname ~ '^bench_[0-9a-f]{12}$'").fetchall()
    return sorted(row[0] for row in rows)


def _run_args(repeat=2):
    return ["run", "--entities", str(SMALL["entities"]), "--reports", str(SMALL["reports"]),
            "--text-mb", str(SMALL["text_mb"]), "--job-entities", str(SMALL["job_entities"]),
            "--repeat", str(repeat)]


def _password(url):
    from urllib.parse import urlsplit

    return urlsplit(url).password


# ── The dataset ───────────────────────────────────────────────────────────────

def test_the_same_arguments_give_the_same_sha256_and_another_size_another_one():
    first = bench.build_dataset(**SMALL)
    assert first.sha256 == bench.build_dataset(**SMALL).sha256
    assert len(first.sha256) == 64
    assert bench.build_dataset(**{**SMALL, "entities": 41}).sha256 != first.sha256
    assert bench.build_dataset(**{**SMALL, "text_mb": 0.03}).sha256 != first.sha256
    assert bench.build_dataset(**{**SMALL, "job_entities": 9}).sha256 != first.sha256


def test_the_dataset_holds_only_documentation_addresses_and_names():
    dataset = bench.build_dataset(**SMALL)
    values = [(value, kind) for _, _, value, kind in dataset.entities]
    addresses = [value for value, kind in values if kind == "ipv4"]
    domains = [value for value, kind in values if kind == "domain"]
    assert addresses and all(a.startswith(("192.0.2.", "198.51.100.", "203.0.113.")) for a in addresses)
    assert domains and all(d.endswith(".bench.example") for d in domains)


def test_the_measured_report_gets_its_own_entities_and_the_reports_share_the_rest():
    dataset = bench.build_dataset(**SMALL)
    in_measure = [row for row in dataset.entities if row[1] == dataset.measure_job]
    assert len(in_measure) == SMALL["job_entities"]
    report_jobs = [job for job in dataset.jobs if job[0] != dataset.measure_job]
    assert len(report_jobs) == SMALL["reports"]
    assert len(dataset.entities) == SMALL["entities"] + SMALL["job_entities"]


# ── The run ───────────────────────────────────────────────────────────────────

def test_run_measures_the_four_steps_and_drops_its_schema(bench_url, tmp_path, monkeypatch):
    import api.db as db

    # The run must not read DATABASE_URL: a bogus value here would break it.  The run restores the global after.
    bogus = "postgresql://nobody:unused@127.0.0.1:1/none"
    monkeypatch.setattr(db, "DATABASE_URL", bogus)
    before = _bench_schemas(bench_url)
    out = tmp_path / "run.json"

    assert bench.main([*_run_args(repeat=2), "--out", str(out)]) == 0

    data = json.loads(out.read_text(encoding="utf-8"))
    assert db.DATABASE_URL == bogus
    assert _bench_schemas(bench_url) == before
    assert data["kind"] == "service_bench"
    assert data["schema"] == 1
    assert set(data["measures"]) == set(bench.MEASURES)
    for name in bench.MEASURES:
        measure = data["measures"][name]
        assert set(measure) == {"cold", "samples", "median", "mad", "min", "max"}, name
        assert measure["cold"] > 0 and len(measure["samples"]) == 2, name
    assert data["bundle_bytes"] > 0
    assert data["postgresql"]
    assert data["dataset"]["sha256"] == bench.build_dataset(**SMALL).sha256
    text = out.read_text(encoding="utf-8")
    assert bench_url not in text and _password(bench_url) not in text


def test_a_failed_measure_still_drops_the_schema(bench_url, tmp_path, monkeypatch, capsys):
    before = _bench_schemas(bench_url)

    def broken(*_args, **_kwargs):
        raise RuntimeError("boom")

    monkeypatch.setattr(bench, "_series", broken)
    out = tmp_path / "failed.json"

    assert bench.main([*_run_args(), "--out", str(out)]) == 2
    captured = capsys.readouterr()
    assert "boom" in captured.err
    assert _bench_schemas(bench_url) == before
    assert not out.exists()


def test_the_run_sets_its_own_settings_and_restores_the_environment(tmp_path, monkeypatch):
    # The conftest sets these for every test: remove them, so that only the run can set them here.
    monkeypatch.delenv("API_HOST", raising=False)
    monkeypatch.delenv("API_ALLOWED_HOSTS", raising=False)
    monkeypatch.setenv("API_PUBLISHED_HOST", "203.0.113.9")
    before = dict(os.environ)

    with bench._environment(tmp_path):
        assert os.environ["API_HOST"] == "127.0.0.1"
        assert "testserver" in os.environ["API_ALLOWED_HOSTS"].split(",")
        assert "API_PUBLISHED_HOST" not in os.environ
        assert os.environ["CTIPARSOR_UPLOADS_DIR"] == str(tmp_path / "uploads")

    assert dict(os.environ) == before


# ── Refusals ──────────────────────────────────────────────────────────────────

def test_run_refuses_without_the_bench_variable_and_never_falls_back(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("DATABASE_URL", "postgresql://ctiparsor:fallback-secret@127.0.0.1:5433/ctiparsor")
    monkeypatch.delenv(bench.URL_VARIABLE, raising=False)
    out = tmp_path / "refused.json"

    assert bench.main(["run", "--out", str(out)]) == 2
    captured = capsys.readouterr()
    assert f"{bench.URL_VARIABLE} is required" in captured.err
    assert "fallback-secret" not in captured.out + captured.err
    assert not out.exists()


def test_run_refuses_a_non_postgresql_url_without_echoing_it(tmp_path, monkeypatch, capsys):
    secret = "bench-secret-7f3"
    monkeypatch.setenv(bench.URL_VARIABLE, f"mysql://bench:{secret}@127.0.0.1:3306/bench")

    assert bench.main(["run", "--out", str(tmp_path / "x.json")]) == 2
    captured = capsys.readouterr()
    assert "must be a postgresql:// URL" in captured.err
    assert secret not in captured.out + captured.err


def test_error_messages_lose_the_url_and_its_password(monkeypatch):
    monkeypatch.setenv(bench.URL_VARIABLE, "postgresql://bench:bench-secret-7f3@127.0.0.1:5433/bench")

    message = bench._redact("could not connect to postgresql://bench:bench-secret-7f3@127.0.0.1:5433/bench")

    assert "bench-secret-7f3" not in message
    assert "127.0.0.1:5433/bench" not in message


# ── compare ───────────────────────────────────────────────────────────────────

def _result(median=0.010, mad=0.0001, *, machine="machine-a", sha="a" * 64, postgres="18.1",
            kind="service_bench", schema=1):
    measure = {"cold": median, "samples": [median], "median": median, "mad": mad, "min": median, "max": median}
    return {"kind": kind, "schema": schema, "metadata": {"machine": machine}, "postgresql": postgres,
            "dataset": {"entities": 40, "sha256": sha}, "bundle_bytes": 1000,
            "measures": {name: dict(measure) for name in bench.MEASURES}}


def _compare_files(tmp_path, before, after, *extra):
    left, right = tmp_path / "before.json", tmp_path / "after.json"
    left.write_text(json.dumps(before), encoding="utf-8")
    right.write_text(json.dumps(after), encoding="utf-8")
    return bench.main(["compare", str(left), str(right), *extra])


@pytest.mark.parametrize(("before", "after", "extra", "code"), [
    (_result(), _result(), [], 0),
    (_result(median=0.010, mad=0.002), _result(median=0.0115, mad=0.002), [], 0),   # +15 %, inside the noise
    (_result(mad=0), _result(median=0.0105, mad=0), [], 0),                         # +5 %, inside the tolerance
    (_result(mad=0), _result(median=0.0115, mad=0), [], 1),                         # +15 %, beyond both
    (_result(mad=0), _result(median=0.0115, mad=0), ["--tolerance", "0.2"], 0),     # a wider tolerance
    (_result(), _result(median=0.020), [], 1),
])
def test_compare_exit_codes_for_slower_and_equal_results(tmp_path, before, after, extra, code):
    assert _compare_files(tmp_path, before, after, *extra) == code


@pytest.mark.parametrize("after", [
    _result(machine="machine-b"),
    _result(sha="b" * 64),
    _result(postgres="17.5"),
    _result(schema=2),
    _result(kind="pipeline"),
])
def test_compare_refuses_results_that_are_not_comparable(tmp_path, after, capsys):
    assert _compare_files(tmp_path, _result(), after) == 2
    assert "not comparable" in capsys.readouterr().err


def test_compare_refuses_a_result_missing_a_measure(tmp_path):
    incomplete = _result()
    del incomplete["measures"]["claim"]
    assert _compare_files(tmp_path, _result(), incomplete) == 2
