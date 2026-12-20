"""Issue #1218 — CI / supply-chain hardening, five points, all static checks.

1. The Fuzzing workflow's matrix covers every fuzz/fuzz_*.py target (the
   taxii_response fuzzer was missing from .github/workflows/fuzz.yml).
2. ci.yml gates every pull request with a gitleaks secrets scan (secrets-scan
   job); gitleaks was previously only an optional pre-commit hook.
3. compose.yaml no longer applies the Chromium seccomp profile to the
   `worker` service — verified first that no worker code path launches a
   browser (the capture is launched by the API, api/routes/ingest.py).
4. SECURITY.md states the setuptools version the image's lock actually pins
   (pip-audit against OSV found no known advisory for the pinned version, so
   the lock stays and the doc is corrected).
5. The publish-image job of ci.yml serialises across runs with
   concurrency {group: publish-image, cancel-in-progress: false}.

Everything here is static — no Docker, no network, no database: the workflows
and compose.yaml are parsed, the lock is read pin by pin, the source tree is
grepped.
"""
from __future__ import annotations

import re
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parents[1]
FUZZ_YML = REPO / ".github" / "workflows" / "fuzz.yml"
CI_YML = REPO / ".github" / "workflows" / "ci.yml"
COMPOSE = yaml.safe_load((REPO / "compose.yaml").read_text(encoding="utf-8"))
SECURITY_MD = (REPO / "SECURITY.md").read_text(encoding="utf-8")
LOCK = (REPO / "requirements" / "requirements.lock.txt").read_text(encoding="utf-8")

FUZZ = REPO / "fuzz"
FUZZ_TARGETS = sorted(p.stem.removeprefix("fuzz_") for p in FUZZ.glob("fuzz_*.py"))


# ── Point 1: the fuzz matrix covers every target ────────────────────────────

def test_fuzz_workflow_matrix_covers_every_fuzz_target() -> None:
    matrix = yaml.safe_load(FUZZ_YML.read_text(encoding="utf-8"))["jobs"]["fuzz"]["strategy"]["matrix"]["target"]
    assert sorted(matrix) == FUZZ_TARGETS, (
        f"fuzz.yml matrix {sorted(matrix)} != fuzz/fuzz_*.py targets {FUZZ_TARGETS}"
    )
    assert "taxii_response" in matrix          # the target this issue adds


def test_every_matrix_target_has_a_fuzzer_and_a_seed_corpus() -> None:
    matrix = yaml.safe_load(FUZZ_YML.read_text(encoding="utf-8"))["jobs"]["fuzz"]["strategy"]["matrix"]["target"]
    for target in matrix:
        assert (FUZZ / f"fuzz_{target}.py").is_file(), f"no fuzzer for matrix target {target}"
        assert any((FUZZ / "corpus" / target).iterdir()), f"no seed corpus for matrix target {target}"


# ── Point 2: a secrets-scan job on pull requests ────────────────────────────

def test_ci_has_a_gitleaks_secrets_scan_job_on_pull_requests() -> None:
    jobs = yaml.safe_load(CI_YML.read_text(encoding="utf-8"))["jobs"]
    assert "secrets-scan" in jobs, "no secrets-scan job in ci.yml"
    job = jobs["secrets-scan"]
    assert job.get("if") == "github.event_name == 'pull_request'", "secrets-scan must gate pull requests"
    steps_text = yaml.safe_dump(job["steps"])
    assert "gitleaks" in steps_text, "the secrets-scan job must run gitleaks"
    # every commit of the PR, not just the head commit: a secret pushed early
    # in the PR is still found
    checkout = next(s for s in job["steps"] if "actions/checkout" in str(s.get("uses", "")))
    assert checkout.get("with", {}).get("fetch-depth") == 0
    # ... and only those: without --log-opts gitleaks walks `git log --all`
    scan = next(s for s in job["steps"] if "gitleaks" in str(s.get("run", "")))
    assert scan["env"] == {
        "BASE_SHA": "${{ github.event.pull_request.base.sha }}",
        "HEAD_SHA": "${{ github.event.pull_request.head.sha }}",
    }
    assert '--log-opts="$BASE_SHA..$HEAD_SHA"' in scan["run"]
    assert "${{" not in scan["run"], "no expression inside run:, pass it through env:"
    # an empty or unreadable range must fail instead of scanning nothing
    guard = scan["run"].index('git rev-list --count "$BASE_SHA..$HEAD_SHA"')
    assert "::error::" in scan["run"][guard:scan["run"].index("docker run")]
    assert scan["run"].index("docker run") > guard


# ── Point 3: no Chromium seccomp profile on the worker ───────────────────────

def test_worker_service_has_no_seccomp_profile_but_keeps_the_rest() -> None:
    services = COMPOSE["services"]
    worker = services["worker"]
    seccomp = [opt for opt in worker["security_opt"] if opt.startswith("seccomp=")]
    assert seccomp == [], f"worker still applies a seccomp profile: {seccomp}"
    assert "no-new-privileges:true" in worker["security_opt"]
    # the rest of the hardening anchor is untouched
    assert worker["read_only"] is True
    assert worker["cap_drop"] == ["ALL"]
    # the app service (the one that launches Chromium) keeps the profile
    app = services["app"]
    assert any(opt.startswith("seccomp=./docker/seccomp-chromium.json") for opt in app["security_opt"])


def test_no_worker_code_path_launches_a_browser() -> None:
    """The grep behind point 3: `capture_url_to_pdf` / `check_chromium_installed`
    (the only functions that start Playwright's Chromium) are called only from
    the API (`api/`) and from dev scripts — never from the pipeline the
    `worker` runs, so the worker image needs no Chromium seccomp profile."""
    launching = ("capture_url_to_pdf", "check_chromium_installed")
    callers: list[Path] = []
    for py in (REPO / "pipeline").rglob("*.py"):
        if "web_capture" in py.name:
            continue
        text = py.read_text(encoding="utf-8")
        if any(name in text for name in launching):
            callers.append(py)
    assert callers == [], f"pipeline code launches a browser from: {callers}"
    # the API is the only production caller of the capturing function
    api_callers = [
        py for py in (REPO / "api").rglob("*.py")
        if "capture_url_to_pdf" in py.read_text(encoding="utf-8")
    ]
    assert api_callers == [REPO / "api" / "routes" / "ingest.py"]
    # and the worker image carries no browser at all
    dockerfile = (REPO / "Dockerfile").read_text(encoding="utf-8")
    worker_stage = re.search(r"^FROM app-code AS worker\b(.*?)(?=^FROM |\Z)", dockerfile, re.M | re.S)
    assert worker_stage and "playwright install" not in worker_stage.group(1)


# ── Point 4: SECURITY.md states the setuptools version the lock pins ────────

def _lock_pin(name: str) -> str:
    m = re.search(rf"^{re.escape(name)}==([^ \\\n]+)", LOCK, re.M | re.I)
    assert m, f"{name} is not pinned in requirements/requirements.lock.txt"
    return m.group(1)


def test_security_md_reflects_the_lock_setuptools_version() -> None:
    """pip-audit (OSV) reports no known advisory for the pinned setuptools, so
    the lock is kept and the doc must name the pinned version — it used to claim
    a version the lock does not have."""
    pinned = _lock_pin("setuptools")
    # the claim about the IMAGE's lock ("The image's lock has setuptools X.Y.Z…")
    # must name the pinned version — other rows legitimately name other locks'
    # pins (e.g. the opencti check's setuptools 82.0.1)
    claims = re.findall(r"image's lock has setuptools (\d+\.\d+\.\d+)", SECURITY_MD)
    assert claims, "SECURITY.md no longer states the image lock's setuptools version"
    for claimed in claims:
        assert claimed == pinned, (
            f"SECURITY.md claims the image's lock has setuptools {claimed}, the lock pins {pinned}"
        )


# ── Point 5: publish-image is serialised, never cancelled ──────────────────

def test_publish_image_has_concurrency_without_cancel_in_progress() -> None:
    jobs = yaml.safe_load(CI_YML.read_text(encoding="utf-8"))["jobs"]
    concurrency = jobs["publish-image"].get("concurrency")
    assert concurrency == {"group": "publish-image", "cancel-in-progress": False}, (
        f"publish-image concurrency is {concurrency}"
    )
