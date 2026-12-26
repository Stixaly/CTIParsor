"""Tests for the consolidated dependency check dashboard (#1468)."""

from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "dependency_dashboard.py"
WORKFLOW = ROOT / ".github" / "workflows" / "dependency-dashboard.yml"
SHA40_RE = re.compile(r"^[0-9a-f]{40}$")

if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

import dependency_dashboard as dd  # noqa: E402


def _run_cli(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SCRIPT), *args],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )


def test_real_repo_offline_dashboard_covers_all_six_ecosystems() -> None:
    proc = _run_cli("build", "--offline", "--audience", "public", "--now", "2026-12-24T12:00:00Z", "--json")
    assert proc.returncode == 0, proc.stderr
    data = json.loads(proc.stdout)
    assert data["offline"] is True
    assert data["audience"] == "public"
    ecos = [e["ecosystem"] for e in data["ecosystems"]]
    assert ecos == [
        "python",
        "frontend",
        "container-images",
        "github-actions",
        "nlp-models",
        "cti-corpora",
    ]
    # Without a workflow snapshot, ecosystems report no_results (never passed_clean).
    for eco in data["ecosystems"]:
        assert eco["status"] == "no_results"
        assert eco["status"] != "passed_clean"
        assert eco["last_success_at"] is None
    assert data["collection_errors"] == []


def test_exception_expiry_detection_expired_soon_and_active(tmp_path: Path) -> None:
    req_dir = tmp_path / "requirements"
    req_dir.mkdir(parents=True)
    (req_dir / "audit-exceptions.toml").write_text(
        """
[[exception]]
id = "CVE-2026-0001"
package = "expired-pkg"
version = "1.0.0"
locks = ["requirements.lock.txt"]
expires = 2026-12-10
reason = "Already expired (reviewed 2026-10-01)"

[[exception]]
id = "CVE-2026-0002"
package = "soon-pkg"
version = "2.0.0"
locks = ["requirements.lock.txt"]
expires = 2027-01-10
reason = "Expiring soon (reviewed 2026-11-01)"

[[exception]]
id = "CVE-2026-0003"
package = "future-pkg"
version = "3.0.0"
locks = ["requirements.lock.txt"]
expires = 2027-06-01
reason = "Valid far future (reviewed 2026-12-01)"
""".strip()
        + "\n",
        encoding="utf-8",
    )
    (tmp_path / ".grype.yaml").write_text(
        """
ignore:
  - vulnerability: CVE-2026-9999
    reason: "Unreachable (SECURITY.md, reviewed 2026-12-17)"
    package:
      name: python
      version: 3.14.11
      type: binary
""".strip()
        + "\n",
        encoding="utf-8",
    )

    proc = _run_cli(
        "build",
        "--repo-root",
        str(tmp_path),
        "--offline",
        "--expiry-window-days",
        "30",
        "--now",
        "2026-12-24T00:00:00Z",
        "--json",
    )
    assert proc.returncode == 0, proc.stderr
    data = json.loads(proc.stdout)
    by_id = {e["advisory_id"]: e for e in data["exceptions"]}
    assert by_id["CVE-2026-0001"]["status"] == "expired"
    assert by_id["CVE-2026-0001"]["days_remaining"] == -14
    assert by_id["CVE-2026-0002"]["status"] == "expiring_soon"
    assert by_id["CVE-2026-0002"]["days_remaining"] == 17
    assert by_id["CVE-2026-0003"]["status"] == "active"
    assert by_id["CVE-2026-9999"]["status"] == "no_expiry"
    assert by_id["CVE-2026-9999"]["review_date"] == "2026-12-17"

    flagged_ids = {e["advisory_id"] for e in data["expiring_exceptions"]}
    assert flagged_ids == {"CVE-2026-0001", "CVE-2026-0002"}


def test_five_state_status_model_and_corrupt_snapshot(tmp_path: Path) -> None:
    snap_path = tmp_path / "github_snapshot.json"
    snap_path.write_text(
        json.dumps(
            {
                "ecosystems": {
                    "python": {
                        "last_success_at": "2026-12-23T06:00:00Z",
                        "analyzed_revision": "1" * 40,
                        "findings_count": 0,
                        "pending_updates": 2,
                    },
                    "frontend": {
                        "last_success_at": "2026-12-23T06:00:00Z",
                        "analyzed_revision": "2" * 40,
                        "findings_count": 3,
                    },
                    "container-images": {
                        "last_success_at": "2026-12-01T06:00:00Z",
                        "analyzed_revision": "3" * 40,
                        "findings_count": 0,
                    },
                    "github-actions": {
                        "error": "HTTP 503 from upstream collector",
                    },
                    # nlp-models intentionally omitted -> no_results
                }
            }
        ),
        encoding="utf-8",
    )

    proc = _run_cli(
        "build",
        "--offline",
        "--github-snapshot",
        str(snap_path),
        "--now",
        "2026-12-24T12:00:00Z",
        "--json",
    )
    assert proc.returncode == 0, proc.stderr
    data = json.loads(proc.stdout)
    by_eco = {e["ecosystem"]: e for e in data["ecosystems"]}
    assert by_eco["python"]["status"] == "passed_clean"
    assert by_eco["python"]["pending_updates"] == 2
    assert by_eco["frontend"]["status"] == "passed_with_findings"
    assert by_eco["frontend"]["findings_count"] == 3
    assert by_eco["container-images"]["status"] == "stale"
    assert by_eco["github-actions"]["status"] == "collection_failed"
    assert by_eco["nlp-models"]["status"] == "no_results"
    assert by_eco["cti-corpora"]["status"] == "no_results"

    # Corrupt JSON snapshot -> collection_failed (never passed_clean) and exit 1 with flag.
    corrupt = tmp_path / "corrupt.json"
    corrupt.write_text("{not valid json", encoding="utf-8")
    proc_bad = _run_cli(
        "build",
        "--offline",
        "--github-snapshot",
        str(corrupt),
        "--fail-on-collection-error",
        "--json",
    )
    assert proc_bad.returncode == 1
    bad_data = json.loads(proc_bad.stdout)
    assert bad_data["collection_errors"]
    assert all(e["status"] == "collection_failed" for e in bad_data["ecosystems"])

    # Missing snapshot path -> collection_failed.
    proc_missing = _run_cli(
        "build",
        "--offline",
        "--advisories-snapshot",
        str(tmp_path / "does-not-exist.json"),
        "--fail-on-collection-error",
        "--json",
    )
    assert proc_missing.returncode == 1
    missing_data = json.loads(proc_missing.stdout)
    assert all(e["status"] == "collection_failed" for e in missing_data["ecosystems"])


def test_cross_file_advisory_deduplication_preserves_all_affected_targets() -> None:
    raw = [
        {
            "id": "GHSA-rr9w-vmjp-9cg9",
            "aliases": ["CVE-2026-137940"],
            "severity": "MEDIUM",
            "ecosystem": "python",
            "environment": "api",
            "file": "requirements/requirements-api.lock.txt",
            "scanner": "pip-audit",
            "package": "pillow",
            "summary": "ImageMath divide crash",
        },
        {
            "id": "CVE-2026-137940",
            "aliases": ["PYSEC-2026-9999"],
            "severity": "HIGH",
            "ecosystem": "python",
            "environment": "worker",
            "file": "requirements/requirements.lock.txt",
            "scanner": "osv-scanner",
            "package": "pillow",
            "summary": "ImageMath divide crash (OSV)",
        },
    ]
    dedup = dd.deduplicate_advisories(raw)
    assert len(dedup) == 1
    row = dedup[0]
    assert row["id"] == "CVE-2026-137940"
    assert set(row["aliases"]) == {"CVE-2026-137940", "GHSA-rr9w-vmjp-9cg9", "PYSEC-2026-9999"}
    assert row["max_severity"] == "HIGH"
    assert row["ecosystems"] == ["python"]
    assert row["environments"] == ["api", "worker"]
    assert row["files"] == [
        "requirements/requirements-api.lock.txt",
        "requirements/requirements.lock.txt",
    ]
    assert row["scanners"] == ["osv-scanner", "pip-audit"]
    assert row["raw_count"] == 2


def test_access_control_fails_closed_and_public_redacts_secrets(tmp_path: Path) -> None:
    assert dd.authorize_maintainer_access(None) is False
    assert dd.authorize_maintainer_access("viewer", ["security:read"]) is False
    assert dd.authorize_maintainer_access("maintainer", []) is False
    assert dd.authorize_maintainer_access("maintainer", ["security:read"]) is True
    assert dd.authorize_maintainer_access("admin", ["security:read"]) is True

    # CLI fails closed without authorized role + scope.
    for extra in (
        (),
        ("--role", "viewer", "--scopes", "security:read"),
        ("--role", "maintainer"),
    ):
        denied = _run_cli("build", "--offline", "--audience", "maintainer", *extra)
        assert denied.returncode == 1
        assert "ACCESS DENIED" in denied.stderr

    # Secret patterns + maintainer-only fields are stripped/redacted in public mode.
    fake_gh = "ghp_" + "A1b2C3d4E5f6G7h8I9j0"
    fake_ant = "sk-ant-" + "api03-secretvalue123456"
    adv_snap = tmp_path / "advisories.json"
    adv_snap.write_text(
        json.dumps(
            [
                {
                    "id": "CVE-2026-424242",
                    "severity": "HIGH",
                    "ecosystem": "python",
                    "environment": "api",
                    "file": "requirements/requirements-api.lock.txt",
                    "scanner": "pip-audit",
                    "summary": f"Leaked {fake_gh} and {fake_ant}",
                    "private_notes": "PRIVATE_MAINTAINER_ONLY_NOTE",
                    "internal_urls": ["https://internal.example.invalid/advisory/42"],
                }
            ]
        ),
        encoding="utf-8",
    )

    pub = _run_cli(
        "build",
        "--offline",
        "--audience",
        "public",
        "--advisories-snapshot",
        str(adv_snap),
        "--json",
    )
    assert pub.returncode == 0, pub.stderr
    assert fake_gh not in pub.stdout
    assert fake_ant not in pub.stdout
    assert "PRIVATE_MAINTAINER_ONLY_NOTE" not in pub.stdout
    assert "internal.example.invalid" not in pub.stdout
    assert "[REDACTED]" in pub.stdout

    pub_md = _run_cli(
        "build",
        "--offline",
        "--audience",
        "public",
        "--advisories-snapshot",
        str(adv_snap),
        "--markdown",
    )
    assert pub_md.returncode == 0, pub_md.stderr
    assert fake_gh not in pub_md.stdout
    assert fake_ant not in pub_md.stdout
    assert "PRIVATE_MAINTAINER_ONLY_NOTE" not in pub_md.stdout

    # Authorized maintainer sees maintainer-only notes, still with secret tokens redacted.
    maint = _run_cli(
        "build",
        "--offline",
        "--audience",
        "maintainer",
        "--role",
        "maintainer",
        "--scopes",
        "security:read",
        "--advisories-snapshot",
        str(adv_snap),
        "--json",
    )
    assert maint.returncode == 0, maint.stderr
    assert "PRIVATE_MAINTAINER_ONLY_NOTE" in maint.stdout
    assert fake_gh not in maint.stdout
    assert fake_ant not in maint.stdout


def test_workflow_is_hardened_and_public_only() -> None:
    assert "compose" not in WORKFLOW.name.lower()
    raw = WORKFLOW.read_text(encoding="utf-8")
    assert "secrets." not in raw
    assert "secrets[" not in raw
    assert "--audience public" in raw

    wf = yaml.safe_load(raw)
    assert wf["name"] == "Dependency Check Dashboard"
    assert wf["permissions"] == {"contents": "read"}

    triggers = wf.get("on") or wf.get(True)
    assert triggers["schedule"] == [{"cron": "11 7 * * 1"}]
    assert "workflow_dispatch" in triggers
    assert "scripts/dependency_dashboard.py" in triggers["pull_request"]["paths"]
    assert "scripts/dependency_dashboard.py" in triggers["push"]["paths"]

    job = wf["jobs"]["dashboard"]
    assert job["permissions"] == {"contents": "read", "actions": "read", "pull-requests": "read"}
    # The dashboard says nothing without the snapshot of the runs, so the step order matters.
    commands = [step.get("run", "") for step in job["steps"]]
    snapshot = next(i for i, run in enumerate(commands) if "dependency_snapshot.py" in run)
    build = next(i for i, run in enumerate(commands) if "--github-snapshot" in run)
    assert snapshot < build
    assert job["timeout-minutes"] == 10
    for step in job["steps"]:
        uses = step.get("uses")
        if uses:
            _, _, ref = uses.rpartition("@")
            assert SHA40_RE.fullmatch(ref), f"Action not pinned to 40-hex SHA: {uses}"
            if uses.startswith("actions/checkout@"):
                assert step.get("with", {}).get("persist-credentials") is False
