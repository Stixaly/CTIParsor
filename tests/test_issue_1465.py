"""Offline tests for Compose and test-bench image scanning (#1465)."""
from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

import scan_compose_images as sci  # noqa: E402

WORKFLOW_PATH = ROOT / ".github" / "workflows" / "third-party-image-scans.yml"
CI_WORKFLOW_PATH = ROOT / ".github" / "workflows" / "ci.yml"
GRYPE_CONFIG_PATH = ROOT / ".grype.yaml"
SECURITY_MD_PATH = ROOT / "SECURITY.md"

_SHA_PIN_RE = re.compile(r"^[^@]+@[0-9a-f]{40}$")
_VALID_DIGEST_A = "sha256:" + "a" * 64
_VALID_DIGEST_B = "sha256:" + "b" * 64


def _write_grype_sarif(
    path: Path,
    results: list[dict[str, object]],
    *,
    driver_name: str = "grype",
    execution_successful: bool | None = None,
) -> Path:
    run: dict[str, object] = {
        "tool": {"driver": {"name": driver_name}},
        "results": results,
    }
    if execution_successful is not None:
        run["invocations"] = [{"executionSuccessful": execution_successful}]
    path.write_text(json.dumps({"version": "2.1.0", "runs": [run]}), encoding="utf-8")
    return path


def _iter_steps(workflow: dict[str, object]) -> list[tuple[str, dict[str, object]]]:
    steps: list[tuple[str, dict[str, object]]] = []
    jobs = workflow.get("jobs", {})
    assert isinstance(jobs, dict)
    for job_name, job in jobs.items():
        if not isinstance(job, dict):
            continue
        for step in job.get("steps", []):
            if isinstance(step, dict):
                steps.append((job_name, step))
    return steps


class TestRealRepoInventory:
    def test_discovers_all_15_deduplicated_third_party_images(self) -> None:
        targets = sci.discover_compose_images(ROOT, scope="all")
        assert len(targets) == 15

        prod = [t for t in targets if t.scope == "production"]
        test = [t for t in targets if t.scope == "test"]
        assert len(prod) == 6
        assert len(test) == 9

        # Filtered scopes match the partition exactly.
        assert sci.discover_compose_images(ROOT, scope="production") == prod
        assert sci.discover_compose_images(ROOT, scope="test") == test

    def test_excludes_locally_built_services(self) -> None:
        targets = sci.discover_compose_images(ROOT, scope="all")
        all_services = {svc for t in targets for svc in t.services}
        for local_svc in ("compose.yaml:app", "compose.yaml:worker", "compose.yaml:bootstrap", "compose.yaml:dev"):
            assert local_svc not in all_services

    def test_deduplicates_postgres_across_default_and_backup_profiles(self) -> None:
        targets = sci.discover_compose_images(ROOT, scope="all")
        postgres_targets = [t for t in targets if t.repository == "postgres"]
        assert len(postgres_targets) == 1
        pg = postgres_targets[0]
        assert pg.scope == "production"
        assert pg.profiles == ("backup", "default")
        assert pg.services == (
            "compose.yaml:backup",
            "compose.yaml:backup-init",
            "compose.yaml:postgres",
        )

    def test_covers_optional_profiles_and_test_benches(self) -> None:
        targets = sci.discover_compose_images(ROOT, scope="all")
        all_profiles = {p for t in targets for p in t.profiles}
        assert {"default", "backup", "proxy", "ollama", "monitoring", "dev", "oidc-test", "opencti-test"}.issubset(
            all_profiles
        )
        all_sources = {s for t in targets for s in t.sources}
        assert all_sources == {
            "compose.yaml",
            "docker/oidc-test/compose.yaml",
            "docker/opencti-test/compose.yaml",
        }

    def test_categories_are_unique_stable_and_non_colliding(self) -> None:
        targets = sci.discover_compose_images(ROOT, scope="all")
        categories = [t.category for t in targets]
        assert len(categories) == len(set(categories))
        for target in targets:
            assert target.category.startswith(f"compose-{target.scope}-")
            assert target.category not in sci.RESERVED_CATEGORIES
            assert "sha256" not in target.category
            assert target.digest.removeprefix("sha256:") not in target.category
            assert target.registry in sci.ALLOWED_REGISTRIES


class TestValidationAndEscalation:
    def test_shared_digest_escalates_to_production(self, tmp_path: Path) -> None:
        prod_file = tmp_path / "prod.yaml"
        test_file = tmp_path / "test.yaml"
        image = f"alpine:3.21@{_VALID_DIGEST_A}"
        prod_file.write_text(f"services:\n  db:\n    image: {image}\n", encoding="utf-8")
        test_file.write_text(f"services:\n  helper:\n    image: {image}\n", encoding="utf-8")

        targets = sci.discover_compose_images(
            tmp_path,
            sources=(
                ("test.yaml", "bench", "test"),
                ("prod.yaml", None, "production"),
            ),
        )
        assert len(targets) == 1
        assert targets[0].scope == "production"
        assert targets[0].profiles == ("bench", "default")
        assert targets[0].services == ("prod.yaml:db", "test.yaml:helper")

    def test_rejects_unpinned_image(self) -> None:
        with pytest.raises(sci.InventoryError, match="not pinned by digest"):
            sci.parse_pinned_image("postgres:18-alpine")

    def test_rejects_malformed_digest(self) -> None:
        with pytest.raises(sci.InventoryError, match="Invalid SHA-256 digest"):
            sci.parse_pinned_image("postgres:18-alpine@sha256:deadbeef")

    def test_rejects_missing_tag(self) -> None:
        with pytest.raises(sci.InventoryError, match="explicit tag"):
            sci.parse_pinned_image(f"postgres@{_VALID_DIGEST_A}")

    def test_rejects_disallowed_registry(self) -> None:
        with pytest.raises(sci.InventoryError, match="disallowed registry"):
            sci.parse_pinned_image(f"evil.example/app:1.0@{_VALID_DIGEST_B}")

    def test_normalizes_docker_hub_aliases_and_library_prefix(self) -> None:
        parsed = sci.parse_pinned_image(f"index.docker.io/library/redis:8.12.2@{_VALID_DIGEST_A}")
        assert parsed.registry == "docker.io"
        assert parsed.repository == "redis"
        assert sci.make_category("test", parsed.registry, parsed.repository) == "compose-test-redis"

    def test_category_for_ghcr_includes_registry(self) -> None:
        parsed = sci.parse_pinned_image(f"ghcr.io/navikt/mock-oauth2-server:8.1.0@{_VALID_DIGEST_A}")
        assert parsed.registry == "ghcr.io"
        assert sci.make_category("test", parsed.registry, parsed.repository) == (
            "compose-test-ghcr-io-navikt-mock-oauth2-server"
        )


class TestGrypeConfigScope:
    def test_real_grype_config_is_strictly_scoped(self) -> None:
        assert sci.check_grype_config_scope(GRYPE_CONFIG_PATH) == []

    def test_rejects_unscoped_or_versionless_ignore_rule(self, tmp_path: Path) -> None:
        cfg = tmp_path / ".grype.yaml"
        cfg.write_text(
            yaml.safe_dump(
                {
                    "ignore": [
                        {
                            "vulnerability": "CVE-2026-0001",
                            "reason": "",
                            "package": {"name": "openssl", "type": "deb"},
                        },
                        {
                            "vulnerability": "*",
                            "reason": "blanket",
                            "package": {"name": "*", "version": "*", "type": "binary"},
                        },
                    ]
                }
            ),
            encoding="utf-8",
        )
        errors = sci.check_grype_config_scope(cfg)
        assert any("reason" in e for e in errors)
        assert any("version" in e for e in errors)
        assert any("vulnerability" in e for e in errors)


class TestSarifVerification:
    def test_unavailable_image_or_failed_outcome_fails_even_with_stale_file(self, tmp_path: Path) -> None:
        stale = _write_grype_sarif(tmp_path / "stale.sarif", [])
        result = sci.verify_sarif_result(
            stale,
            "failure",
            "postgres:18@sha256:x",
            "compose-production-postgres",
            "production",
        )
        assert result.status == "failed"
        assert result.upload is False

        out_file = tmp_path / "out.txt"
        summary_file = tmp_path / "summary.md"
        rc = sci.main(
            [
                "verify-sarif",
                "--image",
                "postgres:18@sha256:x",
                "--category",
                "compose-production-postgres",
                "--scope",
                "production",
                "--outcome",
                "failure",
                "--sarif",
                str(stale),
                "--out",
                str(out_file),
                "--summary-out",
                str(summary_file),
            ]
        )
        assert rc == 1
        assert "status=failed" in out_file.read_text(encoding="utf-8")
        assert "upload=false" in out_file.read_text(encoding="utf-8")
        assert "FAILED" in summary_file.read_text(encoding="utf-8")

    def test_missing_empty_invalid_or_aborted_sarif_fails(self, tmp_path: Path) -> None:
        assert sci.verify_sarif_result(None, "success", "img", "cat", "test").status == "failed"
        assert sci.verify_sarif_result(tmp_path / "missing.sarif", "success", "img", "cat", "test").status == "failed"

        empty = tmp_path / "empty.sarif"
        empty.write_text("", encoding="utf-8")
        assert sci.verify_sarif_result(empty, "success", "img", "cat", "test").status == "failed"

        bad_json = tmp_path / "bad.sarif"
        bad_json.write_text("{not json", encoding="utf-8")
        assert sci.verify_sarif_result(bad_json, "success", "img", "cat", "test").status == "failed"

        wrong_tool = _write_grype_sarif(tmp_path / "wrong.sarif", [], driver_name="other-scanner")
        assert sci.verify_sarif_result(wrong_tool, "success", "img", "cat", "test").status == "failed"

        aborted = _write_grype_sarif(tmp_path / "aborted.sarif", [], execution_successful=False)
        assert sci.verify_sarif_result(aborted, "success", "img", "cat", "test").status == "failed"

    def test_clean_zero_finding_scan_passes_and_uploads(self, tmp_path: Path) -> None:
        sarif = _write_grype_sarif(tmp_path / "clean.sarif", [], execution_successful=True)
        result = sci.verify_sarif_result(sarif, "success", "img", "cat", "production")
        assert result.status == "clean"
        assert result.upload is True
        assert result.finding_count == 0

        out_file = tmp_path / "out.txt"
        rc = sci.main(
            [
                "verify-sarif",
                "--image",
                "img",
                "--category",
                "cat",
                "--scope",
                "production",
                "--outcome",
                "success",
                "--sarif",
                str(sarif),
                "--out",
                str(out_file),
            ]
        )
        assert rc == 0
        assert "status=clean" in out_file.read_text(encoding="utf-8")
        assert "upload=true" in out_file.read_text(encoding="utf-8")

    def test_findings_scan_passes_and_uploads_with_count(self, tmp_path: Path) -> None:
        sarif = _write_grype_sarif(
            tmp_path / "findings.sarif",
            [{"ruleId": "CVE-2026-1"}, {"ruleId": "CVE-2026-2"}],
            execution_successful=True,
        )
        result = sci.verify_sarif_result(sarif, "success", "img", "cat", "test")
        assert result.status == "findings"
        assert result.upload is True
        assert result.finding_count == 2


class TestScopedSarif:
    @pytest.mark.parametrize("scope", ["test", "production"])
    def test_scoped_copy_tags_each_run_and_preserves_grype_results(self, tmp_path: Path, scope: str) -> None:
        rules = [
            {"id": "CVE-A", "properties": {"security-severity": "9.1", "purls": ["pkg:apk/alpine/a"]}},
            {"id": "CVE-B", "properties": {"tags": ["security", "ctiparsor-test", "ctiparsor-production"]}},
            {"id": "CVE-C"},
        ]
        run = {
            "tool": {"driver": {"name": "Grype", "rules": rules}},
            "results": [{"ruleId": "CVE-A", "level": "error"}, {"ruleId": "CVE-B"}],
        }
        original = json.dumps({"version": "2.1.0", "runs": [run, run]})
        sarif = tmp_path / "input.sarif"
        sarif.write_text(original, encoding="utf-8")
        scoped = tmp_path / "scoped.sarif"
        out = tmp_path / "out.txt"
        rc = sci.main([
            "verify-sarif", "--image", "img", "--category", f"compose-{scope}-img", "--scope", scope,
            "--outcome", "success", "--sarif", str(sarif), "--scoped-sarif", str(scoped), "--out", str(out),
        ])
        assert rc == 0
        assert "findings=4" in out.read_text(encoding="utf-8")
        assert sarif.read_text(encoding="utf-8") == original
        expected = json.loads(original)
        for expected_run in expected["runs"]:
            first, second, third = expected_run["tool"]["driver"]["rules"]
            first["properties"]["tags"] = [f"ctiparsor-{scope}"]
            second["properties"]["tags"] = [f"ctiparsor-{scope}", "security"]
            third["properties"] = {"tags": [f"ctiparsor-{scope}"]}
        assert json.loads(scoped.read_text(encoding="utf-8")) == expected

    def test_clean_report_without_rules_is_preserved(self, tmp_path: Path) -> None:
        sarif = _write_grype_sarif(tmp_path / "input.sarif", [])
        scoped = tmp_path / "scoped.sarif"
        result = sci.verify_sarif_result(sarif, "success", "img", "cat", "test", scoped_sarif=scoped)
        assert result.upload and result.status == "clean"
        assert json.loads(scoped.read_text()) == json.loads(sarif.read_text())

    def test_refuses_to_overwrite_original(self, tmp_path: Path) -> None:
        sarif = _write_grype_sarif(tmp_path / "input.sarif", [])
        original = sarif.read_bytes()
        result = sci.verify_sarif_result(sarif, "success", "img", "cat", "test", scoped_sarif=sarif)
        assert not result.upload and result.status == "failed"
        assert sarif.read_bytes() == original

    @pytest.mark.parametrize("rules", [
        [], [{"id": "OTHER"}], {}, [None], [{"id": "CVE-A", "properties": []}],
        [{"id": "CVE-A", "properties": {"tags": "security"}}],
        [{"id": "CVE-A", "properties": {"tags": [None]}}],
    ])
    def test_invalid_or_unmatched_rules_prevent_upload(self, tmp_path: Path, rules: object) -> None:
        sarif = _write_grype_sarif(tmp_path / "input.sarif", [{"ruleId": "CVE-A"}])
        payload = json.loads(sarif.read_text())
        payload["runs"][0]["tool"]["driver"]["rules"] = rules
        sarif.write_text(json.dumps(payload), encoding="utf-8")
        scoped = tmp_path / "scoped.sarif"
        result = sci.verify_sarif_result(sarif, "success", "img", "cat", "test", scoped_sarif=scoped)
        assert not result.upload and result.status == "failed"
        assert not scoped.exists()


class TestWorkflowAndDocs:
    def test_compose_workflow_hardening_and_contract(self) -> None:
        raw_text = WORKFLOW_PATH.read_text(encoding="utf-8")
        assert "secrets." not in raw_text
        assert "docker run" not in raw_text
        assert "docker compose up" not in raw_text
        assert "compose up" not in raw_text

        wf = yaml.safe_load(raw_text)
        # PyYAML parses bare `on` as boolean True.
        triggers = wf.get("on", wf.get(True))
        assert isinstance(triggers, dict)
        assert "schedule" in triggers
        assert triggers["push"]["branches"] == ["main"]
        assert "compose.yaml" in triggers["push"]["paths"]
        assert "docker/oidc-test/compose.yaml" in triggers["push"]["paths"]
        assert "docker/opencti-test/compose.yaml" in triggers["push"]["paths"]
        assert "pull_request" in triggers
        assert "workflow_dispatch" in triggers
        assert triggers["workflow_dispatch"]["inputs"]["scope"]["options"] == ["all", "production", "test"]

        assert wf["permissions"] == {"contents": "read"}
        scan_job = wf["jobs"]["scan"]
        assert scan_job["timeout-minutes"] <= 30
        assert scan_job["strategy"]["max-parallel"] <= 5
        assert scan_job["strategy"]["fail-fast"] is False
        assert scan_job["permissions"] == {"contents": "read", "security-events": "write"}

        for job_name, step in _iter_steps(wf):
            uses = step.get("uses")
            if isinstance(uses, str):
                assert _SHA_PIN_RE.match(uses), f"{job_name}: unpinned action {uses!r}"
                if uses.startswith("actions/checkout@"):
                    assert step.get("with", {}).get("persist-credentials") is False

        grype_step = next(s for _, s in _iter_steps(wf) if s.get("id") == "grype")
        assert grype_step["continue-on-error"] is True
        assert grype_step["env"]["GRYPE_PLATFORM"] == "linux/amd64"
        assert grype_step["env"]["SYFT_PLATFORM"] == "linux/amd64"
        assert grype_step["with"]["image"] == "${{ matrix.scan_image }}"
        assert grype_step["with"]["only-fixed"] is True
        assert grype_step["with"]["fail-build"] is False
        assert grype_step["with"]["output-format"] == "sarif"
        assert grype_step["with"]["config"] != ".grype.yaml"
        assert "grype-third-party.yaml" in grype_step["with"]["config"]

        upload_step = next(
            s for _, s in _iter_steps(wf) if isinstance(s.get("uses"), str) and "upload-sarif" in s["uses"]
        )
        verify_step = next(s for _, s in _iter_steps(wf) if s.get("id") == "verify")
        assert verify_step["env"]["SCAN_SCOPE"] == "${{ matrix.scope }}"
        assert '--scoped-sarif "$RUNNER_TEMP/grype-scoped.sarif"' in verify_step["run"]
        assert upload_step["with"]["sarif_file"] == "${{ runner.temp }}/grype-scoped.sarif"
        assert "github.event.pull_request.head.repo.full_name == github.repository" in upload_step["if"]
        assert "steps.verify.outputs.upload == 'true'" in upload_step["if"]
        assert upload_step["with"]["category"] == "${{ matrix.category }}"

    def test_existing_ci_api_and_worker_scans_remain_intact(self) -> None:
        ci_wf = yaml.safe_load(CI_WORKFLOW_PATH.read_text(encoding="utf-8"))
        steps = [s for _, s in _iter_steps(ci_wf)]
        api_scan = next(s for s in steps if s.get("id") == "grype")
        worker_scan = next(s for s in steps if s.get("id") == "grype-worker")
        assert api_scan["with"]["image"] == "ctiparsor:ci"
        assert api_scan["with"]["config"] == ".grype.yaml"
        assert worker_scan["with"]["image"] == "ctiparsor:ci-worker"
        assert worker_scan["with"]["config"] == ".grype.yaml"

        upload_categories = {
            s.get("with", {}).get("category")
            for s in steps
            if isinstance(s.get("uses"), str) and "upload-sarif" in s["uses"]
        }
        assert {"container-image", "container-image-worker"}.issubset(upload_categories)

    def test_production_uploads_use_distinct_scoped_copies(self) -> None:
        ci = yaml.safe_load(CI_WORKFLOW_PATH.read_text(encoding="utf-8"))
        steps = ci["jobs"]["container-image"]["steps"]
        verify = next(s for s in steps if "verify-sarif" in s.get("run", ""))
        assert "${{" not in verify["run"] and "set -euo pipefail" in verify["run"]
        assert verify["run"].count("python3 scripts/scan_compose_images.py verify-sarif") == 2
        for label, suffix in (("API", ""), ("WORKER", "-worker")):
            category = f"container-image{suffix}"
            filename = f"grype-{label.lower()}.sarif"
            source = "${{ steps.grype" + suffix
            assert verify["env"][label + "_SARIF"] == source + ".outputs.sarif }}"
            assert verify["env"][label + "_OUTCOME"] == source + ".outcome }}"
            assert f"--image ctiparsor:ci{suffix} --category {category} --scope production" in verify["run"]
            assert f'--outcome "${label}_OUTCOME" --sarif "${label}_SARIF"' in verify["run"]
            assert f'--scoped-sarif "$RUNNER_TEMP/{filename}"' in verify["run"]
            upload = next(s for s in steps if s.get("with", {}).get("category") == category)
            assert steps.index(verify) < steps.index(upload)
            assert upload["with"]["sarif_file"] == "${{ runner.temp }}/" + filename
            assert "github.event.pull_request.head.repo.full_name == github.repository" in upload["if"]

    def test_production_cli_needs_only_the_standard_library(self, tmp_path: Path) -> None:
        original = _write_grype_sarif(tmp_path / "input.sarif", [])
        scoped = tmp_path / "output.sarif"
        subprocess.run([
            sys.executable, "-IS", str(ROOT / "scripts/scan_compose_images.py"), "verify-sarif",
            "--image", "ctiparsor:ci", "--category", "container-image", "--scope", "production",
            "--outcome", "success", "--sarif", str(original), "--scoped-sarif", str(scoped),
        ], check=True)
        assert json.loads(scoped.read_text()) == json.loads(original.read_text())

    def test_security_md_documents_scope_and_triage_responsibilities(self) -> None:
        text = " ".join(SECURITY_MD_PATH.read_text(encoding="utf-8").split())
        assert "third-party-image-scans.yml" in text
        assert "compose-production-*" in text
        assert "compose-test-*" in text
        assert "Triage responsibilities" in text
        assert "never uploaded or reported as zero findings" in text
        assert "applies only to CTIParsor's built API and worker images" in text
