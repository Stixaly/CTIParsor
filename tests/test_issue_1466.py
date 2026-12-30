"""Offline tests for NLP model provenance, license, and hash monitoring (#1466)."""

from __future__ import annotations

import hashlib
import re
import sys
import tomllib
import urllib.error
from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

import check_nlp_models as cnm  # noqa: E402

MANIFEST_PATH = ROOT / "requirements" / "nlp-models.toml"
SCRIPT_PATH = ROOT / "scripts" / "check_nlp_models.py"
WORKFLOW_PATH = ROOT / ".github" / "workflows" / "nlp-models-check.yml"
DOC_PATH = ROOT / "docs" / "nlp-models.md"

_SHA_PIN_RE = re.compile(r"^[^@]+@[0-9a-f]{40}$")
_REV_A = "a" * 40
_REV_B = "b" * 40


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _write_toml_manifest(
    path: Path,
    *,
    model_id: str = "demo-model",
    provider: str = "huggingface",
    repo: str = "org/demo-model",
    package: str = "",
    approved_revision: str = _REV_A,
    license_name: str = "Apache-2.0",
    expected_sha256: dict[str, str] | None = None,
    rebuilds_indexes: list[str] | None = None,
    rebuild_command: str = "",
) -> Path:
    hashes = expected_sha256 or {}
    indexes = rebuilds_indexes or []
    hash_lines = "\n".join(f'"{k}" = "{v}"' for k, v in hashes.items())
    index_lines = ", ".join(f'"{i}"' for i in indexes)
    content = f"""
schema_version = 1
default_eval_gate = "ADR-0060 and #1377"

[[models]]
id = "{model_id}"
provider = "{provider}"
repo = "{repo}"
package = "{package}"
env_var = "DEMO_MODEL"
default_id = "{model_id}"
enabled_by_default = true
usage = "Test usage"
license = "{license_name}"
license_source = "test"
license_notes = ""
approved_revision = "{approved_revision}"
rebuilds_indexes = [{index_lines}]
rebuild_command = "{rebuild_command}"
eval_gate = "ADR-0060 and #1377"
rollback_instructions = "Restore revision {_REV_A} and cached files."

[models.expected_sha256]
{hash_lines}
"""
    path.write_text(content.strip() + "\n", encoding="utf-8")
    return path


def _iter_steps(workflow: dict[str, Any]) -> list[tuple[str, dict[str, Any]]]:
    steps: list[tuple[str, dict[str, Any]]] = []
    jobs = workflow.get("jobs", {})
    assert isinstance(jobs, dict)
    for job_name, job in jobs.items():
        if not isinstance(job, dict):
            continue
        for step in job.get("steps", []):
            if isinstance(step, dict):
                steps.append((job_name, step))
    return steps


class TestRealManifestInventory:
    def test_manifest_lists_all_six_models_and_matches_warm_models_defaults(self) -> None:
        models = cnm.load_manifest(MANIFEST_PATH)
        assert {m.id for m in models} == {
            "all-MiniLM-L6-v2",
            "gliner_large-v2.1",
            "deberta-v3-large",
            "CyNER-2.0-DeBERTa-v3-base",
            "en_core_web_lg",
            "en_core_web_sm",
        }
        report = cnm.audit_inventory(MANIFEST_PATH, ROOT)
        assert report["warm_models_drift"] == []
        assert report["has_metadata_warnings"] is True
        by_id = {m["id"]: m for m in report["models"]}
        assert by_id["all-MiniLM-L6-v2"]["rebuilds_indexes"] == [
            "pipeline/data/mitre_embeddings.npy",
            "pipeline/data/mitre_embeddings_meta.json",
            "pipeline/data/attack_retrieval_embeddings.npy",
            "pipeline/data/attack/20.0/mitre_embeddings.npy",
            "pipeline/data/attack/20.0/mitre_embeddings_meta.json",
            "pipeline/data/attack/20.0/attack_retrieval_embeddings.npy",
        ]
        for model in report["models"]:
            assert model["eval_gate"] == "ADR-0060 and #1377"
            pinned = model["provider"] == "huggingface"       # the two spaCy models are not installed
            assert ("approved_revision is unpinned (empty)" in model["metadata_warnings"]) is not pinned
            assert ("expected_sha256 has no pinned file hashes" in model["metadata_warnings"]) is not pinned

    def test_inventory_detects_warm_models_drift(self, tmp_path: Path) -> None:
        fake_root = tmp_path / "repo"
        warm_file = fake_root / "docker" / "warm_models.py"
        warm_file.parent.mkdir(parents=True)
        warm_file.write_text(
            'import os\n'
            'a = os.getenv("TTP_EMBEDDING_MODEL", "different-model")\n'
            'b = os.getenv("CYNER_MODEL", "PranavaKailash/CyNER-2.0-DeBERTa-v3-base")\n'
            'c = os.getenv("GLINER_MODEL", "urchade/gliner_large-v2.1")\n',
            encoding="utf-8",
        )
        report = cnm.audit_inventory(MANIFEST_PATH, fake_root)
        assert len(report["warm_models_drift"]) == 1
        assert "TTP_EMBEDDING_MODEL" in report["warm_models_drift"][0]
        assert (
            cnm.main(["inventory", "--offline", "--manifest", str(MANIFEST_PATH), "--repo-root", str(fake_root)]) == 1
        )

    def test_inventory_cli_reports_markdown_and_missing_license_warning(self, tmp_path: Path) -> None:
        manifest = _write_toml_manifest(tmp_path / "m.toml", approved_revision="", license_name="")
        models = cnm.load_manifest(manifest)
        warnings = cnm.metadata_warnings_for(models[0])
        assert "license metadata is unavailable" in warnings
        assert "approved_revision is unpinned (empty)" in warnings

        summary = tmp_path / "summary.md"
        rc = cnm.main(
            [
                "inventory",
                "--offline",
                "--manifest",
                str(MANIFEST_PATH),
                "--repo-root",
                str(ROOT),
                "--markdown",
                "--summary-out",
                str(summary),
            ]
        )
        assert rc == 0
        text = summary.read_text(encoding="utf-8")
        assert "## NLP Model Inventory" in text
        assert "all-MiniLM-L6-v2" in text
        assert "ADR-0060 and #1377" in text


class TestManifestValidation:
    def test_rejects_invalid_provider(self, tmp_path: Path) -> None:
        manifest = _write_toml_manifest(tmp_path / "bad.toml", provider="unknown")
        with pytest.raises(cnm.ManifestError, match="unsupported provider"):
            cnm.load_manifest(manifest)

    def test_rejects_invalid_sha256(self, tmp_path: Path) -> None:
        manifest = _write_toml_manifest(tmp_path / "bad_sha.toml", expected_sha256={"model.bin": "not-hex"})
        with pytest.raises(cnm.ManifestError, match="invalid SHA-256"):
            cnm.load_manifest(manifest)

    def test_rejects_path_traversal_in_expected_sha256(self, tmp_path: Path) -> None:
        digest = _sha256_bytes(b"ok")
        manifest = _write_toml_manifest(tmp_path / "bad_path.toml", expected_sha256={"../secret": digest})
        with pytest.raises(cnm.ManifestError, match="unsafe path"):
            cnm.load_manifest(manifest)


class TestOfflineCacheVerification:
    def test_verified_hf_snapshot_passes(self, tmp_path: Path) -> None:
        weights = b"verified model weights"
        digest = _sha256_bytes(weights)
        manifest = _write_toml_manifest(
            tmp_path / "m.toml",
            approved_revision=_REV_A,
            expected_sha256={"pytorch_model.bin": digest},
        )
        snap = tmp_path / "cache" / "hub" / "models--org--demo-model" / "snapshots" / _REV_A
        snap.mkdir(parents=True)
        (snap / "pytorch_model.bin").write_bytes(weights)

        rc = cnm.main(
            [
                "verify-cache",
                "--manifest",
                str(manifest),
                "--cache-dir",
                str(tmp_path / "cache"),
                "--require-all",
            ]
        )
        assert rc == 0
        report = cnm.verify_offline_cache(manifest, tmp_path / "cache", require_all=True)
        assert report["models"][0]["status"] == "verified"
        assert report["models"][0]["verified_files"] == ["pytorch_model.bin"]

    def test_hash_drift_fails_with_exit_code_1(self, tmp_path: Path) -> None:
        manifest = _write_toml_manifest(
            tmp_path / "m.toml",
            approved_revision=_REV_A,
            expected_sha256={"pytorch_model.bin": _sha256_bytes(b"expected")},
        )
        snap = tmp_path / "cache" / "models--org--demo-model" / "snapshots" / _REV_A
        snap.mkdir(parents=True)
        (snap / "pytorch_model.bin").write_bytes(b"tampered")

        rc = cnm.main(["verify-cache", "--manifest", str(manifest), "--cache-dir", str(tmp_path / "cache")])
        assert rc == 1
        report = cnm.verify_offline_cache(manifest, tmp_path / "cache")
        assert report["models"][0]["status"] == "hash_drift"

    def test_revision_mismatch_fails_with_exit_code_1(self, tmp_path: Path) -> None:
        weights = b"weights"
        manifest = _write_toml_manifest(
            tmp_path / "m.toml",
            approved_revision=_REV_A,
            expected_sha256={"pytorch_model.bin": _sha256_bytes(weights)},
        )
        snap = tmp_path / "cache" / "models--org--demo-model" / "snapshots" / _REV_B
        snap.mkdir(parents=True)
        (snap / "pytorch_model.bin").write_bytes(weights)

        rc = cnm.main(["verify-cache", "--manifest", str(manifest), "--cache-dir", str(tmp_path / "cache")])
        assert rc == 1
        report = cnm.verify_offline_cache(manifest, tmp_path / "cache")
        assert report["models"][0]["status"] == "revision_mismatch"
        assert report["models"][0]["found_revisions"] == [_REV_B]

    def test_missing_cache_respects_require_all(self, tmp_path: Path) -> None:
        manifest = _write_toml_manifest(tmp_path / "m.toml", approved_revision=_REV_A)
        empty_cache = tmp_path / "empty"
        empty_cache.mkdir()

        assert cnm.main(["verify-cache", "--manifest", str(manifest), "--cache-dir", str(empty_cache)]) == 0
        assert (
            cnm.main(
                ["verify-cache", "--manifest", str(manifest), "--cache-dir", str(empty_cache), "--require-all"]
            )
            == 1
        )

    def test_unpinned_metadata_reported_for_flat_cache(self, tmp_path: Path) -> None:
        manifest = _write_toml_manifest(tmp_path / "m.toml", approved_revision="", expected_sha256={})
        flat = tmp_path / "cache" / "demo-model"
        flat.mkdir(parents=True)
        (flat / "config.json").write_text("{}", encoding="utf-8")

        report = cnm.verify_offline_cache(manifest, tmp_path / "cache")
        assert report["failed"] is False
        assert report["models"][0]["status"] == "unpinned_metadata"


class TestUpstreamChecks:
    @pytest.mark.parametrize(
        ("offline_flag", "env_var"),
        [
            (True, None),
            (False, "HF_HUB_OFFLINE"),
            (False, "TRANSFORMERS_OFFLINE"),
            (False, "CTIPARSOR_OFFLINE"),
        ],
    )
    def test_offline_modes_never_call_fetcher(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        offline_flag: bool,
        env_var: str | None,
    ) -> None:
        for var in cnm.OFFLINE_ENV_VARS:
            monkeypatch.delenv(var, raising=False)
        if env_var is not None:
            monkeypatch.setenv(env_var, "1")

        manifest = _write_toml_manifest(tmp_path / "m.toml", approved_revision=_REV_A)
        called = 0

        def _fake_fetcher(url: str, timeout: int) -> dict[str, Any]:
            nonlocal called
            called += 1
            return {}

        report = cnm.check_upstream_updates(manifest, offline=offline_flag, fetcher=_fake_fetcher)
        assert called == 0
        assert report["offline"] is True
        assert report["models"][0]["status"] == "skipped_offline"

    def test_up_to_date_when_revision_and_license_match(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        for var in cnm.OFFLINE_ENV_VARS:
            monkeypatch.delenv(var, raising=False)
        manifest = _write_toml_manifest(tmp_path / "m.toml", approved_revision=_REV_A, license_name="Apache-2.0")

        report = cnm.check_upstream_updates(
            manifest,
            fetcher=lambda url, timeout: {"sha": _REV_A, "cardData": {"license": "Apache-2.0"}},
        )
        assert report["models"][0]["status"] == "up_to_date"
        assert report["models"][0]["license_changed"] is False

    def test_update_available_reports_license_change_indexes_rollback_and_does_not_mutate(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        for var in cnm.OFFLINE_ENV_VARS:
            monkeypatch.delenv(var, raising=False)
        manifest = _write_toml_manifest(
            tmp_path / "m.toml",
            approved_revision=_REV_A,
            license_name="Apache-2.0",
            rebuilds_indexes=["pipeline/data/mitre_embeddings.npy"],
            rebuild_command="python scripts/build_indexes.py --only embeddings",
        )
        before = manifest.read_bytes()

        report = cnm.check_upstream_updates(
            manifest,
            fetcher=lambda url, timeout: {"sha": _REV_B, "cardData": {"license": "CC-BY-NC-4.0"}},
        )
        item = report["models"][0]
        assert item["status"] == "update_available"
        assert item["upstream_revision"] == _REV_B
        assert item["license_changed"] is True
        assert item["rebuilds_indexes"] == ["pipeline/data/mitre_embeddings.npy"]
        assert item["rebuild_command"] == "python scripts/build_indexes.py --only embeddings"
        assert _REV_A in item["rollback_instructions"]
        assert item["eval_gate"] == "ADR-0060 and #1377"
        assert manifest.read_bytes() == before

    def test_spacy_release_tag_parsing(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        for var in cnm.OFFLINE_ENV_VARS:
            monkeypatch.delenv(var, raising=False)
        manifest = _write_toml_manifest(
            tmp_path / "spacy.toml",
            model_id="en_core_web_lg",
            provider="spacy",
            repo="explosion/spacy-models",
            package="en-core-web-lg",
            approved_revision="3.7.1",
            license_name="MIT",
        )
        releases = [
            {"tag_name": "en_core_web_lg-3.9.0a1", "draft": False, "prerelease": True},
            {"tag_name": "en_core_web_lg-3.8.0", "draft": False, "prerelease": False},
        ]
        report = cnm.check_upstream_updates(manifest, fetcher=lambda url, timeout: releases)
        item = report["models"][0]
        assert item["status"] == "update_available"
        assert item["upstream_revision"] == "3.8.0"
        assert item["upstream_tag"] == "en_core_web_lg-3.8.0"

    @pytest.mark.parametrize(
        "exc",
        [
            urllib.error.URLError("dns failure"),
            TimeoutError("timed out"),
            OSError("network unreachable"),
        ],
    )
    def test_source_unavailable_is_never_up_to_date(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        exc: Exception,
    ) -> None:
        for var in cnm.OFFLINE_ENV_VARS:
            monkeypatch.delenv(var, raising=False)
        manifest = _write_toml_manifest(tmp_path / "m.toml", approved_revision=_REV_A)

        def _failing_fetcher(url: str, timeout: int) -> dict[str, Any]:
            raise exc

        report = cnm.check_upstream_updates(manifest, fetcher=_failing_fetcher)
        assert report["source_errors"] is True
        assert report["models"][0]["status"] == "source_unavailable"
        assert report["models"][0]["status"] != "up_to_date"

    def test_check_updates_cli_fail_on_error_exits_1(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        for var in cnm.OFFLINE_ENV_VARS:
            monkeypatch.delenv(var, raising=False)
        manifest = _write_toml_manifest(tmp_path / "m.toml", approved_revision=_REV_A)
        monkeypatch.setattr(cnm, "_default_json_fetcher", lambda url, timeout: (_ for _ in ()).throw(TimeoutError()))
        assert cnm.main(["check-updates", "--manifest", str(manifest), "--fail-on-error"]) == 1
        assert cnm.main(["check-updates", "--manifest", str(manifest)]) == 0

    def test_metadata_unavailable_when_payload_missing_revision(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        for var in cnm.OFFLINE_ENV_VARS:
            monkeypatch.delenv(var, raising=False)
        manifest = _write_toml_manifest(tmp_path / "m.toml", approved_revision=_REV_A)
        report = cnm.check_upstream_updates(manifest, fetcher=lambda url, timeout: {"cardData": {}})
        assert report["models"][0]["status"] == "metadata_unavailable"

    def test_script_never_uses_trust_remote_code_or_weight_downloads(self) -> None:
        source = SCRIPT_PATH.read_text(encoding="utf-8")
        assert "trust_remote_code" not in source
        assert "snapshot_download" not in source
        assert "hf_hub_download" not in source
        assert "SentenceTransformer(" not in source
        assert "GLiNER.from_pretrained" not in source


class TestWorkflowAndDocs:
    def test_workflow_hardening_and_triggers(self) -> None:
        assert "compose" not in WORKFLOW_PATH.name.lower()
        raw = WORKFLOW_PATH.read_text(encoding="utf-8")
        assert "secrets." not in raw

        wf = yaml.safe_load(raw)
        triggers = wf.get("on", wf.get(True))
        assert isinstance(triggers, dict)
        assert triggers["schedule"] == [{"cron": "19 6 * * 1"}]
        assert triggers["push"]["branches"] == ["main"]
        assert "requirements/nlp-models.toml" in triggers["push"]["paths"]
        assert "scripts/check_nlp_models.py" in triggers["push"]["paths"]
        assert "docker/warm_models.py" in triggers["push"]["paths"]
        assert ".github/workflows/nlp-models-check.yml" in triggers["push"]["paths"]
        assert "pull_request" in triggers
        assert triggers["workflow_dispatch"]["inputs"]["mode"]["options"] == ["inventory", "check-updates"]
        assert wf["permissions"] == {"contents": "read"}

        job = wf["jobs"]["provenance"]
        assert job["timeout-minutes"] <= 15
        for job_name, step in _iter_steps(wf):
            uses = step.get("uses")
            if isinstance(uses, str):
                assert _SHA_PIN_RE.match(uses), f"{job_name}: unpinned action {uses!r}"
                if uses.startswith("actions/checkout@"):
                    assert step.get("with", {}).get("persist-credentials") is False
            run_cmd = step.get("run")
            if isinstance(run_cmd, str):
                assert "${{" not in run_cmd, f"{job_name}: direct expression interpolation in run step"

    def test_manifest_toml_parses_and_doc_exists(self) -> None:
        with MANIFEST_PATH.open("rb") as fh:
            data = tomllib.load(fh)
        assert data["schema_version"] == 1
        doc_text = DOC_PATH.read_text(encoding="utf-8")
        assert "ADR-0060" in doc_text
        assert "#1377" in doc_text
        assert "verify-cache" in doc_text
        assert "check-updates" in doc_text
