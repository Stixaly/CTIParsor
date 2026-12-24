"""Offline tests for CTI corpora provenance, versioning, integrity, and rollback (#1467)."""
from __future__ import annotations

import hashlib
import io
import json
import re
import subprocess
import sys
import tarfile
from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

import audit_cti_corpora as cli  # noqa: E402

from pipeline import web_capture  # noqa: E402
from pipeline.detection import provenance as prov  # noqa: E402

WORKFLOW_PATH = ROOT / ".github" / "workflows" / "cti-corpora-integrity.yml"
_SHA_PIN_RE = re.compile(r"^[^@]+@[0-9a-f]{40}$")
_VALID_SURICATA_RULE = (
    'alert tcp any any -> any any (msg:"Test rule"; metadata: attack_target Client_Endpoint, '
    'signature_severity Major; sid:2000001; rev:1;)\n'
)


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _md5_bytes(data: bytes) -> str:
    return hashlib.md5(data, usedforsecurity=False).hexdigest()


def _make_tar_gz(path: Path, files: dict[str, bytes]) -> tuple[str, str]:
    with tarfile.open(path, mode="w:gz") as tar:
        for name, content in files.items():
            info = tarfile.TarInfo(name=name)
            info.size = len(content)
            tar.addfile(info, io.BytesIO(content))
    raw = path.read_bytes()
    return _sha256_bytes(raw), _md5_bytes(raw)


def _write_attack_track(base: Path, release: str, track: str, files: dict[str, bytes]) -> Path:
    base.mkdir(parents=True, exist_ok=True)
    hashes: dict[str, str] = {}
    for fname, content in files.items():
        (base / fname).write_bytes(content)
        hashes[fname] = _sha256_bytes(content)
    manifest = {
        "release": release,
        "track": track,
        "built_at": "2026-12-01T00:00:00+00:00",
        "sources": [
            {
                "domain": "enterprise-attack",
                "url": f"https://example.org/v{release}/enterprise-attack.json",
                "sha256": "a" * 64,
                "collection_version": release,
                "collection_modified": "2026-11-01T00:00:00.000Z",
            }
        ],
        "exceptions": {},
        "files": hashes,
    }
    manifest_path = base / "attack_manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return manifest_path


def _write_yaml_registry(path: Path, corpora: list[dict[str, Any]]) -> Path:
    path.write_text(yaml.safe_dump({"corpora": corpora}, sort_keys=False), encoding="utf-8")
    return path


def _iter_steps(workflow: dict[str, Any]) -> list[tuple[str, dict[str, Any]]]:
    steps: list[tuple[str, dict[str, Any]]] = []
    jobs = workflow.get("jobs", {})
    assert isinstance(jobs, dict)
    for job_name, job in jobs.items():
        if isinstance(job, dict):
            for step in job.get("steps", []):
                if isinstance(step, dict):
                    steps.append((job_name, step))
    return steps


class TestAttackTracks:
    def test_real_repo_attack_tracks_are_ok(self) -> None:
        tracks = prov.audit_attack_tracks(ROOT)
        by_release = {t.release: t for t in tracks}
        assert "19.2" in by_release
        assert "20.0" in by_release
        for release in ("19.2", "20.0"):
            track = by_release[release]
            assert track.status == "ok", f"{release}: {track.missing_files} {track.mismatched_files}"
            assert not track.missing_files
            assert not track.mismatched_files
            assert "LicenseRef-MITRE-ATTACK" in track.license
            assert len(track.sources) >= 3

    def test_altered_and_missing_attack_files_detected(self, tmp_path: Path) -> None:
        default_dir = tmp_path / "pipeline" / "data"
        _write_attack_track(default_dir, "19.2", "default", {"mitre_index.json": b'{"ok": true}'})

        v20_dir = default_dir / "attack" / "20.0"
        _write_attack_track(
            v20_dir,
            "20.0",
            "release",
            {"mitre_index.json": b'{"a": 1}', "gazetteer.json": b'{"b": 2}'},
        )

        # Alter default track file
        (default_dir / "mitre_index.json").write_bytes(b'{"tampered": true}')
        # Remove file from 20.0 track
        (v20_dir / "gazetteer.json").unlink()

        tracks = {t.release: t for t in prov.audit_attack_tracks(tmp_path)}
        assert tracks["19.2"].status == "integrity_drift"
        assert tracks["19.2"].mismatched_files[0]["file"] == "mitre_index.json"
        assert tracks["20.0"].status == "missing_file"
        assert tracks["20.0"].missing_files == ("gazetteer.json",)

        rc = cli.main(["verify", "--repo-root", str(tmp_path), "--attack-only", "--offline"])
        assert rc == 1


class TestStagingValidation:
    def test_valid_suricata_tarball_passes(self, tmp_path: Path) -> None:
        archive = tmp_path / "et-open.tar.gz"
        sha256, md5 = _make_tar_gz(archive, {"rules/emerging.rules": _VALID_SURICATA_RULE.encode("utf-8")})
        result = prov.validate_staged_tarball(
            archive,
            {"name": "et-open", "adapter": "suricata", "subdir": "rules", "license": "BSD-3-Clause"},
            expected_sha256=sha256,
            expected_md5=md5,
        )
        assert result.valid is True
        assert result.parsed_rule_count == 1
        assert result.file_count == 1
        assert result.archive_sha256 == sha256
        assert result.archive_md5 == md5

    def test_mismatched_checksum_corrupt_and_empty_archives_rejected(self, tmp_path: Path) -> None:
        active_dir = tmp_path / "corpora" / "et-open"
        active_dir.mkdir(parents=True)
        sentinel = active_dir / "keep.rules"
        sentinel.write_text(_VALID_SURICATA_RULE, encoding="utf-8")

        archive = tmp_path / "et-open.tar.gz"
        sha256, md5 = _make_tar_gz(archive, {"rules/emerging.rules": _VALID_SURICATA_RULE.encode("utf-8")})
        corpus = {"name": "et-open", "adapter": "suricata", "subdir": "rules", "path": str(active_dir)}

        bad_sha = prov.validate_staged_tarball(archive, corpus, expected_sha256="0" * 64)
        assert bad_sha.valid is False
        assert "checksum mismatch" in bad_sha.reason

        bad_md5 = prov.validate_staged_tarball(archive, corpus, expected_md5="f" * 32)
        assert bad_md5.valid is False
        assert "checksum mismatch" in bad_md5.reason

        corrupt = tmp_path / "corrupt.tar.gz"
        corrupt.write_bytes(b"not-a-tar-archive")
        bad_tar = prov.validate_staged_tarball(corrupt, corpus)
        assert bad_tar.valid is False

        empty = tmp_path / "empty.tar.gz"
        _make_tar_gz(empty, {"rules/comment_only.rules": b"# disabled rule only\n"})
        bad_rules = prov.validate_staged_tarball(empty, corpus)
        assert bad_rules.valid is False
        assert "0 valid rules" in bad_rules.reason

        # Active corpus directory was never modified
        assert sentinel.read_text(encoding="utf-8") == _VALID_SURICATA_RULE
        assert sha256 and md5


class TestCorporaAuditAndPrivacy:
    def test_partial_sync_disabled_and_integrity_drift(self, tmp_path: Path) -> None:
        corpora_dir = tmp_path / "corpora"
        # Missing directory
        missing_cfg = {"name": "missing-git", "adapter": "sigma", "path": "corpora/missing-git",
                       "git": "https://github.com/example/missing.git", "license": "MIT", "enabled": True}
        # Leftover staging
        leftover_dir = corpora_dir / "leftover"
        leftover_dir.mkdir(parents=True)
        (corpora_dir / ".leftover.staging").mkdir()
        (leftover_dir / ".sync.json").write_text(
            json.dumps({"sha256": "a" * 64, "md5": "b" * 32, "sidecar_md5": "b" * 32, "files": 1}),
            encoding="utf-8",
        )
        leftover_cfg = {"name": "leftover", "adapter": "suricata", "path": "corpora/leftover",
                        "tarball": "https://example.org/leftover.tar.gz", "license": "MIT", "enabled": True}
        # Missing .sync.json
        nosync_dir = corpora_dir / "nosync"
        nosync_dir.mkdir(parents=True)
        nosync_cfg = {"name": "nosync", "adapter": "suricata", "path": "corpora/nosync",
                      "tarball": "https://example.org/nosync.tar.gz", "license": "MIT", "enabled": True}
        # Corrupt .sync.json
        badsync_dir = corpora_dir / "badsync"
        badsync_dir.mkdir(parents=True)
        (badsync_dir / ".sync.json").write_text("{bad json", encoding="utf-8")
        badsync_cfg = {"name": "badsync", "adapter": "suricata", "path": "corpora/badsync",
                       "tarball": "https://example.org/badsync.tar.gz", "license": "MIT", "enabled": True}
        # Disabled corpus
        disabled_cfg = {"name": "off-corpus", "adapter": "sigma", "path": "corpora/off",
                        "git": "https://github.com/example/off.git", "license": "GPL-3.0", "enabled": False}
        # Valid tarball corpus
        ok_dir = corpora_dir / "ok-tar"
        ok_dir.mkdir(parents=True)
        (ok_dir / ".sync.json").write_text(
            json.dumps({"sha256": "c" * 64, "md5": "d" * 32, "sidecar_md5": "d" * 32, "files": 5, "size": 100}),
            encoding="utf-8",
        )
        ok_cfg = {"name": "ok-tar", "adapter": "suricata", "path": "corpora/ok-tar",
                  "tarball": "https://example.org/ok.tar.gz", "license": "BSD-3-Clause", "enabled": True}

        cfg = _write_yaml_registry(
            tmp_path / "detection_corpora.yaml",
            [missing_cfg, leftover_cfg, nosync_cfg, badsync_cfg, disabled_cfg, ok_cfg],
        )
        report = prov.audit_detection_corpora(cfg, repo_root=tmp_path)
        by_name = {c.name: c for c in report.corpora}
        assert by_name["missing-git"].status == "partial_sync"
        assert by_name["leftover"].status == "partial_sync"
        assert by_name["nosync"].status == "partial_sync"
        assert by_name["badsync"].status == "integrity_drift"
        assert by_name["off-corpus"].status == "disabled"
        assert by_name["ok-tar"].status == "ok"

    def test_private_corpora_redacted_everywhere_by_default(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        cfg = _write_yaml_registry(
            tmp_path / "detection_corpora.yaml",
            [
                {
                    "name": "public-one",
                    "adapter": "sigma",
                    "path": "corpora/public-one",
                    "git": "https://github.com/example/public.git",
                    "license": "MIT",
                    "private": False,
                    "enabled": False,
                },
                {
                    "name": "secret-marked",
                    "adapter": "sigma",
                    "path": "/srv/secret-path-alpha",
                    "git": "https://user:tok@internal.example/secret-alpha.git",
                    "license": "Proprietary-Alpha",
                    "private": True,
                    "enabled": True,
                },
            ],
        )
        local_overlay = tmp_path / "detection_corpora.local.yaml"
        _write_yaml_registry(
            local_overlay,
            [
                {
                    "name": "overlay-only-secret",
                    "adapter": "yara",
                    "path": "/srv/secret-path-beta",
                    "git": "https://internal.example/secret-beta.git",
                    "license": "Proprietary-Beta",
                    "enabled": True,
                }
            ],
        )

        report = prov.audit_detection_corpora(cfg, include_private=False, repo_root=tmp_path)
        assert report.private_redacted_count == 2
        assert [c.name for c in report.corpora] == ["public-one"]
        dumped = json.dumps(report.to_dict())
        for leaked in (
            "secret-marked",
            "secret-path-alpha",
            "secret-alpha.git",
            "Proprietary-Alpha",
            "overlay-only-secret",
            "secret-path-beta",
            "secret-beta.git",
            "Proprietary-Beta",
        ):
            assert leaked not in dumped

        # CLI without --include-private must also redact
        rc = cli.main(["inventory", "--repo-root", str(tmp_path), "--config", str(cfg), "--json"])
        assert rc == 0
        out = capsys.readouterr().out
        assert "secret-marked" not in out
        assert "overlay-only-secret" not in out
        assert '"private_redacted_count": 2' in out

        # Local operator opt-in reveals them without credentials
        full_report = prov.audit_detection_corpora(cfg, include_private=True, repo_root=tmp_path)
        assert full_report.private_redacted_count == 0
        assert len(full_report.corpora) == 3
        secret = next(c for c in full_report.corpora if c.name == "secret-marked")
        assert "tok" not in (secret.source_url or "")

    def test_build_analysis_provenance_link_excludes_private(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        default_dir = tmp_path / "pipeline" / "data"
        _write_attack_track(default_dir, "19.2", "default", {"mitre_index.json": b"{}"})
        cfg = _write_yaml_registry(
            tmp_path / "detection_corpora.yaml",
            [
                {"name": "pub", "adapter": "sigma", "path": "corpora/pub",
                 "git": "https://github.com/example/pub.git", "license": "MIT", "enabled": False},
                {
                    "name": "internal-secret-corp",
                    "adapter": "sigma",
                    "path": "corpora/internal-secret-corp",
                    "git": "https://internal.example/internal-secret-corp.git",
                    "license": "Proprietary-Internal",
                    "private": True,
                    "enabled": True,
                },
            ],
        )
        monkeypatch.setenv("ATTACK_RELEASE", "19.2")
        link = prov.build_analysis_provenance_link(tmp_path, cfg, include_private=False)
        assert link["attack_release"] == "19.2"
        assert link["attack_status"] == "ok"
        assert "mitre_index.json" in link["attack_file_hashes"]
        assert link["corpora_private_redacted_count"] == 1
        dumped = json.dumps(link)
        for leaked in ("internal-secret-corp", "internal.example", "Proprietary-Internal"):
            assert leaked not in dumped


class TestUpstreamChecksAndOfflineMode:
    def test_offline_flag_and_env_vars_block_all_calls(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        tar_dir = tmp_path / "corpora" / "t1"
        tar_dir.mkdir(parents=True)
        (tar_dir / ".sync.json").write_text(
            json.dumps({"sha256": "a" * 64, "md5": "b" * 32, "files": 1}), encoding="utf-8"
        )
        git_dir = tmp_path / "corpora" / "g1"
        git_dir.mkdir(parents=True)
        subprocess.run(["git", "init", "-q", str(git_dir)], check=True)
        subprocess.run(["git", "-C", str(git_dir), "config", "user.email", "t@example.com"], check=True)
        subprocess.run(["git", "-C", str(git_dir), "config", "user.name", "T"], check=True)
        (git_dir / "r.yml").write_text("title: test\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(git_dir), "add", "r.yml"], check=True)
        subprocess.run(["git", "-C", str(git_dir), "commit", "-q", "-m", "init"], check=True)

        cfg = _write_yaml_registry(
            tmp_path / "detection_corpora.yaml",
            [
                {"name": "t1", "adapter": "suricata", "path": "corpora/t1",
                 "tarball": "https://example.org/t1.tar.gz", "license": "BSD-3-Clause", "enabled": True},
                {"name": "g1", "adapter": "sigma", "path": "corpora/g1",
                 "git": "https://github.com/example/g1.git", "license": "MIT", "enabled": True},
            ],
        )

        called = False

        def fail_fetch(_url: str, _timeout: int) -> str | None:
            nonlocal called
            called = True
            return None

        for env_var in ("CTIPARSOR_OFFLINE", "HF_HUB_OFFLINE", "TRANSFORMERS_OFFLINE"):
            monkeypatch.delenv(env_var, raising=False)

        statuses = prov.check_corpus_updates(
            cfg, repo_root=tmp_path, offline=True, fetcher=fail_fetch, git_ls_remote=fail_fetch
        )
        assert not called
        assert {s.status for s in statuses} == {"offline_skipped"}

        for env_var in ("CTIPARSOR_OFFLINE", "HF_HUB_OFFLINE"):
            monkeypatch.setenv(env_var, "1")
            statuses = prov.check_corpus_updates(
                cfg, repo_root=tmp_path, offline=False, fetcher=fail_fetch, git_ls_remote=fail_fetch
            )
            assert not called
            assert {s.status for s in statuses} == {"offline_skipped"}
            monkeypatch.delenv(env_var, raising=False)

    def test_unreachable_blocked_up_to_date_and_update_available(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        tar_dir = tmp_path / "corpora" / "t1"
        tar_dir.mkdir(parents=True)
        local_md5 = "1" * 32
        (tar_dir / ".sync.json").write_text(
            json.dumps({"sha256": "2" * 64, "md5": local_md5, "files": 1}), encoding="utf-8"
        )
        cfg = _write_yaml_registry(
            tmp_path / "detection_corpora.yaml",
            [
                {"name": "t1", "adapter": "suricata", "path": "corpora/t1",
                 "tarball": "https://example.org/t1.tar.gz", "license": "BSD-3-Clause", "enabled": True},
                {"name": "blocked-git", "adapter": "sigma", "path": "corpora/bg",
                 "git": "http://127.0.0.1/repo.git", "license": "MIT", "enabled": True},
                {"name": "blocked-tar", "adapter": "suricata", "path": "corpora/bt",
                 "tarball": "file:///etc/passwd", "license": "MIT", "enabled": True},
            ],
        )

        # Ensure DNS lookup is offline-deterministic for allowed example.org host.
        monkeypatch.setattr(web_capture, "_resolve_all", lambda _host: ("93.184.216.34",))

        # Unreachable upstream
        res_unreach = {
            s.name: s
            for s in prov.check_corpus_updates(cfg, repo_root=tmp_path, fetcher=lambda _u, _t: None)
        }
        assert res_unreach["t1"].status == "unreachable"
        assert res_unreach["blocked-git"].status == "blocked_remote"
        assert res_unreach["blocked-tar"].status == "blocked_remote"

        # Up-to-date
        res_same = {
            s.name: s
            for s in prov.check_corpus_updates(
                cfg, repo_root=tmp_path, fetcher=lambda _u, _t: f"{local_md5}  file.tar.gz"
            )
        }
        assert res_same["t1"].status == "up_to_date"

        # Update available
        new_md5 = "9" * 32
        res_upd = {
            s.name: s
            for s in prov.check_corpus_updates(
                cfg, repo_root=tmp_path, fetcher=lambda _u, _t: f"{new_md5}  file.tar.gz"
            )
        }
        assert res_upd["t1"].status == "update_available"
        assert res_upd["t1"].upstream_revision == new_md5


class TestOfflineSnapshotAndRollback:
    def test_snapshot_restore_and_refuse_tampered_snapshot(self, tmp_path: Path) -> None:
        target = tmp_path / "corpora" / "et-open"
        target.mkdir(parents=True)
        (target / "rules").mkdir()
        (target / "rules" / "emerging.rules").write_text(_VALID_SURICATA_RULE, encoding="utf-8")
        (target / ".sync.json").write_text(
            json.dumps({"sha256": "a" * 64, "md5": "b" * 32, "files": 1}), encoding="utf-8"
        )
        corpus = {"name": "et-open", "adapter": "suricata", "license": "BSD-3-Clause", "path": str(target)}
        snap_root = tmp_path / "snapshots"

        snap_dir = prov.snapshot_validated_corpus(corpus, snap_root)
        assert (snap_dir / "corpus.tar.gz").is_file()
        assert (snap_dir / "snapshot.json").is_file()

        # Corrupt active directory, then roll back offline
        (target / "rules" / "emerging.rules").write_text("CORRUPTED", encoding="utf-8")
        rb = prov.rollback_corpus_offline("et-open", target, snap_root)
        assert rb.ok is True
        assert rb.snapshot_id == snap_dir.name
        assert rb.rebuild_command == "python scripts/build_detection_index.py"
        assert (target / "rules" / "emerging.rules").read_text(encoding="utf-8") == _VALID_SURICATA_RULE

        # Tamper with snapshot archive and verify rollback refuses without altering target
        (snap_dir / "corpus.tar.gz").write_bytes(b"tampered-bytes")
        (target / "rules" / "emerging.rules").write_text("CURRENT_GOOD_CONTENT", encoding="utf-8")
        rb_bad = prov.rollback_corpus_offline("et-open", target, snap_root, snapshot_id=snap_dir.name)
        assert rb_bad.ok is False
        assert "checksum mismatch" in rb_bad.reason
        assert (target / "rules" / "emerging.rules").read_text(encoding="utf-8") == "CURRENT_GOOD_CONTENT"


class TestWorkflowHardening:
    def test_workflow_follows_repo_security_contract(self) -> None:
        assert "compose" not in WORKFLOW_PATH.name.lower()
        raw = WORKFLOW_PATH.read_text(encoding="utf-8")
        assert "secrets." not in raw
        assert "--include-private" not in raw

        wf = yaml.safe_load(raw)
        triggers = wf.get("on", wf.get(True))
        assert isinstance(triggers, dict)
        assert "schedule" in triggers
        assert triggers["schedule"][0]["cron"] == "43 6 * * 1"
        assert triggers["push"]["branches"] == ["main"]
        assert "detection_corpora.yaml" in triggers["push"]["paths"]
        assert "pipeline/data/attack_manifest.json" in triggers["push"]["paths"]
        assert "pull_request" in triggers
        assert "workflow_dispatch" in triggers

        assert wf["permissions"] == {"contents": "read"}
        job = wf["jobs"]["audit"]
        assert job["timeout-minutes"] == 10
        assert job["permissions"] == {"contents": "read"}

        for job_name, step in _iter_steps(wf):
            uses = step.get("uses")
            if isinstance(uses, str):
                assert _SHA_PIN_RE.match(uses), f"{job_name}: unpinned action {uses!r}"
                if uses.startswith("actions/checkout@"):
                    assert step.get("with", {}).get("persist-credentials") is False
