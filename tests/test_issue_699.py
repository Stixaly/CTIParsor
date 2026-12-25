"""Tests for read-only multi-worker model inventory and lifecycle guard (#699)."""
from __future__ import annotations

import ast
import json
import subprocess
import sys
from pathlib import Path

import pytest

from pipeline.worker_model_inventory import (
    ADMIN_ROLES,
    DEFAULT_HEARTBEAT_TTL_SECONDS,
    INVENTORY_SCHEMA_VERSION,
    LIFECYCLE_ACTIONS,
    SENSITIVE_KEY_MARKERS,
    DiskQuotaStatus,
    LifecycleActionDecision,
    LifecycleActionRequest,
    ModelCacheEntry,
    WorkerHeartbeat,
    build_worker_inventory,
    default_demo_inventory,
    default_demo_lifecycle_requests,
    evaluate_lifecycle_action,
    sanitize_metadata,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
MODULE_PATH = REPO_ROOT / "pipeline" / "worker_model_inventory.py"
CLI_PATH = REPO_ROOT / "scripts" / "inspect_worker_models.py"


def _make_cache() -> tuple[ModelCacheEntry, ...]:
    return (
        ModelCacheEntry(
            model_id="gliner-cti",
            version="1.2.0",
            cache_path="/cache/gliner-cti/1.2.0",
            size_bytes=1000,
            in_use_by_workers=("w1",),
            provenance="hf:knowledgator/gliner-cti@1.2.0",
        ),
        ModelCacheEntry(
            model_id="legacy-ner",
            version="0.9.0",
            cache_path="/cache/legacy-ner/0.9.0",
            size_bytes=500,
            in_use_by_workers=(),
            provenance="local:legacy-ner-0.9.0",
        ),
    )


def _healthy_disk() -> DiskQuotaStatus:
    return DiskQuotaStatus(
        cache_root="/cache",
        free_bytes=5000,
        total_bytes=10000,
        quota_bytes=5000,
        used_bytes=1500,
    )


def test_constants_and_repo_invariants() -> None:
    assert INVENTORY_SCHEMA_VERSION == "ctiparsor-worker-models/1"
    assert DEFAULT_HEARTBEAT_TTL_SECONDS == 60.0
    assert LIFECYCLE_ACTIONS == frozenset({"reload", "pull", "evict"})
    assert ADMIN_ROLES == frozenset({"admin"})
    for marker in ("token", "secret", "password", "api_key", "credential", "authorization"):
        assert marker in SENSITIVE_KEY_MARKERS

    tree = ast.parse(MODULE_PATH.read_text(encoding="utf-8"))
    error_classes = [
        node.name
        for node in tree.body
        if isinstance(node, ast.ClassDef) and node.name.endswith(("Error", "Exception"))
    ]
    assert error_classes == []
    assert ast.get_docstring(tree) is not None
    for node in tree.body:
        if isinstance(node, ast.ClassDef) and not node.name.startswith("_"):
            assert ast.get_docstring(node) is not None, node.name
            for child in node.body:
                if isinstance(child, ast.FunctionDef) and not child.name.startswith("_"):
                    assert ast.get_docstring(child) is not None, f"{node.name}.{child.name}"
        elif isinstance(node, ast.FunctionDef) and not node.name.startswith("_"):
            assert ast.get_docstring(node) is not None, node.name


def test_fresh_stale_and_restarted_workers() -> None:
    now = 1000.0
    cache = _make_cache()
    disk = _healthy_disk()
    heartbeats = (
        WorkerHeartbeat(
            worker_id="w1",
            instance_nonce="n1",
            reported_at=now - 10.0,
            configured_models=("gliner-cti@1.2.0",),
            loaded_models=("gliner-cti@1.2.0",),
            active_job_ids=("job-1",),
        ),
        WorkerHeartbeat(
            worker_id="w2",
            instance_nonce="n2",
            reported_at=now - 61.0,
            configured_models=("gliner-cti@1.2.0",),
            loaded_models=("gliner-cti@1.2.0",),
            active_job_ids=(),
        ),
        WorkerHeartbeat(
            worker_id="w3",
            instance_nonce="n3-new",
            reported_at=now - 5.0,
            configured_models=("gliner-cti@1.2.0",),
            loaded_models=("gliner-cti@1.2.0",),
            active_job_ids=(),
        ),
    )
    snap = build_worker_inventory(
        heartbeats,
        cache,
        disk,
        now_epoch=now,
        previous_nonces={"w1": "n1", "w2": "n2", "w3": "n3-old"},
    )
    by_id = {w.worker_id: w for w in snap.workers}

    assert by_id["w1"].health_state == "fresh"
    assert by_id["w1"].loaded_models == ("gliner-cti@1.2.0",)
    assert by_id["w1"].cached_models == ("gliner-cti@1.2.0",)
    assert by_id["w1"].restarted_detected is False

    assert by_id["w2"].health_state == "stale"
    assert by_id["w2"].loaded_models == ()
    assert any("stale heartbeat" in msg for msg in by_id["w2"].warnings)

    assert by_id["w3"].health_state == "restarted"
    assert by_id["w3"].restarted_detected is True
    assert by_id["w3"].loaded_models == ()
    assert any("restart detected" in msg for msg in by_id["w3"].warnings)

    # Serialized output preserves the exact invariant.
    as_dict = snap.to_dict()
    assert as_dict["schema_version"] == INVENTORY_SCHEMA_VERSION
    assert as_dict["workers"][1]["loaded_models"] == []


def test_restarted_and_stale_worker_and_clock_skew() -> None:
    now = 500.0
    heartbeats = (
        WorkerHeartbeat(
            worker_id="w-future",
            instance_nonce="n1",
            reported_at=now + 15.0,
            configured_models=("gliner-cti@1.2.0",),
            loaded_models=("gliner-cti@1.2.0",),
            active_job_ids=(),
        ),
        WorkerHeartbeat(
            worker_id="w-stale-restart",
            instance_nonce="n2-new",
            reported_at=now - 120.0,
            configured_models=("gliner-cti@1.2.0",),
            loaded_models=("gliner-cti@1.2.0",),
            active_job_ids=(),
        ),
    )
    snap = build_worker_inventory(
        heartbeats,
        _make_cache(),
        _healthy_disk(),
        now_epoch=now,
        previous_nonces={"w-stale-restart": "n2-old"},
    )
    by_id = {w.worker_id: w for w in snap.workers}
    assert by_id["w-future"].heartbeat_age_seconds == 0.0
    assert any("clock skew" in msg for msg in by_id["w-future"].warnings)
    assert by_id["w-stale-restart"].health_state == "stale"
    assert by_id["w-stale-restart"].restarted_detected is True
    assert by_id["w-stale-restart"].loaded_models == ()


def test_duplicate_worker_id_and_invalid_ttl_rejected() -> None:
    hb = WorkerHeartbeat("w1", "n1", 100.0, (), (), ())
    with pytest.raises(ValueError, match="duplicate worker_id"):
        build_worker_inventory((hb, hb), (), _healthy_disk(), now_epoch=110.0)
    with pytest.raises(ValueError, match="strictly positive"):
        build_worker_inventory((hb,), (), _healthy_disk(), now_epoch=110.0, heartbeat_ttl_seconds=0.0)


@pytest.mark.parametrize("bad_version", ["", "   ", "unknown", "UNKNOWN", "n/a", "none", "?", "null", "tbd"])
def test_model_cache_entry_rejects_unknown_or_blank_version(bad_version: str) -> None:
    with pytest.raises(ValueError, match="version"):
        ModelCacheEntry(
            model_id="m",
            version=bad_version,
            cache_path="/cache/m",
            size_bytes=10,
            in_use_by_workers=(),
            provenance="hf:org/m",
        )


def test_model_cache_entry_rejects_credentials() -> None:
    with pytest.raises(ValueError, match="credentials"):
        ModelCacheEntry("m", "1.0.0", "/cache/m", 10, (), "https://user:pass@example.com/model")
    with pytest.raises(ValueError, match="credentials"):
        ModelCacheEntry("m", "1.0.0", "/cache/token=redacted-sample", 10, (), "local:m")


def test_unknown_version_and_uncached_model_warnings() -> None:
    now = 100.0
    hb = WorkerHeartbeat(
        worker_id="w1",
        instance_nonce="n1",
        reported_at=now - 2.0,
        configured_models=("custom-ner@unknown", "bare-model", "missing-model@2.0.0"),
        loaded_models=("custom-ner@unknown",),
        active_job_ids=(),
    )
    snap = build_worker_inventory((hb,), _make_cache(), _healthy_disk(), now_epoch=now)
    worker = snap.workers[0]
    assert worker.unknown_versions == ("custom-ner@unknown", "bare-model")
    assert any("unknown or missing model version" in msg for msg in worker.warnings)
    assert any("not found in shared cache: missing-model@2.0.0" in msg for msg in worker.warnings)


def test_disk_full_and_quota_accounting() -> None:
    full_free = DiskQuotaStatus("/cache", free_bytes=0, total_bytes=1000, quota_bytes=900, used_bytes=100)
    assert full_free.disk_full is True
    full_quota = DiskQuotaStatus("/cache", free_bytes=500, total_bytes=1000, quota_bytes=500, used_bytes=500)
    assert full_quota.disk_full is True
    healthy = _healthy_disk()
    assert healthy.disk_full is False
    assert healthy.to_dict()["disk_full"] is False

    tiny_quota = DiskQuotaStatus("/cache", free_bytes=2000, total_bytes=10000, quota_bytes=1000, used_bytes=1500)
    snap = build_worker_inventory((), _make_cache(), tiny_quota, now_epoch=100.0)
    assert any("disk full or quota reached" in msg for msg in snap.warnings)
    assert any("exceeding quota_bytes" in msg for msg in snap.warnings)


def test_sanitize_metadata_strips_sensitive_keys_recursively() -> None:
    raw = {
        "queue": "default",
        "API_TOKEN": "redacted-sample",
        "client-secret": "redacted-sample",
        "password": "redacted-sample",
        "api_key": "redacted-sample",
        "aws_credential": "redacted-sample",
        "Authorization": "redacted-sample",
        "nested": {
            "ok": True,
            "nested_api_key": "redacted-sample",
            "items": [{"token_hint": "redacted-sample", "label": "safe"}],
        },
    }
    cleaned = sanitize_metadata(raw)
    assert cleaned == {"queue": "default", "nested": {"ok": True, "items": [{"label": "safe"}]}}

    hb = WorkerHeartbeat("w1", "n1", 10.0, (), (), (), extra_metadata=raw)
    assert hb.extra_metadata == cleaned
    assert hb.to_dict()["extra_metadata"] == cleaned


def test_lifecycle_guard_separation_and_policies() -> None:
    cache = _make_cache()
    disk = _healthy_disk()

    # Invalid inputs raise ValueError.
    with pytest.raises(ValueError, match="unsupported lifecycle action"):
        evaluate_lifecycle_action(
            LifecycleActionRequest("delete", "gliner-cti", "1.2.0", "a", "admin", (), "hf:x"),
            cache,
            disk,
        )
    with pytest.raises(ValueError, match="version"):
        evaluate_lifecycle_action(
            LifecycleActionRequest("pull", "gliner-cti", "unknown", "a", "admin", (), "hf:x"),
            cache,
            disk,
        )

    # Non-admin denied.
    denied_role = evaluate_lifecycle_action(
        LifecycleActionRequest("reload", "gliner-cti", "1.2.0", "alice", "analyst", ("j1",), "hf:x"),
        cache,
        disk,
    )
    assert denied_role.allowed is False
    assert denied_role.applies_to == "new_runs_only"
    assert denied_role.lock_required is True
    assert "admin role required" in denied_role.reason

    # Evict in-use refused; evict missing refused; evict unused allowed.
    evict_busy = evaluate_lifecycle_action(
        LifecycleActionRequest("evict", "gliner-cti", "1.2.0", "ops", "admin", (), ""),
        cache,
        disk,
    )
    assert evict_busy.allowed is False
    assert "in use by workers" in evict_busy.reason

    evict_missing = evaluate_lifecycle_action(
        LifecycleActionRequest("evict", "absent", "1.0.0", "ops", "admin", (), ""),
        cache,
        disk,
    )
    assert evict_missing.allowed is False
    assert "not present" in evict_missing.reason

    evict_ok = evaluate_lifecycle_action(
        LifecycleActionRequest("evict", "legacy-ner", "0.9.0", "ops", "admin", ("j1",), ""),
        cache,
        disk,
    )
    assert evict_ok.allowed is True
    assert evict_ok.applies_to == "new_runs_only"
    assert evict_ok.lock_required is True
    assert evict_ok.warnings

    # Pull missing provenance, credential provenance, disk full, over quota, free bytes, and allowed.
    pull_no_prov = evaluate_lifecycle_action(
        LifecycleActionRequest("pull", "new-m", "1.0.0", "ops", "admin", (), "", 100),
        cache,
        disk,
    )
    assert pull_no_prov.allowed is False
    assert "provenance is required" in pull_no_prov.reason

    pull_cred_req = LifecycleActionRequest("pull", "new-m", "1.0.0", "ops", "admin", (), "token=redacted-sample", 100)
    assert pull_cred_req.to_dict()["provenance"] == "<redacted>"
    pull_cred = evaluate_lifecycle_action(pull_cred_req, cache, disk)
    assert pull_cred.allowed is False
    assert "credentials" in pull_cred.reason

    full_disk = DiskQuotaStatus("/cache", free_bytes=0, total_bytes=10000, quota_bytes=5000, used_bytes=1500)
    pull_full = evaluate_lifecycle_action(
        LifecycleActionRequest("pull", "new-m", "1.0.0", "ops", "admin", (), "hf:org/new-m@1.0.0", 100),
        cache,
        full_disk,
    )
    assert pull_full.allowed is False
    assert "disk is full" in pull_full.reason

    pull_over_quota = evaluate_lifecycle_action(
        LifecycleActionRequest("pull", "new-m", "1.0.0", "ops", "admin", (), "hf:org/new-m@1.0.0", 4000),
        cache,
        disk,
    )
    assert pull_over_quota.allowed is False
    assert "exceeds quota_bytes" in pull_over_quota.reason

    low_free = DiskQuotaStatus("/cache", free_bytes=100, total_bytes=10000, quota_bytes=5000, used_bytes=1500)
    pull_low_free = evaluate_lifecycle_action(
        LifecycleActionRequest("pull", "new-m", "1.0.0", "ops", "admin", (), "hf:org/new-m@1.0.0", 500),
        cache,
        low_free,
    )
    assert pull_low_free.allowed is False
    assert "exceeds free_bytes" in pull_low_free.reason

    pull_ok = evaluate_lifecycle_action(
        LifecycleActionRequest("pull", "new-m", "1.0.0", "ops", "admin", (), "hf:org/new-m@1.0.0", 500),
        cache,
        disk,
    )
    assert pull_ok.allowed is True
    assert pull_ok.applies_to == "new_runs_only"
    assert pull_ok.lock_required is True

    # Reload missing vs cached.
    reload_missing = evaluate_lifecycle_action(
        LifecycleActionRequest("reload", "absent", "1.0.0", "ops", "admin", (), ""),
        cache,
        disk,
    )
    assert reload_missing.allowed is False
    reload_ok = evaluate_lifecycle_action(
        LifecycleActionRequest("reload", "gliner-cti", "1.2.0", "ops", "admin", ("j1",), ""),
        cache,
        disk,
    )
    assert reload_ok.allowed is True
    assert reload_ok.applies_to == "new_runs_only"
    assert reload_ok.lock_required is True
    assert reload_ok.warnings

    # Decision invariants reject mutating scope or missing lock.
    with pytest.raises(ValueError, match="applies_to"):
        LifecycleActionDecision(True, "reload", "running_jobs", "bad", True, ())
    with pytest.raises(ValueError, match="lock_required"):
        LifecycleActionDecision(True, "reload", "new_runs_only", "bad", False, ())


def test_default_demo_inventory_and_requests() -> None:
    snap = default_demo_inventory()
    states = {w.worker_id: w.health_state for w in snap.workers}
    assert states == {"worker-a": "fresh", "worker-b": "stale", "worker-c": "restarted"}
    assert snap.disk_status.disk_full is True
    by_id = {w.worker_id: w for w in snap.workers}
    assert by_id["worker-b"].loaded_models == ()
    assert by_id["worker-c"].loaded_models == ()
    assert by_id["worker-c"].unknown_versions == ("custom-ner@unknown",)
    serialized = json.dumps(snap.to_dict())
    assert "redacted-sample" not in serialized
    assert "api_token" not in serialized
    decisions = [
        evaluate_lifecycle_action(r, snap.shared_cache, snap.disk_status)
        for r in default_demo_lifecycle_requests()
    ]
    assert any(d.allowed for d in decisions)
    assert any(not d.allowed for d in decisions)
    assert all(d.applies_to == "new_runs_only" and d.lock_required for d in decisions)


def test_cli_help_demo_json_and_outputs(tmp_path: Path) -> None:
    help_res = subprocess.run([sys.executable, str(CLI_PATH), "--help"], capture_output=True, text=True, check=False)
    assert help_res.returncode == 0
    assert "--demo" in help_res.stdout
    assert "--out-json" in help_res.stdout
    assert "--out-md" in help_res.stdout

    demo_res = subprocess.run([sys.executable, str(CLI_PATH), "--demo"], capture_output=True, text=True, check=False)
    assert demo_res.returncode == 0
    assert "## Worker Model Inventory" in demo_res.stdout
    assert "## Lifecycle Guard Decisions (Demo)" in demo_res.stdout
    assert "redacted-sample" not in demo_res.stdout

    out_json = tmp_path / "report.json"
    out_md = tmp_path / "report.md"
    json_res = subprocess.run(
        [sys.executable, str(CLI_PATH), "--demo", "--json", "--out-json", str(out_json), "--out-md", str(out_md)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert json_res.returncode == 0
    parsed = json.loads(json_res.stdout)
    assert parsed["inventory"]["schema_version"] == INVENTORY_SCHEMA_VERSION
    assert out_json.exists() and out_md.exists()
    assert json.loads(out_json.read_text(encoding="utf-8")) == parsed
    assert "redacted-sample" not in out_json.read_text(encoding="utf-8")
    assert "redacted-sample" not in out_md.read_text(encoding="utf-8")
    assert "## Shared Model Cache" in out_md.read_text(encoding="utf-8")
