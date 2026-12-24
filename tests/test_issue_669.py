"""Tests for the bounded, isolated, and invalidatable LLM response cache (#669)."""
from __future__ import annotations

import dataclasses
import json
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from pipeline.llm_cache import (
    CACHE_SCHEMA_VERSION,
    INVENTORIED_CALL_PATHS,
    BoundedLLMCache,
    CacheConfig,
    CacheKeySpec,
    ResumeCheckpointStore,
    compute_cache_key,
    is_cacheable_response,
    semantic_equal,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
CLI_SCRIPT = REPO_ROOT / "scripts" / "inspect_llm_cache.py"


def _make_spec(**overrides: object) -> CacheKeySpec:
    base: dict[str, object] = {
        "call_path": "stage3_chunk",
        "content": "Report text mentioning APT28.",
        "effective_params": {"temperature": 0.0, "max_tokens": 256},
        "prompt_fingerprint": "prompt-sha-1",
        "tools_fingerprint": "tools-sha-1",
        "provider": "openai",
        "endpoint": "https://api.example.invalid/v1",
        "model": "gpt-test",
        "model_revision": "2026-01",
        "scope_id": "scope-a",
        "tlp": "TLP:AMBER",
    }
    base.update(overrides)
    return CacheKeySpec(**base)  # type: ignore[arg-type]


class _FakeClock:
    def __init__(self, start: float = 1000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


def test_constants_and_config_validation() -> None:
    assert CACHE_SCHEMA_VERSION == "ctiparsor-llm-cache/1"
    assert INVENTORIED_CALL_PATHS == (
        "stage3_chunk",
        "stage3d_verify",
        "stage3f_select",
        "stage3_doc_relations",
        "stage1f_figure",
    )
    assert CacheConfig().to_dict()["db_path"] is None
    with pytest.raises(ValueError, match="ttl_seconds"):
        CacheConfig(ttl_seconds=0)
    with pytest.raises(ValueError, match="ttl_seconds"):
        CacheConfig(ttl_seconds=float("nan"))
    with pytest.raises(ValueError, match="max_entries"):
        CacheConfig(max_entries=0)
    with pytest.raises(ValueError, match="max_bytes"):
        CacheConfig(max_bytes=0)


def test_compute_cache_key_changes_for_every_field() -> None:
    base = _make_spec()
    base_key = compute_cache_key(base)
    assert base_key == compute_cache_key(_make_spec())

    mutations: dict[str, object] = {
        "call_path": "stage3d_verify",
        "content": "Different report text.",
        "effective_params": {"temperature": 0.2, "max_tokens": 256},
        "prompt_fingerprint": "prompt-sha-2",
        "tools_fingerprint": "tools-sha-2",
        "provider": "anthropic",
        "endpoint": "https://other.example.invalid/v1",
        "model": "gpt-test-2",
        "model_revision": "2026-02",
        "scope_id": "scope-b",
        "tlp": "TLP:CLEAR",
    }
    assert set(mutations.keys()) == {f.name for f in dataclasses.fields(CacheKeySpec)}
    for field_name, new_value in mutations.items():
        changed = _make_spec(**{field_name: new_value})
        assert compute_cache_key(changed) != base_key, f"key did not change for {field_name}"


def test_hits_misses_and_real_call_savings() -> None:
    cache = BoundedLLMCache(CacheConfig())
    spec = _make_spec()
    calls = 0

    def compute() -> tuple[dict[str, object], dict[str, object]]:
        nonlocal calls
        calls += 1
        return ({"entities": ["APT28"], "n": calls}, {"finish_reason": "stop"})

    first, hit1 = cache.get_or_compute(spec, compute)
    second, hit2 = cache.get_or_compute(spec, compute)
    third, hit3 = cache.get_or_compute(spec, compute)

    assert not hit1
    assert hit2 and hit3
    assert calls == 1
    assert first == second == third == {"entities": ["APT28"], "n": 1}

    stats = cache.stats()
    assert stats.cache_hits == 2
    assert stats.cache_misses == 1
    assert stats.live_calls == 1
    assert stats.checkpoint_restores == 0
    assert stats.entries_count == 1


def test_get_or_compute_plain_dict_return() -> None:
    cache = BoundedLLMCache(CacheConfig())
    spec = _make_spec()
    calls = 0

    def compute() -> dict[str, object]:
        nonlocal calls
        calls += 1
        return {"ok": True}

    payload1, hit1 = cache.get_or_compute(spec, compute)
    payload2, hit2 = cache.get_or_compute(spec, compute)
    assert payload1 == payload2 == {"ok": True}
    assert (hit1, hit2) == (False, True)
    assert calls == 1


def test_ttl_expiration() -> None:
    clock = _FakeClock(1000.0)
    cache = BoundedLLMCache(CacheConfig(ttl_seconds=60.0), clock_fn=clock)
    spec = _make_spec()

    assert cache.put(spec, {"value": 1}) is True
    assert cache.get(spec) == {"value": 1}

    clock.advance(59.9)
    assert cache.get(spec) == {"value": 1}

    clock.advance(0.1)
    assert cache.get(spec) is None
    assert cache.stats().entries_count == 0


def test_max_entries_lru_eviction() -> None:
    clock = _FakeClock(100.0)
    cache = BoundedLLMCache(CacheConfig(max_entries=2), clock_fn=clock)
    spec_a = _make_spec(content="a")
    spec_b = _make_spec(content="b")
    spec_c = _make_spec(content="c")

    cache.put(spec_a, {"id": "a"})
    clock.advance(1.0)
    cache.put(spec_b, {"id": "b"})
    clock.advance(1.0)
    # Touch a so b becomes the LRU victim.
    assert cache.get(spec_a) == {"id": "a"}
    clock.advance(1.0)
    cache.put(spec_c, {"id": "c"})

    assert cache.get(spec_a) == {"id": "a"}
    assert cache.get(spec_b) is None
    assert cache.get(spec_c) == {"id": "c"}
    assert cache.stats().evictions == 1
    assert cache.stats().entries_count == 2


def test_max_bytes_lru_eviction_and_oversized_refusal() -> None:
    clock = _FakeClock(100.0)
    small_payload = {"v": "x" * 20}
    single_size = len(json.dumps(small_payload, sort_keys=True, separators=(",", ":")).encode("utf-8"))
    cache = BoundedLLMCache(CacheConfig(max_entries=10, max_bytes=single_size * 2), clock_fn=clock)

    spec_1 = _make_spec(content="1")
    spec_2 = _make_spec(content="2")
    spec_3 = _make_spec(content="3")

    assert cache.put(spec_1, small_payload) is True
    clock.advance(1.0)
    assert cache.put(spec_2, small_payload) is True
    clock.advance(1.0)

    oversized = {"v": "z" * (single_size * 3)}
    assert cache.put(_make_spec(content="big"), oversized) is False
    assert cache.stats().rejected_non_cacheable == 1
    # Existing valid entries remain untouched.
    assert cache.get(spec_1) == small_payload
    assert cache.get(spec_2) == small_payload

    clock.advance(1.0)
    assert cache.put(spec_3, small_payload) is True
    assert cache.get(spec_1) is None
    assert cache.get(spec_2) == small_payload
    assert cache.get(spec_3) == small_payload
    assert cache.stats().total_bytes <= single_size * 2


def test_targeted_and_full_purge() -> None:
    cache = BoundedLLMCache(CacheConfig())
    s1 = _make_spec(scope_id="s1", model="m1", call_path="stage3_chunk")
    s2 = _make_spec(scope_id="s1", model="m2", call_path="stage3d_verify")
    s3 = _make_spec(scope_id="s2", model="m1", call_path="stage3_chunk")

    for idx, spec in enumerate((s1, s2, s3)):
        assert cache.put(spec, {"idx": idx}) is True

    assert cache.purge(scope_id="s1", model="m1") == 1
    assert cache.get(s1) is None
    assert cache.get(s2) == {"idx": 1}
    assert cache.get(s3) == {"idx": 2}

    assert cache.purge(call_path="stage3d_verify") == 1
    assert cache.get(s2) is None
    assert cache.get(s3) == {"idx": 2}

    assert cache.purge() == 1
    assert cache.get(s3) is None
    assert cache.stats().purges == 3


def test_cross_scope_zero_leakage() -> None:
    cache = BoundedLLMCache(CacheConfig())
    spec_a = _make_spec(scope_id="tenant-alpha")
    spec_b = _make_spec(scope_id="tenant-beta")

    assert cache.put(spec_a, {"finding": "alpha-only"}) is True
    assert cache.get(spec_b) is None
    assert cache.get(spec_a) == {"finding": "alpha-only"}


def test_opt_out_eval_bypass_and_disabled() -> None:
    cache = BoundedLLMCache(CacheConfig(eval_bypass=True))
    spec = _make_spec()

    assert cache.put(spec, {"v": 1}, opt_out=True) is False
    assert cache.get(spec, opt_out=True) is None
    assert cache.put(spec, {"v": 1}, is_eval_run=True) is False
    assert cache.get(spec, is_eval_run=True) is None
    assert cache.put(spec, {"v": 1}) is True
    assert cache.get(spec, is_eval_run=True) is None
    assert cache.get(spec, opt_out=True) is None
    assert cache.get(spec) == {"v": 1}

    stats = cache.stats()
    assert stats.bypassed_opt_out == 3
    assert stats.bypassed_eval == 3

    disabled = BoundedLLMCache(CacheConfig(enabled=False))
    assert disabled.put(spec, {"v": 1}) is False
    assert disabled.get(spec) is None


@pytest.mark.parametrize(
    ("payload", "meta", "expected_reason"),
    [
        ({}, None, "invalid_payload"),
        ("not-a-dict", None, "invalid_payload"),
        ({"a": 1}, {"status": "error"}, "truncated_or_error_response"),
        ({"status": "partial", "a": 1}, None, "truncated_or_error_response"),
        ({"a": 1}, {"truncated": True}, "truncated_or_error_response"),
        ({"truncated": True, "a": 1}, None, "truncated_or_error_response"),
        ({"a": 1}, {"finish_reason": "length"}, "truncated_or_error_response"),
        ({"a": 1}, {"finish_reason": "error"}, "truncated_or_error_response"),
        ({"a": 1}, {"finish_reason": "content_filter"}, "truncated_or_error_response"),
        ({"a": 1}, {"error": "timeout"}, "truncated_or_error_response"),
        ({"a": 1, "error": "boom"}, None, "truncated_or_error_response"),
    ],
)
def test_refuses_non_cacheable_responses(
    payload: object,
    meta: dict[str, object] | None,
    expected_reason: str,
) -> None:
    ok, reason = is_cacheable_response(payload, meta)
    assert ok is False
    assert reason == expected_reason

    cache = BoundedLLMCache(CacheConfig())
    spec = _make_spec()
    assert cache.put(spec, payload, response_meta=meta) is False  # type: ignore[arg-type]
    assert cache.get(spec) is None
    assert cache.stats().rejected_non_cacheable == 1


def test_storage_unavailable_and_corrupt_sqlite_fallback(tmp_path: Path) -> None:
    corrupt_db = tmp_path / "corrupt.sqlite"
    corrupt_db.write_bytes(b"this is not a sqlite database file")

    cache = BoundedLLMCache(CacheConfig(db_path=corrupt_db))
    spec = _make_spec()
    assert cache.put(spec, {"v": 1}) is False
    assert cache.get(spec) is None
    assert cache.purge() == 0
    assert cache.stats().storage_errors >= 1
    cache.close()

    blocker_file = tmp_path / "not_a_dir"
    blocker_file.write_text("file", encoding="utf-8")
    unavailable_db = blocker_file / "cache.sqlite"
    cache_unavail = BoundedLLMCache(CacheConfig(db_path=unavailable_db))
    assert cache_unavail.put(spec, {"v": 1}) is False
    assert cache_unavail.get(spec) is None
    assert cache_unavail.stats().storage_errors >= 1
    cache_unavail.close()


def test_concurrent_access_thread_pool(tmp_path: Path) -> None:
    db_path = tmp_path / "concurrent.sqlite"
    cache = BoundedLLMCache(CacheConfig(db_path=db_path, max_entries=64))
    spec = _make_spec()

    def worker(idx: int) -> dict[str, object]:
        payload, _hit = cache.get_or_compute(spec, lambda: {"worker": idx, "ok": True})
        return payload

    try:
        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(worker, range(32)))
        assert len(results) == 32
        assert all(item["ok"] is True for item in results)
        stats = cache.stats()
        assert stats.cache_hits + stats.live_calls == 32
        assert stats.entries_count == 1
        assert stats.storage_errors == 0
    finally:
        cache.close()


def test_isolation_from_resume_checkpoint_store(tmp_path: Path) -> None:
    db_path = tmp_path / "shared.sqlite"
    checkpoints = ResumeCheckpointStore(db_path=db_path)
    cache = BoundedLLMCache(CacheConfig(db_path=db_path))
    spec = _make_spec()

    try:
        checkpoints.save_checkpoint("job-1", 0, {"chunk": 0, "entities": ["APT29"]})
        assert checkpoints.count() == 1
        # A new job / cache lookup cannot consume a checkpoint as a cached response.
        assert cache.get(spec) is None
        assert cache.stats().checkpoint_restores == 0

        assert cache.put(spec, {"entities": ["APT28"]}) is True
        assert cache.purge() == 1
        assert cache.stats().entries_count == 0
        # Purging llm_response_cache never touches resume_checkpoints.
        assert checkpoints.count() == 1
        assert checkpoints.load_checkpoint("job-1", 0) == {"chunk": 0, "entities": ["APT29"]}
        assert checkpoints.delete_job("job-1") == 1
        assert checkpoints.count() == 0
    finally:
        cache.close()
        checkpoints.close()


def test_semantic_equal_ignores_volatile_keys() -> None:
    a = {
        "entities": [{"name": "APT28", "created_at": "2026-01-01T00:00:00Z"}],
        "timestamp": "t1",
        "elapsed_ms": 120,
    }
    b = {
        "entities": [{"name": "APT28", "created_at": "2026-12-31T23:59:59Z"}],
        "timestamp": "t2",
        "elapsed_ms": 980,
        "generated_at": "g2",
    }
    c = {
        "entities": [{"name": "APT29", "created_at": "2026-12-31T23:59:59Z"}],
    }
    assert semantic_equal(a, b) is True
    assert semantic_equal(a, c) is False


def test_persistent_sqlite_roundtrip_across_instances(tmp_path: Path) -> None:
    db_path = tmp_path / "persist.sqlite"
    spec = _make_spec()

    writer = BoundedLLMCache(CacheConfig(db_path=db_path))
    assert writer.put(spec, {"entities": ["APT28"]}) is True
    writer.close()

    reader = BoundedLLMCache(CacheConfig(db_path=db_path))
    try:
        assert reader.get(spec) == {"entities": ["APT28"]}
        assert reader.stats().cache_hits == 1
        assert reader.stats().entries_count == 1
    finally:
        reader.close()


def test_cli_demo_stats_and_purge(tmp_path: Path) -> None:
    db_path = tmp_path / "cli.sqlite"

    demo = subprocess.run(
        [sys.executable, str(CLI_SCRIPT), "--db", str(db_path), "demo", "--json"],
        capture_output=True,
        text=True,
        check=True,
    )
    demo_data = json.loads(demo.stdout)
    assert demo_data["summary"] == {
        "cache_hits": 1,
        "cache_misses": 2,
        "checkpoint_restores": 0,
        "live_calls": 2,
    }

    stats = subprocess.run(
        [sys.executable, str(CLI_SCRIPT), "--db", str(db_path), "stats", "--json"],
        capture_output=True,
        text=True,
        check=True,
    )
    stats_data = json.loads(stats.stdout)
    assert stats_data["entries_count"] == 2

    purged = subprocess.run(
        [
            sys.executable,
            str(CLI_SCRIPT),
            "--db",
            str(db_path),
            "purge",
            "--scope",
            "demo-scope",
            "--json",
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    purged_data = json.loads(purged.stdout)
    assert purged_data["purged"] == 2
    assert purged_data["stats"]["entries_count"] == 0
