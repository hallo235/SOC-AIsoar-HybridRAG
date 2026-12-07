"""
tests/test_token_optimization_cache.py
Verification suite for Content-Addressed AI Investigation Cache:
- Deterministic SHA-256 fingerprinting
- Dynamic run noise exclusion (trace_id, timestamps)
- Schema and prompt version isolation
- Cache hit / miss accounting and token savings
- TTL expiration
- Capacity eviction
"""

from __future__ import annotations

import time
import pytest

from soar.ai_cache import AICache, CacheEntry


@pytest.fixture
def cache():
    return AICache(capacity=10, default_ttl_seconds=1.0, prompt_version="v1.0", schema_version="1.0.0")


def test_deterministic_cache_key_generation(cache):
    payload = {"alert_id": "a-1", "rule_id": "1002", "severity": "HIGH", "ip": "1.2.3.4"}
    key1 = cache.compute_cache_key("simple_triage", payload, model="gemini-3.5-flash")
    key2 = cache.compute_cache_key("simple_triage", payload, model="gemini-3.5-flash")
    assert key1 == key2
    assert len(key1) == 64  # SHA-256 hex string


def test_dynamic_run_noise_is_excluded_from_cache_key(cache):
    payload_run_1 = {
        "alert_id": "a-1",
        "rule_id": "1002",
        "severity": "HIGH",
        "trace_id": "trace-alpha",
        "timestamp": "2026-11-13T10:00:00Z",
        "correlation_id": "corr-111",
    }
    payload_run_2 = {
        "alert_id": "a-1",
        "rule_id": "1002",
        "severity": "HIGH",
        "trace_id": "trace-beta",
        "timestamp": "2026-11-13T10:05:00Z",
        "correlation_id": "corr-222",
    }
    key1 = cache.compute_cache_key("simple_triage", payload_run_1, model="gemini-3.5-flash")
    key2 = cache.compute_cache_key("simple_triage", payload_run_2, model="gemini-3.5-flash")
    # Keys must match despite different trace_id, timestamp, and correlation_id
    assert key1 == key2


def test_version_isolation_produces_distinct_keys(cache):
    payload = {"alert_id": "a-1", "rule_id": "1002"}
    key_v1 = cache.compute_cache_key("simple_triage", payload, model="gemini-3.5-flash")

    cache_v2 = AICache(prompt_version="v2.0", schema_version="1.0.0")
    key_v2 = cache_v2.compute_cache_key("simple_triage", payload, model="gemini-3.5-flash")

    cache_s2 = AICache(prompt_version="v1.0", schema_version="2.0.0")
    key_s2 = cache_s2.compute_cache_key("simple_triage", payload, model="gemini-3.5-flash")

    assert key_v1 != key_v2
    assert key_v1 != key_s2


def test_cache_put_get_and_token_saving(cache):
    key = "test-key-1"
    struct = {"classification": "BRUTE_FORCE", "confidence": 0.95}
    cache.put(
        key=key,
        response_content='{"classification": "BRUTE_FORCE"}',
        structured_data=struct,
        model="gemini-3.5-flash",
        provider="gemini",
        task_type="simple_triage",
        saved_tokens=450,
    )

    # First get -> hit
    entry = cache.get(key)
    assert entry is not None
    assert entry.structured_data == struct
    assert entry.hit_count == 1
    assert cache.hits == 1
    assert cache.saved_tokens_total == 450

    # Second get -> another hit
    entry2 = cache.get(key)
    assert entry2.hit_count == 2
    assert cache.hits == 2
    assert cache.saved_tokens_total == 900

    # Miss check
    assert cache.get("non-existent-key") is None
    assert cache.misses == 1


def test_cache_ttl_expiration(cache):
    key = "ttl-key"
    cache.put(
        key=key,
        response_content="data",
        structured_data={"ok": True},
        model="m",
        provider="p",
        task_type="t",
        ttl_seconds=0.5,
    )

    # Immediately available
    assert cache.get(key) is not None

    # Wait for TTL to pass
    time.sleep(0.6)

    # Expired entry should be cleaned up and return None
    assert cache.get(key) is None


def test_cache_capacity_eviction():
    small_cache = AICache(capacity=5)
    for i in range(7):
        small_cache.put(
            key=f"k-{i}",
            response_content=f"val-{i}",
            structured_data=None,
            model="m",
            provider="p",
            task_type="t",
        )
        time.sleep(0.01)

    # Capacity is 5, so length should be bounded <= 5
    metrics = small_cache.get_metrics()
    assert metrics["cache_entries"] <= 5


def test_cache_invalidation_and_clear(cache):
    cache.put("k1", "c1", None, "m", "p", "simple_triage")
    cache.put("k2", "c2", None, "m", "p", "complex_investigation")

    # Invalidate by task_type pattern
    removed = cache.invalidate("simple_triage")
    assert removed == 1
    assert cache.get("k1") is None
    assert cache.get("k2") is not None

    # Clear all
    cache.clear()
    assert cache.get("k2") is None
    metrics = cache.get_metrics()
    assert metrics["cache_entries"] == 0
    assert metrics["hits"] == 0
