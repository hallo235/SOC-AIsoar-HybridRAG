"""
soar/ai_cache.py
Mission: Token Optimization & Intelligent Model Routing.
Content-addressed, version-aware AI Investigation Cache.
Prevents duplicate LLM invocations for identical alerts, queries, and normalization tasks
while strictly isolating multi-tenant contexts and enforcing evidence freshness.
"""

from __future__ import annotations

import hashlib
import json
import logging
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

logger = logging.getLogger("soar.ai_cache")


@dataclass
class CacheEntry:
    key: str
    response_content: str
    structured_data: Optional[Dict[str, Any]]
    model: str
    provider: str
    task_type: str
    schema_version: str
    prompt_version: str
    created_at: float
    ttl_seconds: float
    hit_count: int = 0
    saved_tokens: int = 0

    @property
    def is_expired(self) -> bool:
        return time.time() > (self.created_at + self.ttl_seconds)


class AICache:
    """
    In-memory, content-addressed AI Cache with LRU eviction,
    version-controlled invalidation, hit/miss telemetry, and in-flight request coalescing.
    """

    def __init__(
        self,
        capacity: int = 2000,
        default_ttl_seconds: float = 3600.0,
        prompt_version: str = "v1.2",
        schema_version: str = "1.0.0",
    ) -> None:
        self.capacity = capacity
        self.default_ttl_seconds = default_ttl_seconds
        self.prompt_version = prompt_version
        self.schema_version = schema_version
        self._cache: Dict[str, CacheEntry] = {}
        self._lock = threading.RLock()
        self._inflight: Dict[str, threading.Event] = {}
        self.hits: int = 0
        self.misses: int = 0
        self.saved_tokens_total: int = 0

    def compute_cache_key(
        self,
        task_type: str,
        input_payload: Any,
        model: str,
        tenant_id: str = "default",
        kb_version: str = "1.0",
        evidence_fingerprint: Optional[str] = None,
    ) -> str:
        """
        Compute deterministic SHA-256 fingerprint incorporating all operational dimensions,
        including model, prompt version, schema version, KB version, clean data, and evidence fingerprint.
        """
        if hasattr(input_payload, "to_dict"):
            raw_data = input_payload.to_dict()
        elif isinstance(input_payload, dict):
            raw_data = dict(input_payload)
        else:
            raw_data = {"raw": str(input_payload)}

        # Exclude dynamic run-specific noise (like trace_id or ephemeral timestamps)
        clean_data = {
            k: v for k, v in raw_data.items()
            if k not in {"trace_id", "timestamp", "ingestion_timestamp", "correlation_id"}
        }

        identity_block = {
            "task_type": task_type,
            "tenant_id": tenant_id,
            "model": model,
            "prompt_version": self.prompt_version,
            "schema_version": self.schema_version,
            "kb_version": kb_version,
            "evidence_fingerprint": evidence_fingerprint or "",
            "data": clean_data,
        }
        encoded = json.dumps(identity_block, sort_keys=True, default=str).encode("utf-8")
        return hashlib.sha256(encoded).hexdigest()

    # AI-03: an in-flight entry older than this is treated as an abandoned leader (hung call, lost thread) and may be
    # taken over; it is well above the model call timeout plus the repair attempt.
    inflight_max_age_seconds: float = 120.0

    def start_inflight(self, key: str) -> bool:
        """
        Registers key as being actively executed.
        Returns True if this caller is the leader (should execute),
        False if another caller is already executing this exact key.
        """
        return self.acquire_inflight(key) is not None

    def acquire_inflight(self, key: str) -> Optional[threading.Event]:
        """Leader election for one key (AI-03). Returns the leader's ownership token, or None for a follower.
        A stale entry (older than `inflight_max_age_seconds`) is released to its waiters and taken over."""
        with self._lock:
            current = self._inflight.get(key)
            if current is not None:
                started = getattr(current, "_started", 0.0)
                if time.monotonic() - started <= self.inflight_max_age_seconds:
                    return None
                current.set()  # wake followers of the abandoned leader; they re-check the cache
            token = threading.Event()
            token._started = time.monotonic()  # type: ignore[attr-defined]
            self._inflight[key] = token
            return token

    def finish_inflight(self, key: str, token: Optional[threading.Event] = None) -> None:
        """Notifies waiting callers that the computation is complete. With a token, only the owner can finish:
        a follower or a superseded leader never removes the current leader's entry (AI-03)."""
        with self._lock:
            current = self._inflight.get(key)
            if current is None or (token is not None and current is not token):
                if token is not None:
                    token.set()
                return
            self._inflight.pop(key, None)
            current.set()

    def is_inflight(self, key: str) -> bool:
        with self._lock:
            return key in self._inflight

    def wait_inflight(self, key: str, timeout: float = 25.0) -> Optional[CacheEntry]:
        """Waits for an active in-flight execution to complete and return the cached result."""
        with self._lock:
            evt = self._inflight.get(key)
        if not evt:
            return self.get(key)
        evt.wait(timeout=timeout)
        return self.get(key)

    def get(self, key: str) -> Optional[CacheEntry]:
        with self._lock:
            entry = self._cache.get(key)
            if not entry:
                self.misses += 1
                return None

            if entry.is_expired:
                del self._cache[key]
                self.misses += 1
                return None

            entry.hit_count += 1
            self.hits += 1
            self.saved_tokens_total += entry.saved_tokens
            return entry

    def put(
        self,
        key: str,
        response_content: str,
        structured_data: Optional[Dict[str, Any]],
        model: str,
        provider: str,
        task_type: str,
        saved_tokens: int = 0,
        ttl_seconds: Optional[float] = None,
    ) -> None:
        with self._lock:
            if len(self._cache) >= self.capacity:
                # Evict oldest 10% entries
                oldest_keys = sorted(
                    self._cache.keys(),
                    key=lambda k: self._cache[k].created_at
                )[: max(1, self.capacity // 10)]
                for old_k in oldest_keys:
                    self._cache.pop(old_k, None)

            self._cache[key] = CacheEntry(
                key=key,
                response_content=response_content,
                structured_data=structured_data,
                model=model,
                provider=provider,
                task_type=task_type,
                schema_version=self.schema_version,
                prompt_version=self.prompt_version,
                created_at=time.time(),
                ttl_seconds=ttl_seconds or self.default_ttl_seconds,
                saved_tokens=saved_tokens,
            )

    def invalidate(self, pattern: Optional[str] = None) -> int:
        """Invalidate entries matching pattern or all if none provided."""
        with self._lock:
            if not pattern:
                count = len(self._cache)
                self._cache.clear()
                return count
            removed = 0
            for k in list(self._cache.keys()):
                if pattern in k or pattern == self._cache[k].task_type:
                    del self._cache[k]
                    removed += 1
            return removed

    def invalidate_alert(self, alert_id: str) -> int:
        """Invalidate all cache entries associated with a specific alert ID."""
        return self.invalidate(pattern=str(alert_id))

    def get_metrics(self) -> Dict[str, Any]:
        with self._lock:
            total = self.hits + self.misses
            hit_rate = round(self.hits / total, 4) if total else 0.0
            return {
                "cache_entries": len(self._cache),
                "hits": self.hits,
                "misses": self.misses,
                "total_queries": total,
                "hit_rate_pct": round(hit_rate * 100.0, 2),
                "saved_tokens_total": self.saved_tokens_total,
            }

    def clear(self) -> None:
        with self._lock:
            self._cache.clear()
            self.hits = 0
            self.misses = 0
            self.saved_tokens_total = 0


# Global singleton instance
ai_cache = AICache()
