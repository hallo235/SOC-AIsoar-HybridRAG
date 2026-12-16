"""
AI-02 (degraded router payload abstains), AI-03 (single-flight: only the leader calls the model and only the leader
releases the entry; a follower past the wait degrades instead of calling the model; stale leaders are taken over),
AI-04 (cache key uses the model the router resolves). Fake clients/routers only — no live Gemini.
"""

from __future__ import annotations

from typing import Any
import json
import threading


from soar.ai_analyst import AIAnalyst
from soar.ai_cache import AICache
from soar.llm_providers.base import LLMResponse, TokenUsage
from soar.model_router import ModelRouter, TaskType
from tests.test_gemini_model_migration import MODEL_OUT, _alert, _Resp

VALID = {**MODEL_OUT, "observations": []}


class _SlowClient:
    """Blocks inside invoke() until released, counting calls — lets a test hold the leader in flight."""

    def __init__(self, reply=VALID, fail=None):
        self.calls, self.entered, self.release = 0, threading.Event(), threading.Event()
        self.reply, self.fail, self._lock = reply, fail, threading.Lock()

    def invoke(self, prompt):
        with self._lock:
            self.calls += 1
        self.entered.set()
        assert self.release.wait(10), "test never released the leader"
        if self.fail:
            raise self.fail
        return _Resp(json.dumps(self.reply))


def _analyst(client, cache=None):
    a = AIAnalyst(client=client, enable_live=True, cache=cache or AICache(),
                  budget_manager=type("B", (), {"check_request_budget": lambda s, **k: None,
                                                 "record_usage": lambda s, **k: None})())
    return a


def _run(fn):
    out = {}
    t = threading.Thread(target=lambda: out.setdefault("r", fn()))
    t.start()
    return t, out


# ── AI-03 single-flight (direct client path — the production path) ──────────────
def test_concurrent_identical_investigations_make_one_model_call():
    c = _SlowClient()
    a = _analyst(c)
    follower_waiting = threading.Event()
    real_wait = a.cache.wait_inflight

    def _wait(key, timeout=25.0):
        follower_waiting.set()
        return real_wait(key, timeout=timeout)

    a.cache.wait_inflight = _wait
    t1, o1 = _run(lambda: a.analyze(_alert()))
    assert c.entered.wait(5)
    t2, o2 = _run(lambda: a.analyze(_alert()))
    assert follower_waiting.wait(5)  # follower is parked on the leader before the leader finishes
    c.release.set()
    t1.join(10)
    t2.join(10)
    assert c.calls == 1
    assert o1["r"].model_metadata["llm_succeeded"] is True
    assert o2["r"].model_metadata["analysis_mode"] == "cache_hit_coalesced"
    assert o2["r"].model_metadata["llm_calls"] == 0


def test_follower_timeout_degrades_without_calling_model_and_keeps_leader_entry():
    c = _SlowClient()
    a = _analyst(c)
    a.single_flight_wait_seconds = 0.05
    t1, o1 = _run(lambda: a.analyze(_alert()))
    assert c.entered.wait(5)
    follower = a.analyze(_alert())
    assert follower.status == "AI_DEGRADED"
    assert follower.model_metadata["llm_error_kind"] == "single_flight_timeout"
    assert c.calls == 1
    key_in_flight = list(a.cache._inflight)
    assert len(key_in_flight) == 1, "follower must not release the leader's in-flight entry"
    c.release.set()
    t1.join(10)
    assert o1["r"].model_metadata["llm_succeeded"] is True
    assert a.cache._inflight == {}


def test_leader_failure_releases_entry_and_next_caller_leads():
    c = _SlowClient(fail=RuntimeError("503 UNAVAILABLE"))
    c.release.set()
    a = _analyst(c)
    first = a.analyze(_alert())
    assert first.status == "AI_DEGRADED" and a.cache._inflight == {}
    calls_after_first = c.calls
    c.fail = None
    second = a.analyze(_alert())
    assert second.model_metadata["llm_succeeded"] is True and c.calls == calls_after_first + 1


def test_different_investigations_do_not_coalesce():
    c = _SlowClient()
    c.release.set()
    a = _analyst(c)
    other = _alert()
    other.alert_id, other.description = "a2", "Linux: sudo privilege escalation by lab"
    a.analyze(_alert())
    a.analyze(other)
    assert c.calls == 2


def test_changed_evidence_changes_the_key():
    cache = AICache()
    k1 = cache.compute_cache_key("t", {"a": 1}, "m", evidence_fingerprint="e1")
    k2 = cache.compute_cache_key("t", {"a": 1}, "m", evidence_fingerprint="e2")
    assert k1 != k2


# ── AI-03 cache-level ownership semantics ─────────────────────────────────────
def test_only_owner_token_finishes_and_stale_leader_is_taken_over():
    cache = AICache()
    leader: Any = cache.acquire_inflight("k")
    assert leader is not None and cache.acquire_inflight("k") is None
    cache.finish_inflight("k", threading.Event())  # a foreign token never removes the leader
    assert cache.is_inflight("k")
    leader._started -= cache.inflight_max_age_seconds + 1  # leader abandoned longer than the max age
    taker = cache.acquire_inflight("k")
    assert taker is not None and taker is not leader and leader.is_set()  # old waiters woken
    cache.finish_inflight("k", leader)  # superseded leader cannot release the new owner
    assert cache.is_inflight("k")
    cache.finish_inflight("k", taker)
    assert not cache.is_inflight("k")


def test_legacy_start_finish_api_still_works():
    cache = AICache()
    assert cache.start_inflight("x") is True and cache.start_inflight("x") is False
    cache.finish_inflight("x")
    assert cache.start_inflight("x") is True


# ── AI-02 / AI-04 on the routed path ──────────────────────────────────────────
class _Router:
    mock_mode = True

    def __init__(self, resp, model="gemini-routed-model"):
        self.resp, self.model, self.calls = resp, model, 0

    def resolve_model_for_task(self, task_type):
        return self.model

    def execute_task(self, **kw):
        self.calls += 1
        return self.resp


def _ok_resp():
    return LLMResponse(content=json.dumps(VALID), structured_data=VALID, provider="gemini", model="gemini-routed-model",
                       usage=TokenUsage(input_tokens=10, output_tokens=5, total_tokens=15))


def _routed(router, cache):
    return AIAnalyst(router=router, cache=cache, enable_live=False,
                     budget_manager=type("B", (), {"check_request_budget": lambda s, **k: None,
                                                    "record_usage": lambda s, **k: None})())


def test_router_degraded_payload_abstains():
    from soar.llm_providers.base import ProviderType
    from soar.llm_providers.mock_provider import MockLLMProvider
    gemini = MockLLMProvider(default_model="models/gemini-3.5-flash")
    gemini.provider_type = ProviderType.GEMINI
    gemini.simulate_failure = "rate_limit"
    router = ModelRouter(primary_provider=ProviderType.GEMINI, enable_fallback=True)
    router.providers[ProviderType.GEMINI] = gemini
    res = router.execute_task(task_type=TaskType.COMPLEX_INVESTIGATION, prompt="outage")
    assert res.status == "AI_DEGRADED" and res.provider == "deterministic_offline"
    data = res.structured_data
    assert data["classification"] == "INSUFFICIENT_EVIDENCE" and data["confidence"] == 0.0
    assert data["severity"] == "UNKNOWN" and data["abstention_reason"]


def test_routed_degraded_answer_is_deterministic_triage_not_cached():
    degraded = LLMResponse(content="{}", structured_data={"classification": "SUSPICIOUS", "confidence": 0.5},
                           provider="deterministic_offline", model="deterministic-offline-fallback",
                           status="AI_DEGRADED", error_message="429 quota")
    router, cache = _Router(degraded), AICache()
    a = _routed(router, cache)
    res = a.analyze(_alert())
    assert res.status == "AI_DEGRADED"
    assert res.confidence != 0.5 or res.classification != "SUSPICIOUS"
    assert any("AI provider degraded" in x for x in res.limitations)
    a.analyze(_alert())
    assert router.calls == 2, "a degraded answer must never be served from cache"


def test_cache_key_follows_router_resolved_model():
    cache = AICache()
    router = _Router(_ok_resp(), model="gemini-model-A")
    a = _routed(router, cache)
    a.analyze(_alert())
    a.analyze(_alert())
    assert router.calls == 1  # cache hit on the same resolved model
    router.model = "gemini-model-B"  # routing policy changed: the old answer must not be replayed
    a.analyze(_alert())
    assert router.calls == 2
