"""
AI-06 circuit-breaker regression suite (follow-up to the AI-01 regression where a lowercase `success` status counted
as an error and opened the breaker after every 5 successful calls).

State machine: CLOSED -> OPEN (cooldown) -> HALF_OPEN (exactly one probe) -> CLOSED on success | OPEN on failure.
Breakers are scoped per provider family; the router's `deterministic_offline` answer is attributed to Gemini.
Fake clients only — no network, no real database writes (persist_usage disabled per instance).
"""

from __future__ import annotations

import json
import threading
import time

import pytest

from soar.ai_analyst import AIAnalyst
from soar.ai_cache import AICache
from soar.token_budget import (BudgetConfig, CircuitBreakerTrippedError, TokenBudgetExceededError,
                               TokenBudgetManager, breaker_family)
from tests.test_gemini_model_migration import MODEL_OUT, _alert, _Client

VALID = json.dumps({**MODEL_OUT, "observations": []})


def _mgr(threshold=3, cooldown=0.2, probe_timeout=5.0) -> TokenBudgetManager:
    m = TokenBudgetManager(BudgetConfig(consecutive_error_threshold=threshold,
                                        circuit_breaker_cooldown_seconds=cooldown,
                                        circuit_breaker_probe_timeout_seconds=probe_timeout))
    m.persist_usage = False
    return m


def _rec(m, status, provider="gemini"):
    m.record_usage(request_id="r", provider=provider, model="gemini-3.5-flash", task_category="t",
                   input_tokens=10, output_tokens=5, status=status)


def _expire_cooldown(m, provider="gemini"):
    m._breakers[breaker_family(provider)].open_until = time.time() - 0.01


# ── counting ──────────────────────────────────────────────────────────────────
@pytest.mark.parametrize("status", ["SUCCESS", "success", "Success", "OK", "ok"])
def test_consecutive_successes_never_open(status):
    m = _mgr()
    for _ in range(200):
        _rec(m, status)
        m.check_request_budget(estimated_input_tokens=1)
    assert m.circuit_state() == "CLOSED" and not m.is_circuit_open


def test_consecutive_failures_open_exactly_at_threshold():
    m = _mgr(threshold=3)
    _rec(m, "ERROR"); _rec(m, "AI_DEGRADED")
    assert m.circuit_state() == "CLOSED"
    m.check_request_budget(estimated_input_tokens=1)
    _rec(m, "rate_limit")
    assert m.circuit_state() == "OPEN"
    with pytest.raises(CircuitBreakerTrippedError, match="ACTIVE"):
        m.check_request_budget(estimated_input_tokens=1)


def test_mixed_success_failure_never_reaches_threshold():
    m = _mgr(threshold=3)
    for _ in range(50):
        _rec(m, "ERROR"); _rec(m, "ERROR"); _rec(m, "SUCCESS")
    assert m.circuit_state() == "CLOSED"


# ── recovery ──────────────────────────────────────────────────────────────────
def test_cooldown_then_half_open_probe_success_closes():
    m = _mgr(threshold=2)
    _rec(m, "ERROR"); _rec(m, "ERROR")
    assert m.circuit_state() == "OPEN"
    _expire_cooldown(m)
    assert m.circuit_state() == "HALF_OPEN"
    m.check_request_budget(estimated_input_tokens=1)          # the single probe
    with pytest.raises(CircuitBreakerTrippedError, match="HALF_OPEN"):
        m.check_request_budget(estimated_input_tokens=1)      # second caller while the probe is in flight
    _rec(m, "SUCCESS")
    assert m.circuit_state() == "CLOSED"
    m.check_request_budget(estimated_input_tokens=1)
    m.check_request_budget(estimated_input_tokens=1)


def test_half_open_probe_failure_reopens_immediately():
    m = _mgr(threshold=2)
    _rec(m, "ERROR"); _rec(m, "ERROR")
    _expire_cooldown(m)
    m.check_request_budget(estimated_input_tokens=1)
    _rec(m, "ERROR")
    assert m.circuit_state() == "OPEN"


def test_real_cooldown_expiry_allows_retry():
    m = _mgr(threshold=1, cooldown=0.05)
    _rec(m, "ERROR")
    assert m.is_circuit_open
    time.sleep(0.12)
    assert not m.is_circuit_open
    m.check_request_budget(estimated_input_tokens=1)


def test_concurrent_half_open_admits_exactly_one_probe():
    m = _mgr(threshold=2)
    _rec(m, "ERROR"); _rec(m, "ERROR")
    _expire_cooldown(m)
    admitted, rejected = [], []
    barrier = threading.Barrier(24)

    def worker():
        barrier.wait()
        try:
            m.check_request_budget(estimated_input_tokens=1)
            admitted.append(1)
        except CircuitBreakerTrippedError:
            rejected.append(1)

    threads = [threading.Thread(target=worker) for _ in range(24)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(10)
    assert len(admitted) == 1 and len(rejected) == 23


def test_stuck_probe_releases_after_timeout():
    m = _mgr(threshold=1, probe_timeout=0.05)
    _rec(m, "ERROR")
    _expire_cooldown(m)
    m.check_request_budget(estimated_input_tokens=1)  # probe taken, caller "crashes" and never reports
    with pytest.raises(CircuitBreakerTrippedError):
        m.check_request_budget(estimated_input_tokens=1)
    time.sleep(0.1)
    m.check_request_budget(estimated_input_tokens=1)  # a new probe is admitted


def test_budget_rejection_does_not_hold_the_probe_slot():
    m = _mgr(threshold=1)
    _rec(m, "ERROR")
    _expire_cooldown(m)
    with pytest.raises(TokenBudgetExceededError):
        m.check_request_budget(estimated_input_tokens=10**9)  # rejected by the size limit, no model call
    m.check_request_budget(estimated_input_tokens=1)          # the probe slot is still free


# ── isolation ─────────────────────────────────────────────────────────────────
def test_one_provider_failure_does_not_block_another():
    m = _mgr(threshold=2)
    _rec(m, "ERROR", provider="gemini_mock"); _rec(m, "ERROR", provider="gemini_mock")
    assert m.circuit_state("gemini_mock") == "OPEN"
    assert m.circuit_state("gemini") == "CLOSED"
    m.check_request_budget(estimated_input_tokens=1, provider="gemini")
    with pytest.raises(CircuitBreakerTrippedError):
        m.check_request_budget(estimated_input_tokens=1, provider="gemini_mock")


def test_deterministic_offline_degradation_is_attributed_to_gemini():
    assert breaker_family("deterministic_offline") == breaker_family("gemini") == breaker_family(None) == "gemini"


def test_reset_clears_breakers_and_daily_counter():
    m = _mgr(threshold=1)
    _rec(m, "ERROR")
    m.reset()
    assert m.circuit_state() == "CLOSED" and m._day_tokens() == 0


def test_global_daily_limit_is_independent_of_bounded_history():
    m = _mgr()
    m.config.global_daily_token_limit = 100
    m.max_records_in_memory = 2
    for _ in range(10):
        _rec(m, "SUCCESS")  # 15 tokens each -> 150 total, only 2 records kept in memory
    assert len(m._usage_records) == 2
    with pytest.raises(TokenBudgetExceededError, match="Global daily"):
        m.check_request_budget(estimated_input_tokens=1)


# ── analyst end to end (fake Gemini client) ───────────────────────────────────
def _analyse(m, script, alert_id):
    a = _alert()
    a.alert_id = alert_id
    client = _Client(script)
    res = AIAnalyst(client=client, enable_live=True, cache=AICache(), budget_manager=m).analyze(a)
    return res, client


def test_analyst_many_successes_keep_breaker_closed():
    m = _mgr(threshold=3)
    for i in range(12):
        res, _ = _analyse(m, [VALID], f"ok-{i}")
        assert res.model_metadata.get("llm_succeeded") is True
    assert m.circuit_state() == "CLOSED"


@pytest.mark.parametrize("exc", [RuntimeError("429 RESOURCE_EXHAUSTED"), TimeoutError("deadline exceeded"),
                                 RuntimeError("503 UNAVAILABLE")])
def test_analyst_failures_trip_then_short_circuit_without_model_call(exc):
    m = _mgr(threshold=2, cooldown=60)
    for i in range(2):
        res, _ = _analyse(m, [exc] * 6, f"bad-{i}")
        assert res.status in ("AI_DEGRADED", "ERROR")
    assert m.circuit_state() == "OPEN"
    res, client = _analyse(m, [VALID], "after-open")
    assert res.status == "AI_DEGRADED" and client.prompts == []  # no model call while OPEN


def test_analyst_invalid_model_output_counts_as_failure():
    m = _mgr(threshold=5)
    res, _ = _analyse(m, ["not json"] * 6, "invalid")
    assert res.model_metadata.get("llm_succeeded") is False
    assert m._consecutive_errors == 1


def test_analyst_half_open_probe_success_recovers():
    m = _mgr(threshold=1, cooldown=60)
    _analyse(m, [RuntimeError("503 UNAVAILABLE")] * 6, "down")
    assert m.circuit_state() == "OPEN"
    _expire_cooldown(m)
    res, client = _analyse(m, [VALID], "probe")
    assert res.model_metadata.get("llm_succeeded") is True and len(client.prompts) == 1
    assert m.circuit_state() == "CLOSED"
