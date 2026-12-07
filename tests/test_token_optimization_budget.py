"""
tests/test_token_optimization_budget.py
Verification suite for Token Budget Governance and Circuit Breaker:
- Per-request input token limits
- Per-investigation token and call count caps
- Circuit breaker trip on consecutive errors & recovery
- Cost calculation and summary metrics aggregation
- Thread-safe usage recording
"""

from __future__ import annotations

import time
import pytest

from soar.token_budget import (
    BudgetConfig,
    CircuitBreakerTrippedError,
    TokenBudgetExceededError,
    TokenBudgetManager,
)


@pytest.fixture
def budget_manager():
    config = BudgetConfig(
        max_input_tokens_per_request=2000,
        max_output_tokens_per_request=1000,
        max_tokens_per_investigation=5000,
        max_calls_per_investigation=3,
        consecutive_error_threshold=3,
        circuit_breaker_cooldown_seconds=1.0,
    )
    return TokenBudgetManager(config=config)


def test_request_budget_allows_valid_input(budget_manager):
    # Should not raise
    budget_manager.check_request_budget(estimated_input_tokens=1500, investigation_id="inv-1")


def test_request_budget_rejects_excessive_input(budget_manager):
    with pytest.raises(TokenBudgetExceededError) as exc_info:
        budget_manager.check_request_budget(estimated_input_tokens=2500, investigation_id="inv-1")
    assert "exceeds maximum request budget" in str(exc_info.value)


def test_investigation_call_count_cap(budget_manager):
    inv_id = "inv-call-cap"
    # Make 3 valid calls
    for i in range(3):
        budget_manager.check_request_budget(estimated_input_tokens=500, investigation_id=inv_id)
        budget_manager.record_usage(
            request_id=f"req-{i}",
            provider="gemini",
            model="gemini-3.5-flash",
            task_category="simple_triage",
            input_tokens=500,
            output_tokens=200,
            investigation_id=inv_id,
        )

    # 4th call should be blocked
    with pytest.raises(TokenBudgetExceededError) as exc_info:
        budget_manager.check_request_budget(estimated_input_tokens=500, investigation_id=inv_id)
    assert "exceeded max LLM calls" in str(exc_info.value)


def test_investigation_token_budget_cap(budget_manager):
    inv_id = "inv-token-cap"
    # Record 4500 tokens in first call (within per-investigation limit of 5000)
    budget_manager.record_usage(
        request_id="req-heavy",
        provider="gemini",
        model="gemini-3.5-flash",
        task_category="complex_investigation",
        input_tokens=1500,
        output_tokens=3000,
        investigation_id=inv_id,
    )

    # Next call estimating 600 tokens would exceed 5000 limit (4500 + 600 = 5100 > 5000)
    with pytest.raises(TokenBudgetExceededError) as exc_info:
        budget_manager.check_request_budget(estimated_input_tokens=600, investigation_id=inv_id)
    assert "would exceed max token budget" in str(exc_info.value)


def test_circuit_breaker_trips_after_consecutive_errors(budget_manager):
    assert not budget_manager.is_circuit_open

    # Record 3 consecutive errors (threshold = 3)
    for i in range(3):
        budget_manager.record_usage(
            request_id=f"err-{i}",
            provider="gemini",
            model="gemini-3.5-flash",
            task_category="simple_triage",
            input_tokens=100,
            output_tokens=0,
            status="ERROR",
        )

    assert budget_manager.is_circuit_open

    # Calling check_request_budget should raise CircuitBreakerTrippedError
    with pytest.raises(CircuitBreakerTrippedError) as exc_info:
        budget_manager.check_request_budget(estimated_input_tokens=100)
    assert "Provider circuit breaker is ACTIVE" in str(exc_info.value)

    # Wait for cooldown to expire
    time.sleep(1.1)
    assert not budget_manager.is_circuit_open

    # Now it should allow requests again
    budget_manager.check_request_budget(estimated_input_tokens=100)


def test_success_resets_consecutive_error_counter(budget_manager):
    # Record 2 errors
    budget_manager.record_usage(request_id="e1", provider="gemini", model="m", task_category="t", input_tokens=10, output_tokens=0, status="ERROR")
    budget_manager.record_usage(request_id="e2", provider="gemini", model="m", task_category="t", input_tokens=10, output_tokens=0, status="ERROR")
    assert not budget_manager.is_circuit_open

    # Record 1 success
    budget_manager.record_usage(request_id="s1", provider="gemini", model="m", task_category="t", input_tokens=10, output_tokens=10, status="SUCCESS")

    # Record 2 more errors (consecutive counter was reset to 0, so 2 errors shouldn't trip)
    budget_manager.record_usage(request_id="e3", provider="gemini", model="m", task_category="t", input_tokens=10, output_tokens=0, status="ERROR")
    budget_manager.record_usage(request_id="e4", provider="gemini", model="m", task_category="t", input_tokens=10, output_tokens=0, status="ERROR")
    assert not budget_manager.is_circuit_open


def test_summary_metrics_aggregation(budget_manager):
    budget_manager.record_usage(
        request_id="r1",
        provider="gemini",
        model="models/gemini-3.5-flash",
        task_category="simple_triage",
        input_tokens=100,
        output_tokens=50,
        estimated_cost_usd=0.00003,
        status="SUCCESS",
        latency_ms=120.0,
    )
    budget_manager.record_usage(
        request_id="r2",
        provider="gemini",
        model="models/gemini-3.1-flash-lite",
        task_category="alert_classification",
        input_tokens=200,
        output_tokens=80,
        estimated_cost_usd=0.00002,
        status="SUCCESS",
        latency_ms=80.0,
        fallback_used=False,
    )

    metrics = budget_manager.get_summary_metrics()
    assert metrics["total_requests"] == 2
    assert metrics["total_input_tokens"] == 300
    assert metrics["total_output_tokens"] == 130
    assert metrics["total_tokens"] == 430
    assert metrics["total_estimated_cost_usd"] == pytest.approx(0.00005, abs=1e-6)
    assert metrics["provider_distribution"]["gemini"] == 2
    # Verify dedicated Gemini Quota Governance metrics
    assert metrics["gemini_input_tokens"] == 300
    assert metrics["gemini_output_tokens"] == 130
    assert metrics["gemini_total_tokens"] == 430
    assert "gemini_api_rate_limits" in metrics
    assert "application_token_budget" in metrics
