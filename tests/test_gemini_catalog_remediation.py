"""
tests/test_gemini_catalog_remediation.py
Mission 4N.12.3: Gemini Model Catalog Remediation & Authentic Token Telemetry.
Comprehensive verification suite testing:
1. Official Gemini model catalog IDs, display names, and lifecycle states (STABLE, PREVIEW, DEPRECATED, SHUT_DOWN).
2. Explicit rejection of decommissioned models without silent fallback.
3. Authentic SDK usage metadata normalization (input, output, cached, thinking, tool tokens).
4. Cost accounting with pricing table, cached discounts, and UNKNOWN invoiced billing.
5. Provider health states (CONFIGURED, AUTHENTICATED, AVAILABLE, DEGRADED, UNKNOWN).
6. Per-model sliding-window RPM and TPM rate limiters.
7. Outage handling with safe degradation to AI_DEGRADED, event preservation, and strict zero OpenAI calls.
"""

from __future__ import annotations

import time
from typing import Any, Dict
from unittest.mock import MagicMock, patch

import pytest

from soar.llm_providers.base import (
    ModelCapabilities,
    ModelLifecycleState,
    ModelPricing,
    ProviderHealth,
    ProviderHealthState,
    ProviderType,
    TaskType,
    TokenUsage,
)
from soar.llm_providers.gemini_provider import (
    GEMINI_MODEL_CATALOG,
    MODEL_ALIASES,
    GeminiProvider,
)
from soar.llm_providers.mock_provider import MockLLMProvider
from soar.model_router import (
    DEFAULT_TASK_POLICIES,
    ModelRouter,
)
from soar.token_budget import (
    BudgetConfig,
    CircuitBreakerTrippedError,
    RateLimitExceededError,
    TokenBudgetExceededError,
    TokenBudgetManager,
    TokenUsageRecord,
)


# ==============================================================================
# 1. Official Model Catalog & Lifecycle Tests
# ==============================================================================

def test_official_gemini_catalog_contains_exact_production_models():
    """Gemini model migration (2026-11-26): the operational models carry Google's "Stable" badge; the 2.5 family is
    DEPRECATED (generateContent returns 404 "no longer available to new users" for this project's key; 2.5-flash and
    2.5-pro shut down 2026-12-01). Evidence: reports/gemini-model-migration/evidence/02_model_probe.json."""
    for m, tier in (("models/gemini-3.8-flash", "high"), ("models/gemini-3.6-flash", "medium"),
                    ("models/gemini-3.5-flash-lite", "fast"), ("models/gemini-3.1-flash-lite", "fast")):
        assert GEMINI_MODEL_CATALOG[m].lifecycle_state == ModelLifecycleState.STABLE
        assert GEMINI_MODEL_CATALOG[m].tier == tier
        assert GEMINI_MODEL_CATALOG[m].context_window >= 1048576
    for m in ("models/gemini-2.5-flash", "models/gemini-2.5-flash-lite", "models/gemini-2.5-pro",
              "models/gemini-3.5-flash", "models/gemini-3.7-flash"):
        assert GEMINI_MODEL_CATALOG[m].lifecycle_state == ModelLifecycleState.DEPRECATED
    # Gemini 4 family: listed but not badged Stable (and quota 0 on the Free Tier) -> PREVIEW, never a default
    for m in ("models/gemini-4-argon", "models/gemini-4-carbon", "models/gemini-4-neon", "models/gemini-4-hydrogen"):
        assert GEMINI_MODEL_CATALOG[m].lifecycle_state == ModelLifecycleState.PREVIEW


def test_decommissioned_models_explicitly_marked_shut_down():
    """Verify legacy and retired models are recognized as SHUT_DOWN."""
    retired_models = [
        "models/gemini-1.0-pro",
        "models/gemini-pro",
        "models/gemini-1.5-pro",
        "models/gemini-1.5-flash",
        "models/gemini-1.5-flash-8b",
        "models/gemini-2.0-flash",
        "models/gemini-2.0-flash-lite",
        "models/gemini-2.0-pro-exp-02-05",
    ]
    for m in retired_models:
        assert m in GEMINI_MODEL_CATALOG
        assert GEMINI_MODEL_CATALOG[m].lifecycle_state == ModelLifecycleState.SHUT_DOWN


def test_live_verified_models_are_stable_not_synthetic():
    """Models answered by generateContent for this key (4N.33: 2026-11-22; migration: 2026-11-26) are real and
    STABLE. gemini-3.5-flash has since been removed from AI Studio (auto-routed to 3.6-flash) -> DEPRECATED."""
    for model_id in ("models/gemini-3.5-flash-lite", "models/gemini-3.1-flash-lite"):
        assert model_id in GEMINI_MODEL_CATALOG
        assert GEMINI_MODEL_CATALOG[model_id].lifecycle_state == ModelLifecycleState.STABLE
        assert "synthetic" not in GEMINI_MODEL_CATALOG[model_id].display_name.lower()
    assert GEMINI_MODEL_CATALOG["models/gemini-3.5-flash"].lifecycle_state == ModelLifecycleState.DEPRECATED


def test_validate_model_availability_rejects_shut_down_models():
    """Provider availability check must reject decommissioned/retired models."""
    provider = GeminiProvider(api_key="AIzaSyDummyKeyForTestingPurposes123")
    for shut_down_model in [
        "models/gemini-1.0-pro",
        "models/gemini-pro",
        "models/gemini-2.0-flash",
        "models/gemini-2.0-flash-lite",
        "models/gemini-1.5-pro",
    ]:
        is_avail, reason = provider.validate_model_availability(shut_down_model)
        assert is_avail is False
        assert "shut down" in reason.lower()


def test_validate_model_availability_rejects_deprecated_models(monkeypatch):
    """Provider availability check must reject models whose lifecycle is DEPRECATED (logic giữ nguyên;
    dùng entry catalog tạm vì không còn model thật nào đang ở trạng thái DEPRECATED)."""
    from dataclasses import replace
    deprecated = replace(GEMINI_MODEL_CATALOG["models/gemini-3.5-flash"], model_id="models/gemini-test-deprecated",
                         lifecycle_state=ModelLifecycleState.DEPRECATED)
    monkeypatch.setitem(GEMINI_MODEL_CATALOG, "models/gemini-test-deprecated", deprecated)
    provider = GeminiProvider(api_key="AIzaSyDummyKeyForTestingPurposes123")
    is_avail, reason = provider.validate_model_availability("models/gemini-test-deprecated")
    assert is_avail is False
    assert "deprecated" in reason.lower()


def test_validate_model_availability_rejects_unknown_models():
    """Provider availability check must reject uncataloged models."""
    provider = GeminiProvider(api_key="AIzaSyDummyKeyForTestingPurposes123")
    is_avail, reason = provider.validate_model_availability("models/gemini-nonexistent-model")
    assert is_avail is False
    assert "not present in the official gemini catalog" in reason.lower()


def test_validate_model_availability_accepts_stable_models():
    """Provider availability check accepts verified official stable models."""
    provider = GeminiProvider(api_key="AIzaSyDummyKeyForTestingPurposes123")
    for model_id in ["models/gemini-3.8-flash", "models/gemini-3.6-flash", "models/gemini-3.5-flash-lite",
                     "models/gemini-3.1-flash-lite"]:
        is_avail, reason = provider.validate_model_availability(model_id)
        assert is_avail is True
        assert reason == "Available"
    for model_id in ["models/gemini-2.5-flash", "models/gemini-2.5-flash-lite", "models/gemini-2.5-pro"]:
        is_avail, reason = provider.validate_model_availability(model_id)
        assert is_avail is False and "deprecated" in reason.lower()


# ==============================================================================
# 2. Authentic Token Usage Accounting Tests
# ==============================================================================

def test_token_usage_dataclass_fields_and_no_double_counting():
    """Verify TokenUsage fields and that cached/thinking tokens do not double-count."""
    usage = TokenUsage(
        input_tokens=1000,
        output_tokens=250,
        cached_tokens=400,
        thinking_tokens=100,
        tool_use_prompt_tokens=50,
        is_estimated=False,
        usage_source="provider_metadata",
        model_id="models/gemini-2.0-flash",
    )
    # Total tokens is prompt tokens + candidate tokens
    assert usage.total_tokens == 1250
    assert usage.cached_tokens == 400
    assert usage.thinking_tokens == 100
    assert usage.usage_source == "provider_metadata"
    assert usage.is_estimated is False
    assert usage.actual_invoiced_billing == "UNKNOWN"

    d = usage.to_dict()
    assert d["input_tokens"] == 1000
    assert d["output_tokens"] == 250
    assert d["cached_tokens"] == 400
    assert d["thinking_tokens"] == 100
    assert d["total_tokens"] == 1250


def test_gemini_provider_parses_sdk_usage_metadata():
    """Verify provider parses Google SDK usage_metadata dictionary accurately."""
    provider = GeminiProvider(api_key="AIzaSyDummyKeyForTestingPurposes123")

    mock_response = MagicMock()
    mock_response.content = "Investigation complete: suspicious activity verified."
    mock_response.usage_metadata = {
        "input_tokens": 1200,
        "output_tokens": 300,
        "total_tokens": 1500,
        "cached_content_token_count": 500,
        "thoughts_token_count": 80,
        "tool_use_prompt_token_count": 40,
    }

    mock_client = MagicMock()
    mock_client.invoke.return_value = mock_response

    with patch.object(provider, "_get_langchain_client", return_value=mock_client):
        res = provider.generate(
            prompt="Investigate alert #101",
            model="models/gemini-3.8-flash",
        )

    assert res.status == "SUCCESS"
    assert res.usage.input_tokens == 1200
    assert res.usage.output_tokens == 300
    assert res.usage.total_tokens == 1500
    assert res.usage.cached_tokens == 500
    assert res.usage.thinking_tokens == 80
    assert res.usage.tool_use_prompt_tokens == 40
    assert res.usage.is_estimated is False
    assert res.usage.usage_source == "provider_metadata"
    assert res.usage.actual_invoiced_billing == "UNKNOWN"


def test_gemini_provider_falls_back_to_local_estimation_when_metadata_missing():
    """Verify provider marks is_estimated=True when SDK returns no usage_metadata."""
    provider = GeminiProvider(api_key="AIzaSyDummyKeyForTestingPurposes123")

    mock_response = MagicMock()
    mock_response.content = "Response content for estimation test."
    mock_response.usage_metadata = None

    mock_client = MagicMock()
    mock_client.invoke.return_value = mock_response

    with patch.object(provider, "_get_langchain_client", return_value=mock_client):
        res = provider.generate(
            prompt="Estimate tokens for this prompt",
            model="models/gemini-3.5-flash-lite",
        )

    assert res.status == "SUCCESS"
    assert res.usage.is_estimated is True
    assert res.usage.usage_source == "local_estimation"
    assert res.usage.input_tokens > 0
    assert res.usage.output_tokens > 0
    assert res.usage.cached_tokens == 0
    assert res.usage.thinking_tokens == 0


# ==============================================================================
# 3. Cost Accounting & Versioned Pricing Tests
# ==============================================================================

def test_model_pricing_schedule_and_cached_discount():
    """Pricing re-verified 2026-11-26 (ai.google.dev/gemini-api/docs/pricing, standard paid tier). No cached-input
    price is recorded for 3.5-flash-lite, so cached tokens are charged at the full input rate (upper bound)."""
    caps = GEMINI_MODEL_CATALOG["models/gemini-3.5-flash-lite"]
    assert caps.pricing is not None
    assert caps.pricing.input_cost_per_1m_usd == 0.30
    assert caps.pricing.output_cost_per_1m_usd == 2.50
    assert caps.pricing.cached_input_cost_per_1m_usd == 0.0
    assert caps.pricing.currency == "USD"
    assert caps.pricing.billing_status == "UNKNOWN"
    # 500k uncached @0.30 = 0.15 ; 500k cached @0.30 (unpublished -> full rate) = 0.15 ; 100k out @2.50 = 0.25
    cost = caps.estimate_cost(input_tokens=1_000_000, output_tokens=100_000, cached_tokens=500_000)
    assert cost == 0.55
    # a retired alias with no published price has no pricing object (cost is never invented)
    assert GEMINI_MODEL_CATALOG["models/gemini-3.5-flash"].pricing is None


# ==============================================================================
# 4. Provider Health State Lifecycle Tests
# ==============================================================================

def test_provider_health_unconfigured_yields_unknown_state():
    """When API key is completely absent, state must be UNKNOWN, not crashing."""
    provider = GeminiProvider(api_key=None)
    with patch.dict("os.environ", {}, clear=True):
        provider.api_key = None
        health = provider.health_check()
        assert health.health_state == ProviderHealthState.UNKNOWN
        assert health.is_healthy is False
        assert health.is_authenticated is False
        assert health.is_available is False
        assert "not configured" in health.status_detail.lower()


def test_provider_health_malformed_key_yields_degraded_state():
    """When API key is malformed or invalid format, state must be DEGRADED."""
    provider = GeminiProvider(api_key="short")
    health = provider.health_check()
    assert health.health_state == ProviderHealthState.DEGRADED
    assert health.is_healthy is False
    assert health.is_available is False
    assert "invalid" in health.status_detail.lower()


def test_provider_health_valid_key_yields_configured_state_without_inference():
    """When API key is formatted properly, state is CONFIGURED and live availability is NOT VERIFIED without live probe."""
    valid_key = "AIzaSyDummyKeyLongEnoughToPassFormatCheck12345"
    provider = GeminiProvider(api_key=valid_key)

    with patch.object(provider, "_get_langchain_client") as mock_client:
        health = provider.health_check()
        # Ensure zero inference client invocations occurred
        mock_client.assert_not_called()

    assert health.health_state == ProviderHealthState.CONFIGURED
    assert health.is_healthy is False
    assert health.is_authenticated is False
    assert health.is_available is False
    assert "not verified" in health.status_detail.lower()
    # Verify raw secret is never leaked
    assert valid_key not in health.status_detail
    assert "****2345" in health.status_detail
    assert "AIza" not in health.status_detail  # key prefix never exposed (migration 2026-11-26)


# ==============================================================================
# 5. Per-Model Sliding-Window Rate Limiting Tests
# ==============================================================================

def test_sliding_window_rpm_limiter_blocks_burst():
    """Verify rate limiter trips when exceeding configured RPM limit within 60 seconds."""
    mgr = TokenBudgetManager(
        config=BudgetConfig(
            model_rpm_limits={"models/gemini-1.5-pro": 3},
        )
    )

    # 3 requests allowed
    for i in range(3):
        mgr.check_rate_limits("models/gemini-1.5-pro", estimated_tokens=100)
        mgr.record_usage(
            request_id=f"req-{i}",
            provider="gemini",
            model="models/gemini-1.5-pro",
            task_category="complex_investigation",
            input_tokens=100,
            output_tokens=50,
        )

    # 4th request must trip RPM rate limit
    with pytest.raises(RateLimitExceededError, match="Sliding-window RPM limit reached"):
        mgr.check_rate_limits("models/gemini-1.5-pro", estimated_tokens=100)


def test_sliding_window_tpm_limiter_blocks_token_spike():
    """Verify rate limiter trips when token count exceeds TPM limit within window."""
    mgr = TokenBudgetManager(
        config=BudgetConfig(
            model_tpm_limits={"models/gemini-2.0-flash": 1000},
        )
    )

    # Record 800 tokens
    mgr.record_usage(
        request_id="req-1",
        provider="gemini",
        model="models/gemini-2.0-flash",
        task_category="triage",
        input_tokens=600,
        output_tokens=200,
    )

    # Request with 300 estimated tokens (800 + 300 = 1100 > 1000) must breach TPM limit
    with pytest.raises(RateLimitExceededError, match="Sliding-window TPM limit would be breached"):
        mgr.check_rate_limits("models/gemini-2.0-flash", estimated_tokens=300)


# ==============================================================================
# 6. Model Router Lifecycle Enforcement & Outage Degradation Tests
# ==============================================================================

def test_router_rejects_shut_down_model_and_degrades_to_ai_degraded():
    """Router must never silently map an unavailable model; it must degrade to AI_DEGRADED."""
    router = ModelRouter(primary_provider=ProviderType.GEMINI, enable_fallback=True)
    # Give router a gemini provider with dummy key
    router.providers[ProviderType.GEMINI] = GeminiProvider(api_key="AIzaSyDummyKeyFormatValid123456")

    res = router.execute_task(
        task_type=TaskType.SIMPLE_TRIAGE,
        prompt="Analyze triage with shut-down model",
        override_model="models/gemini-1.0-pro",  # Decommissioned model
    )

    assert res.status == "AI_DEGRADED"
    assert res.fallback_used is True
    assert "shut down" in res.error_message.lower()
    # AI-02 / ADR-34: no model answered, so the placeholder abstains instead of asserting a verdict
    assert res.structured_data["classification"] == "INSUFFICIENT_EVIDENCE" and res.structured_data["confidence"] == 0.0
    assert "QUEUE_FOR_RETRY" in res.structured_data["recommended_actions"]


def test_router_rejects_deprecated_model_and_degrades_to_ai_degraded(monkeypatch):
    """Router must reject deprecated models without silent substitution."""
    from dataclasses import replace
    deprecated = replace(GEMINI_MODEL_CATALOG["models/gemini-3.5-flash"], lifecycle_state=ModelLifecycleState.DEPRECATED)
    monkeypatch.setitem(GEMINI_MODEL_CATALOG, "models/gemini-3.5-flash", deprecated)
    router = ModelRouter(primary_provider=ProviderType.GEMINI, enable_fallback=True)
    router.providers[ProviderType.GEMINI] = GeminiProvider(api_key="AIzaSyDummyKeyFormatValid123456")

    res = router.execute_task(
        task_type=TaskType.SIMPLE_TRIAGE,
        prompt="Analyze triage with deprecated model",
        override_model="models/gemini-3.5-flash",
    )

    assert res.status == "AI_DEGRADED"
    assert res.fallback_used is True
    assert "deprecated" in res.error_message.lower()


def test_router_health_reports_operational_health_states():
    """Verify router get_provider_health returns structured health states."""
    router = ModelRouter(mock_mode=True)
    health = router.get_provider_health()

    assert "mock" in health
    assert health["mock"]["health_state"] == "AVAILABLE"
    assert health["mock"]["is_healthy"] is True

    # OpenAI must remain explicitly disabled
    assert "openai" in health
    assert health["openai"]["health_state"] == "DEGRADED"
    assert health["openai"]["is_healthy"] is False
    assert "disabled" in health["openai"]["status_detail"].lower()


def test_summary_metrics_reports_authentic_vs_estimated_and_unknown_billing():
    """Summary metrics must distinctly break down authentic vs estimated tokens."""
    mgr = TokenBudgetManager()

    # Record 1 authentic call
    mgr.record_usage(
        request_id="auth-1",
        provider="gemini",
        model="models/gemini-2.0-flash",
        task_category="investigation",
        input_tokens=500,
        output_tokens=150,
        cached_tokens=200,
        thinking_tokens=50,
        is_estimated=False,
        usage_source="provider_metadata",
    )

    # Record 1 estimated call
    mgr.record_usage(
        request_id="est-1",
        provider="gemini",
        model="models/gemini-2.0-flash",
        task_category="investigation",
        input_tokens=300,
        output_tokens=100,
        is_estimated=True,
        usage_source="local_estimation",
    )

    metrics = mgr.get_summary_metrics()
    assert metrics["total_tokens"] == 1050
    assert metrics["authentic_input_tokens"] == 500
    assert metrics["authentic_output_tokens"] == 150
    assert metrics["authentic_total_tokens"] == 650
    assert metrics["estimated_input_tokens"] == 300
    assert metrics["estimated_output_tokens"] == 100
    assert metrics["cached_tokens"] == 200
    assert metrics["thinking_tokens"] == 50
    assert metrics["actual_invoiced_billing"] == "UNKNOWN"
    assert "Google Cloud Console" in metrics["actual_invoiced_billing_note"]
