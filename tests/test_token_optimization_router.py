"""
tests/test_token_optimization_router.py
Verification suite for Gemini-Exclusive Model Router:
- 14 Task Categories mapped to appropriate Gemini model tiers (fast, medium, high)
- Deterministic short-circuits for JSON extraction, MITRE mapping, normalization
- Controlled graceful degradation to AI_DEGRADED on Gemini rate limit or outage
- Zero OpenAI calls: OpenAI provider is strictly disabled and rejected
- Model resolution and capability matching
"""

from __future__ import annotations

import pytest

from soar.llm_providers.base import (
    ProviderType,
    TaskType,
)
from soar.llm_providers.mock_provider import MockLLMProvider
from soar.model_router import (
    DEFAULT_TASK_POLICIES,
    ModelRouter,
)


@pytest.fixture
def mock_gemini():
    provider = MockLLMProvider(default_model="models/gemini-3.5-flash")
    provider.provider_type = ProviderType.GEMINI
    return provider


@pytest.fixture
def test_router(mock_gemini):
    router = ModelRouter(primary_provider=ProviderType.GEMINI, enable_fallback=True)
    router.providers[ProviderType.GEMINI] = mock_gemini
    return router


def test_all_14_task_categories_have_defined_gemini_routing_policies():
    assert len(TaskType) == 14
    for task_type in TaskType:
        assert task_type in DEFAULT_TASK_POLICIES
        policy = DEFAULT_TASK_POLICIES[task_type]
        assert policy.required_tier in ("fast", "medium", "high")
        assert policy.preferred_gemini_model
        assert "gemini" in policy.preferred_gemini_model.lower()
        assert policy.max_output_tokens > 0


def test_triage_and_extraction_tasks_routed_to_gemini_fast_tier(test_router):
    fast_tasks = [
        TaskType.JSON_EXTRACTION,
        TaskType.NORMALIZATION_ASSIST,
        TaskType.ALERT_CLASSIFICATION,
        TaskType.SIMPLE_TRIAGE,
    ]
    for task in fast_tasks:
        policy = DEFAULT_TASK_POLICIES[task]
        assert policy.required_tier == "fast"
        gemini_model = test_router.resolve_model_for_task(task, ProviderType.GEMINI)
        assert "flash" in gemini_model.lower()


def test_complex_investigation_tasks_routed_to_gemini_high_tier(test_router):
    high_tasks = [
        TaskType.COMPLEX_INVESTIGATION,
        TaskType.MULTI_EVENT_CORRELATION,
        TaskType.ROOT_CAUSE_ANALYSIS,
        TaskType.ARCHITECTURE_ANALYSIS,
        TaskType.ENGINEERING_CODE_REVIEW,
        TaskType.SECURITY_CRITICAL_REASONING,
    ]
    for task in high_tasks:
        policy = DEFAULT_TASK_POLICIES[task]
        assert policy.required_tier == "high"
        assert policy.max_output_tokens >= 1500
        gemini_model = test_router.resolve_model_for_task(task, ProviderType.GEMINI)
        assert "gemini" in gemini_model.lower()


def test_router_executes_task_successfully_on_gemini(test_router, mock_gemini):
    res = test_router.execute_task(
        task_type=TaskType.SIMPLE_TRIAGE,
        prompt="Analyze triage",
    )
    assert res.status == "SUCCESS"
    assert res.fallback_used is False
    assert mock_gemini.call_count == 1


def test_router_deterministic_short_circuit_json_extraction(test_router, mock_gemini):
    prompt = '```json\n{"status": "ok", "alert_type": "waf_xss"}\n```'
    res = test_router.execute_task(
        task_type=TaskType.JSON_EXTRACTION,
        prompt=prompt,
    )
    assert res.status == "SUCCESS"
    assert res.provider == "deterministic"
    assert res.usage.total_tokens == 0
    assert res.structured_data["alert_type"] == "waf_xss"
    assert mock_gemini.call_count == 0  # Zero LLM tokens spent


def test_router_deterministic_short_circuit_mitre_mapping(test_router, mock_gemini):
    prompt = "Analyze WAF rule match 941100 XSS script tag injection"
    res = test_router.execute_task(
        task_type=TaskType.MITRE_MAPPING,
        prompt=prompt,
    )
    assert res.status == "SUCCESS"
    assert res.provider == "deterministic"
    assert res.usage.total_tokens == 0
    assert mock_gemini.call_count == 0


def test_router_degrades_to_ai_degraded_on_gemini_outage_without_openai(test_router, mock_gemini):
    mock_gemini.simulate_failure = "rate_limit"

    res = test_router.execute_task(
        task_type=TaskType.COMPLEX_INVESTIGATION,
        prompt="Deep investigation during Gemini outage",
    )
    assert res.status == "AI_DEGRADED"
    assert res.fallback_used is True
    assert res.provider == "deterministic_offline"
    assert res.model == "deterministic-offline-fallback"
    assert res.usage.total_tokens == 0
    assert mock_gemini.call_count == 1
    # Verify no OpenAI provider exists or was called
    assert test_router.get_provider(ProviderType.OPENAI) is None


def test_setting_primary_provider_to_openai_is_strictly_prohibited(test_router):
    with pytest.raises(ValueError, match="OpenAI GPT is disabled"):
        test_router.set_primary_provider(ProviderType.OPENAI)

    with pytest.raises(ValueError, match="OpenAI GPT is disabled"):
        test_router.execute_task(
            task_type=TaskType.SIMPLE_TRIAGE,
            prompt="Test prompt",
            override_provider=ProviderType.OPENAI,
        )


def test_provider_health_reports_gemini_and_explicitly_disabled_openai(test_router):
    health = test_router.get_provider_health()
    assert "gemini" in health
    assert health["gemini"]["is_healthy"] is True
    assert "openai" in health
    assert health["openai"]["is_healthy"] is False
    assert "disabled" in health["openai"]["status_detail"].lower()
