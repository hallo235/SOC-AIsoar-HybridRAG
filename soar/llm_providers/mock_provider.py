"""
soar/llm_providers/mock_provider.py
Mission: Token Optimization & Intelligent Model Routing.
Deterministic Mock Provider for isolated testing, offline development,
and simulated adversarial / provider failure verification without external network dependency.
"""

from __future__ import annotations

import json
import time
from typing import Any, Dict, List, Optional

from .base import (
    BaseLLMProvider,
    LLMResponse,
    ModelCapabilities,
    ModelLifecycleState,
    ModelPricing,
    ProviderHealth,
    ProviderHealthState,
    ProviderType,
    TokenUsage,
)


class MockLLMProvider(BaseLLMProvider):
    """Deterministic Mock Provider for testing and offline fallback validation."""

    def __init__(
        self,
        default_model: str = "mock-fast-model",
        config: Optional[Dict[str, Any]] = None,
    ) -> None:
        super().__init__(
            provider_type=ProviderType.MOCK,
            api_key="mock-api-key",
            default_model=default_model,
            config=config or {},
        )
        self.simulate_failure: Optional[str] = None  # "rate_limit", "timeout", "auth_error", "bad_json"
        self.latency_simulation_ms: float = 1.0
        self.call_count: int = 0
        self.history: List[Dict[str, Any]] = []

    def get_capabilities(self, model: str) -> Optional[ModelCapabilities]:
        return ModelCapabilities(
            model_id=model or self.default_model or "mock-fast-model",
            provider=ProviderType.MOCK,
            context_window=128000,
            supports_structured_output=True,
            supports_system_instruction=True,
            cost_per_1m_input_usd=0.01,
            cost_per_1m_output_usd=0.02,
            tier="fast",
        )

    def count_tokens(self, text: str, model: Optional[str] = None) -> int:
        if not text:
            return 0
        return max(1, int(len(text) / 4.0))

    def health_check(self) -> ProviderHealth:
        if self.simulate_failure == "auth_error":
            return ProviderHealth(
                provider=ProviderType.MOCK,
                is_healthy=False,
                is_authenticated=False,
                health_state=ProviderHealthState.DEGRADED,
                status_detail="Simulated Authentication Failure",
            )
        return ProviderHealth(
            provider=ProviderType.MOCK,
            is_healthy=True,
            is_authenticated=True,
            health_state=ProviderHealthState.AVAILABLE,
            latency_ms=self.latency_simulation_ms,
            status_detail="Operational (Mock)",
            available_models=["mock-fast-model", "mock-high-model"],
        )

    def _check_simulation(self) -> None:
        if self.simulate_failure == "rate_limit":
            raise RuntimeError("429 ResourceExhausted: Mock Rate Limit Exceeded")
        elif self.simulate_failure == "timeout":
            raise TimeoutError("Deadline Exceeded: Mock Provider Request Timed Out (504)")
        elif self.simulate_failure == "auth_error":
            raise PermissionError("401 Unauthorized: Invalid API Key")

    def generate(
        self,
        prompt: str,
        system_instruction: Optional[str] = None,
        model: Optional[str] = None,
        temperature: float = 0.1,
        max_tokens: Optional[int] = None,
        **kwargs: Any,
    ) -> LLMResponse:
        self.call_count += 1
        self._check_simulation()
        target_model = model or self.default_model or "mock-fast-model"

        in_tok = self.count_tokens(prompt, target_model) + (self.count_tokens(system_instruction, target_model) if system_instruction else 0)
        content = "Synthetic Mock AI response summarizing threat intelligence and investigative reasoning."
        out_tok = self.count_tokens(content, target_model)

        usage = TokenUsage(
            input_tokens=in_tok,
            output_tokens=out_tok,
            total_tokens=in_tok + out_tok,
            is_estimated=False,
        )

        res = LLMResponse(
            content=content,
            provider=ProviderType.MOCK.value,
            model=target_model,
            usage=usage,
            latency_ms=self.latency_simulation_ms,
            estimated_cost_usd=0.0001,
        )
        self.history.append({"prompt": prompt, "model": target_model, "usage": usage.to_dict()})
        return res

    def generate_structured(
        self,
        prompt: str,
        schema: Dict[str, Any],
        system_instruction: Optional[str] = None,
        model: Optional[str] = None,
        temperature: float = 0.1,
        max_tokens: Optional[int] = None,
        **kwargs: Any,
    ) -> LLMResponse:
        self.call_count += 1
        self._check_simulation()
        target_model = model or self.default_model or "mock-fast-model"

        if self.simulate_failure == "bad_json":
            return LLMResponse(
                content="THIS IS NOT VALID JSON {malformed",
                structured_data=None,
                provider=ProviderType.MOCK.value,
                model=target_model,
                status="ERROR",
                error_message="Invalid JSON payload returned",
            )

        # Build schema-conforming response
        structured_data = {
            "alert_summary": "[Mock Analysis] Investigated alert with high confidence.",
            "classification": "SECURITY_INCIDENT",
            "severity": "HIGH",
            "confidence": 0.92,
            "attack_type": "SQL_INJECTION",
            "mitre_techniques": ["T1190"],
            "playbook_id": "WAF-001",
            "observations": [{"statement": "Matched union select pattern", "evidence_refs": ["ev-1"]}],
            "inferences": [{"statement": "Attacker probe indicates web application scanning", "evidence_refs": ["ev-1"], "uncertainty": "low"}],
            "recommendations": [{"action": "BLOCK_IP", "reason": "Repeated malicious injections", "risk": "LOW", "requires_approval": True}],
            "uncertainties": [],
            "missing_information": [],
            "limitations": ["Mock execution mode"],
            "requires_human_review": True,
            "executed": False,
        }

        content_str = json.dumps(structured_data)
        in_tok = self.count_tokens(prompt, target_model)
        out_tok = self.count_tokens(content_str, target_model)

        usage = TokenUsage(
            input_tokens=in_tok,
            output_tokens=out_tok,
            total_tokens=in_tok + out_tok,
            is_estimated=False,
        )

        res = LLMResponse(
            content=content_str,
            structured_data=structured_data,
            provider=ProviderType.MOCK.value,
            model=target_model,
            usage=usage,
            latency_ms=self.latency_simulation_ms,
            estimated_cost_usd=0.0001,
        )
        self.history.append({"prompt": prompt, "model": target_model, "usage": usage.to_dict()})
        return res
