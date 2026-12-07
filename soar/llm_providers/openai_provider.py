"""
soar/llm_providers/openai_provider.py
Mission: Gemini-Exclusive Token Optimization.
ARCHIVED / DEPRECATED: OpenAI GPT provider is strictly disabled for operational inference.
Google Gemini is the exclusive operational LLM provider in SOC-AIsoar-HybridRAG.
This stub exists only for architectural reference and to reject accidental operational invocation.
"""

from __future__ import annotations

import logging
from typing import Any, Dict, Optional

from .base import (
    BaseLLMProvider,
    LLMResponse,
    ModelCapabilities,
    ProviderHealth,
    ProviderType,
    TokenUsage,  # noqa: F401  (re-exported)
)

logger = logging.getLogger("soar.llm.openai")

OPENAI_MODEL_CATALOG: Dict[str, ModelCapabilities] = {
    "gpt-4o-mini": ModelCapabilities(
        model_id="gpt-4o-mini",
        provider=ProviderType.OPENAI,
        context_window=128000,
        supports_structured_output=True,
        supports_system_instruction=True,
        supports_tool_calling=True,
        cost_per_1m_input_usd=0.15,
        cost_per_1m_output_usd=0.60,
        tier="fast",
    ),
    "gpt-4o": ModelCapabilities(
        model_id="gpt-4o",
        provider=ProviderType.OPENAI,
        context_window=128000,
        supports_structured_output=True,
        supports_system_instruction=True,
        supports_tool_calling=True,
        cost_per_1m_input_usd=2.50,
        cost_per_1m_output_usd=10.00,
        tier="high",
    ),
}


class OpenAIProvider(BaseLLMProvider):
    """
    Disabled / Archived provider integration for OpenAI GPT models.
    Operational LLM inference in SOC-AIsoar-HybridRAG is exclusively performed by Google Gemini.
    """

    def __init__(
        self,
        api_key: Optional[str] = None,
        default_model: str = "gpt-4o-mini",
        config: Optional[Dict[str, Any]] = None,
    ) -> None:
        super().__init__(
            provider_type=ProviderType.OPENAI,
            api_key=None,
            default_model=default_model,
            config=config or {},
        )

    def get_capabilities(self, model: str) -> Optional[ModelCapabilities]:
        return OPENAI_MODEL_CATALOG.get(model)

    def count_tokens(self, text: str, model: Optional[str] = None) -> int:
        return max(1, len(text) // 4) if text else 0

    def health_check(self) -> ProviderHealth:
        return ProviderHealth(
            provider=ProviderType.OPENAI,
            is_healthy=False,
            is_authenticated=False,
            latency_ms=0.0,
            status_detail="Disabled: Google Gemini is the exclusive operational LLM provider.",
            available_models=[],
        )

    def generate(
        self,
        prompt: str,
        system_instruction: Optional[str] = None,
        model: Optional[str] = None,
        temperature: float = 0.1,
        max_tokens: Optional[int] = None,
        **kwargs: Any,
    ) -> LLMResponse:
        raise RuntimeError(
            "Operational inference via OpenAI GPT is strictly prohibited. "
            "Google Gemini is the exclusive operational LLM provider in SOC-AIsoar-HybridRAG."
        )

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
        raise RuntimeError(
            "Operational inference via OpenAI GPT is strictly prohibited. "
            "Google Gemini is the exclusive operational LLM provider in SOC-AIsoar-HybridRAG."
        )
