"""
soar/llm_providers package
Multi-provider LLM abstraction layer for Gemini, OpenAI GPT, and Mock providers.
"""

from .base import (
    BaseLLMProvider,
    LLMResponse,
    ModelCapabilities,
    ProviderHealth,
    ProviderType,
    TaskType,
    TokenUsage,
)
from .gemini_provider import GeminiProvider, GEMINI_MODEL_CATALOG
from .openai_provider import OpenAIProvider, OPENAI_MODEL_CATALOG
from .mock_provider import MockLLMProvider

__all__ = [
    "BaseLLMProvider",
    "LLMResponse",
    "ModelCapabilities",
    "ProviderHealth",
    "ProviderType",
    "TaskType",
    "TokenUsage",
    "GeminiProvider",
    "GEMINI_MODEL_CATALOG",
    "OpenAIProvider",
    "OPENAI_MODEL_CATALOG",
    "MockLLMProvider",
]
