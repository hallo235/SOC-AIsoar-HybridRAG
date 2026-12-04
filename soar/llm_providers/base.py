"""
soar/llm_providers/base.py
Mission: Token Optimization & Intelligent Model Routing.
Defines provider-neutral abstractions, data structures, and capability interfaces
for Gemini and OpenAI GPT model ecosystems.
"""

from __future__ import annotations

import abc
import enum
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence


class ProviderType(str, enum.Enum):
    GEMINI = "gemini"
    OPENAI = "openai"
    MOCK = "mock"


class ProviderHealthState(str, enum.Enum):
    """Lifecycle health states for LLM providers."""
    CONFIGURED = "CONFIGURED"        # Credentials/configuration provided, awaiting validation
    AUTHENTICATED = "AUTHENTICATED"  # Credentials verified format/authorization
    AVAILABLE = "AVAILABLE"          # Active, healthy, ready to serve inference
    DEGRADED = "DEGRADED"            # Circuit breaker active, rate limited, or quota exhausted
    UNKNOWN = "UNKNOWN"              # Uninitialized or unconfigured


class ModelLifecycleState(str, enum.Enum):
    """Lifecycle status according to official Google Gemini API catalog."""
    STABLE = "STABLE"          # Production General Availability (GA)
    PREVIEW = "PREVIEW"        # Experimental or Preview model
    DEPRECATED = "DEPRECATED"  # Deprecated by provider, migration recommended
    SHUT_DOWN = "SHUT_DOWN"    # Decommissioned/terminated by provider; reject execution


class TaskType(str, enum.Enum):
    JSON_EXTRACTION = "json_extraction"
    NORMALIZATION_ASSIST = "normalization_assist"
    ALERT_CLASSIFICATION = "alert_classification"
    SEVERITY_CLASSIFICATION = "severity_classification"
    MITRE_MAPPING = "mitre_mapping"
    SHORT_SUMMARIZATION = "short_summarization"
    SIMPLE_TRIAGE = "simple_triage"
    EVIDENCE_SYNTHESIS = "evidence_synthesis"
    COMPLEX_INVESTIGATION = "complex_investigation"
    MULTI_EVENT_CORRELATION = "multi_event_correlation"
    ROOT_CAUSE_ANALYSIS = "root_cause_analysis"
    ARCHITECTURE_ANALYSIS = "architecture_analysis"
    ENGINEERING_CODE_REVIEW = "engineering_code_review"
    SECURITY_CRITICAL_REASONING = "security_critical_reasoning"


@dataclass
class TokenUsage:
    """Accurate token accounting distinguishing measured from estimated counts."""
    input_tokens: int = 0
    output_tokens: int = 0
    cached_tokens: int = 0
    thinking_tokens: int = 0
    tool_use_prompt_tokens: int = 0
    total_tokens: int = 0
    is_estimated: bool = False
    usage_source: str = "unknown"  # "provider_metadata", "local_estimation", "cache_hit", "deterministic", "zero_outage"
    model_id: str = ""
    provider_request_id: Optional[str] = None
    actual_invoiced_billing: str = "UNKNOWN"

    def __post_init__(self) -> None:
        if self.total_tokens == 0 and (self.input_tokens > 0 or self.output_tokens > 0):
            self.total_tokens = self.input_tokens + self.output_tokens

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class ModelPricing:
    """Documented pricing tier schedules with effective dates and token distinctions."""
    model_id: str
    input_cost_per_1m_usd: float
    output_cost_per_1m_usd: float
    cached_input_cost_per_1m_usd: float = 0.0
    thinking_output_cost_per_1m_usd: float = 0.0
    effective_date: str = "2025-02-01"
    source_url: str = "https://ai.google.dev/pricing"
    currency: str = "USD"
    billing_status: str = "UNKNOWN"

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class ModelCapabilities:
    """Declared capabilities, context windows, lifecycle, and pricing schedules for a model."""
    model_id: str
    provider: ProviderType
    display_name: str = ""
    context_window: int = 1048576
    lifecycle_state: ModelLifecycleState = ModelLifecycleState.STABLE
    supports_structured_output: bool = True
    supports_system_instruction: bool = True
    supports_tool_calling: bool = True
    supports_cached_content: bool = True
    supports_thinking: bool = False
    cost_per_1m_input_usd: float = 0.0
    cost_per_1m_output_usd: float = 0.0
    cached_cost_per_1m_usd: float = 0.0
    pricing: Optional[ModelPricing] = None
    tier: str = "fast"  # "fast", "medium", "high"

    def __post_init__(self) -> None:
        if not self.display_name:
            self.display_name = self.model_id
        if not self.pricing and (self.cost_per_1m_input_usd > 0 or self.cost_per_1m_output_usd > 0):
            self.pricing = ModelPricing(
                model_id=self.model_id,
                input_cost_per_1m_usd=self.cost_per_1m_input_usd,
                output_cost_per_1m_usd=self.cost_per_1m_output_usd,
                cached_input_cost_per_1m_usd=self.cached_cost_per_1m_usd or round(self.cost_per_1m_input_usd * 0.25, 6),
            )

    def estimate_cost(
        self,
        input_tokens: int,
        output_tokens: int,
        cached_tokens: int = 0,
        thinking_tokens: int = 0,
    ) -> float:
        uncached_input = max(0, input_tokens - cached_tokens)
        in_rate = self.pricing.input_cost_per_1m_usd if self.pricing else self.cost_per_1m_input_usd
        # Unpublished cached-input price -> charge at the full input rate (upper bound; never understate cost).
        cached_rate = (
            self.pricing.cached_input_cost_per_1m_usd
            if self.pricing and self.pricing.cached_input_cost_per_1m_usd > 0
            else (self.cached_cost_per_1m_usd or in_rate)
        )
        out_rate = self.pricing.output_cost_per_1m_usd if self.pricing else self.cost_per_1m_output_usd
        
        in_cost = (uncached_input / 1_000_000.0) * in_rate + (cached_tokens / 1_000_000.0) * cached_rate
        out_cost = (output_tokens / 1_000_000.0) * out_rate
        return round(in_cost + out_cost, 6)


@dataclass
class LLMResponse:
    """Normalized response envelope returned by all provider backends."""
    content: str
    structured_data: Optional[Dict[str, Any]] = None
    provider: str = ProviderType.MOCK.value
    model: str = "unknown"
    usage: TokenUsage = field(default_factory=TokenUsage)
    latency_ms: float = 0.0
    estimated_cost_usd: float = 0.0
    cached: bool = False
    fallback_used: bool = False
    status: str = "SUCCESS"  # "SUCCESS", "DEGRADED", "ERROR"
    error_message: Optional[str] = None
    raw_response: Optional[Any] = None

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d.pop("raw_response", None)
        return d


@dataclass
class ProviderHealth:
    """Operational health status of an LLM provider."""
    provider: ProviderType
    is_healthy: bool
    is_authenticated: bool
    health_state: ProviderHealthState = ProviderHealthState.AVAILABLE
    is_available: bool = True
    latency_ms: float = 0.0
    available_models: List[str] = field(default_factory=list)
    status_detail: str = "Ready"
    checked_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )

    def __post_init__(self) -> None:
        if isinstance(self.health_state, str):
            self.health_state = ProviderHealthState(self.health_state)
        self.is_healthy = self.health_state in (
            ProviderHealthState.AUTHENTICATED,
            ProviderHealthState.AVAILABLE,
        )
        self.is_available = self.health_state == ProviderHealthState.AVAILABLE

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["provider"] = self.provider.value if isinstance(self.provider, ProviderType) else str(self.provider)
        d["health_state"] = (
            self.health_state.value
            if isinstance(self.health_state, ProviderHealthState)
            else str(self.health_state)
        )
        return d


class BaseLLMProvider(abc.ABC):
    """
    Abstract interface for LLM model providers.
    Ensures full independence between Gemini, OpenAI GPT, and Mock implementations.
    """

    def __init__(
        self,
        provider_type: ProviderType,
        api_key: Optional[str] = None,
        default_model: Optional[str] = None,
        config: Optional[Dict[str, Any]] = None,
    ) -> None:
        self.provider_type = provider_type
        self.api_key = api_key
        self.default_model = default_model
        self.config = config or {}

    @abc.abstractmethod
    def generate(
        self,
        prompt: str,
        system_instruction: Optional[str] = None,
        model: Optional[str] = None,
        temperature: float = 0.1,
        max_tokens: Optional[int] = None,
        **kwargs: Any,
    ) -> LLMResponse:
        """Generate unstructured or text output from model."""
        pass

    @abc.abstractmethod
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
        """Generate schema-conforming JSON structured output."""
        pass

    @abc.abstractmethod
    def count_tokens(self, text: str, model: Optional[str] = None) -> int:
        """Count tokens for given text under the specified model."""
        pass

    @abc.abstractmethod
    def health_check(self) -> ProviderHealth:
        """Perform non-destructive connectivity and authorization inspection."""
        pass

    @abc.abstractmethod
    def get_capabilities(self, model: str) -> Optional[ModelCapabilities]:
        """Retrieve capability and pricing metadata for a given model."""
        pass

    def supports_feature(self, feature_name: str, model: Optional[str] = None) -> bool:
        target_model = model or self.default_model
        if not target_model:
            return False
        caps = self.get_capabilities(target_model)
        if not caps:
            return False
        return bool(getattr(caps, f"supports_{feature_name}", False))
