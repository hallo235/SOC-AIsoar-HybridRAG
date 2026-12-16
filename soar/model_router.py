"""
soar/model_router.py — centralized Gemini model router for SOC-AIsoar-HybridRAG.

* Task -> workload -> model resolution is delegated to soar/gemini_models.py (single source of model IDs,
  environment-configurable, legacy IDs remapped). Gemini is the ONLY operational provider; OpenAI is refused.
* Resilience (Gemini model migration, 2026-11-26): bounded retries with exponential backoff + jitter for transient
  errors (503/timeout), at most ONE verified same-family Gemini fallback model for 503/timeout/404, a process-wide
  concurrency limit, and controlled degradation to AI_DEGRADED (deterministic triage, event preserved) on 429 quota
  exhaustion, outage or invalid output. A degraded response is never labelled SUCCESS.
* Every attempt is recorded in ``routing_history`` with the exact model ID used.
"""

from __future__ import annotations

import json
import logging
import os
import random
import re
import threading
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from .gemini_models import Workload, fallback_for, resolve as resolve_workload_model, resolve_model_id
from .llm_providers.base import (
    BaseLLMProvider,
    LLMResponse,
    ProviderType,
    TaskType,
    TokenUsage,
)
from .llm_providers.gemini_provider import GeminiProvider
from .llm_providers.mock_provider import MockLLMProvider

logger = logging.getLogger("soar.model_router")

TASK_WORKLOAD: Dict[TaskType, Workload] = {
    TaskType.JSON_EXTRACTION: Workload.EXTRACTION,
    TaskType.NORMALIZATION_ASSIST: Workload.EXTRACTION,
    TaskType.ALERT_CLASSIFICATION: Workload.CLASSIFICATION,
    TaskType.SEVERITY_CLASSIFICATION: Workload.CLASSIFICATION,
    TaskType.MITRE_MAPPING: Workload.CLASSIFICATION,
    TaskType.SIMPLE_TRIAGE: Workload.CLASSIFICATION,
    TaskType.SHORT_SUMMARIZATION: Workload.SUMMARIZATION,
    TaskType.EVIDENCE_SYNTHESIS: Workload.INVESTIGATION,
    TaskType.COMPLEX_INVESTIGATION: Workload.INVESTIGATION,
    TaskType.MULTI_EVENT_CORRELATION: Workload.INVESTIGATION,
    TaskType.ROOT_CAUSE_ANALYSIS: Workload.INVESTIGATION,
    TaskType.ARCHITECTURE_ANALYSIS: Workload.INVESTIGATION,
    TaskType.ENGINEERING_CODE_REVIEW: Workload.INVESTIGATION,
    TaskType.SECURITY_CRITICAL_REASONING: Workload.INVESTIGATION,
}

# Error kinds (see classify_provider_error). Only these get a retry / fallback; 429 quota never does.
TRANSIENT_ERRORS = {"unavailable", "timeout"}
FALLBACK_ERRORS = {"unavailable", "timeout", "model_unavailable"}


def classify_provider_error(exc: BaseException) -> str:
    """rate_limit / model_unavailable / auth / malformed_output / timeout / unavailable / other."""
    text = f"{type(exc).__name__} {exc}".lower()
    if any(k in text for k in ("429", "resource_exhausted", "resourceexhausted", "quota", "rate limit")):
        return "rate_limit"
    if any(k in text for k in ("404", "not_found", "no longer available", "is not found for api version")):
        return "model_unavailable"
    if any(k in text for k in ("api key not valid", "api_key_invalid", "401", "403", "permission_denied",
                               "unauthenticated")):
        return "auth"
    if "malformed_output" in text or "jsondecodeerror" in text or "schema validation" in text:
        return "malformed_output"
    if any(k in text for k in ("timeout", "timed out", "deadline")):
        return "timeout"
    if any(k in text for k in ("503", "500", "unavailable", "high demand", "overloaded", "connection", "network")):
        return "unavailable"
    return "other"


class TaskRoutingPolicy:
    """Tier, output limits and temperature for a task. The model is resolved at call time from soar/gemini_models.py
    (so environment overrides apply without restart) unless an explicit model was set via update_task_policy."""

    def __init__(self, task_type: TaskType, required_tier: str, *, requires_structured_output: bool = True,
                 max_input_tokens: int = 4000, max_output_tokens: int = 1000, temperature: float = 0.1) -> None:
        self.task_type = task_type
        self.required_tier = required_tier
        self.requires_structured_output = requires_structured_output
        self.max_input_tokens = max_input_tokens
        self.max_output_tokens = max_output_tokens
        self.temperature = temperature
        self._explicit_model: Optional[str] = None

    @property
    def workload(self) -> Workload:
        return TASK_WORKLOAD.get(self.task_type, Workload.INVESTIGATION)

    @property
    def preferred_gemini_model(self) -> str:
        return self._explicit_model or resolve_workload_model(self.workload)

    @preferred_gemini_model.setter
    def preferred_gemini_model(self, value: Optional[str]) -> None:
        self._explicit_model = resolve_model_id(value, default_workload=self.workload) if value else None

    def to_dict(self) -> Dict[str, Any]:
        return {"task_type": self.task_type.value, "required_tier": self.required_tier,
                "workload": self.workload.value, "preferred_gemini_model": self.preferred_gemini_model,
                "requires_structured_output": self.requires_structured_output,
                "max_input_tokens": self.max_input_tokens, "max_output_tokens": self.max_output_tokens,
                "temperature": self.temperature}


def _p(tt: TaskType, tier: str, out: int, temp: float, structured: bool = True) -> TaskRoutingPolicy:
    return TaskRoutingPolicy(tt, tier, requires_structured_output=structured, max_output_tokens=out, temperature=temp)


# max_output_tokens includes room for thinking on the "high" tier (Gemini 3.x Flash models think by default).
DEFAULT_TASK_POLICIES: Dict[TaskType, TaskRoutingPolicy] = {
    TaskType.JSON_EXTRACTION: _p(TaskType.JSON_EXTRACTION, "fast", 800, 0.0),
    TaskType.NORMALIZATION_ASSIST: _p(TaskType.NORMALIZATION_ASSIST, "fast", 800, 0.0),
    TaskType.ALERT_CLASSIFICATION: _p(TaskType.ALERT_CLASSIFICATION, "fast", 2048, 0.1),
    TaskType.SEVERITY_CLASSIFICATION: _p(TaskType.SEVERITY_CLASSIFICATION, "fast", 800, 0.0),
    TaskType.MITRE_MAPPING: _p(TaskType.MITRE_MAPPING, "fast", 800, 0.0),
    TaskType.SHORT_SUMMARIZATION: _p(TaskType.SHORT_SUMMARIZATION, "fast", 800, 0.2, structured=False),
    TaskType.SIMPLE_TRIAGE: _p(TaskType.SIMPLE_TRIAGE, "fast", 2048, 0.1),
    TaskType.EVIDENCE_SYNTHESIS: _p(TaskType.EVIDENCE_SYNTHESIS, "high", 4096, 0.1),
    TaskType.COMPLEX_INVESTIGATION: _p(TaskType.COMPLEX_INVESTIGATION, "high", 8192, 0.1),
    TaskType.MULTI_EVENT_CORRELATION: _p(TaskType.MULTI_EVENT_CORRELATION, "high", 8192, 0.1),
    TaskType.ROOT_CAUSE_ANALYSIS: _p(TaskType.ROOT_CAUSE_ANALYSIS, "high", 8192, 0.1),
    TaskType.ARCHITECTURE_ANALYSIS: _p(TaskType.ARCHITECTURE_ANALYSIS, "high", 8192, 0.1),
    TaskType.ENGINEERING_CODE_REVIEW: _p(TaskType.ENGINEERING_CODE_REVIEW, "high", 8192, 0.1),
    TaskType.SECURITY_CRITICAL_REASONING: _p(TaskType.SECURITY_CRITICAL_REASONING, "high", 8192, 0.0),
}


@dataclass
class RoutingDecision:
    """Audit record capturing the exact model and provider routing rationale."""
    task_type: str
    provider: str
    model: str
    fallback_used: bool = False
    fallback_reason: Optional[str] = None
    estimated_tokens: int = 0
    attempts: List[Dict[str, Any]] = field(default_factory=list)
    error_kind: Optional[str] = None
    decision_timestamp: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class ModelRouter:
    """
    Centralized Gemini Model Router for SOC-AIsoar-HybridRAG.
    Enforces task-based model tiers and graceful deterministic degradation (AI_DEGRADED).
    Google Gemini is the exclusive operational LLM provider.
    """

    def __init__(
        self,
        primary_provider: ProviderType = ProviderType.GEMINI,
        enable_fallback: bool = True,
        mock_mode: bool = False,
    ) -> None:
        self.primary_provider = ProviderType.MOCK if mock_mode else ProviderType.GEMINI
        self.enable_fallback = enable_fallback
        self.mock_mode = mock_mode
        self.routing_history: List[RoutingDecision] = []
        self.max_retries = max(0, min(3, int(os.getenv("SOAR_GEMINI_ROUTER_RETRIES", "1") or 1)))
        self.retry_base_seconds = max(0.0, float(os.getenv("SOAR_GEMINI_RETRY_BASE_SECONDS", "1.0") or 1.0))
        self.max_concurrency = max(1, int(os.getenv("SOAR_GEMINI_MAX_CONCURRENCY", "4") or 4))
        self._slots = threading.BoundedSemaphore(self.max_concurrency)
        # GEM-CD-01: a model that just answered 503/timeout is skipped for a short cooldown, so the next alerts go
        # straight to the verified fallback (or degrade at once) instead of paying the failing call again.
        self.unavailable_cooldown_s = max(0.0, float(os.getenv("SOAR_GEMINI_UNAVAILABLE_COOLDOWN_SECONDS", "30") or 0))
        self._cooldown_until: Dict[str, float] = {}
        self._cooldown_lock = threading.Lock()

        # Operational provider registration: Gemini exclusively (+ Mock for testing/offline)
        self.providers: Dict[ProviderType, BaseLLMProvider] = {}
        if self.mock_mode:
            self.providers[ProviderType.MOCK] = MockLLMProvider()
            self.primary_provider = ProviderType.MOCK
        else:
            self.providers[ProviderType.GEMINI] = GeminiProvider()
            self.providers[ProviderType.MOCK] = MockLLMProvider()

    def get_provider(self, provider_type: ProviderType) -> Optional[BaseLLMProvider]:
        return self.providers.get(provider_type)

    def set_primary_provider(self, provider: ProviderType | str) -> None:
        p = ProviderType(provider) if isinstance(provider, str) else provider
        if p == ProviderType.OPENAI:
            raise ValueError(
                "OpenAI GPT is disabled: Google Gemini is the exclusive operational LLM provider in SOC-AIsoar-HybridRAG."
            )
        self.primary_provider = p
        logger.info("ModelRouter: Primary provider updated to %s", p.value)

    def set_fallback_enabled(self, enabled: bool) -> None:
        self.enable_fallback = bool(enabled)
        logger.info("ModelRouter: Fallback enabled set to %s", self.enable_fallback)

    def update_task_policy(self, task_type: TaskType | str, **updates: Any) -> TaskRoutingPolicy:
        tt = TaskType(task_type) if isinstance(task_type, str) else task_type
        policy = DEFAULT_TASK_POLICIES.get(tt)
        if not policy:
            raise KeyError(f"Unknown task type: {task_type}")
        for k, v in updates.items():
            if hasattr(policy, k):
                setattr(policy, k, v)
        logger.info("ModelRouter: Updated policy for %s: %s", tt.value, updates)
        return policy

    def get_provider_health(self) -> Dict[str, Any]:
        result = {}
        for ptype, pinst in self.providers.items():
            try:
                h = pinst.health_check()
                result[ptype.value] = h.to_dict()
            except Exception as exc:
                result[ptype.value] = {
                    "provider": ptype.value,
                    "is_healthy": False,
                    "is_authenticated": False,
                    "health_state": "DEGRADED",
                    "is_available": False,
                    "status_detail": f"Health check error: {exc}",
                    "available_models": [],
                }
        # Explicit status for de-scoped OpenAI provider to satisfy health checks and contracts
        result["openai"] = {
            "provider": "openai",
            "is_healthy": False,
            "is_authenticated": False,
            "health_state": "DEGRADED",
            "is_available": False,
            "status_detail": "Disabled: Google Gemini is the exclusive operational LLM provider in SOC-AIsoar-HybridRAG.",
            "available_models": [],
        }
        return result

    def reset_history(self) -> None:
        self.routing_history.clear()

    def resolve_model_for_task(
        self,
        task_type: TaskType,
        provider_type: ProviderType = ProviderType.GEMINI,
    ) -> str:
        if provider_type == ProviderType.OPENAI:
            raise ValueError("OpenAI GPT is disabled: Google Gemini is the exclusive operational LLM provider.")
        if provider_type != ProviderType.GEMINI:
            return "mock-fast-model"
        policy = DEFAULT_TASK_POLICIES.get(task_type)
        if not policy:
            return resolve_workload_model(Workload.INVESTIGATION)
        return policy.preferred_gemini_model

    def cooling_down(self, model: str) -> bool:
        with self._cooldown_lock:
            until = self._cooldown_until.get(model)
            if until is None:
                return False
            if time.monotonic() >= until:
                del self._cooldown_until[model]
                return False
            return True

    def _mark_unavailable(self, model: str) -> None:
        if self.unavailable_cooldown_s > 0:
            with self._cooldown_lock:
                self._cooldown_until[model] = time.monotonic() + self.unavailable_cooldown_s

    def _mark_available(self, model: str) -> None:
        with self._cooldown_lock:
            self._cooldown_until.pop(model, None)

    def _call_with_resilience(self, provider: BaseLLMProvider, task_type: TaskType, model: str,
                              policy: TaskRoutingPolicy, prompt: str, schema: Optional[Dict[str, Any]],
                              system_instruction: Optional[str], attempts: List[Dict[str, Any]],
                              allow_fallback: bool, **kwargs: Any) -> Tuple[LLMResponse, str]:
        """Bounded retries (+jitter) on transient errors, then at most one verified Gemini fallback model.
        A model in its 503/timeout cooldown (GEM-CD-01) is skipped without a call and recorded as such.
        Raises the last exception when everything failed. Returns (response, model_used)."""
        models = [model]
        fb = fallback_for(model, policy.workload) if allow_fallback else None
        last_exc: Optional[BaseException] = None
        kind = "other"
        for idx, m in enumerate(models + ([fb] if fb else [])):
            if idx > 0:
                kind = classify_provider_error(last_exc) if last_exc else "other"
                if kind not in FALLBACK_ERRORS:
                    break
            if self.cooling_down(m):
                attempts.append({"model": m, "ok": False, "error_kind": "unavailable", "skipped": "cooldown",
                                 "latency_ms": 0.0})
                last_exc = RuntimeError(f"503 unavailable: {m} skipped during the cooldown after a recent failure")
                continue
            if idx > 0:
                if isinstance(provider, GeminiProvider) and not provider.validate_model_availability(m)[0]:
                    break
                logger.warning("ModelRouter: %s failed on %s (%s); trying verified fallback %s",
                               task_type.value, models[0], kind, m)
            for retry in range(self.max_retries + 1):
                t0 = time.perf_counter()
                try:
                    if schema and policy.requires_structured_output:
                        res = provider.generate_structured(prompt=prompt, schema=schema,
                                                           system_instruction=system_instruction, model=m,
                                                           temperature=policy.temperature,
                                                           max_tokens=policy.max_output_tokens, **kwargs)
                    else:
                        res = provider.generate(prompt=prompt, system_instruction=system_instruction, model=m,
                                                temperature=policy.temperature, max_tokens=policy.max_output_tokens,
                                                **kwargs)
                    attempts.append({"model": m, "ok": True, "latency_ms": round((time.perf_counter() - t0) * 1000, 1)})
                    self._mark_available(m)
                    return res, m
                except Exception as exc:  # classified below; never swallowed into a fake success
                    last_exc = exc
                    kind = classify_provider_error(exc)
                    attempts.append({"model": m, "ok": False, "error_kind": kind,
                                     "latency_ms": round((time.perf_counter() - t0) * 1000, 1)})
                    if kind in TRANSIENT_ERRORS and retry < self.max_retries:
                        delay = self.retry_base_seconds * (2 ** retry) + random.uniform(0, self.retry_base_seconds)
                        time.sleep(delay)
                        continue
                    if kind in TRANSIENT_ERRORS:
                        self._mark_unavailable(m)
                    break
        assert last_exc is not None
        raise last_exc

    def execute_task(
        self,
        task_type: TaskType,
        prompt: str,
        schema: Optional[Dict[str, Any]] = None,
        system_instruction: Optional[str] = None,
        override_provider: Optional[ProviderType] = None,
        override_model: Optional[str] = None,
        **kwargs: Any,
    ) -> LLMResponse:
        """
        Main routing entrypoint: Selects appropriate Gemini model tier, enforces
        deterministic short-circuits, and executes controlled degradation to AI_DEGRADED.
        OpenAI GPT is never invoked.
        """
        # 0. Deterministic Short-Circuits for zero-token parsing and local mapping
        if task_type == TaskType.JSON_EXTRACTION and not kwargs.get("force_llm"):
            m = re.search(r"```(?:json)?\s*(\{.*\}|\[.*\])\s*```", prompt, flags=re.DOTALL | re.IGNORECASE)
            candidate = m.group(1).strip() if m else prompt.strip()
            try:
                parsed = json.loads(candidate)
                return LLMResponse(
                    content=json.dumps(parsed),
                    structured_data=parsed if isinstance(parsed, dict) else {"items": parsed},
                    provider="deterministic",
                    model="deterministic-parser",
                    usage=TokenUsage(0, 0, 0, is_estimated=False),
                    status="SUCCESS",
                )
            except Exception:
                pass

        if task_type == TaskType.MITRE_MAPPING and not kwargs.get("force_llm"):
            try:
                from .attack_classifier import CRS_RANGE_TO_ATTACK
                from .knowledge_retriever import WAF_ATTACK_MITRE_MAPPING
                rule_match = re.search(r"\b(9\d{2})\d{3}\b", prompt)
                if rule_match:
                    prefix = rule_match.group(1)
                    atk = CRS_RANGE_TO_ATTACK.get(prefix)
                    if atk and atk in WAF_ATTACK_MITRE_MAPPING:
                        mapping = WAF_ATTACK_MITRE_MAPPING[atk]
                        return LLMResponse(
                            content=json.dumps(mapping),
                            structured_data=mapping,
                            provider="deterministic",
                            model="deterministic-mitre-catalog",
                            usage=TokenUsage(0, 0, 0, is_estimated=False),
                            status="SUCCESS",
                        )
            except Exception:
                pass

        if task_type == TaskType.NORMALIZATION_ASSIST and not kwargs.get("force_llm"):
            ip_match = re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", prompt)
            port_match = re.search(r"\bport\s*[:=]?\s*(\d{1,5})\b", prompt, flags=re.IGNORECASE)
            if ip_match and port_match:
                norm_data = {
                    "source_ip": ip_match.group(0),
                    "destination_port": int(port_match.group(1)),
                    "normalized": True,
                }
                return LLMResponse(
                    content=json.dumps(norm_data),
                    structured_data=norm_data,
                    provider="deterministic",
                    model="deterministic-normalizer",
                    usage=TokenUsage(0, 0, 0, is_estimated=False),
                    status="SUCCESS",
                )

        if override_provider == ProviderType.OPENAI:
            raise ValueError(
                "OpenAI GPT is disabled: Google Gemini is the exclusive operational LLM provider in SOC-AIsoar-HybridRAG."
            )

        policy = DEFAULT_TASK_POLICIES.get(task_type, DEFAULT_TASK_POLICIES[TaskType.SIMPLE_TRIAGE])
        primary_p = override_provider or self.primary_provider
        primary_provider_inst = self.get_provider(primary_p)
        target_model = override_model or self.resolve_model_for_task(task_type, primary_p)

        fallback_reason: Optional[str] = None

        # 0.1 Model Lifecycle Pre-flight Validation
        is_model_valid = True
        if primary_p == ProviderType.GEMINI and isinstance(primary_provider_inst, GeminiProvider):
            is_valid, reason = primary_provider_inst.validate_model_availability(target_model)
            if not is_valid:
                is_model_valid = False
                fallback_reason = f"ModelLifecycleRejection: {reason}"
                logger.warning("ModelRouter: Model pre-flight failed: %s", fallback_reason)

        # 1. Attempt Primary Provider Execution (Gemini or Mock in mock mode)
        # Cổng thực thi (sửa ở Mission 4N.33): trước đây yêu cầu ``is_authenticated`` — nhưng GeminiProvider
        # (đúng nguyên tắc) không bao giờ tự khẳng định đã xác thực khi chưa có request thật, nên nhánh router
        # KHÔNG BAO GIỜ gọi Gemini. Nay: thử gọi khi provider đã được cấu hình hợp lệ; lỗi thật (401/404/429/503,
        # timeout) vẫn được hạ cấp có kiểm soát xuống AI_DEGRADED bên dưới.
        provider_health = primary_provider_inst.health_check() if primary_provider_inst else None
        can_attempt = bool(provider_health) and (
            provider_health.is_authenticated
            or str(getattr(provider_health.health_state, "value", provider_health.health_state)).upper() in ("CONFIGURED", "AUTHENTICATED", "AVAILABLE")
        )
        error_kind: Optional[str] = "model_lifecycle" if not is_model_valid else None
        attempts: List[Dict[str, Any]] = []
        if is_model_valid and primary_provider_inst and can_attempt:
            if not self._slots.acquire(timeout=float(os.getenv("SOAR_GEMINI_SLOT_WAIT_SECONDS", "30") or 30)):
                error_kind = "concurrency_limit"
                fallback_reason = f"Gemini concurrency limit ({self.max_concurrency}) reached"
            else:
                try:
                    logger.info("ModelRouter: Executing %s on %s (%s)", task_type.value, primary_p.value, target_model)
                    res, used_model = self._call_with_resilience(
                        primary_provider_inst, task_type, target_model, policy, prompt, schema, system_instruction,
                        attempts, allow_fallback=override_model is None and primary_p == ProviderType.GEMINI, **kwargs)
                    res.fallback_used = used_model != target_model
                    self.routing_history.append(
                        RoutingDecision(
                            task_type=task_type.value,
                            provider=primary_p.value,
                            model=used_model,
                            fallback_used=res.fallback_used,
                            fallback_reason=(f"primary {target_model} failed: {attempts[0].get('error_kind')}"
                                             if res.fallback_used else None),
                            estimated_tokens=res.usage.total_tokens,
                            attempts=list(attempts),
                        )
                    )
                    return res
                except Exception as exc:
                    error_kind = classify_provider_error(exc)
                    logger.warning("ModelRouter: Gemini failed (%s, %s): %s", error_kind, type(exc).__name__,
                                   str(exc)[:200])
                    fallback_reason = f"{error_kind}: {type(exc).__name__}: {str(exc)[:200]}"
                finally:
                    self._slots.release()
        else:
            if not fallback_reason:
                fallback_reason = f"Gemini provider {primary_p.value} is unauthenticated or offline"
                error_kind = error_kind or "not_configured"

        # 2. Controlled Degradation to Deterministic Offline Mode (AI_DEGRADED)
        # Strict directive: Never switch to OpenAI GPT. Return an explicit AI_DEGRADED status.
        logger.warning(
            "ModelRouter: Gemini unavailable or quota exhausted (%s). Engaging deterministic degradation to AI_DEGRADED.",
            fallback_reason,
        )

        # AI-02: no model answered, so the payload abstains instead of asserting a verdict nobody produced.
        degraded_payload = {
            "classification": "INSUFFICIENT_EVIDENCE",
            "severity": "UNKNOWN",
            "confidence": 0.0,
            "abstention_reason": "AI provider unavailable; no model analysis was performed.",
            "summary": f"Deterministic offline triage: Gemini unavailable or quota exhausted ({fallback_reason}). Security event preserved.",
            "mitre_attack": [],
            "recommended_actions": ["QUEUE_FOR_RETRY", "MANUAL_SOC_TRIAGE"],
            "iocs": [],
            "false_positive": False,
        }

        # If mock mode, also check if mock provider can handle it
        if self.mock_mode:
            mock_p = self.get_provider(ProviderType.MOCK)
            if mock_p:
                try:
                    res = mock_p.generate_structured(
                        prompt=prompt,
                        schema=schema or {},
                        system_instruction=system_instruction,
                        model="gemini-mock-degraded",
                    ) if schema else mock_p.generate(prompt=prompt)
                    res.status = "AI_DEGRADED"
                    res.fallback_used = True
                    res.error_message = fallback_reason
                    self.routing_history.append(
                        RoutingDecision(
                            task_type=task_type.value,
                            provider="gemini_mock",
                            model="gemini-mock-degraded",
                            fallback_used=True,
                            fallback_reason=fallback_reason,
                            estimated_tokens=res.usage.total_tokens,
                        )
                    )
                    return res
                except Exception:
                    pass

        res = LLMResponse(
            content=json.dumps(degraded_payload),
            structured_data=degraded_payload,
            provider="deterministic_offline",
            model="deterministic-offline-fallback",
            usage=TokenUsage(0, 0, 0, is_estimated=False),
            status="AI_DEGRADED",
            error_message=f"Gemini unavailable or quota exhausted. Safe deterministic degradation engaged: {fallback_reason}",
            fallback_used=True,
        )

        self.routing_history.append(
            RoutingDecision(
                task_type=task_type.value,
                provider="deterministic_offline",
                model="deterministic-offline-fallback",
                fallback_used=True,
                fallback_reason=fallback_reason,
                estimated_tokens=0,
                attempts=list(attempts),
                error_kind=error_kind,
            )
        )
        return res


# Global singleton instance
model_router = ModelRouter()
