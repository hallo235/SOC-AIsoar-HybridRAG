"""
soar/llm_providers/gemini_provider.py
Google Gemini provider: model catalog (lifecycle + verified pricing), lifecycle validation, non-destructive health
checks, token accounting and schema-enforced structured output with bounded JSON repair.

Catalog re-verified 2026-11-26 (Gemini model migration) against models.list for this project's key and the official
pricing / models / deprecations pages - see reports/gemini-model-migration/MODEL_INVENTORY.md. Which model serves
which workload is decided in soar/gemini_models.py, not here.
"""

from __future__ import annotations

import json
import logging
import os
import re
import time
from typing import Any, Dict, Optional, Tuple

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

logger = logging.getLogger("soar.llm.gemini")

def _caps(model_id: str, name: str, lifecycle: ModelLifecycleState, tier: str, inp: Optional[float],
          out: Optional[float], *, thinking: bool = False, note: str = "") -> ModelCapabilities:
    """Catalog entry for a current-generation model. Unknown price -> None (cost reported UNKNOWN, never invented)."""
    pricing = None
    if inp is not None and out is not None:
        pricing = ModelPricing(model_id=model_id, input_cost_per_1m_usd=inp, output_cost_per_1m_usd=out,
                               thinking_output_cost_per_1m_usd=out, effective_date="2026-11-26",
                               source_url="https://ai.google.dev/gemini-api/docs/pricing" + (f" ({note})" if note else ""),
                               currency="USD")
    return ModelCapabilities(
        model_id=model_id, provider=ProviderType.GEMINI, display_name=name, context_window=1048576,
        lifecycle_state=lifecycle, supports_structured_output=True, supports_system_instruction=True,
        supports_tool_calling=True, supports_cached_content=True, supports_thinking=thinking,
        cost_per_1m_input_usd=inp or 0.0, cost_per_1m_output_usd=out or 0.0, pricing=pricing, tier=tier,
    )


# Official Google Gemini API Production Model Catalog
GEMINI_MODEL_CATALOG: Dict[str, ModelCapabilities] = {
    # 1. Gemini 2.5 family - DEPRECATED here (still in models.list, generateContent returns 404 for this key)
    "models/gemini-2.5-flash": ModelCapabilities(
        model_id="models/gemini-2.5-flash",
        provider=ProviderType.GEMINI,
        display_name="Google Gemini 2.5 Flash (deprecated: 404 for new keys, shutdown 2026-12-01)",
        context_window=1048576,
        lifecycle_state=ModelLifecycleState.DEPRECATED,
        supports_structured_output=True,
        supports_system_instruction=True,
        supports_tool_calling=True,
        supports_cached_content=True,
        supports_thinking=True,
        cost_per_1m_input_usd=0.3,
        cost_per_1m_output_usd=2.5,
        pricing=ModelPricing(
            model_id="models/gemini-2.5-flash",
            input_cost_per_1m_usd=0.3,
            output_cost_per_1m_usd=2.5,
            thinking_output_cost_per_1m_usd=2.5,
            effective_date="2026-11-26",
            source_url="https://ai.google.dev/gemini-api/docs/pricing",
            currency="USD",
        ),
        tier="medium",
    ),
    # 2. (2.5 family, cont.)
    "models/gemini-2.5-flash-lite": ModelCapabilities(
        model_id="models/gemini-2.5-flash-lite",
        provider=ProviderType.GEMINI,
        display_name="Google Gemini 2.5 Flash-Lite (404 for new keys; existing users only)",
        context_window=1048576,
        lifecycle_state=ModelLifecycleState.DEPRECATED,
        supports_structured_output=True,
        supports_system_instruction=True,
        supports_tool_calling=True,
        supports_cached_content=True,
        supports_thinking=False,
        cost_per_1m_input_usd=0.1,
        cost_per_1m_output_usd=0.4,
        pricing=ModelPricing(
            model_id="models/gemini-2.5-flash-lite",
            input_cost_per_1m_usd=0.1,
            output_cost_per_1m_usd=0.4,
            effective_date="2026-11-26",
            source_url="https://ai.google.dev/gemini-api/docs/pricing",
            currency="USD",
        ),
        tier="fast",
    ),
    # 3. (2.5 family, cont.)
    "models/gemini-2.5-pro": ModelCapabilities(
        model_id="models/gemini-2.5-pro",
        provider=ProviderType.GEMINI,
        display_name="Google Gemini 2.5 Pro (deprecated: 404 for new keys, shutdown 2026-12-01)",
        context_window=2097152,
        lifecycle_state=ModelLifecycleState.DEPRECATED,
        supports_structured_output=True,
        supports_system_instruction=True,
        supports_tool_calling=True,
        supports_cached_content=True,
        supports_thinking=True,
        cost_per_1m_input_usd=1.25,
        cost_per_1m_output_usd=10.0,
        pricing=ModelPricing(
            model_id="models/gemini-2.5-pro",
            input_cost_per_1m_usd=1.25,
            output_cost_per_1m_usd=10.0,
            thinking_output_cost_per_1m_usd=10.0,
            effective_date="2026-11-26",
            source_url="https://ai.google.dev/gemini-api/docs/pricing",
            currency="USD",
        ),
        tier="high",
    ),
    # 4. Experimental / Preview Tier
    "models/gemini-3-flash-preview": ModelCapabilities(
        model_id="models/gemini-3-flash-preview",
        provider=ProviderType.GEMINI,
        display_name="Google Gemini 3 Flash Preview",
        context_window=1048576,
        lifecycle_state=ModelLifecycleState.PREVIEW,
        supports_structured_output=True,
        supports_system_instruction=True,
        supports_tool_calling=True,
        supports_cached_content=True,
        supports_thinking=True,
        cost_per_1m_input_usd=0.075,
        cost_per_1m_output_usd=0.30,
        tier="medium",
    ),
    # 5. Explicitly Decommissioned / Shut-down models for validation & rejection
    "models/gemini-2.0-flash": ModelCapabilities(
        model_id="models/gemini-2.0-flash",
        provider=ProviderType.GEMINI,
        display_name="Google Gemini 2.0 Flash (Decommissioned/Retired)",
        context_window=1048576,
        lifecycle_state=ModelLifecycleState.SHUT_DOWN,
        tier="medium",
    ),
    "models/gemini-2.0-flash-lite": ModelCapabilities(
        model_id="models/gemini-2.0-flash-lite",
        provider=ProviderType.GEMINI,
        display_name="Google Gemini 2.0 Flash Lite (Decommissioned/Retired)",
        context_window=1048576,
        lifecycle_state=ModelLifecycleState.SHUT_DOWN,
        tier="fast",
    ),
    "models/gemini-1.5-pro": ModelCapabilities(
        model_id="models/gemini-1.5-pro",
        provider=ProviderType.GEMINI,
        display_name="Google Gemini 1.5 Pro (Decommissioned/Retired)",
        context_window=2097152,
        lifecycle_state=ModelLifecycleState.SHUT_DOWN,
        tier="high",
    ),
    "models/gemini-1.5-flash": ModelCapabilities(
        model_id="models/gemini-1.5-flash",
        provider=ProviderType.GEMINI,
        display_name="Google Gemini 1.5 Flash (Decommissioned/Retired)",
        context_window=1048576,
        lifecycle_state=ModelLifecycleState.SHUT_DOWN,
        tier="medium",
    ),
    "models/gemini-1.5-flash-8b": ModelCapabilities(
        model_id="models/gemini-1.5-flash-8b",
        provider=ProviderType.GEMINI,
        display_name="Google Gemini 1.5 Flash 8B (Decommissioned/Retired)",
        context_window=1048576,
        lifecycle_state=ModelLifecycleState.SHUT_DOWN,
        tier="fast",
    ),
    "models/gemini-2.0-pro-exp-02-05": ModelCapabilities(
        model_id="models/gemini-2.0-pro-exp-02-05",
        provider=ProviderType.GEMINI,
        display_name="Google Gemini 2.0 Pro Experimental (Decommissioned/Retired)",
        context_window=2097152,
        lifecycle_state=ModelLifecycleState.SHUT_DOWN,
        tier="high",
    ),
    "models/gemini-1.0-pro": ModelCapabilities(
        model_id="models/gemini-1.0-pro",
        provider=ProviderType.GEMINI,
        display_name="Google Gemini 1.0 Pro (Decommissioned)",
        context_window=32768,
        lifecycle_state=ModelLifecycleState.SHUT_DOWN,
        tier="medium",
    ),
    "models/gemini-pro": ModelCapabilities(
        model_id="models/gemini-pro",
        provider=ProviderType.GEMINI,
        display_name="Google Gemini Pro (Decommissioned)",
        context_window=32768,
        lifecycle_state=ModelLifecycleState.SHUT_DOWN,
        tier="medium",
    ),
    # 6. Current generation - verified 2026-11-26 (Gemini model migration).
    #    Lifecycle from the official models page ("Stable" badge) + models.list for this key; prices: standard paid
    #    tier per 1M tokens from https://ai.google.dev/gemini-api/docs/pricing (output price includes thinking tokens).
    #    Evidence: reports/gemini-model-migration/evidence/01_models_list.json, MODEL_INVENTORY.md.
    "models/gemini-3.8-flash": _caps("models/gemini-3.8-flash", "Google Gemini 3.8 Flash", ModelLifecycleState.STABLE,
                                     "high", 0.75, 3.75, thinking=True,
                                     note="intro price to 2026-12-31; 1.50/7.50 from 2027-01-01"),
    "models/gemini-3.6-flash": _caps("models/gemini-3.6-flash", "Google Gemini 3.6 Flash", ModelLifecycleState.STABLE,
                                     "medium", 0.75, 3.75, thinking=True,
                                     note="intro price to 2026-12-31; 1.50/7.50 from 2027-01-01"),
    "models/gemini-3.5-flash-lite": _caps("models/gemini-3.5-flash-lite", "Google Gemini 3.5 Flash-Lite",
                                          ModelLifecycleState.STABLE, "fast", 0.30, 2.50),
    "models/gemini-3.1-flash-lite": _caps("models/gemini-3.1-flash-lite", "Google Gemini 3.1 Flash-Lite",
                                          ModelLifecycleState.STABLE, "fast", 0.25, 1.50,
                                          note="shutdown announced 2027-05-07"),
    # Removed from AI Studio; the API silently auto-routes them to a newer model -> not used operationally.
    "models/gemini-3.5-flash": _caps("models/gemini-3.5-flash", "Google Gemini 3.5 Flash (retired alias -> 3.6-flash)",
                                     ModelLifecycleState.DEPRECATED, "medium", None, None, thinking=True),
    "models/gemini-3.7-flash": _caps("models/gemini-3.7-flash", "Google Gemini 3.7 Flash (retired alias -> 3.8-flash)",
                                     ModelLifecycleState.DEPRECATED, "medium", None, None, thinking=True),
    # Gemini 4 family: listed for this key but WITHOUT a "Stable" badge; Argon/Carbon/Neon have no free tier
    # (HTTP 429 quota exceeded for this key on 2026-11-26). PREVIEW: usable only through an explicit override.
    "models/gemini-4-argon": _caps("models/gemini-4-argon", "Google Gemini 4 Argon", ModelLifecycleState.PREVIEW,
                                   "high", 2.00, 10.00, thinking=True,
                                   note="intro price to 2026-11-30; 4.00/20.00 from 2026-12-01; no free tier"),
    "models/gemini-4-carbon": _caps("models/gemini-4-carbon", "Google Gemini 4 Carbon", ModelLifecycleState.PREVIEW,
                                    "high", 2.00, 10.00, thinking=True,
                                    note="intro price to 2026-11-30; 4.00/20.00 from 2026-12-01; no free tier"),
    "models/gemini-4-neon": _caps("models/gemini-4-neon", "Google Gemini 4 Neon", ModelLifecycleState.PREVIEW,
                                  "high", 3.00, 15.00, thinking=True, note="no free tier"),
    "models/gemini-4-hydrogen": _caps("models/gemini-4-hydrogen", "Google Gemini 4 Hydrogen",
                                      ModelLifecycleState.PREVIEW, "high", 1.50, 7.50, thinking=True),
}

# Alias mapping (bare ID -> canonical "models/<id>") generated from the catalog so the two never drift.
MODEL_ALIASES = {k.split("/", 1)[1]: k for k in GEMINI_MODEL_CATALOG}


class GeminiProvider(BaseLLMProvider):
    """Production provider integration for Google Gemini models."""

    def __init__(
        self,
        api_key: Optional[str] = None,
        default_model: Optional[str] = None,
        config: Optional[Dict[str, Any]] = None,
    ) -> None:
        key = api_key or os.getenv("GEMINI_API_KEY") or os.getenv("GOOGLE_API_KEY")
        from ..gemini_models import Workload, resolve, resolve_model_id
        default_model = resolve_model_id(default_model) if default_model else resolve(Workload.INVESTIGATION)
        super().__init__(
            provider_type=ProviderType.GEMINI,
            api_key=key,
            default_model=default_model,
            config=config or {},
        )
        self._client_cache: Dict[str, Any] = {}
        self._last_live_success_at: Optional[str] = None
        self._last_live_latency_ms: Optional[float] = None
        self._last_live_model: Optional[str] = None

    def _canonical_model(self, model: Optional[str]) -> str:
        m = model or self.default_model or ""  # __init__ always resolves default_model
        return MODEL_ALIASES.get(m, m)

    def get_capabilities(self, model: str) -> Optional[ModelCapabilities]:
        canon = self._canonical_model(model)
        return GEMINI_MODEL_CATALOG.get(canon)

    def validate_model_availability(self, model: str) -> Tuple[bool, str]:
        """
        Validates model existence and lifecycle state in official Google Gemini catalog.
        Returns (is_available, reason).
        """
        canon = self._canonical_model(model)
        caps = GEMINI_MODEL_CATALOG.get(canon)
        if not caps:
            return (
                False,
                f"Model '{model}' ({canon}) is not present in the official Gemini catalog. Unverified models are rejected.",
            )
        if caps.lifecycle_state == ModelLifecycleState.SHUT_DOWN:
            return (
                False,
                f"Model '{canon}' has been shut down and decommissioned by Google. Execution is rejected.",
            )
        if caps.lifecycle_state == ModelLifecycleState.DEPRECATED:
            return (
                False,
                f"Model '{canon}' is deprecated and not permitted for operational inference.",
            )
        return (True, "Available")

    def _get_langchain_client(self, model: str, temperature: float, timeout: Optional[float] = None,
                              json_mode: bool = False, max_tokens: Optional[int] = None) -> Any:
        canon = self._canonical_model(model)
        if timeout is None:
            timeout = float(os.getenv("SOAR_GEMINI_TIMEOUT_SECONDS", "60") or 60)
        cache_key = f"{canon}_{temperature}_{timeout}_{json_mode}_{max_tokens}"
        if cache_key not in self._client_cache:
            from langchain_google_genai import ChatGoogleGenerativeAI
            kwargs: Dict[str, Any] = {}
            if json_mode:
                kwargs["response_mime_type"] = "application/json"  # native JSON mode (schema still validated below)
            if max_tokens:
                kwargs["max_output_tokens"] = int(max_tokens)
            self._client_cache[cache_key] = ChatGoogleGenerativeAI(
                model=canon,
                temperature=temperature,
                google_api_key=self.api_key,
                max_retries=0,  # retries/backoff/fallback are owned by ModelRouter (bounded, with jitter)
                timeout=timeout,
                **kwargs,
            )
        return self._client_cache[cache_key]

    def count_tokens(self, text: str, model: Optional[str] = None) -> int:
        """Estimate token count for Gemini (approximated at 3.8 chars per token)."""
        if not text:
            return 0
        return max(1, int(len(text) / 3.8))

    def health_check(self) -> ProviderHealth:
        """
        Performs non-destructive, read-only health and authorization inspection.
        Never executes real inference calls just to check status.
        Never exposes raw API keys.
        """
        if not self.api_key:
            return ProviderHealth(
                provider=ProviderType.GEMINI,
                is_healthy=False,
                is_authenticated=False,
                health_state=ProviderHealthState.UNKNOWN,
                is_available=False,
                status_detail="API key not configured (GEMINI_API_KEY/GOOGLE_API_KEY)",
                available_models=[
                    m for m, cap in GEMINI_MODEL_CATALOG.items()
                    if cap.lifecycle_state == ModelLifecycleState.STABLE
                ],
            )

        # Basic key format validation (e.g. Google Cloud API keys typically start with AIza or length >= 20)
        k_str = str(self.api_key).strip()
        is_valid_format = len(k_str) >= 15
        masked_key = f"****{k_str[-4:]}" if len(k_str) >= 16 else "****"  # never expose the key prefix

        if not is_valid_format:
            return ProviderHealth(
                provider=ProviderType.GEMINI,
                is_healthy=False,
                is_authenticated=False,
                health_state=ProviderHealthState.DEGRADED,
                is_available=False,
                status_detail=f"Configured API key format invalid ({masked_key})",
                available_models=[],
            )

        active_models = [
            m for m, cap in GEMINI_MODEL_CATALOG.items()
            if cap.lifecycle_state in (ModelLifecycleState.STABLE, ModelLifecycleState.PREVIEW)
        ]

        # Chỉ báo "authenticated/available" khi tiến trình này ĐÃ có ít nhất một request generateContent thật
        # thành công (Mission 4N.33). Không bao giờ suy ra từ việc có khóa.
        if self._last_live_success_at:
            return ProviderHealth(
                provider=ProviderType.GEMINI,
                is_healthy=True,
                is_authenticated=True,
                health_state=ProviderHealthState.AVAILABLE,
                is_available=True,
                latency_ms=float(self._last_live_latency_ms or 0.0),
                status_detail=f"Live request succeeded at {self._last_live_success_at} (model {self._last_live_model})",
                available_models=active_models,
            )
        # In offline/staging evaluation mode without authorized live API probe,
        # do not claim authenticated or available solely on presence of an API key.
        return ProviderHealth(
            provider=ProviderType.GEMINI,
            is_healthy=True,
            is_authenticated=False,  # NOT VERIFIED without authorized live API probe
            health_state=ProviderHealthState.CONFIGURED,  # Awaiting live verification
            is_available=False,  # Cannot claim AVAILABLE without live request
            latency_ms=0.0,
            status_detail=f"Configured (API key: {masked_key}; Live Availability: NOT VERIFIED - offline gate)",
            available_models=active_models,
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
        canon = self._canonical_model(model)
        
        # Verify model availability and lifecycle
        is_avail, reason = self.validate_model_availability(canon)
        if not is_avail:
            raise ValueError(f"Gemini model availability check failed: {reason}")

        if not self.api_key:
            raise RuntimeError("Gemini API key is not configured.")

        client = self._get_langchain_client(canon, temperature, json_mode=bool(kwargs.get("json_mode")))
        full_prompt = prompt
        if system_instruction:
            full_prompt = f"System: {system_instruction}\n\nUser: {prompt}"

        t0 = time.perf_counter()
        response = client.invoke(full_prompt)
        latency_ms = round((time.perf_counter() - t0) * 1000, 2)

        content = getattr(response, "content", "")
        if isinstance(content, list):
            content = "".join(str(part.get("text", "")) if isinstance(part, dict) else str(part) for part in content)
        from datetime import datetime, timezone
        self._last_live_success_at = datetime.now(timezone.utc).isoformat()
        self._last_live_latency_ms = latency_ms
        self._last_live_model = canon

        usage_meta = getattr(response, "usage_metadata", None) or {}
        has_provider_usage = bool("input_tokens" in usage_meta or "prompt_token_count" in usage_meta)

        if has_provider_usage:
            in_tok = int(usage_meta.get("input_tokens") or usage_meta.get("prompt_token_count") or 0)
            out_tok = int(usage_meta.get("output_tokens") or usage_meta.get("candidates_token_count") or 0)
            cached_tok = int(
                usage_meta.get("cached_content_token_count")
                or (usage_meta.get("input_token_details") or {}).get("cache_read")
                or 0
            )
            think_tok = int(
                usage_meta.get("thoughts_token_count")
                or (usage_meta.get("output_token_details") or {}).get("reasoning")
                or 0
            )
            tool_tok = int(usage_meta.get("tool_use_prompt_token_count") or 0)
            tot_tok = int(
                usage_meta.get("total_tokens")
                or usage_meta.get("total_token_count")
                or (in_tok + out_tok)
            )
            is_est = False
            usage_src = "provider_metadata"
        else:
            in_tok = self.count_tokens(full_prompt, canon)
            out_tok = self.count_tokens(str(content), canon)
            cached_tok = 0
            think_tok = 0
            tool_tok = 0
            tot_tok = in_tok + out_tok
            is_est = True
            usage_src = "local_estimation"

        caps = self.get_capabilities(canon)
        cost = (
            caps.estimate_cost(
                in_tok,
                out_tok,
                cached_tokens=cached_tok,
                thinking_tokens=think_tok,
            )
            if caps
            else 0.0
        )

        usage = TokenUsage(
            input_tokens=in_tok,
            output_tokens=out_tok,
            cached_tokens=cached_tok,
            thinking_tokens=think_tok,
            tool_use_prompt_tokens=tool_tok,
            total_tokens=tot_tok,
            is_estimated=is_est,
            usage_source=usage_src,
            model_id=canon,
            actual_invoiced_billing="UNKNOWN",
        )

        return LLMResponse(
            content=str(content),
            provider=ProviderType.GEMINI.value,
            model=canon,
            usage=usage,
            latency_ms=latency_ms,
            estimated_cost_usd=cost,
            raw_response=response,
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
        """JSON-mode generation validated against ``schema`` (required keys + top-level enums).

        Malformed or schema-invalid output gets at most SOAR_GEMINI_JSON_REPAIR_ATTEMPTS (default 1, max 2) repair
        requests. If it is still invalid a ``MalformedModelOutputError`` is raised - invalid output is NEVER returned
        as a successful response."""
        schema_instruction = (
            f"\n\nYou MUST return a single, strictly valid JSON object adhering to this schema:\n"
            f"{json.dumps(schema, indent=2)}\n"
            "Return valid raw JSON only. Do not wrap in markdown fences."
        )
        kwargs.pop("json_mode", None)
        repair_budget = max(0, min(2, int(os.getenv("SOAR_GEMINI_JSON_REPAIR_ATTEMPTS", "1") or 1)))
        current_prompt = prompt + schema_instruction
        total_in = total_out = 0
        last_error = ""
        for attempt in range(repair_budget + 1):
            raw_res = self.generate(
                prompt=current_prompt,
                system_instruction=system_instruction,
                model=model,
                temperature=temperature,
                max_tokens=max_tokens,
                json_mode=True,
                **kwargs,
            )
            total_in += raw_res.usage.input_tokens
            total_out += raw_res.usage.output_tokens
            parsed, last_error = parse_and_validate_json(raw_res.content, schema)
            if parsed is not None:
                raw_res.structured_data = parsed
                if attempt:
                    raw_res.usage.input_tokens, raw_res.usage.output_tokens = total_in, total_out
                    raw_res.usage.total_tokens = total_in + total_out
                    raw_res.error_message = f"json_repaired_after_{attempt}_attempt(s)"
                return raw_res
            logger.warning("Gemini structured output invalid (attempt %d/%d): %s", attempt + 1, repair_budget + 1,
                           last_error)
            current_prompt = (
                prompt + schema_instruction
                + "\n\nYour previous answer was rejected by the validator: " + last_error[:300]
                + "\nReturn ONLY the corrected JSON object."
            )
        raise MalformedModelOutputError(f"malformed_output: Gemini output failed schema validation after "
                                        f"{repair_budget + 1} attempt(s): {last_error[:200]}")


class MalformedModelOutputError(ValueError):
    """Model output was not valid JSON for the requested schema (after bounded repair)."""


def parse_and_validate_json(text: str, schema: Dict[str, Any]) -> Tuple[Optional[Dict[str, Any]], str]:
    """Parse model text into a dict and check top-level ``required`` keys, basic types and ``enum`` values.
    Returns (obj, "") on success or (None, reason)."""
    t = (text or "").strip()
    m = re.search(r"```(?:json)?\s*(\{.*\})\s*```", t, flags=re.DOTALL | re.IGNORECASE)
    if m:
        t = m.group(1).strip()
    try:
        obj = json.loads(t)
    except json.JSONDecodeError:
        i, j = t.find("{"), t.rfind("}")
        if i == -1 or j <= i:
            return None, "not JSON"
        try:
            obj = json.loads(t[i:j + 1])
        except json.JSONDecodeError as exc:
            return None, f"not JSON ({exc.msg})"
    if not isinstance(obj, dict):
        return None, "top-level value is not a JSON object"
    missing = [k for k in (schema or {}).get("required", []) if k not in obj]
    if missing:
        return None, f"missing required keys: {missing}"
    type_map = {"string": str, "object": dict, "array": list, "boolean": bool, "number": (int, float), "integer": int}
    for key, spec in ((schema or {}).get("properties") or {}).items():
        if key not in obj or not isinstance(spec, dict):
            continue
        val = obj[key]
        st = spec.get("type")
        if isinstance(st, str) and st in type_map and val is not None and not isinstance(val, type_map[st]):
            return None, f"field '{key}' has type {type(val).__name__}, expected {st}"
        if "enum" in spec and val not in spec["enum"]:
            return None, f"field '{key}'={val!r} not in enum {spec['enum']}"
    return obj, ""
