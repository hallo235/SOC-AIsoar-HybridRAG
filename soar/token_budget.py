"""
soar/token_budget.py
Mission 4N.12.3: Gemini Model Catalog Remediation & Authentic Token Telemetry.
Centralized Token Budget Governance and Circuit Breaker for SOC-AIsoar-HybridRAG.
Enforces per-request, per-investigation, global token limits, per-model sliding-window
RPM/TPM rate limits, and authentic Google Gemini telemetry vs estimated accounting.
"""

from __future__ import annotations

import logging
import threading
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

logger = logging.getLogger("soar.token_budget")


class TokenBudgetExceededError(RuntimeError):
    """Raised when an operation requests tokens beyond the configured budget."""
    pass


class RateLimitExceededError(TokenBudgetExceededError):
    """Raised when an operation exceeds per-model sliding-window RPM or TPM limits."""
    pass


class CircuitBreakerTrippedError(RuntimeError):
    """Raised when consecutive errors trip the provider circuit breaker."""
    pass


def breaker_family(provider: Optional[str]) -> str:
    """AI-06: circuit-breaker scope. Failures of one provider never block another. The router's
    `deterministic_offline` answer is produced *because* Gemini failed, so it is attributed to Gemini."""
    p = str(provider or "gemini").strip().lower()
    if p in ("", "gemini", "google", "deterministic_offline"):
        return "gemini"
    return p


@dataclass
class _Breaker:
    consecutive_errors: int = 0
    open_until: float = 0.0
    probe_started: float = 0.0  # 0 = no half-open probe in flight


@dataclass
class BudgetConfig:
    """Configurable token budget limits across multiple operational boundaries."""
    max_input_tokens_per_request: int = 4000
    max_output_tokens_per_request: int = 1500
    max_tokens_per_alert: int = 8000
    max_tokens_per_investigation: int = 10000
    max_calls_per_investigation: int = 4
    max_tokens_per_worker: int = 500000
    max_retries: int = 2
    global_daily_token_limit: int = 2000000
    consecutive_error_threshold: int = 5
    circuit_breaker_cooldown_seconds: float = 30.0
    # AI-06: after the cooldown exactly one half-open probe is admitted; a probe that never reports back (crashed
    # caller) releases its slot after this many seconds so the breaker cannot stay stuck.
    circuit_breaker_probe_timeout_seconds: float = 120.0
    provider_daily_limits: Dict[str, int] = field(
        default_factory=lambda: {"gemini": 2000000, "mock": 10000000}
    )
    max_provider_concurrency: Dict[str, int] = field(
        default_factory=lambda: {"gemini": 15, "mock": 50}
    )
    # Per-model sliding-window limits (Requests / Tokens Per Minute). CLIENT-SIDE safety limits, not Google's quota:
    # the real per-project quota depends on the billing tier (this key is on the Free Tier, 2026-11-26) and is
    # enforced by Google with HTTP 429 -> AI_DEGRADED. Bare and "models/" IDs are both accepted.
    model_rpm_limits: Dict[str, int] = field(
        default_factory=lambda: {
            **{p + m: rpm for m, rpm in (("gemini-3.8-flash", 10), ("gemini-3.6-flash", 10),
                                          ("gemini-3.5-flash-lite", 15), ("gemini-3.1-flash-lite", 15))
               for p in ("", "models/")},
            "default": 10,
        }
    )
    model_tpm_limits: Dict[str, int] = field(
        default_factory=lambda: {
            **{p + m: 250000 for m in ("gemini-3.8-flash", "gemini-3.6-flash", "gemini-3.5-flash-lite",
                                       "gemini-3.1-flash-lite") for p in ("", "models/")},
            "default": 250000,
        }
    )

@dataclass
class TokenUsageRecord:
    """Immutable audit record of a single LLM invocation."""
    record_id: str
    request_id: str
    alert_id: Optional[str]
    investigation_id: Optional[str]
    worker_id: Optional[str]
    provider: str
    model: str
    task_category: str
    input_tokens: int
    output_tokens: int
    total_tokens: int
    estimated_cost_usd: float
    status: str  # "SUCCESS", "DEGRADED", "ERROR"
    latency_ms: float
    is_estimated: bool = False
    cached_tokens: int = 0
    thinking_tokens: int = 0
    tool_use_prompt_tokens: int = 0
    usage_source: str = "unknown"  # "provider_metadata", "local_estimation", "cache_hit", "deterministic", "zero_outage"
    actual_invoiced_billing: str = "UNKNOWN"
    retry_count: int = 0
    fallback_used: bool = False
    fallback_reason: Optional[str] = None
    outcome: str = "COMPLETED"
    error_category: Optional[str] = None
    created_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class TokenBudgetManager:
    """
    Centralized Token Budget Governor with thread-safe tracking,
    quota protection, sliding-window rate limiters, provider concurrency semaphores,
    and circuit breakers.
    """

    max_records_in_memory: int = 10_000
    persist_usage: bool = True  # ADR-34: also write each record to soar_ai_usage (best effort)

    def __init__(self, config: Optional[BudgetConfig] = None) -> None:
        self.config = config or BudgetConfig()
        self._lock = threading.RLock()
        self._usage_records: List[TokenUsageRecord] = []
        self._investigation_tokens: Dict[str, int] = {}
        self._investigation_calls: Dict[str, int] = {}
        self._alert_tokens: Dict[str, int] = {}
        self._worker_tokens: Dict[str, int] = {}
        self._provider_tokens: Dict[str, int] = {}
        self._provider_active: Dict[str, int] = {}
        self._model_request_timestamps: Dict[str, List[float]] = {}
        self._model_token_timestamps: Dict[str, List[Tuple[float, int]]] = {}
        self._breakers: Dict[str, _Breaker] = {}
        self._global_day: str = ""
        self._global_day_total: int = 0

    # --- AI-06 circuit breaker: CLOSED -> OPEN (cooldown) -> HALF_OPEN (one probe) -> CLOSED | OPEN -------------
    def _breaker(self, provider: Optional[str]) -> _Breaker:
        return self._breakers.setdefault(breaker_family(provider), _Breaker())

    def circuit_state(self, provider: Optional[str] = "gemini") -> str:
        with self._lock:
            b = self._breakers.get(breaker_family(provider))
            if b is None:
                return "CLOSED"
            if time.time() < b.open_until:
                return "OPEN"
            if b.consecutive_errors >= self.config.consecutive_error_threshold:
                return "HALF_OPEN"
            return "CLOSED"

    def _gate_circuit(self, provider: Optional[str]) -> None:
        """Called under the lock before a model call. OPEN rejects; HALF_OPEN admits exactly one probe."""
        b = self._breaker(provider)
        now = time.time()
        if now < b.open_until:
            raise CircuitBreakerTrippedError(
                f"Provider circuit breaker is ACTIVE due to repeated failures. "
                f"Cooldown remaining: {round(b.open_until - now, 1)}s.")
        if b.consecutive_errors >= self.config.consecutive_error_threshold:
            if b.probe_started and now - b.probe_started < self.config.circuit_breaker_probe_timeout_seconds:
                raise CircuitBreakerTrippedError(
                    "Provider circuit breaker is HALF_OPEN: a recovery probe is already in flight.")
            b.probe_started = now

    def _record_outcome(self, provider: Optional[str], status: Optional[str]) -> None:
        """Called under the lock after a model call. Status is case-insensitive: a success never counts as an error."""
        b = self._breaker(provider)
        if str(status or "").upper() in ("SUCCESS", "OK"):
            b.consecutive_errors = 0
            b.open_until = 0.0
            b.probe_started = 0.0
            return
        b.consecutive_errors += 1
        b.probe_started = 0.0
        if b.consecutive_errors >= self.config.consecutive_error_threshold:
            b.open_until = time.time() + self.config.circuit_breaker_cooldown_seconds
            logger.warning("TokenBudgetManager: %d consecutive %s failures. Circuit breaker tripped for %ss.",
                           b.consecutive_errors, breaker_family(provider),
                           self.config.circuit_breaker_cooldown_seconds)

    @property
    def is_circuit_open(self) -> bool:
        """True while any provider's breaker is in its cooldown (OPEN)."""
        with self._lock:
            now = time.time()
            return any(now < b.open_until for b in self._breakers.values())

    @property
    def _consecutive_errors(self) -> int:  # backward-compatible view of the Gemini breaker
        with self._lock:
            b = self._breakers.get("gemini")
            return b.consecutive_errors if b else 0

    @property
    def _circuit_open_until(self) -> float:
        with self._lock:
            b = self._breakers.get("gemini")
            return b.open_until if b else 0.0

    def acquire_provider_slot(self, provider: str) -> bool:
        """Acquires a concurrency slot for the given provider if within limits."""
        with self._lock:
            p = provider.lower()
            max_c = self.config.max_provider_concurrency.get(p, 10)
            cur_c = self._provider_active.get(p, 0)
            if cur_c >= max_c:
                return False
            self._provider_active[p] = cur_c + 1
            return True

    def release_provider_slot(self, provider: str) -> None:
        """Releases an active concurrency slot for the provider."""
        with self._lock:
            p = provider.lower()
            cur_c = self._provider_active.get(p, 0)
            if cur_c > 0:
                self._provider_active[p] = cur_c - 1

    def check_rate_limits(self, model: str, estimated_tokens: int = 0) -> None:
        """
        Enforces 60-second sliding-window RPM (Requests Per Minute) and TPM (Tokens Per Minute).
        Raises RateLimitExceededError if threshold would be breached.
        """
        with self._lock:
            now = time.time()
            cutoff = now - 60.0

            # Prune old request timestamps
            req_times = [t for t in self._model_request_timestamps.get(model, []) if t > cutoff]
            self._model_request_timestamps[model] = req_times

            rpm_limit = self.config.model_rpm_limits.get(
                model, self.config.model_rpm_limits.get("default", 15)
            )
            if len(req_times) >= rpm_limit:
                raise RateLimitExceededError(
                    f"Sliding-window RPM limit reached for model '{model}' ({len(req_times)} >= {rpm_limit} req/min). Backoff required."
                )

            # Prune old token timestamps
            tok_records = [
                (t, count) for (t, count) in self._model_token_timestamps.get(model, []) if t > cutoff
            ]
            self._model_token_timestamps[model] = tok_records

            cur_tokens = sum(count for (_, count) in tok_records)
            tpm_limit = self.config.model_tpm_limits.get(
                model, self.config.model_tpm_limits.get("default", 1000000)
            )
            if (cur_tokens + estimated_tokens) > tpm_limit:
                raise RateLimitExceededError(
                    f"Sliding-window TPM limit would be breached for model '{model}' ({cur_tokens} + {estimated_tokens} > {tpm_limit} tok/min). Backoff required."
                )

    def check_request_budget(
        self,
        estimated_input_tokens: int,
        alert_id: Optional[str] = None,
        investigation_id: Optional[str] = None,
        worker_id: Optional[str] = None,
        provider: Optional[str] = None,
        model: Optional[str] = None,
    ) -> None:
        """Verify request is within allowed limits across all operational boundaries."""
        with self._lock:
            # 1. Circuit breaker: OPEN rejects now; the HALF_OPEN probe slot is only taken after every other limit
            #    passed (end of this method), so a budget rejection never holds the probe slot (AI-06).
            b = self._breaker(provider)
            if time.time() < b.open_until:
                self._gate_circuit(provider)  # raises with the remaining cooldown

            # 2. Per-request input limit
            if estimated_input_tokens > self.config.max_input_tokens_per_request:
                raise TokenBudgetExceededError(
                    f"Estimated input tokens ({estimated_input_tokens}) exceeds maximum request budget ({self.config.max_input_tokens_per_request})."
                )

            # 3. Per-model sliding-window rate limit (RPM/TPM)
            if model:
                self.check_rate_limits(model, estimated_input_tokens)

            # 4. Per-alert cumulative limit
            if alert_id:
                al_total = self._alert_tokens.get(alert_id, 0)
                if (al_total + estimated_input_tokens) > self.config.max_tokens_per_alert:
                    raise TokenBudgetExceededError(
                        f"Alert '{alert_id}' would exceed max alert token budget ({al_total} + {estimated_input_tokens} > {self.config.max_tokens_per_alert})."
                    )

            # 5. Per-investigation cumulative limit
            if investigation_id:
                inv_total = self._investigation_tokens.get(investigation_id, 0)
                inv_calls = self._investigation_calls.get(investigation_id, 0)
                if inv_calls >= self.config.max_calls_per_investigation:
                    raise TokenBudgetExceededError(
                        f"Investigation '{investigation_id}' exceeded max LLM calls ({self.config.max_calls_per_investigation})."
                    )
                if (inv_total + estimated_input_tokens) > self.config.max_tokens_per_investigation:
                    raise TokenBudgetExceededError(
                        f"Investigation '{investigation_id}' would exceed max token budget ({inv_total} + {estimated_input_tokens} > {self.config.max_tokens_per_investigation})."
                    )

            # 6. Per-worker cumulative limit
            if worker_id:
                wk_total = self._worker_tokens.get(worker_id, 0)
                if (wk_total + estimated_input_tokens) > self.config.max_tokens_per_worker:
                    raise TokenBudgetExceededError(
                        f"Worker '{worker_id}' exceeded worker token budget ({wk_total} + {estimated_input_tokens} > {self.config.max_tokens_per_worker})."
                    )

            # 7. Per-provider daily limit
            if provider:
                p = provider.lower()
                prov_total = self._provider_tokens.get(p, 0)
                prov_limit = self.config.provider_daily_limits.get(p, self.config.global_daily_token_limit)
                if (prov_total + estimated_input_tokens) > prov_limit:
                    raise TokenBudgetExceededError(
                        f"Provider '{provider}' would exceed configured token limit ({prov_total} + {estimated_input_tokens} > {prov_limit})."
                    )

            # 8. Global application budget — a real per-UTC-day counter, independent of the bounded record list.
            global_total = self._day_tokens()
            if (global_total + estimated_input_tokens) > self.config.global_daily_token_limit:
                raise TokenBudgetExceededError(
                    f"Global daily token limit exceeded ({global_total} + {estimated_input_tokens} > {self.config.global_daily_token_limit})."
                )

            # 9. HALF_OPEN breaker admits exactly one probe.
            self._gate_circuit(provider)

    def _day_tokens(self) -> int:
        today = datetime.now(timezone.utc).date().isoformat()
        if self._global_day != today:
            self._global_day, self._global_day_total = today, 0
        return self._global_day_total

    def record_usage(
        self,
        request_id: str,
        provider: str,
        model: str,
        task_category: str,
        input_tokens: int,
        output_tokens: int,
        estimated_cost_usd: float = 0.0,
        latency_ms: float = 0.0,
        alert_id: Optional[str] = None,
        investigation_id: Optional[str] = None,
        worker_id: Optional[str] = None,
        is_estimated: bool = False,
        cached_tokens: int = 0,
        thinking_tokens: int = 0,
        tool_use_prompt_tokens: int = 0,
        usage_source: str = "unknown",
        status: str = "SUCCESS",
        retry_count: int = 0,
        fallback_used: bool = False,
        fallback_reason: Optional[str] = None,
    ) -> TokenUsageRecord:
        """Thread-safe recording of completed invocation and sliding-window update."""
        with self._lock:
            now = time.time()
            total_tok = input_tokens + output_tokens

            # Update sliding window
            if model:
                if model not in self._model_request_timestamps:
                    self._model_request_timestamps[model] = []
                self._model_request_timestamps[model].append(now)

                if model not in self._model_token_timestamps:
                    self._model_token_timestamps[model] = []
                self._model_token_timestamps[model].append((now, total_tok))

            record = TokenUsageRecord(
                record_id=f"rec-{len(self._usage_records) + 1}",
                request_id=request_id,
                alert_id=alert_id,
                investigation_id=investigation_id,
                worker_id=worker_id,
                provider=provider,
                model=model,
                task_category=task_category,
                input_tokens=input_tokens,
                output_tokens=output_tokens,
                total_tokens=total_tok,
                estimated_cost_usd=estimated_cost_usd,
                status=status,
                latency_ms=latency_ms,
                is_estimated=is_estimated,
                cached_tokens=cached_tokens,
                thinking_tokens=thinking_tokens,
                tool_use_prompt_tokens=tool_use_prompt_tokens,
                usage_source=usage_source,
                actual_invoiced_billing="UNKNOWN",
                retry_count=retry_count,
                fallback_used=fallback_used,
                fallback_reason=fallback_reason,
            )
            self._usage_records.append(record)
            self._day_tokens()
            self._global_day_total += total_tok
            # Bounded in memory (long-running worker); durable history is soar_ai_usage (ADR-34).
            if len(self._usage_records) > self.max_records_in_memory:
                del self._usage_records[:len(self._usage_records) - self.max_records_in_memory]

            if alert_id:
                self._alert_tokens[alert_id] = self._alert_tokens.get(alert_id, 0) + total_tok
            if investigation_id:
                self._investigation_tokens[investigation_id] = self._investigation_tokens.get(investigation_id, 0) + total_tok
                self._investigation_calls[investigation_id] = self._investigation_calls.get(investigation_id, 0) + 1
            if worker_id:
                self._worker_tokens[worker_id] = self._worker_tokens.get(worker_id, 0) + total_tok
            p = provider.lower()
            self._provider_tokens[p] = self._provider_tokens.get(p, 0) + total_tok

            # Status is case-insensitive: a successful call must never count towards the circuit breaker.
            self._record_outcome(provider, status)

        if self.persist_usage:
            try:
                from soar.ai_usage_store import persist_usage_record
                persist_usage_record(record)
            except Exception as exc:  # telemetry must never break an investigation
                logger.debug("AI usage persistence skipped: %s", type(exc).__name__)
        return record

    def update_config(self, **updates: Any) -> BudgetConfig:
        """Dynamically update budget configuration limits."""
        with self._lock:
            for k, v in updates.items():
                if hasattr(self.config, k):
                    setattr(self.config, k, v)
            return self.config

    def get_summary_metrics(self) -> Dict[str, Any]:
        """Aggregate metrics for dashboards and monitoring APIs."""
        with self._lock:
            total_reqs = len(self._usage_records)
            tot_in = sum(r.input_tokens for r in self._usage_records)
            tot_out = sum(r.output_tokens for r in self._usage_records)
            tot_cost = sum(r.estimated_cost_usd for r in self._usage_records)
            fallbacks = sum(1 for r in self._usage_records if r.fallback_used)
            errors = sum(1 for r in self._usage_records if r.status == "ERROR")

            # Granular Telemetry Breakdown
            auth_in = sum(r.input_tokens for r in self._usage_records if not r.is_estimated and r.usage_source == "provider_metadata")
            auth_out = sum(r.output_tokens for r in self._usage_records if not r.is_estimated and r.usage_source == "provider_metadata")
            est_in = sum(r.input_tokens for r in self._usage_records if r.is_estimated)
            est_out = sum(r.output_tokens for r in self._usage_records if r.is_estimated)
            cached_toks = sum(r.cached_tokens for r in self._usage_records)
            thinking_toks = sum(r.thinking_tokens for r in self._usage_records)

            provider_dist: Dict[str, int] = {}
            model_dist: Dict[str, int] = {}
            for r in self._usage_records:
                provider_dist[r.provider] = provider_dist.get(r.provider, 0) + 1
                model_dist[r.model] = model_dist.get(r.model, 0) + 1

            avg_in = round(tot_in / total_reqs, 1) if total_reqs else 0.0
            avg_out = round(tot_out / total_reqs, 1) if total_reqs else 0.0
            avg_lat = round(sum(r.latency_ms for r in self._usage_records) / total_reqs, 1) if total_reqs else 0.0

            # Dedicated Gemini Quota Governance Accounting
            gemini_records = [r for r in self._usage_records if "gemini" in r.provider.lower()]
            gemini_in = sum(r.input_tokens for r in gemini_records)
            gemini_out = sum(r.output_tokens for r in gemini_records)
            gemini_tot = gemini_in + gemini_out
            gemini_cost = sum(r.estimated_cost_usd for r in gemini_records)
            gemini_cached = sum(r.cached_tokens for r in gemini_records)
            gemini_thinking = sum(r.thinking_tokens for r in gemini_records)

            return {
                "total_requests": total_reqs,
                "total_input_tokens": tot_in,
                "total_output_tokens": tot_out,
                "total_tokens": tot_in + tot_out,
                "authentic_input_tokens": auth_in,
                "authentic_output_tokens": auth_out,
                "authentic_total_tokens": auth_in + auth_out,
                "estimated_input_tokens": est_in,
                "estimated_output_tokens": est_out,
                "cached_tokens": cached_toks,
                "thinking_tokens": thinking_toks,
                "average_input_tokens": avg_in,
                "average_output_tokens": avg_out,
                "average_latency_ms": avg_lat,
                "total_estimated_cost_usd": round(tot_cost, 6),
                "actual_invoiced_billing": "UNKNOWN",
                "actual_invoiced_billing_note": "Application estimates are calculated from versioned Gemini pricing schedules. Actual billed cost must be reconciled directly with Google Cloud Console.",
                "fallback_count": fallbacks,
                "error_count": errors,
                "circuit_breaker_active": self.is_circuit_open,
                "provider_distribution": provider_dist,
                "model_distribution": model_dist,
                # Gemini Exclusive Governance
                "gemini_input_tokens": gemini_in,
                "gemini_output_tokens": gemini_out,
                "gemini_total_tokens": gemini_tot,
                "gemini_cached_tokens": gemini_cached,
                "gemini_thinking_tokens": gemini_thinking,
                "gemini_estimated_cost_usd": round(gemini_cost, 6),
                "gemini_requests": len(gemini_records),
                "gemini_api_rate_limits": {
                    "requests_per_minute_limit": 15,
                    "tokens_per_minute_limit": 1000000,
                    "requests_per_day_limit": 1500,
                    "concurrency_limit": self.config.max_provider_concurrency.get("gemini", 15),
                    "note": "Authoritative quotas are enforced by Google Cloud Console. Local budgets govern application usage without fabricating provider remaining quota.",
                },
                "application_token_budget": {
                    "daily_limit": self.config.global_daily_token_limit,
                    "consumed": tot_in + tot_out,
                    "remaining": max(0, self.config.global_daily_token_limit - (tot_in + tot_out)),
                    "exclusive_operational_provider": "Google Gemini",
                },
            }

    def reset(self) -> None:
        """Reset internal metrics (primarily for test harnesses)."""
        with self._lock:
            self._usage_records.clear()
            self._investigation_tokens.clear()
            self._investigation_calls.clear()
            self._alert_tokens.clear()
            self._worker_tokens.clear()
            self._provider_tokens.clear()
            self._provider_active.clear()
            self._model_request_timestamps.clear()
            self._model_token_timestamps.clear()
            self._breakers.clear()
            self._global_day, self._global_day_total = "", 0


# Global singleton instance
token_budget_manager = TokenBudgetManager()
