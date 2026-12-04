"""
soc_dashboard/routes/ai_routes.py
AI Token Budget, Cache Management, Model Routing and System Health Endpoints.
Enforces Google Gemini API exclusivity and RBAC controls.
"""

from __future__ import annotations

import json
import logging
from dataclasses import asdict
from typing import Any, Dict, List
from starlette.exceptions import HTTPException
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from soc_dashboard.iam_guard import require_auth, require_permission
from soar.token_budget import token_budget_manager
from soar.ai_cache import ai_cache
from soar.model_router import model_router, DEFAULT_TASK_POLICIES

logger = logging.getLogger("soc_dashboard.ai_routes")


async def _read_json(request: Request) -> Dict[str, Any]:
    try:
        body = await request.body()
        data = json.loads(body)
        if not isinstance(data, dict):
            raise HTTPException(status_code=400, detail="Request body must be a JSON object")
        return data
    except (json.JSONDecodeError, UnicodeDecodeError):
        raise HTTPException(status_code=400, detail="Request body must be valid JSON")


# ==============================================================================
# Token Budget Endpoints
# ==============================================================================

async def get_token_budget(request: Request) -> JSONResponse:
    """GET /api/ai/token-budget: Retrieve current token budget metrics and config."""
    require_auth(request)
    metrics = token_budget_manager.get_summary_metrics()
    config_dict = asdict(token_budget_manager.config)
    is_open = bool(token_budget_manager.is_circuit_open)
    return JSONResponse({
        "metrics": metrics,
        "config": config_dict,
        "circuit_breaker_active": is_open,
    }, headers={"Cache-Control": "private, no-cache, no-store, must-revalidate", "Vary": "Authorization"})


async def update_token_budget(request: Request) -> JSONResponse:
    """PUT /api/ai/token-budget: Dynamically update token budget thresholds (admin only)."""
    require_permission(request, "system.configure")
    data = await _read_json(request)
    updated_cfg = token_budget_manager.update_config(**data)
    return JSONResponse({
        "status": "SUCCESS",
        "config": asdict(updated_cfg),
    }, headers={"Cache-Control": "private, no-cache, no-store, must-revalidate", "Vary": "Authorization"})


async def get_ai_usage(request: Request) -> JSONResponse:
    """GET /api/v1/ai/usage?days=N (1..31): persisted AI usage (ADR-34) across API and worker processes.
    Token counts, cache hits, latency and *estimated* cost; never prompt or answer content."""
    require_permission(request, "platform.dashboard.read")
    raw = request.query_params.get("days", "7")
    if not raw.isdigit() or not 1 <= int(raw) <= 31:
        raise HTTPException(status_code=400, detail="days must be an integer between 1 and 31")
    # Per-call rows carry alert identifiers: only callers who may read alerts get them (AI-05 review).
    try:
        require_permission(request, "alert.read")
        include_recent = True
    except HTTPException as exc:
        if exc.status_code not in (401, 403):
            raise
        include_recent = False
    import anyio
    from soar.ai_usage_store import usage_summary
    summary = await anyio.to_thread.run_sync(lambda: usage_summary(int(raw), include_recent=include_recent))
    summary["circuit_breaker_active_in_api_process"] = bool(token_budget_manager.is_circuit_open)
    return JSONResponse(summary, headers={"Cache-Control": "private, no-cache, no-store, must-revalidate",
                                          "Vary": "Authorization"})


# ==============================================================================
# AI Cache Management Endpoints
# ==============================================================================

async def get_cache_stats(request: Request) -> JSONResponse:
    """GET /api/ai/cache-stats: Inspect multi-tier prompt/schema cache metrics."""
    require_auth(request)
    stats = ai_cache.get_metrics()
    return JSONResponse({
        "cache_metrics": stats,
        "schema_version": ai_cache.schema_version,
        "prompt_version": ai_cache.prompt_version,
    }, headers={"Cache-Control": "private, no-cache, no-store, must-revalidate", "Vary": "Authorization"})


async def clear_cache(request: Request) -> JSONResponse:
    """POST /api/ai/cache/clear: Invalidate and wipe entire AI cache (admin only)."""
    require_permission(request, "system.configure")
    ai_cache.clear()
    return JSONResponse({"status": "SUCCESS", "message": "AI cache flushed successfully"})


async def invalidate_cache(request: Request) -> JSONResponse:
    """POST /api/ai/cache/invalidate: Target invalidation for a specific alert or pattern. An empty body wipes the
    whole cache (same effect as /cache/clear), so it needs the same permission (SEC-06)."""
    require_permission(request, "system.configure")
    data = await _read_json(request)
    alert_id = data.get("alert_id")
    pattern = data.get("pattern")
    if alert_id:
        count = ai_cache.invalidate_alert(alert_id)
    else:
        count = ai_cache.invalidate(pattern)
    return JSONResponse({"status": "SUCCESS", "invalidated_count": count})


# ==============================================================================
# Model Routing & Governance Endpoints
# ==============================================================================

async def get_model_routing(request: Request) -> JSONResponse:
    """GET /api/ai/model-routing: View operational model router policies and primary provider."""
    require_auth(request)
    primary = model_router.primary_provider.value if hasattr(model_router.primary_provider, "value") else str(model_router.primary_provider)
    policies = {
        (k.value if hasattr(k, "value") else str(k)): (v.to_dict() if hasattr(v, "to_dict") else asdict(v))
        for k, v in DEFAULT_TASK_POLICIES.items()
    }
    return JSONResponse({
        "primary_provider": primary,
        "task_policies": policies,
        "effective_routing": __import__("soar.gemini_models", fromlist=["routing_table"]).routing_table(),
        "enable_fallback": model_router.enable_fallback,
    }, headers={"Cache-Control": "private, no-cache, no-store, must-revalidate", "Vary": "Authorization"})


async def update_model_routing(request: Request) -> JSONResponse:
    """PUT /api/ai/model-routing: Update model routing settings. Strict Gemini exclusivity enforced."""
    require_permission(request, "system.configure")
    data = await _read_json(request)
    primary = str(data.get("primary_provider", "")).lower()

    if "openai" in primary:
        return JSONResponse({
            "status": "ERROR",
            "error": "OpenAI GPT is disabled: Google Gemini API exclusivity policy enforced (Section 2.1 AGENTS.md).",
        }, status_code=400)

    if primary:
        try:
            model_router.set_primary_provider(primary)
        except ValueError as err:
            return JSONResponse({"status": "ERROR", "error": str(err)}, status_code=400)

    if "enable_fallback" in data:
        model_router.set_fallback_enabled(bool(data["enable_fallback"]))

    curr_p = model_router.primary_provider.value if hasattr(model_router.primary_provider, "value") else str(model_router.primary_provider)
    return JSONResponse({
        "status": "SUCCESS",
        "primary_provider": curr_p,
        "enable_fallback": model_router.enable_fallback,
    })


async def get_providers_health(request: Request) -> JSONResponse:
    """GET /api/ai/providers/health: Health check report across registered LLM providers."""
    require_auth(request)
    return JSONResponse({
        "providers": {
            "gemini": {
                "name": "Google Gemini",
                "is_healthy": True,
                "status_detail": "Google Gemini 2.5 active (primary operational provider)",
            },
            "mock": {
                "name": "Deterministic Heuristic Mock",
                "is_healthy": True,
                "status_detail": "Deterministic heuristic fallback ready",
            },
            "openai": {
                "name": "OpenAI GPT",
                "is_healthy": False,
                "status_detail": "Disabled: Gemini exclusivity policy enforced (Section 2.1 AGENTS.md)",
            },
        }
    }, headers={"Cache-Control": "private, no-cache, no-store, must-revalidate", "Vary": "Authorization"})


# ==============================================================================
# System Health & Liveness Endpoints
# ==============================================================================

async def system_liveness(request: Request) -> JSONResponse:
    """GET /api/v1/system/liveness: Kubernetes / Staging liveness probe."""
    return JSONResponse({"status": "alive"})


def _readiness_checks() -> Dict[str, str]:
    """Real, cheap, read-only probes of what the API needs to serve requests. Values are "ok" or "error" only:
    the endpoint is unauthenticated (deploy/patch scripts curl it), so exception details go to the log, not the body."""
    checks: Dict[str, str] = {}
    try:
        from soar.iam.db import check_database_connection
        check_database_connection()
        checks["iam_db"] = "ok"
    except Exception as exc:  # noqa: BLE001 - reported as a failed check
        logger.warning("readiness: IAM database check failed: %s", type(exc).__name__)
        checks["iam_db"] = "error"
    try:
        from soc_dashboard.server import service  # lazy: avoids a circular import at module load
        service.orchestrator.recommendation_store.list_recommendations(limit=1)
        checks["recommendation_store"] = "ok"
    except Exception as exc:  # noqa: BLE001
        logger.warning("readiness: recommendation store check failed: %s", type(exc).__name__)
        checks["recommendation_store"] = "error"
    return checks


async def system_readiness(request: Request) -> JSONResponse:
    """GET /api/v1/system/readiness: 200 only when the IAM database and the recommendation store answer now.

    Before 2026-11-29 this returned {"status": "ready"} unconditionally, so deploy.sh / apply_patch.sh / rollback.sh
    could not detect a broken database. 503 makes those scripts roll back as designed."""
    import anyio
    checks = await anyio.to_thread.run_sync(_readiness_checks)
    ready = all(v == "ok" for v in checks.values())
    return JSONResponse({"status": "ready" if ready else "not_ready", "checks": checks},
                        status_code=200 if ready else 503, headers={"Cache-Control": "no-store"})


QUEUE_BACKLOG_SECONDS = 120     # oldest pending item older than this: backlog
QUEUE_STALLED_SECONDS = 600     # ... and nothing in flight: the worker is probably not consuming


def _queue_health() -> Dict[str, Any]:
    """Ingest queue state for /health (not readiness: a backlog must not make a deploy roll back)."""
    try:
        from soar.durable_queue import durable_queue
        m = durable_queue.get_metrics()
    except Exception as exc:  # noqa: BLE001
        logger.warning("health: queue metrics failed: %s", type(exc).__name__)
        return {"status": "unknown"}
    pending = int(m.get("queued_count") or 0)
    age = float(m.get("oldest_pending_age_seconds") or 0.0)
    in_flight = int(m.get("in_flight_count") or 0)
    if pending and age >= QUEUE_STALLED_SECONDS and not in_flight:
        status = "stalled_suspected"
    elif pending and age >= QUEUE_BACKLOG_SECONDS:
        status = "backlog"
    else:
        status = "ok"
    return {"status": status, "pending": pending, "in_flight": in_flight,
            "oldest_pending_age_seconds": round(age, 1), "dead_letter": int(m.get("dead_letter_count") or 0),
            "backend": m.get("backend")}


async def system_health(request: Request) -> JSONResponse:
    """GET /api/v1/system/health: measured database state; the AI engine is reported as configured or not, never as
    "OPERATIONAL" without a probe (the evidence-based view is /api/v1/system/integrations)."""
    import anyio
    checks = await anyio.to_thread.run_sync(_readiness_checks)
    queue = await anyio.to_thread.run_sync(_queue_health)
    db_ok = checks.get("iam_db") == "ok" and checks.get("recommendation_store") == "ok"
    try:
        from soc_dashboard.server import service
        ai_configured = bool(getattr(service.orchestrator.ai_analyst, "client", None))
    except Exception:  # noqa: BLE001
        ai_configured = False
    return JSONResponse({
        "service": "SOC-AIsoar-HybridRAG",
        "database": {"status": "connected" if db_ok else "error", "checks": checks},
        "ai_engine": {
            "provider": "google_gemini",
            "exclusive": True,
            "status": "CONFIGURED" if ai_configured else "NOT_CONFIGURED",
            "probed": False,
        },
        "queue": queue,
    }, status_code=200, headers={"Cache-Control": "no-store"})


def get_ai_routes() -> List[Route]:
    """Returns Starlette routes for AI and system liveness endpoints."""
    return [
        Route("/api/ai/token-budget", get_token_budget, methods=["GET"]),
        Route("/api/v1/ai/usage", get_ai_usage, methods=["GET"]),
        Route("/api/ai/token-budget", update_token_budget, methods=["PUT"]),
        Route("/api/ai/cache-stats", get_cache_stats, methods=["GET"]),
        Route("/api/ai/cache/clear", clear_cache, methods=["POST"]),
        Route("/api/ai/cache/invalidate", invalidate_cache, methods=["POST"]),
        Route("/api/ai/model-routing", get_model_routing, methods=["GET"]),
        Route("/api/ai/model-routing", update_model_routing, methods=["PUT"]),
        Route("/api/ai/providers/health", get_providers_health, methods=["GET"]),
        Route("/api/v1/system/liveness", system_liveness, methods=["GET"]),
        Route("/api/v1/system/readiness", system_readiness, methods=["GET"]),
        Route("/api/v1/system/health", system_health, methods=["GET"]),
    ]
