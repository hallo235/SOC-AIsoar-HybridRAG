"""
Persisted AI usage telemetry (ADR-34): one `soar_ai_usage` row per Gemini call or AI cache hit, written by whichever
process called the model (API or `soar-worker`), and the aggregate the SOC console reads.

Writes are best effort in their own short session: a telemetry failure never breaks an investigation. No prompt,
alert content or model answer is stored. Costs are application estimates from the model catalog, not billing.
"""

from __future__ import annotations

import logging
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Optional, overload

from sqlalchemy import case, func, select, text

from soar.iam.db import SessionFactory, engine
from soar.persistence.models import SoarAIUsage

logger = logging.getLogger("soar.ai_usage_store")

MAX_WINDOW_DAYS = 31
SUCCESS_STATUSES = ("SUCCESS", "OK")
BILLING_NOTE = ("Token counts come from provider metadata when available; cost is an application estimate from the "
                "model catalog. Reconcile actual billing in Google Cloud Console.")


def _clip(value: Any, n: int) -> Optional[str]:
    if value is None:
        return None
    return str(value)[:n]


def _nonneg(value: Any) -> int:
    try:
        return max(0, int(value or 0))
    except (TypeError, ValueError):
        return 0


def _write(row: SoarAIUsage) -> bool:
    try:
        with SessionFactory() as session:
            session.add(row)
            session.commit()
        return True
    except Exception as exc:  # table missing, DB down, constraint — never propagate
        logger.debug("soar_ai_usage write skipped: %s", type(exc).__name__)
        return False


def persist_usage_record(record: Any) -> bool:
    """Persist a TokenUsageRecord (soar/token_budget.py) produced by a model call."""
    return _write(SoarAIUsage(
        id=uuid.uuid4().hex,
        created_at=datetime.now(timezone.utc),
        request_id=_clip(getattr(record, "request_id", None), 128),
        alert_id=_clip(getattr(record, "alert_id", None), 256),
        investigation_id=_clip(getattr(record, "investigation_id", None), 256),
        provider=_clip(getattr(record, "provider", None) or "unknown", 64),
        model=_clip(getattr(record, "model", None) or "unknown", 128),
        task_category=_clip(getattr(record, "task_category", None), 64),
        status=_clip(str(getattr(record, "status", "") or "unknown").upper(), 32),
        cache_hit=False,
        input_tokens=_nonneg(getattr(record, "input_tokens", 0)),
        output_tokens=_nonneg(getattr(record, "output_tokens", 0)),
        saved_tokens=0,
        estimated_cost_usd=max(0.0, float(getattr(record, "estimated_cost_usd", 0.0) or 0.0)),
        latency_ms=max(0.0, float(getattr(record, "latency_ms", 0.0) or 0.0)),
        retry_count=_nonneg(getattr(record, "retry_count", 0)),
        fallback_used=bool(getattr(record, "fallback_used", False)),
        usage_source=_clip(getattr(record, "usage_source", None) or "unknown", 32),
        worker_id=_clip(getattr(record, "worker_id", None), 128),
    ))


def persist_cache_hit(*, request_id: Optional[str], alert_id: Optional[str], model: str, task_category: str,
                      saved_tokens: int, provider: str = "gemini") -> bool:
    """Persist an AI cache hit (no model call; `saved_tokens` is the cached answer's original token count)."""
    return _write(SoarAIUsage(
        id=uuid.uuid4().hex, created_at=datetime.now(timezone.utc),
        request_id=_clip(request_id, 128), alert_id=_clip(alert_id, 256), investigation_id=_clip(alert_id, 256),
        provider=_clip(provider, 64), model=_clip(model or "unknown", 128), task_category=_clip(task_category, 64),
        status="CACHE_HIT", cache_hit=True, saved_tokens=_nonneg(saved_tokens), usage_source="cache_hit",
    ))


@overload
def _as_utc(value: datetime) -> datetime: ...
@overload
def _as_utc(value: Optional[datetime]) -> Optional[datetime]: ...
def _as_utc(value: Optional[datetime]) -> Optional[datetime]:
    if value is None:
        return None
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


def _day_expr():
    """UTC calendar day of created_at, computed in SQL. PostgreSQL `date(timestamptz)` uses the session time zone,
    so the value is converted to UTC first; SQLite stores the naive UTC value written by this module."""
    if engine.dialect.name == "postgresql":
        return func.date(func.timezone("UTC", SoarAIUsage.created_at))
    return func.date(SoarAIUsage.created_at)


def _empty_bucket(**key: Any) -> Dict[str, Any]:
    return {**key, "model_calls": 0, "cache_hits": 0, "failed_calls": 0, "input_tokens": 0, "output_tokens": 0,
            "estimated_cost_usd": 0.0}


def usage_summary(days: int = 7, *, now: Optional[datetime] = None, recent_limit: int = 20,
                  include_recent: bool = True) -> Dict[str, Any]:
    """Aggregate the last `days` days (1..31) in SQL: totals, per-day and per-model breakdown, and — when the caller
    may see alert identifiers — the most recent calls (no content). Only grouped rows and `recent_limit` rows are
    loaded; the window is bounded by the created_at index."""
    days = max(1, min(int(days), MAX_WINDOW_DAYS))
    now = now or datetime.now(timezone.utc)
    since = now - timedelta(days=days)
    ok = SoarAIUsage.status.in_(SUCCESS_STATUSES)
    in_window = SoarAIUsage.created_at >= since
    try:
        with SessionFactory() as session:
            day = _day_expr().label("day")
            grouped = session.execute(
                select(day, SoarAIUsage.model, SoarAIUsage.cache_hit, case((ok, 1), else_=0).label("ok"),
                       func.count().label("n"),
                       func.coalesce(func.sum(SoarAIUsage.input_tokens), 0),
                       func.coalesce(func.sum(SoarAIUsage.output_tokens), 0),
                       func.coalesce(func.sum(SoarAIUsage.saved_tokens), 0),
                       func.coalesce(func.sum(SoarAIUsage.estimated_cost_usd), 0.0),
                       func.coalesce(func.sum(SoarAIUsage.retry_count), 0),
                       func.coalesce(func.sum(SoarAIUsage.latency_ms), 0.0))
                .where(in_window)
                # positional: PostgreSQL treats re-bound CASE/timezone() parameters as different expressions
                .group_by(text("1, 2, 3, 4"))
            ).all()
            ok_calls = (in_window, SoarAIUsage.cache_hit.is_(False), ok)
            n_ok = int(session.execute(select(func.count()).where(*ok_calls)).scalar() or 0)
            p95 = 0.0
            if n_ok:
                idx = min(n_ok - 1, int(round(0.95 * (n_ok - 1))))
                p95 = float(session.execute(select(SoarAIUsage.latency_ms).where(*ok_calls)
                                            .order_by(SoarAIUsage.latency_ms.asc()).offset(idx).limit(1)).scalar()
                            or 0.0)
            recent_rows = []
            if include_recent:
                recent_rows = session.execute(
                    select(SoarAIUsage).where(in_window).order_by(SoarAIUsage.created_at.desc())
                    .limit(max(0, min(int(recent_limit), 100)))).scalars().all()
    except Exception as exc:
        logger.warning("soar_ai_usage read failed: %s", type(exc).__name__)
        return {"source": "unavailable", "window_days": days, "error": type(exc).__name__, "note": BILLING_NOTE}

    totals = {"model_calls": 0, "failed_calls": 0, "cache_hits": 0, "input_tokens": 0, "output_tokens": 0,
              "saved_tokens": 0, "estimated_cost_usd": 0.0, "retries": 0}
    ok_latency_sum = 0.0
    daily: Dict[str, Dict[str, Any]] = {}
    for i in range(days):
        d = (now - timedelta(days=i)).date().isoformat()
        daily[d] = _empty_bucket(date=d)
    by_model: Dict[str, Dict[str, Any]] = {}
    for d, model, cache_hit, is_ok, n, tin, tout, saved, cost, retries, lat in grouped:
        d = str(d)[:10]
        dd = daily.setdefault(d, _empty_bucket(date=d))
        mm = by_model.setdefault(model, _empty_bucket(model=model))
        n = int(n)
        if cache_hit:
            totals["cache_hits"] += n
            totals["saved_tokens"] += int(saved)
            dd["cache_hits"] += n
            mm["cache_hits"] += n
            continue
        totals["model_calls"] += n
        totals["input_tokens"] += int(tin)
        totals["output_tokens"] += int(tout)
        totals["estimated_cost_usd"] += float(cost)
        totals["retries"] += int(retries)
        if is_ok:
            ok_latency_sum += float(lat)
        else:
            totals["failed_calls"] += n
            dd["failed_calls"] += n
        for target in (dd, mm):
            target["model_calls"] += n
            target["input_tokens"] += int(tin)
            target["output_tokens"] += int(tout)
            target["estimated_cost_usd"] = round(target["estimated_cost_usd"] + float(cost), 6)

    lookups = totals["model_calls"] + totals["cache_hits"]
    totals["estimated_cost_usd"] = round(totals["estimated_cost_usd"], 6)
    totals["cache_hit_rate"] = round(totals["cache_hits"] / lookups, 4) if lookups else 0.0
    totals["avg_latency_ms"] = round(ok_latency_sum / n_ok, 1) if n_ok else 0.0
    totals["p95_latency_ms"] = round(p95, 1)
    out = {
        "source": engine.dialect.name,
        "window_days": days,
        "generated_at": now.isoformat(),
        "truncated": False,  # aggregation runs in SQL; kept for API compatibility
        "totals": totals,
        "daily": sorted(daily.values(), key=lambda d: d["date"]),
        "by_model": sorted(by_model.values(), key=lambda m: -(m["input_tokens"] + m["output_tokens"])),
        "note": BILLING_NOTE,
    }
    if include_recent:
        out["recent"] = [{
            "created_at": _as_utc(r.created_at).isoformat(), "alert_id": r.alert_id, "model": r.model,
            "status": r.status, "cache_hit": bool(r.cache_hit), "input_tokens": int(r.input_tokens or 0),
            "output_tokens": int(r.output_tokens or 0), "estimated_cost_usd": float(r.estimated_cost_usd or 0.0),
            "latency_ms": float(r.latency_ms or 0.0), "retry_count": int(r.retry_count or 0),
        } for r in recent_rows]
    else:
        out["recent"] = []
        out["recent_redacted"] = "requires alert.read"
    return out
