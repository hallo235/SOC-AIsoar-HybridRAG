"""
soc_dashboard/routes/incidents.py
COR-01: GET /api/v1/incidents — deterministic incident correlation and attack chains over the persisted
recommendations (one per analysed alert). Read-only and advisory: nothing here changes state or triggers a playbook.
"""

from __future__ import annotations

import time
from typing import Any, List

from starlette.exceptions import HTTPException
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from soar.incident_correlation import CorrelationConfig, correlate_alerts, extract_alert
from soc_dashboard.iam_guard import require_permission

MAX_RECORDS = 2000
NO_STORE = {"Cache-Control": "private, no-cache, no-store, must-revalidate", "Vary": "Authorization"}


def _int_param(request: Request, name: str, default: int, lo: int, hi: int) -> int:
    raw = request.query_params.get(name, str(default))
    if not raw.isdigit() or not lo <= int(raw) <= hi:
        raise HTTPException(status_code=400, detail=f"{name} must be an integer between {lo} and {hi}")
    return int(raw)


def get_incident_routes(service: Any) -> List[Route]:
    async def list_incidents(request: Request) -> JSONResponse:
        require_permission(request, "alert.read")
        hours = _int_param(request, "hours", 24, 1, 720)
        window = _int_param(request, "window_minutes", 30, 1, 1440)
        limit = _int_param(request, "limit", 1000, 1, MAX_RECORDS)
        mode = (request.query_params.get("source_mode") or "").strip().lower()
        from soc_dashboard.server import console_live_only
        if console_live_only():
            mode = "live"  # LIVE-01

        def _run():
            recs = service.orchestrator.recommendation_store.list_recommendations(limit=limit)
            cutoff = time.time() - hours * 3600
            selected, outside = [], 0
            for i, rec in enumerate(recs):
                a = extract_alert(rec, i)
                if mode and a.source_mode != mode:
                    continue
                if a.ts is not None and a.ts < cutoff:
                    outside += 1
                    continue
                selected.append(rec)
            out = correlate_alerts(selected, CorrelationConfig(window_seconds=window * 60))
            out["summary"].update({"hours": hours, "records_read": len(recs), "outside_window": outside,
                                   "record_limit_reached": len(recs) >= limit, "source_mode_filter": mode or None})
            return out

        import anyio
        return JSONResponse(await anyio.to_thread.run_sync(_run), headers=NO_STORE)

    return [Route("/api/v1/incidents", list_incidents, methods=["GET"])]
