"""
soc_dashboard/routes/integrations.py
System integrations, health checks, queue & worker diagnostics:
- /api/health
- /api/v1/system/integrations
- /api/v1/worker/health
- /api/v1/ingest/queue/metrics
- /api/v1/ingest/queue/dlq
- /api/v1/ingest/queue/dlq/{ingress_id:str}/replay
- /api/v1/ingest/status/{ingress_id:str}
"""

from __future__ import annotations

from typing import Any, List
from starlette.routing import Route


def get_integrations_routes(service: Any) -> List[Route]:
    """Returns Starlette routes for health, queue, and system integration diagnostics."""
    return [
        Route("/api/health", service.health),
        Route("/api/v1/system/integrations", service.system_integrations, methods=["GET"]),
        Route("/api/v1/worker/health", service.worker_health, methods=["GET"]),
        Route("/api/v1/ingest/queue/metrics", service.queue_metrics, methods=["GET"]),
        Route("/api/v1/ingest/queue/dlq", service.list_dlq, methods=["GET"]),
        Route("/api/v1/ingest/queue/dlq/{ingress_id:str}/replay", service.replay_dlq, methods=["POST"]),
        Route("/api/v1/ingest/status/{ingress_id:str}", service.ingest_status, methods=["GET"]),
    ]
