"""
soc_dashboard/routes/operational.py
Operational REST endpoints for SOC L1:
- /api/v1/overview/metrics (Overview KPIs & queues)
- /api/v1/recommendations & variants (List recommendations)
- /api/v1/recommendations/{recommendation_id} (Recommendation detail)
- /api/v1/recommendations/{recommendation_id}/status (Status update)
- /api/v1/recommendations/{recommendation_id}/case-note (Case note timeline)
- /api/v1/recommendations/{recommendation_id}/case-task (SOP checklist task)
- /api/v1/alerts/simulate (Simulate scenario alert)
"""

from __future__ import annotations

from typing import Any, List
from starlette.routing import Route


def get_operational_routes(service: Any) -> List[Route]:
    """Returns Starlette routes for operational SOC endpoints."""
    return [
        Route("/api/v1/overview/metrics", service.get_overview_metrics, methods=["GET"]),
        Route("/api/v1/recommendations", service.soc1_recommendations, methods=["GET"]),
        Route("/api/recommendations", service.soc1_recommendations, methods=["GET"]),
        Route("/api/soc1/recommendations", service.soc1_recommendations, methods=["GET"]),
        Route("/api/v1/recommendations/{recommendation_id:str}", service.get_recommendation_detail, methods=["GET"]),
        Route("/api/recommendations/{recommendation_id:str}", service.get_recommendation_detail, methods=["GET"]),
        Route("/api/v1/recommendations/{recommendation_id:str}/status", service.update_recommendation_status, methods=["PATCH", "POST"]),
        Route("/api/recommendations/{recommendation_id:str}/status", service.update_recommendation_status, methods=["PATCH", "POST"]),
        Route("/api/soc1/recommendations/{recommendation_id:str}/status", service.update_recommendation_status, methods=["PATCH", "POST"]),
        Route("/api/v1/recommendations/{recommendation_id:str}/case-note", service.add_case_note, methods=["POST"]),
        Route("/api/recommendations/{recommendation_id:str}/case-note", service.add_case_note, methods=["POST"]),
        Route("/api/v1/recommendations/{recommendation_id:str}/case-task", service.update_case_task, methods=["POST"]),
        Route("/api/recommendations/{recommendation_id:str}/case-task", service.update_case_task, methods=["POST"]),
        Route("/api/v1/alerts/simulate", service.simulate_web_alert, methods=["POST"]),
    ]
