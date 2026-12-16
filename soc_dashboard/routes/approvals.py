"""
soc_dashboard/routes/approvals.py
Human-in-the-loop Containment Approval endpoints:
- /api/v1/approvals (List pending/historical approvals)
- /api/v1/approvals/{approval_id:str}/decision (Record approval/rejection decision)
- /api/approvals/{approval_id:str}/decision (Legacy alias)
"""

from __future__ import annotations

from typing import Any, List
from starlette.routing import Route


def get_approvals_routes(service: Any) -> List[Route]:
    """Returns Starlette routes for containment approval endpoints."""
    return [
        Route("/api/v1/approvals", service.list_approvals, methods=["GET"]),
        Route("/api/v1/approvals/{approval_id:str}/decision", service.record_approval, methods=["POST"]),
        Route("/api/approvals/{approval_id:str}/decision", service.record_approval, methods=["POST"]),
    ]
