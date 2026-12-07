"""
soc_dashboard/routes/graph.py
Operational Security Graph (OSG) and Neo4j status endpoints:
- /api/v1/graph/osg
- /api/v1/graph/osg/{alert_id:str}
- /api/graph/status
- /api/graph/check-live
"""

from __future__ import annotations

from typing import Any, List
from starlette.routing import Route


def get_graph_routes(service: Any) -> List[Route]:
    """Returns Starlette routes for graph and Neo4j endpoints."""
    return [
        Route("/api/v1/graph/osg", service.get_osg_graph, methods=["GET"]),
        Route("/api/v1/graph/osg/{alert_id:str}", service.get_osg_graph, methods=["GET"]),
        Route("/api/graph/status", service.graph_status),
        Route("/api/graph/check-live", service.check_live_neo4j, methods=["POST"]),
    ]
