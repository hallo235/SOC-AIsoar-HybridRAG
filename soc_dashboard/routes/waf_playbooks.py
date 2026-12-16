"""
soc_dashboard/routes/waf_playbooks.py
SOAR Playbooks & Configuration endpoints:
- /api/soar/config
- /api/soar/playbooks
- /api/v1/playbooks/waf
- /api/v1/playbooks/waf/{playbook_id:str}
"""

from __future__ import annotations

from typing import Any, List
from starlette.routing import Route


def get_waf_playbooks_routes(service: Any) -> List[Route]:
    """Returns Starlette routes for playbook and SOAR configuration endpoints."""
    return [
        Route("/api/soar/config", service.get_soar_config, methods=["GET"]),
        Route("/api/soar/config", service.update_soar_config, methods=["POST", "PUT"]),
        Route("/api/soar/playbooks", service.list_playbooks, methods=["GET"]),
        Route("/api/v1/playbooks/waf", service.list_waf_playbooks, methods=["GET"]),
        Route("/api/playbooks/waf", service.list_waf_playbooks, methods=["GET"]),
        Route("/api/v1/playbooks/waf/{playbook_id:str}", service.get_waf_playbook, methods=["GET"]),
        Route("/api/playbooks/waf/{playbook_id:str}", service.get_waf_playbook, methods=["GET"]),
    ]
