"""
soc_dashboard/routes/__init__.py
Sub-router package for SOC Dashboard modular Starlette routing.
"""

from .operational import get_operational_routes
from .graph import get_graph_routes
from .approvals import get_approvals_routes
from .integrations import get_integrations_routes
from .waf_playbooks import get_waf_playbooks_routes

__all__ = [
    "get_operational_routes",
    "get_graph_routes",
    "get_approvals_routes",
    "get_integrations_routes",
    "get_waf_playbooks_routes",
]
