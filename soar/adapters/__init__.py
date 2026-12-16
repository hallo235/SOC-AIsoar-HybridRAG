"""
soar/adapters package
Mission 4N.12 / 4N.16: Modular Security Source Adapters.
"""

from .base import BaseSecurityAdapter, AdapterConnectionStatus, AdapterHealth, ConnectionState
from .wazuh_adapter import WazuhAdapter
from .waf_adapter import WAFAdapter, WafAdapter
from .endpoint_adapter import EndpointAdapter
from .linux_adapter import LinuxAdapter

__all__ = [
    "BaseSecurityAdapter",
    "AdapterConnectionStatus",
    "AdapterHealth",
    "ConnectionState",
    "WazuhAdapter",
    "WAFAdapter",
    "WafAdapter",
    "EndpointAdapter",
    "LinuxAdapter",
]
