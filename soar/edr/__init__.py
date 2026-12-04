"""
soar/edr — Mission 4N.33: nền tảng EDR/XDR cho endpoint do Wazuh quản lý.

Nguyên tắc kiến trúc:
- Wazuh là nguồn telemetry/detection/quản lý agent; SOAR làm correlation, điều tra và đáp ứng CÓ KIỂM SOÁT.
  Không xây agent EDR thay thế Wazuh.
- Domain (inventory, capability, gateway, correlation) KHÔNG phụ thuộc HTTP/SDK: mọi tích hợp đi qua
  ``WazuhApiPort`` (wazuh_client.py); có ``MockWazuhApi`` cho contract test.
- Mọi hành động làm thay đổi endpoint: policy engine -> kiểm tra quyền backend -> Four-Eyes -> audit.
  Thực thi thật bị TẮT mặc định (``SOAR_EDR_LIVE_RESPONSE_ENABLED``); khi tắt, kết quả là DRY_RUN với executed=False.
- Không có lệnh shell tự do: chỉ các capability trong catalog với tham số đã kiểm tra kiểu.
"""

from .capabilities import CAPABILITY_CATALOG, Capability, CapabilityKind, get_capability
from .inventory import EndpointInventory, EndpointRecord, FieldProvenance
from .response_gateway import ResponseGateway, ResponseRequest, ResponseState, ResponsePolicyError
from .telemetry import TELEMETRY_SOURCES, TelemetryCategory, classify_wazuh_event, observed_telemetry_inventory
from .wazuh_client import (
    IntegrationDisabledError,
    MockWazuhApi,
    WazuhApiError,
    WazuhApiPort,
    WazuhHttpClient,
    WazuhUnavailableError,
)
from .xdr_correlation import build_incident_graph

__all__ = [
    "CAPABILITY_CATALOG", "Capability", "CapabilityKind", "get_capability",
    "EndpointInventory", "EndpointRecord", "FieldProvenance",
    "ResponseGateway", "ResponseRequest", "ResponseState", "ResponsePolicyError",
    "TELEMETRY_SOURCES", "TelemetryCategory", "classify_wazuh_event", "observed_telemetry_inventory",
    "IntegrationDisabledError", "MockWazuhApi", "WazuhApiError", "WazuhApiPort", "WazuhHttpClient", "WazuhUnavailableError",
    "build_incident_graph",
]
