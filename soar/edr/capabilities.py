"""
soar/edr/capabilities.py — Catalog capability EDR có kiểm soát (allowlist; không có lệnh tự do).

READ_ONLY: không thay đổi endpoint, vẫn cần quyền đọc.
RESPONSE: thay đổi endpoint/tài khoản/mạng -> bắt buộc Four-Eyes, ticket, lý do, phạm vi 1 endpoint, hạn hiệu lực.

``wazuh_mechanism`` là cơ chế dự kiến (active-response command) — PHẢI được kiểm chứng trên Wazuh thật trước khi bật;
``os_support_verified`` = False cho mọi capability vì chưa kiểm thử trên endpoint thật trong Mission 4N.33.
"""

from __future__ import annotations

import enum
import ipaddress
import re
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional


class CapabilityKind(str, enum.Enum):
    READ_ONLY = "READ_ONLY"
    RESPONSE = "RESPONSE"


_SHA256 = re.compile(r"^[A-Fa-f0-9]{64}$")
_SAFE_PATH = re.compile(r"^[A-Za-z0-9_:\\/ .\-()]{1,260}$")
_SAFE_ACCOUNT = re.compile(r"^[A-Za-z0-9_.\-$\\]{1,64}$")


def _v_ip(v: Any) -> str:
    ip = ipaddress.ip_address(str(v).strip())
    if ip.is_loopback or ip.is_unspecified or ip.is_multicast:
        raise ValueError("IP không hợp lệ cho chặn (loopback/unspecified/multicast)")
    return str(ip)


def _v_pid(v: Any) -> int:
    pid = int(v)
    if pid <= 4:  # 0/4: System/Idle trên Windows
        raise ValueError("PID hệ thống không được phép")
    return pid


def _v_hash(v: Any) -> str:
    s = str(v).strip()
    if not _SHA256.match(s):
        raise ValueError("chỉ chấp nhận SHA-256")
    return s.lower()


def _v_path(v: Any) -> str:
    s = str(v).strip()
    if not _SAFE_PATH.match(s) or ".." in s:
        raise ValueError("đường dẫn chứa ký tự không cho phép")
    return s


def _v_account(v: Any) -> str:
    s = str(v).strip()
    if not _SAFE_ACCOUNT.match(s):
        raise ValueError("tên tài khoản không hợp lệ")
    if s.lower() in {"administrator", "system", "root", "krbtgt"}:
        raise ValueError("không cho phép vô hiệu hóa tài khoản hệ thống/đặc quyền tích hợp")
    return s


@dataclass(frozen=True)
class Capability:
    name: str
    kind: CapabilityKind
    description: str
    required_permission: str
    risk_level: str
    params: Dict[str, Callable[[Any], Any]] = field(default_factory=dict)
    os_support: tuple = ("windows", "linux")
    wazuh_mechanism: Optional[str] = None
    rollback_capability: Optional[str] = None
    default_ttl_minutes: int = 60
    max_ttl_minutes: int = 24 * 60
    os_support_verified: bool = False

    @property
    def requires_four_eyes(self) -> bool:
        return self.kind == CapabilityKind.RESPONSE

    def validate_params(self, params: Dict[str, Any]) -> Dict[str, Any]:
        params = dict(params or {})
        unknown = set(params) - set(self.params)
        if unknown:
            raise ValueError(f"tham số không được phép: {sorted(unknown)}")
        out = {}
        for name, validator in self.params.items():
            if name not in params:
                raise ValueError(f"thiếu tham số '{name}'")
            out[name] = validator(params[name])
        return out

    def to_dict(self) -> Dict[str, Any]:
        return {"name": self.name, "kind": self.kind.value, "description": self.description,
                "required_permission": self.required_permission, "risk_level": self.risk_level,
                "params": sorted(self.params), "os_support": list(self.os_support), "os_support_verified": self.os_support_verified,
                "wazuh_mechanism": self.wazuh_mechanism, "rollback_capability": self.rollback_capability,
                "requires_four_eyes": self.requires_four_eyes, "default_ttl_minutes": self.default_ttl_minutes}


_CAPS: List[Capability] = [
    Capability("get_agent_info", CapabilityKind.READ_ONLY, "Thông tin agent (GET /agents?agents_list=)", "edr:read", "LOW",
               os_support=("windows", "linux", "darwin"), wazuh_mechanism="GET /agents"),
    Capability("get_agent_status", CapabilityKind.READ_ONLY, "Trạng thái/keepalive agent", "edr:read", "LOW",
               os_support=("windows", "linux", "darwin"), wazuh_mechanism="GET /agents"),
    Capability("retrieve_inventory", CapabilityKind.READ_ONLY, "Syscollector: phần mềm/tiến trình/cổng", "edr:read", "LOW",
               os_support=("windows", "linux", "darwin"), wazuh_mechanism="GET /syscollector/{agent_id}/*"),
    Capability("query_endpoint_alerts", CapabilityKind.READ_ONLY, "Alert của endpoint từ kho alert SOAR/indexer", "edr:read", "LOW",
               os_support=("windows", "linux", "darwin"), wazuh_mechanism="Wazuh indexer (OpenSearch) — không phải Wazuh server API"),
    Capability("health_check", CapabilityKind.READ_ONLY, "Kiểm tra kết nối Wazuh API", "edr:read", "LOW",
               os_support=("windows", "linux", "darwin"), wazuh_mechanism="GET /"),
    Capability("isolate_endpoint", CapabilityKind.RESPONSE, "Cô lập mạng endpoint (chỉ cho phép kết nối tới Wazuh manager)",
               "edr:respond:isolate", "CRITICAL", params={}, wazuh_mechanism="active-response: custom isolation script (cần triển khai + kiểm thử)",
               rollback_capability="release_isolation", default_ttl_minutes=240),
    Capability("release_isolation", CapabilityKind.RESPONSE, "Gỡ cô lập endpoint", "edr:respond:isolate", "HIGH", params={},
               wazuh_mechanism="active-response: custom release script"),
    Capability("kill_process", CapabilityKind.RESPONSE, "Dừng tiến trình theo PID", "edr:respond:process", "HIGH",
               params={"pid": _v_pid}, wazuh_mechanism="active-response: custom kill script (không có sẵn trong Wazuh)"),
    Capability("quarantine_file", CapabilityKind.RESPONSE, "Cách ly file", "edr:respond:file", "HIGH",
               params={"path": _v_path, "sha256": _v_hash}, wazuh_mechanism="active-response: custom quarantine script",
               rollback_capability="restore_file"),
    Capability("block_hash", CapabilityKind.RESPONSE, "Chặn thực thi theo SHA-256", "edr:respond:file", "HIGH",
               params={"sha256": _v_hash}, os_support=("windows",), wazuh_mechanism="Không có sẵn trong Wazuh — cần AppLocker/WDAC hoặc EDR khác"),
    Capability("block_ip", CapabilityKind.RESPONSE, "Chặn IP trên firewall endpoint", "edr:respond:network", "MEDIUM",
               params={"ip": _v_ip}, wazuh_mechanism="active-response: firewall-drop (Linux) / netsh (Windows)",
               rollback_capability="unblock_ip", default_ttl_minutes=60),
    Capability("unblock_ip", CapabilityKind.RESPONSE, "Gỡ chặn IP", "edr:respond:network", "LOW", params={"ip": _v_ip},
               wazuh_mechanism="active-response: firewall-drop delete"),
    Capability("disable_account", CapabilityKind.RESPONSE, "Vô hiệu hóa tài khoản cục bộ", "edr:respond:account", "HIGH",
               params={"account": _v_account}, wazuh_mechanism="active-response: disable-account (Linux) / custom (Windows)",
               rollback_capability="enable_account"),
    Capability("enable_account", CapabilityKind.RESPONSE, "Bật lại tài khoản", "edr:respond:account", "MEDIUM",
               params={"account": _v_account}, wazuh_mechanism="active-response: custom"),
    Capability("restore_file", CapabilityKind.RESPONSE, "Khôi phục file đã cách ly", "edr:respond:file", "MEDIUM",
               params={"path": _v_path, "sha256": _v_hash}, wazuh_mechanism="active-response: custom"),
]

CAPABILITY_CATALOG: Dict[str, Capability] = {c.name: c for c in _CAPS}


def get_capability(name: str) -> Capability:
    cap = CAPABILITY_CATALOG.get(str(name))
    if cap is None:
        raise KeyError(f"capability '{name}' không có trong catalog (allowlist)")
    return cap
