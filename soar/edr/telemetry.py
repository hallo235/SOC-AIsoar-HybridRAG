"""
soar/edr/telemetry.py — Danh mục nguồn telemetry EDR từ Wazuh + phân loại sự kiện.

``TELEMETRY_SOURCES`` mô tả YÊU CẦU cấu hình và giới hạn; ``availability`` mặc định là ``REQUIRES_VERIFICATION``.
Chỉ ``observed_telemetry_inventory()`` (chạy trên alert thật) mới được dùng để nói một loại telemetry "đã quan sát".
"""

from __future__ import annotations

import enum
from collections import Counter
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional


class TelemetryCategory(str, enum.Enum):
    PROCESS_CREATION = "process_creation"
    PROCESS_TERMINATION = "process_termination"
    FILE_INTEGRITY = "file_integrity"
    FILE_CREATE = "file_create"
    REGISTRY = "registry"
    AUTHENTICATION = "authentication"
    ACCOUNT_MANAGEMENT = "account_management"
    PRIVILEGE_CHANGE = "privilege_change"
    SERVICE_CHANGE = "service_change"
    NETWORK_CONNECTION = "network_connection"
    PERSISTENCE = "persistence"
    MALWARE = "malware"
    CONFIG_CHANGE = "config_change"
    SCRIPT_EXECUTION = "script_execution"
    ACTIVE_RESPONSE = "active_response"
    WEB_REQUEST = "web_request"
    UNKNOWN = "unknown"


# Wazuh module/nguồn -> cấu hình cần thiết, OS, giới hạn. Không khẳng định "đang bật" trên hạ tầng thật.
TELEMETRY_SOURCES: Dict[str, Dict[str, Any]] = {
    "sysmon_eventchannel": {
        "wazuh_module": "logcollector (eventchannel: Microsoft-Windows-Sysmon/Operational)",
        "os": ["windows"], "categories": ["process_creation", "process_termination", "network_connection", "file_create",
                                          "registry", "script_execution"],
        "event_format": "data.win.system.eventID + data.win.eventdata.* (image, parentImage, commandLine, ...)",
        "required_configuration": "Cài Sysmon + cấu hình sysmon XML; ossec.conf <localfile><location>Microsoft-Windows-Sysmon/Operational</location><log_format>eventchannel</log_format>",
        "limitations": "Chất lượng phụ thuộc cấu hình Sysmon; EID 3 (network) rất ồn; không có trên Linux (Sysmon for Linux cần cấu hình riêng).",
        "performance_overhead": "Trung bình-cao tùy rule Sysmon và EPS",
        "availability": "REQUIRES_VERIFICATION",
    },
    "windows_security_eventchannel": {
        "wazuh_module": "logcollector (eventchannel: Security)",
        "os": ["windows"], "categories": ["authentication", "account_management", "privilege_change", "service_change"],
        "event_format": "data.win.system.eventID (4624/4625/4720/4732/...) + eventdata",
        "required_configuration": "Audit policy Windows (Logon, Account Management, Security Group Management) phải bật",
        "limitations": "Phụ thuộc audit policy; 4688 cần bật 'Include command line'.",
        "performance_overhead": "Thấp-trung bình",
        "availability": "REQUIRES_VERIFICATION",
    },
    "powershell_operational": {
        "wazuh_module": "logcollector (eventchannel: Microsoft-Windows-PowerShell/Operational)",
        "os": ["windows"], "categories": ["script_execution"],
        "event_format": "Script Block Logging EID 4104",
        "required_configuration": "Bật Script Block Logging bằng GPO",
        "limitations": "Nội dung script có thể chứa dữ liệu nhạy cảm — áp dụng llm_data_policy trước khi gửi LLM.",
        "performance_overhead": "Thấp", "availability": "REQUIRES_VERIFICATION",
    },
    "syscheck_fim": {
        "wazuh_module": "syscheck (File Integrity Monitoring)", "os": ["windows", "linux", "darwin"],
        "categories": ["file_integrity", "registry", "config_change"],
        "event_format": "syscheck.path, syscheck.event (added/modified/deleted), hash",
        "required_configuration": "<syscheck> directories / windows_registry; realtime/whodata nếu cần người thực hiện",
        "limitations": "Mặc định quét định kỳ (12h) -> độ trễ; whodata cần auditd (Linux) / SACL (Windows).",
        "performance_overhead": "Phụ thuộc số file theo dõi", "availability": "REQUIRES_VERIFICATION",
    },
    "auditd": {
        "wazuh_module": "logcollector (audit log)", "os": ["linux"],
        "categories": ["process_creation", "privilege_change", "file_integrity", "authentication"],
        "event_format": "data.audit.* (exe, command, uid, euid, key)",
        "required_configuration": "auditd + rule (-a always,exit -F arch=b64 -S execve ...)",
        "limitations": "Khối lượng lớn nếu ghi mọi execve", "performance_overhead": "Trung bình",
        "availability": "REQUIRES_VERIFICATION",
    },
    "linux_auth": {
        "wazuh_module": "logcollector (/var/log/auth.log | journald)", "os": ["linux"],
        "categories": ["authentication", "privilege_change"],
        "event_format": "decoder sshd/pam/sudo; data.srcip, data.dstuser",
        "required_configuration": "Mặc định có trên đa số bản phân phối", "limitations": "Không có command line đầy đủ",
        "performance_overhead": "Thấp", "availability": "REQUIRES_VERIFICATION",
    },
    "rootcheck_malware": {
        "wazuh_module": "rootcheck / VirusTotal integration / YARA (active response)", "os": ["windows", "linux"],
        "categories": ["malware", "persistence"],
        "event_format": "rule.groups rootcheck/virustotal/yara",
        "required_configuration": "Tích hợp VirusTotal cần API key (gửi hash ra ngoài — cần phê duyệt chính sách dữ liệu)",
        "limitations": "Rootcheck dựa trên chữ ký; không phải antivirus đầy đủ", "performance_overhead": "Thấp",
        "availability": "REQUIRES_VERIFICATION",
    },
    "active_response_log": {
        "wazuh_module": "active-response (ossec-agent/active-response/bin/*)", "os": ["windows", "linux"],
        "categories": ["active_response"], "event_format": "Sysmon/AR log do chính Wazuh sinh",
        "required_configuration": "Có sẵn khi dùng active response",
        "limitations": "Là hoạt động của chính công cụ phòng thủ — phải phân biệt với hành vi tấn công",
        "performance_overhead": "Không đáng kể", "availability": "REQUIRES_VERIFICATION",
    },
}

_EID_MAP = {
    "1": "process_creation", "5": "process_termination", "3": "network_connection", "11": "file_create",
    "12": "registry", "13": "registry", "14": "registry", "4104": "script_execution",
    "4624": "authentication", "4625": "authentication", "4648": "authentication", "4771": "authentication",
    "4720": "account_management", "4722": "account_management", "4723": "account_management", "4724": "account_management",
    "4725": "account_management", "4726": "account_management", "4738": "account_management",
    "4728": "privilege_change", "4729": "privilege_change", "4732": "privilege_change", "4733": "privilege_change",
    "4756": "privilege_change", "4672": "privilege_change", "7045": "service_change", "4697": "service_change",
    "4688": "process_creation", "4698": "persistence",
}


@dataclass
class TelemetryEvent:
    category: str
    source: str
    os_platform: Optional[str]
    event_id: Optional[str]
    agent_id: Optional[str]
    hostname: Optional[str]
    timestamp: Optional[str]
    fields: Dict[str, Any] = field(default_factory=dict)
    errors: List[str] = field(default_factory=list)


def classify_wazuh_event(raw: Any) -> TelemetryEvent:
    """Phân loại 1 alert/sự kiện Wazuh. Dữ liệu lỗi -> category unknown + errors (không ném lỗi, không mất sự kiện)."""
    if not isinstance(raw, dict):
        return TelemetryEvent("unknown", "malformed", None, None, None, None, None, errors=["payload không phải object"])
    errors: List[str] = []
    agent = raw.get("agent") if isinstance(raw.get("agent"), dict) else {}
    data = raw.get("data") if isinstance(raw.get("data"), dict) else {}
    rule = raw.get("rule") if isinstance(raw.get("rule"), dict) else {}
    if not rule:
        errors.append("thiếu rule")
    win = data.get("win") if isinstance(data.get("win"), dict) else {}
    system = win.get("system") if isinstance(win.get("system"), dict) else {}
    ed = win.get("eventdata") if isinstance(win.get("eventdata"), dict) else {}
    groups = {str(g).lower() for g in (rule.get("groups") or [])}
    eid = str(system.get("eventID") or "") or None
    provider = str(system.get("providerName") or "")
    source = ("sysmon_eventchannel" if "Sysmon" in provider else "powershell_operational" if "PowerShell" in provider
              else "windows_security_eventchannel" if system else
              "syscheck_fim" if raw.get("syscheck") or "syscheck" in groups else
              "auditd" if data.get("audit") else "linux_auth" if groups & {"sshd", "pam", "sudo", "authentication_failed"} else
              "rootcheck_malware" if groups & {"rootcheck", "virustotal", "yara"} else
              "waf_modsecurity" if (data.get("modsec_id") or data.get("url")) else "unknown")
    cat = _EID_MAP.get(eid or "", "unknown")
    cmd = " ".join(str(ed.get(k) or "") for k in ("commandLine", "parentCommandLine", "image", "parentImage")).lower()
    if "active-response" in cmd or "wazuh-agent.exe" in cmd or "wazuhar-" in cmd:
        cat = "active_response"
    if cat == "unknown" and source == "waf_modsecurity":
        cat = "web_request"  # không phải telemetry endpoint — thuộc miền web/WAF của XDR
    if cat == "unknown":
        if raw.get("syscheck") or "syscheck" in groups:
            cat = "file_integrity"
        elif groups & {"authentication_failed", "authentication_success", "sshd", "win_logon_failure"}:
            cat = "authentication"
        elif groups & {"rootcheck", "virustotal", "yara", "malware"}:
            cat = "malware"
    if source == "unknown" and cat == "unknown":
        errors.append("không xác định được nguồn telemetry")
    platform = "windows" if win else ("linux" if source in ("auditd", "linux_auth") else None)
    return TelemetryEvent(cat, source, platform, eid, agent.get("id"), agent.get("name"), raw.get("timestamp"),
                          fields={k: ed.get(k) for k in ("image", "parentImage", "commandLine", "targetUserName",
                                                         "subjectUserName", "ipAddress", "targetFilename") if ed.get(k)},
                          errors=errors)


def observed_telemetry_inventory(alerts: Iterable[Dict[str, Any]]) -> Dict[str, Any]:
    """Thống kê loại telemetry THỰC SỰ xuất hiện trong dữ liệu (bằng chứng availability)."""
    cats, sources, eids = Counter(), Counter(), Counter()
    by_agent: Dict[str, Counter] = {}
    for a in alerts:
        ev = classify_wazuh_event(a)
        cats[ev.category] += 1
        sources[ev.source] += 1
        if ev.event_id:
            eids[ev.event_id] += 1
        by_agent.setdefault(str(ev.hostname), Counter())[ev.category] += 1
    all_cats = [c.value for c in TelemetryCategory if c != TelemetryCategory.UNKNOWN]
    return {
        "observed_categories": dict(cats), "observed_sources": dict(sources), "windows_event_ids": dict(eids),
        "by_agent": {k: dict(v) for k, v in by_agent.items()},
        "not_observed_categories": [c for c in all_cats if c not in cats],
    }
