from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, Optional


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


import re

def redact_sensitive_dict(data: Any) -> Any:
    """Recursively redact sensitive key-values (passwords, tokens, cookies, secrets)."""
    if isinstance(data, dict):
        redacted = {}
        for k, v in data.items():
            key_lower = str(k).lower()
            if any(term in key_lower for term in ("password", "passwd", "token", "secret", "auth", "cookie", "session")):
                redacted[k] = "[REDACTED]"
            else:
                redacted[k] = redact_sensitive_dict(v)
        return redacted
    elif isinstance(data, list):
        return [redact_sensitive_dict(item) for item in data]
    elif isinstance(data, str):
        # Mask bearer tokens if present in raw string
        data = re.sub(r'(?i)bearer\s+[A-Za-z0-9._~+/=-]+', 'Bearer [REDACTED]', data)
        return data
    return data


@dataclass
class NormalizedAlert:
    alert_id: str
    event_id: str
    trace_id: str
    correlation_id: str
    timestamp: str
    source: str
    source_type: str
    source_alert_id: str
    original_source: Dict[str, Any]
    rule_id: str
    rule_level: str
    severity: str
    description: str
    agent: str
    host: str
    user: str
    ip: str
    process: str
    status: str = "NORMALIZED"
    raw_event: Dict[str, Any] = field(default_factory=dict)
    http_method: Optional[str] = None
    url_path: Optional[str] = None
    http_status: Optional[int] = None
    user_agent: Optional[str] = None
    source_mode: str = "synthetic"
    dataset_id: Optional[str] = None
    parent_process: Optional[str] = None
    command_line: Optional[str] = None
    windows_event_id: Optional[str] = None
    target_filename: Optional[str] = None
    channel: Optional[str] = None
    id: Optional[str] = None

    @property
    def src_ip(self) -> str:
        return self.ip

    def validate(self) -> None:
        required = [
            "alert_id",
            "event_id",
            "trace_id",
            "correlation_id",
            "timestamp",
            "source",
            "source_type",
            "source_alert_id",
            "rule_id",
            "severity",
            "description",
        ]
        for field_name in required:
            value = getattr(self, field_name, None)
            if value is None or value == "":
                raise ValueError(f"NormalizedAlert missing required field: {field_name}")
        if not isinstance(self.original_source, dict):
            raise ValueError("NormalizedAlert.original_source must be a dict")

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_raw_alert(
        cls,
        raw_alert: Dict[str, Any],
        *,
        source: str,
        is_mock: bool = False,
        trace_id: Optional[str] = None,
        correlation_id: Optional[str] = None,
        source_mode: Optional[str] = None,
    ) -> "NormalizedAlert":
        if not isinstance(raw_alert, dict):
            raise ValueError("Alert payload must be a dictionary")

        rule = raw_alert.get("rule")
        if not isinstance(rule, dict) or not rule:
            if raw_alert.get("rule_id"):
                rule = {
                    "id": str(raw_alert.get("rule_id")),
                    "level": raw_alert.get("rule_level") or raw_alert.get("level") or 10,
                    "description": str(raw_alert.get("description") or raw_alert.get("rule_message") or "Security Alert"),
                }
            else:
                rule = {}

        agent = raw_alert.get("agent") or {}
        data = raw_alert.get("data") or {}
        alert_id = raw_alert.get("id") or raw_alert.get("alert_id") or raw_alert.get("event_id")
        if not alert_id:
            raise ValueError("Alert payload is missing id/alert_id/event_id")
        if not raw_alert.get("timestamp"):
            raise ValueError("Alert payload is missing timestamp")
        if not rule:
            raise ValueError("Alert payload is missing rule metadata")

        event_id = raw_alert.get("event_id") or str(alert_id)
        generated_trace_id = trace_id or f"trace-{source}-{event_id}-{abs(hash(str(raw_alert.get('timestamp'))))}"
        generated_correlation_id = correlation_id or generated_trace_id

        http_method = data.get("method") or data.get("http_method") or raw_alert.get("method") or data.get("protocol")
        url_path = data.get("url") or data.get("url_path") or data.get("urlpath") or raw_alert.get("url")
        http_status_raw = data.get("status") or data.get("http_status") or raw_alert.get("status")
        if not http_status_raw and str(data.get("id", "")).isdigit():
            http_status_raw = data.get("id")
        elif not http_status_raw and data.get("modsec_action") == "Access denied":
            http_status_raw = 403
        try:
            http_status = int(http_status_raw) if http_status_raw is not None else None
        except (ValueError, TypeError):
            http_status = None
        user_agent = data.get("user_agent") or data.get("useragent") or raw_alert.get("user_agent")

        # ADR-29: source_mode do kênh nạp xác định (webhook đã xác thực) thắng nhãn tự khai trong alert
        source_mode = str(source_mode or raw_alert.get("source_mode") or ("simulation" if is_mock else "synthetic"))
        dataset_id = str(raw_alert["dataset_id"]) if raw_alert.get("dataset_id") else None
        cleaned_raw = redact_sensitive_dict(raw_alert)
        if isinstance(cleaned_raw, dict):
            cleaned_raw.pop("ground_truth", None)

        win_data = data.get("win") if isinstance(data.get("win"), dict) else {}
        win_ev = win_data.get("eventdata") if isinstance(win_data.get("eventdata"), dict) else {}
        win_sys = win_data.get("system") if isinstance(win_data.get("system"), dict) else {}

        parent_process_val = data.get("parent_process") or win_ev.get("parentImage") or None
        command_line_val = data.get("command_line") or win_ev.get("commandLine") or None
        windows_event_id_val = str(win_sys.get("eventID")) if win_sys.get("eventID") is not None else None
        target_filename_val = data.get("target_filename") or win_ev.get("targetFilename") or None
        channel_val = win_sys.get("channel") or None

        user_val = data.get("user") or data.get("username")
        if not user_val and win_ev:
            user_val = win_ev.get("targetUserName") or win_ev.get("user") or win_ev.get("subjectUserName")
        if not user_val:
            user_val = "unknown"

        src_ip_val = data.get("srcip") or data.get("src_ip")
        if (not src_ip_val or src_ip_val == "unknown") and win_ev:
            candidate_ip = win_ev.get("ipAddress")
            if candidate_ip and str(candidate_ip).strip() not in ("-", "", "127.0.0.1", "::1"):
                src_ip_val = candidate_ip
        if not src_ip_val:
            src_ip_val = "unknown"

        process_val = data.get("process") or raw_alert.get("process")
        if (not process_val or process_val == "unknown") and win_ev:
            process_val = win_ev.get("image") or win_ev.get("parentImage") or win_ev.get("originalFileName")
        if not process_val:
            process_val = "unknown"

        agent_name = (
            (agent.get("name") if isinstance(agent, dict) else str(agent))
            or (agent.get("id") if isinstance(agent, dict) else None)
            or raw_alert.get("agent")
            or "unknown"
        )
        host_name = (
            (agent.get("name") if isinstance(agent, dict) else None)
            or raw_alert.get("host")
            or raw_alert.get("location")
            or agent_name
        )
        user_final = str(user_val if user_val != "unknown" else (raw_alert.get("user") or "unknown"))
        ip_final = str(src_ip_val if src_ip_val != "unknown" else (raw_alert.get("ip") or "unknown"))
        process_final = str(process_val if process_val != "unknown" else (raw_alert.get("process") or "unknown"))

        normalized = cls(
            alert_id=str(alert_id),
            event_id=str(event_id),
            trace_id=generated_trace_id,
            correlation_id=generated_correlation_id,
            timestamp=str(raw_alert.get("timestamp")),
            source=str(source),
            source_type=str(raw_alert.get("source_type") or "wazuh"),
            source_alert_id=str(raw_alert.get("id") or alert_id),
            original_source=cleaned_raw,
            rule_id=str(rule.get("id") or "unknown"),
            rule_level=str(rule.get("level") or "unknown"),
            severity=str(raw_alert.get("severity") or rule.get("level") or "unknown"),
            description=str(rule.get("description") or raw_alert.get("description") or "No description provided"),
            agent=str(agent_name),
            host=str(host_name),
            user=user_final,
            # Không dùng agent.ip làm IP nguồn: agent là máy được giám sát (sensor/nạn nhân), không phải kẻ tấn công.
            # Gán nhầm sẽ biến IP của chính hệ thống thành mục tiêu đề xuất BLOCK.
            ip=ip_final,
            process=process_final,
            status="NORMALIZED",
            raw_event=cleaned_raw,
            http_method=str(http_method) if http_method else None,
            url_path=str(url_path) if url_path else None,
            http_status=http_status,
            user_agent=str(user_agent) if user_agent else None,
            source_mode=source_mode,
            dataset_id=dataset_id,
            parent_process=str(parent_process_val) if parent_process_val else None,
            command_line=str(command_line_val) if command_line_val else None,
            windows_event_id=str(windows_event_id_val) if windows_event_id_val else None,
            target_filename=str(target_filename_val) if target_filename_val else None,
            channel=str(channel_val) if channel_val else None,
        )
        normalized.validate()
        return normalized


@dataclass
class WorkflowEvent:
    event_id: str
    trace_id: str
    correlation_id: str
    timestamp: str
    source: str
    phase: str
    status: str
    details: Dict[str, Any] = field(default_factory=dict)
    is_mock: bool = False

    def validate(self) -> None:
        required = ["event_id", "trace_id", "correlation_id", "timestamp", "source", "phase", "status"]
        for field_name in required:
            if getattr(self, field_name, None) in (None, ""):
                raise ValueError(f"WorkflowEvent missing required field: {field_name}")

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class AuditRecord:
    audit_id: str
    trace_id: str
    event_id: str
    timestamp: str
    actor: str
    action: str
    result: str
    source: str
    details: Dict[str, Any] = field(default_factory=dict)
    is_mock: bool = False

    def validate(self) -> None:
        required = ["audit_id", "trace_id", "event_id", "timestamp", "actor", "action", "result", "source"]
        for field_name in required:
            if getattr(self, field_name, None) in (None, ""):
                raise ValueError(f"AuditRecord missing required field: {field_name}")

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)
