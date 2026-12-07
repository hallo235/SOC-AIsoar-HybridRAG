from __future__ import annotations

import hashlib
import json
from typing import Any, Dict, Iterable, List, Optional, Set

from .audit import AuditTrail
from .schemas import NormalizedAlert
from .workflow import WorkflowStateMachine


def _alert_fingerprint(raw_alert: Dict[str, Any]) -> str:
    payload = json.dumps(raw_alert, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _ensure_trace_id(source: str, event_id: str, raw_alert: Optional[Dict[str, Any]] = None) -> str:
    if raw_alert is None:
        return f"trace-{source}-{event_id}"
    marker = raw_alert.get("timestamp") or raw_alert.get("id") or raw_alert.get("alert_id") or event_id
    return f"trace-{source}-{event_id}-{hashlib.sha256(str(marker).encode('utf-8')).hexdigest()[:12]}"


def normalize_wazuh_alert(
    raw_alert: Dict[str, Any],
    *,
    source: str = "wazuh",
    is_mock: bool = False,
    trace_id: Optional[str] = None,
    correlation_id: Optional[str] = None,
    source_mode: Optional[str] = None,
) -> NormalizedAlert:
    try:
        normalized = NormalizedAlert.from_raw_alert(
            raw_alert,
            source=source,
            is_mock=is_mock,
            trace_id=trace_id or _ensure_trace_id(source, str(raw_alert.get("id") or raw_alert.get("alert_id") or raw_alert.get("event_id") or "unknown"), raw_alert),
            correlation_id=correlation_id,
            source_mode=source_mode,
        )
        return normalized
    except Exception as exc:  # pragma: no cover - surfaced via caller
        raise ValueError(str(exc)) from exc


def ingest_wazuh_alert(
    raw_alert: Any,
    *,
    source: str = "wazuh",
    is_mock: bool = False,
    seen_alerts: Optional[Set[str]] = None,
    default_trace_id: Optional[str] = None,
    default_correlation_id: Optional[str] = None,
    source_mode: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Chuẩn hóa một alert Wazuh. `default_trace_id`/`default_correlation_id` chỉ dùng khi alert không tự mang
    trace_id/correlation_id (ADR-29: webhook truyền header X-Correlation-ID qua đây thay vì sửa alert gốc).
    `source_mode` (đã được webhook xác định) ghi đè nhãn suy ra từ alert; None = hành vi cũ.
    """
    result: Dict[str, Any] = {
        "status": "error",
        "is_duplicate": False,
        "trace_id": None,
        "correlation_id": None,
        "normalized_alert": None,
        "workflow_events": [],
        "audit_records": [],
        "errors": [],
        "source_is_mock": is_mock,
    }

    if not isinstance(raw_alert, dict):
        result["errors"].append("Alert payload must be a dictionary")
        return result

    seen = seen_alerts if seen_alerts is not None else set()
    fingerprint = _alert_fingerprint(raw_alert)
    if fingerprint in seen:
        result["status"] = "duplicate"
        result["is_duplicate"] = True
        result["fingerprint"] = fingerprint
        result["errors"].append("Duplicate alert detected")
        return result

    try:
        alert_id = str(raw_alert.get("id") or raw_alert.get("alert_id") or raw_alert.get("event_id") or "unknown")
        trace_id = raw_alert.get("trace_id") or default_trace_id or _ensure_trace_id(source, alert_id, raw_alert)
        correlation_id = raw_alert.get("correlation_id") or default_correlation_id or trace_id
        normalized = normalize_wazuh_alert(raw_alert, source=source, is_mock=is_mock, trace_id=trace_id,
                                           correlation_id=correlation_id, source_mode=source_mode)
        workflow = WorkflowStateMachine(trace_id=normalized.trace_id, event_id=normalized.event_id, source=source, is_mock=is_mock)
        workflow.mark_received({"source": source, "raw_alert_id": alert_id})
        workflow.mark_normalized({"alert_id": normalized.alert_id, "rule_id": normalized.rule_id})

        trail = AuditTrail(source=source)
        trail.add_record(
            trace_id=normalized.trace_id,
            event_id=normalized.event_id,
            actor="ingestion",
            action="normalize_alert",
            result="accepted",
            details={"source": source, "is_mock": is_mock},
            is_mock=is_mock,
        )

        seen.add(fingerprint)
        result["status"] = "accepted"
        result["trace_id"] = normalized.trace_id
        result["correlation_id"] = normalized.correlation_id
        result["normalized_alert"] = normalized.to_dict()
        result["fingerprint"] = fingerprint
        result["workflow_events"] = workflow.to_dict()
        result["audit_records"] = trail.to_dict()
        result["errors"] = []
        return result
    except Exception as exc:
        result["status"] = "error"
        result["errors"].append(str(exc))
        return result


def ingest_wazuh_file(file_path: str, *, source: str = "wazuh", is_mock: bool = False) -> Dict[str, Any]:
    result: Dict[str, Any] = {
        "status": "error",
        "alerts": [],
        "errors": [],
        "source_is_mock": is_mock,
    }

    try:
        with open(file_path, "r", encoding="utf-8") as handle:
            content = handle.read().strip()
    except OSError as exc:
        result["errors"].append(f"Unable to read alert file: {exc}")
        return result

    if not content:
        result["errors"].append("Alert file is empty")
        return result

    try:
        parsed: Any
        if file_path.lower().endswith(".jsonl"):
            rows = []
            for line in content.splitlines():
                line = line.strip()
                if not line:
                    continue
                rows.append(json.loads(line))
            parsed = rows
        else:
            parsed = json.loads(content)
    except json.JSONDecodeError as exc:
        result["errors"].append(f"Invalid JSON payload: {exc}")
        return result

    if isinstance(parsed, dict):
        parsed = [parsed]
    if not isinstance(parsed, list):
        result["errors"].append("Alert payload must be a list or dict")
        return result

    seen_alerts: Set[str] = set()
    accepted_alerts: List[Dict[str, Any]] = []
    for item in parsed:
        processed = ingest_wazuh_alert(item, source=source, is_mock=is_mock, seen_alerts=seen_alerts)
        if processed["status"] in {"accepted", "duplicate"}:
            accepted_alerts.append(processed)
        if processed["errors"]:
            result["errors"].extend(processed["errors"])

    result["status"] = "accepted" if accepted_alerts else "error"
    result["alerts"] = accepted_alerts
    return result
