"""
soar/normalizer.py
Module chuẩn hóa alert Wazuh từ dataset thực tế (như datatest.zip) sang schema nội bộ của SOC/SOAR.
Bảo đảm tính toàn vẹn, idempotency, redaction dữ liệu nhạy cảm và an toàn thông tin (untrusted input).
"""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any, Dict, Optional

from .schemas import redact_sensitive_dict

MAX_LOG_SNIPPET_LENGTH = 4096


def compute_record_fingerprint(raw_alert: Dict[str, Any]) -> str:
    """Tạo mã băm fingerprint ổn định dựa trên nội dung cốt lõi của alert để bảo đảm tính duy nhất (idempotency)."""
    # Lấy các trường đặc trưng ổn định
    rule = raw_alert.get("rule") or {}
    data = raw_alert.get("data") or {}
    core_parts = {
        "id": str(raw_alert.get("id") or ""),
        "timestamp": str(raw_alert.get("timestamp") or ""),
        "rule_id": str(rule.get("id") or ""),
        "srcip": str(data.get("srcip") or ""),
        "url": str(data.get("url") or ""),
        "location": str(raw_alert.get("location") or ""),
    }
    encoded = json.dumps(core_parts, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def normalize_wazuh_dataset_record(
    raw_record: Dict[str, Any],
    *,
    dataset_id: str = "datatest",
    source_mode: str = "dataset_replay",
) -> Dict[str, Any]:
    """
    Chuẩn hóa một bản ghi Wazuh thô từ dataset sang định dạng payload chuẩn cho SOAR Ingestion.
    Không giả định mọi bản ghi đều có đủ trường, xử lý an toàn các trường thiếu.
    """
    if not isinstance(raw_record, dict):
        raise ValueError("Alert record must be a dictionary")

    rule = raw_record.get("rule")
    if not isinstance(rule, dict) or not rule.get("id"):
        raise ValueError("Alert record is missing required 'rule.id' metadata")

    timestamp = raw_record.get("timestamp")
    if not timestamp:
        raise ValueError("Alert record is missing required 'timestamp'")

    data = raw_record.get("data") if isinstance(raw_record.get("data"), dict) else {}
    agent = raw_record.get("agent") if isinstance(raw_record.get("agent"), dict) else {}
    decoder = raw_record.get("decoder") if isinstance(raw_record.get("decoder"), dict) else {}

    # Trích xuất alert_id ổn định
    alert_id = raw_record.get("id") or raw_record.get("alert_id") or raw_record.get("event_id")
    if not alert_id:
        # Nếu thiếu ID, sinh ID xác định từ fingerprint
        fp = compute_record_fingerprint(raw_record)
        alert_id = f"dataset-{fp[:16]}"
    else:
        alert_id = str(alert_id)

    win_data = data.get("win") if isinstance(data.get("win"), dict) else {}
    win_ev = win_data.get("eventdata") if isinstance(win_data.get("eventdata"), dict) else {}

    # Trích xuất IP nguồn và đích
    # agent.ip là IP của máy được giám sát, KHÔNG phải IP tấn công -> không dùng làm fallback.
    src_ip = data.get("srcip") or data.get("src_ip")
    if (not src_ip or src_ip == "unknown") and win_ev:
        candidate_ip = win_ev.get("ipAddress")
        if candidate_ip and str(candidate_ip).strip() not in ("-", "", "127.0.0.1", "::1") and str(candidate_ip) != agent.get("ip"):
            src_ip = candidate_ip
    if not src_ip:
        src_ip = "unknown"
    location = raw_record.get("location") or agent.get("name") or "unknown"

    # Trích xuất HTTP method
    http_method = (
        data.get("method")
        or data.get("http_method")
        or raw_record.get("method")
        or data.get("protocol")
    )
    if http_method:
        http_method = str(http_method).upper()

    # Trích xuất HTTP URL
    url_path = data.get("url") or data.get("url_path") or raw_record.get("url")
    if url_path:
        url_path = str(url_path)

    # Trích xuất HTTP status code
    http_status: Optional[int] = None
    http_status_raw = data.get("status") or data.get("http_status") or raw_record.get("status")
    if not http_status_raw and str(data.get("id", "")).isdigit():
        http_status_raw = data.get("id")
    elif not http_status_raw and data.get("modsec_action") == "Access denied":
        http_status_raw = 403

    if http_status_raw is not None:
        try:
            http_status = int(http_status_raw)
        except (ValueError, TypeError):
            http_status = None

    # Giới hạn kích thước full_log để tránh tràn bộ nhớ
    full_log = raw_record.get("full_log")
    if isinstance(full_log, str) and len(full_log) > MAX_LOG_SNIPPET_LENGTH:
        full_log = full_log[:MAX_LOG_SNIPPET_LENGTH] + "... [TRUNCATED]"

    # Redact dữ liệu nhạy cảm
    cleaned_raw = redact_sensitive_dict(raw_record)
    if isinstance(cleaned_raw, dict):
        cleaned_raw.pop("ground_truth", None)

    # Đóng gói payload chuẩn hóa cho SOAR pipeline
    normalized_payload: Dict[str, Any] = {
        "id": alert_id,
        "event_id": alert_id,
        "alert_id": alert_id,
        "timestamp": str(timestamp),
        "source": "wazuh",
        "source_type": "wazuh",
        "source_mode": source_mode,
        "dataset_id": dataset_id,
        "rule": {
            "id": str(rule.get("id")),
            "level": rule.get("level", 0),
            "description": str(rule.get("description") or "Wazuh detection rule"),
            "groups": list(rule.get("groups") or []),
            "mitre": rule.get("mitre") or {},
            "firedtimes": rule.get("firedtimes", 1),
        },
        "agent": {
            "id": str(agent.get("id") or "000"),
            "name": str(agent.get("name") or "wazuh-server"),
            "ip": agent.get("ip"),
        },
        "manager": raw_record.get("manager") or {"name": "wazuh-server"},
        "data": {
            "srcip": str(src_ip),
            "url": url_path,
            "modsec_id": data.get("modsec_id"),
            "modsec_msg": data.get("modsec_msg"),
            "modsec_action": data.get("modsec_action"),
            "method": http_method,
            "status": http_status,
            "win": win_data,
            "parent_process": win_ev.get("parentImage") or data.get("parent_process"),
            "command_line": win_ev.get("commandLine") or data.get("command_line"),
            "target_filename": win_ev.get("targetFilename") or data.get("target_filename"),
            "windows_event_id": str(win_data.get("system", {}).get("eventID")) if isinstance(win_data.get("system"), dict) and win_data.get("system", {}).get("eventID") is not None else None,
        },
        "location": str(location),
        "host": str(location),
        "decoder": {
            "name": str(decoder.get("name") or "unknown"),
        },
        "full_log": full_log,
        "fingerprint": compute_record_fingerprint(raw_record),
        "raw_event": cleaned_raw,
    }

    # Nếu có previous_output (ví dụ rule 100220 tương quan), lưu giữ đầy đủ bằng chứng
    if "previous_output" in raw_record:
        prev_out = str(raw_record["previous_output"])
        if len(prev_out) > MAX_LOG_SNIPPET_LENGTH * 2:
            prev_out = prev_out[:MAX_LOG_SNIPPET_LENGTH * 2] + "... [TRUNCATED]"
        normalized_payload["previous_output"] = prev_out

    return normalized_payload
