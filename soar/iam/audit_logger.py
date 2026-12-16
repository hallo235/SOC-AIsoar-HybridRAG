"""
soar/iam/audit_logger.py
Dịch vụ ghi nhật ký kiểm toán quản trị danh tính (IAM Audit Logger).
Đảm bảo tính bất biến, không lọt lọt thông tin nhạy cảm (passwords, tokens).
"""

from __future__ import annotations

import json
import logging
from typing import Any, Dict, Optional

from sqlalchemy.orm import Session

from soar.iam.models import IAMAuditLog, utc_now

logger = logging.getLogger("soar.iam.audit")

SENSITIVE_KEYS = {
    "password", "password_hash", "token", "token_hash", "secret",
    "api_key", "authorization", "bearer", "cookie", "credential",
    "new_password", "old_password", "confirm_password"
}


def sanitize_dict(data: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Loại bỏ hoặc che dấu các trường nhạy cảm trong dữ liệu metadata."""
    if not data:
        return {}
    sanitized = {}
    for k, v in data.items():
        k_lower = str(k).lower()
        if any(sens in k_lower for sens in SENSITIVE_KEYS):
            sanitized[k] = "[REDACTED]"
        elif isinstance(v, dict):
            sanitized[k] = sanitize_dict(v)
        elif isinstance(v, (list, tuple, set)):
            sanitized[k] = [
                sanitize_dict(item) if isinstance(item, dict) else item
                for item in v
            ]
        else:
            sanitized[k] = v
    return sanitized


class IAMAuditLogger:
    """Quản lý ghi nhật ký bảo mật và quản trị IAM."""

    @staticmethod
    def log(
        session: Session,
        action: str,
        resource_type: str,
        result: str,  # SUCCESS, FAILED, DENIED
        actor_user_id: Optional[str] = None,
        actor_username: Optional[str] = None,
        target_user_id: Optional[str] = None,
        resource_id: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> IAMAuditLog:
        """Ghi một bản ghi nhật ký kiểm toán vào CSDL."""
        sanitized = sanitize_dict(metadata)
        metadata_json = json.dumps(sanitized, ensure_ascii=False) if sanitized else None

        entry = IAMAuditLog(
            actor_user_id=actor_user_id,
            actor_username=actor_username or "SYSTEM",
            target_user_id=target_user_id,
            action=action,
            resource_type=resource_type,
            resource_id=resource_id,
            result=result,
            timestamp=utc_now(),
            sanitized_metadata=metadata_json,
        )

        session.add(entry)

        # Ghi log ứng dụng song song
        log_msg = (
            f"IAM_AUDIT: action={action} result={result} actor={actor_username or 'SYSTEM'} "
            f"target={target_user_id or '-'} resource={resource_type}:{resource_id or '-'}"
        )
        if result in ("FAILED", "DENIED"):
            logger.warning(log_msg)
        else:
            logger.info(log_msg)

        return entry
