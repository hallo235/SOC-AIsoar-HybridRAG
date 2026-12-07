"""
soc_dashboard/webhook_guard.py — kiểm soát đầu vào cho webhook Wazuh (POST /api/webhook/wazuh, POST /api/alerts).

Webhook CHỈ tiếp nhận và phân tích alert. Không có nhánh nào thực thi block/isolate/kill (advisory only).

Kiểm soát (theo thứ tự):
  1. localhost-only (server.py `_require_local`, dựa trên request.client — Uvicorn chỉ thay bằng IP trong
     X-Forwarded-For khi peer thuộc --forwarded-allow-ips, mặc định 127.0.0.1)
  2. Credential (4N.40): `credential_requirement()` quyết định có bắt buộc hay không. Bắt buộc khi
     SOAR_WEBHOOK_REQUIRE_AUTH=true, SOC_ALLOW_REMOTE=true (production sau Nginx), request mang header proxy,
     hoặc peer không phải loopback. Khi bắt buộc mà chưa cấu hình SOAR_WEBHOOK_TOKEN/SOAR_WEBHOOK_SECRET -> 503
     (fail-closed). Token: header `X-SOAR-Webhook-Token`, `X-SOC-Webhook-Key` hoặc `Authorization: Bearer <token>`
     (constant-time). HMAC: `X-SOC-Signature` / `X-SOAR-HMAC-SHA256` / `X-Hub-Signature-256` = sha256(body).
     Ẩn danh chỉ còn cho tiến trình cục bộ gọi thẳng Uvicorn trên máy dev.
  3. Rate limit theo client (sliding window): SOAR_WEBHOOK_RATE_LIMIT req / SOAR_WEBHOOK_RATE_WINDOW_S giây.
  4. Kích thước: SOAR_WEBHOOK_MAX_BYTES (mặc định 256 KiB; alert Wazuh thường vài KB). Content-Length sai -> 400.
  5. Cấu trúc: JSON object; `rule` là object có `id` hợp lệ; `data`/`agent` (nếu có) là object; độ sâu ≤ 32
     (ADR-29: alert JSON-decoder thật của Wazuh — AWS CloudTrail, Office 365, K8s audit — sâu hơn 8 mức),
     tổng số key ≤ 2000, key ≤ 1024 ký tự, mỗi chuỗi ≤ 64 KiB. Kích thước body vẫn giới hạn ở bước 4.
  6. Trùng lặp / replay: xử lý ở orchestrator (fingerprint + alert_id, bền vững qua restart) -> 200 DUPLICATE.
Logging chỉ ghi metadata (client, bytes, status, event_id, thời gian) — không ghi nội dung payload.
"""

from __future__ import annotations

import hmac
import logging
import os
import re
import threading
import time
from collections import deque
from typing import Any, Deque, Dict, List, Optional, Tuple

logger = logging.getLogger("soc_dashboard.webhook")

DEFAULT_MAX_BYTES = 256 * 1024
MAX_DEPTH = 32
MAX_KEYS = 2000
MAX_STRING = 64 * 1024
MAX_KEY_LENGTH = 1024
_LOG_SAFE_RE = re.compile(r"[^A-Za-z0-9_.:\-/]")
_CORRELATION_ID_RE = re.compile(r"^[A-Za-z0-9_.:\-]{1,128}$")
_RULE_ID_RE = re.compile(r"^[A-Za-z0-9_.\-]{1,32}$")


def max_bytes() -> int:
    try:
        return max(1024, int(os.getenv("SOAR_WEBHOOK_MAX_BYTES", DEFAULT_MAX_BYTES)))
    except ValueError:
        return DEFAULT_MAX_BYTES


def configured_token() -> Optional[str]:
    tok = os.getenv("SOAR_WEBHOOK_TOKEN", "").strip()
    return tok or None


def configured_secret() -> Optional[str]:
    sec = os.getenv("SOAR_WEBHOOK_SECRET", "").strip() or os.getenv("SOAR_WEBHOOK_KEY", "").strip()
    return sec or None


def auth_mode() -> str:
    if configured_secret():
        return "hmac+token" if configured_token() else "hmac"
    return "token" if configured_token() else "localhost-only"


def credential_configured() -> bool:
    return bool(configured_token() or configured_secret())


# Header do reverse proxy (Nginx) thêm vào. Sự có mặt của chúng chỉ làm CHẶT chính sách, không bao giờ nới lỏng:
# không đọc giá trị để quyết định "local", nên client giả mạo X-Forwarded-For không thu được gì.
FORWARDING_HEADERS = ("forwarded", "x-forwarded-for", "x-real-ip")


def _truthy(name: str) -> bool:
    return os.getenv(name, "").strip().lower() in ("1", "true", "yes", "on")


def _is_loopback(host: Optional[str]) -> bool:
    if host in ("localhost", "testclient"):
        return True
    try:
        import ipaddress
        return ipaddress.ip_address(str(host)).is_loopback
    except ValueError:
        return False


def credential_requirement(peer_host: Optional[str], headers: Any) -> Optional[str]:
    """
    Lý do bắt buộc credential cho webhook, hoặc None nếu được phép ẩn danh.
    Ẩn danh CHỈ khi: không bật SOAR_WEBHOOK_REQUIRE_AUTH, không bật SOC_ALLOW_REMOTE, request không đi qua proxy
    (không có Forwarded/X-Forwarded-For/X-Real-IP) và peer socket là loopback — tức một tiến trình cục bộ gọi thẳng
    Uvicorn trên máy dev. Mọi request qua Nginx (kể cả Nginx kết nối từ 127.0.0.1) đều phải có credential.
    """
    if _truthy("SOAR_WEBHOOK_REQUIRE_AUTH"):
        return "policy"
    if _truthy("SOC_ALLOW_REMOTE"):
        return "remote-access-enabled"
    if any(headers.get(h) for h in FORWARDING_HEADERS):
        return "proxied-request"
    if not _is_loopback(peer_host):
        return "remote-peer"
    return None


def is_ingress_enabled() -> bool:
    """Returns False if ingress has been administratively disabled / severed."""
    val = os.getenv("SOAR_INGRESS_ENABLED", "true").strip().lower()
    return val not in ("0", "false", "no", "disabled", "off")


def check_token(headers: Any) -> Optional[str]:
    """None nếu hợp lệ (hoặc không cấu hình token); ngược lại thông báo lỗi (không tiết lộ token)."""
    expected = configured_token()
    if not expected:
        return None
    supplied = (
        headers.get("x-soc-webhook-key")
        or headers.get("x-soar-webhook-token")
        or ""
    )
    auth = headers.get("authorization") or ""
    if not supplied and auth.lower().startswith("bearer "):
        supplied = auth[7:].strip()
    if not supplied:
        return "missing webhook token"
    if not hmac.compare_digest(supplied.encode(), expected.encode()):
        return "invalid webhook token"
    return None


def _timestamp_header(headers: Any) -> str:
    return (headers.get("x-soc-timestamp") or headers.get("x-soar-timestamp") or "").strip()


def hmac_v2_required() -> bool:
    return _truthy("SOAR_WEBHOOK_HMAC_V2_REQUIRED")


def sign_v2(key: str, timestamp: str, body: bytes) -> str:
    """W-05: HMAC-SHA256 over `timestamp + "." + body` — the timestamp is bound to the body, so a captured request
    cannot be replayed later with a fresh X-SOC-Timestamp (v1 signed only the body)."""
    import hashlib
    return hmac.new(key.encode("utf-8"), timestamp.encode("utf-8") + b"." + body, hashlib.sha256).hexdigest()


def check_hmac_v2(headers: Any, body: bytes) -> Optional[str]:
    """
    W-05 (ADR-44). Header `X-SOC-Signature-V2: v2=<hex>` = HMAC(key, timestamp "." body), key = SOAR_WEBHOOK_SECRET
    or, when no secret is set, SOAR_WEBHOOK_TOKEN. A v2 header that is present is always verified. With
    SOAR_WEBHOOK_HMAC_V2_REQUIRED=true a request without a valid v2 signature (and its timestamp) is rejected, which
    closes the replay-with-fresh-timestamp gap of v1; v1-only senders stay accepted while the flag is off (migration).
    """
    raw = (headers.get("x-soc-signature-v2") or "").strip()
    if raw.lower().startswith("v2="):
        raw = raw[3:].strip()
    key = configured_secret() or configured_token()
    if not raw:
        if hmac_v2_required() and key:
            return "missing webhook HMAC v2 signature (X-SOC-Signature-V2)"
        return None
    if not key:
        return None
    ts = _timestamp_header(headers)
    if not ts:
        return "HMAC v2 signature requires X-SOC-Timestamp"
    if not hmac.compare_digest(raw.lower(), sign_v2(key, ts, body)):
        return "invalid webhook HMAC v2 signature"
    return None


def check_hmac_signature(headers: Any, body: bytes) -> Optional[str]:
    """
    Validates HMAC SHA256 signature if configured or if signature header is provided.
    Headers checked: X-SOC-Signature, X-SOAR-HMAC-SHA256, X-Hub-Signature-256 (v1, body only) and
    X-SOC-Signature-V2 (v2, timestamp-bound; see check_hmac_v2). A valid v2 signature satisfies the secret requirement.
    """
    v2_error = check_hmac_v2(headers, body)
    if v2_error:
        return v2_error
    if (headers.get("x-soc-signature-v2") or "").strip() and (configured_secret() or configured_token()):
        return None  # v2 verified above; it supersedes v1
    secret = configured_secret()
    sig_header = (
        headers.get("x-soc-signature")
        or headers.get("x-soar-hmac-sha256")
        or headers.get("x-hub-signature-256")
        or ""
    ).strip()

    if sig_header.lower().startswith("sha256="):
        sig_header = sig_header[7:].strip()

    if secret:
        if not sig_header:
            return "missing webhook HMAC signature"
        import hashlib
        expected_sig = hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig_header.lower(), expected_sig.lower()):
            return "invalid webhook HMAC signature"
        return None

    if sig_header:
        # If client provided signature but SOAR_WEBHOOK_SECRET is not set, test against SOAR_WEBHOOK_TOKEN
        tok = configured_token()
        if tok:
            import hashlib
            expected_sig = hmac.new(tok.encode("utf-8"), body, hashlib.sha256).hexdigest()
            if not hmac.compare_digest(sig_header.lower(), expected_sig.lower()):
                return "invalid webhook HMAC signature"
    return None


def check_timestamp_replay(headers: Any, max_drift_seconds: float = 300.0) -> Optional[str]:
    """
    Validates timestamp replay window.
    Header: X-SOC-Timestamp or X-SOAR-Timestamp.
    Rejects requests where |now - header_time| > max_drift_seconds.
    """
    raw_ts = (
        headers.get("x-soc-timestamp")
        or headers.get("x-soar-timestamp")
        or ""
    ).strip()

    require_ts = (os.getenv("SOAR_WEBHOOK_REQUIRE_TIMESTAMP", "false").lower() in ("1", "true", "yes")
                  or hmac_v2_required())
    if not raw_ts:
        if require_ts:
            return "missing required X-SOC-Timestamp header"
        return None

    now = time.time()
    try:
        ts_val = float(raw_ts)
    except ValueError:
        try:
            from datetime import datetime, timezone
            dt = datetime.fromisoformat(raw_ts.replace("Z", "+00:00"))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            ts_val = dt.timestamp()
        except Exception:
            return "invalid timestamp format in X-SOC-Timestamp header"

    if abs(now - ts_val) > max_drift_seconds:
        return f"request timestamp outside acceptable replay window (+/- {int(max_drift_seconds)}s)"

    return None



class RateLimiter:
    """Sliding-window limiter trong bộ nhớ (một process). Đủ cho dịch vụ localhost; không thay thế WAF/gateway."""

    def __init__(self, limit: int, window_s: float) -> None:
        self.limit = limit
        self.window_s = window_s
        self._hits: Dict[str, Deque[float]] = {}
        self._lock = threading.Lock()

    def allow(self, key: str, now: Optional[float] = None) -> Tuple[bool, float]:
        now = time.monotonic() if now is None else now
        with self._lock:
            q = self._hits.setdefault(key, deque())
            while q and now - q[0] > self.window_s:
                q.popleft()
            if len(q) >= self.limit:
                return False, max(0.0, self.window_s - (now - q[0]))
            q.append(now)
            return True, 0.0


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, default))
    except ValueError:
        return default


rate_limiter = RateLimiter(_env_int("SOAR_WEBHOOK_RATE_LIMIT", 120), float(_env_int("SOAR_WEBHOOK_RATE_WINDOW_S", 60)))


def parse_content_length(raw: Optional[str]) -> Tuple[Optional[int], Optional[str]]:
    if raw in (None, ""):
        return None, None
    try:
        n = int(raw)
    except (TypeError, ValueError):
        return None, "invalid Content-Length header"
    if n < 0:
        return None, "invalid Content-Length header"
    return n, None


def _walk(value: Any, depth: int, counter: List[int], errors: List[str]) -> None:
    if errors:
        return
    if depth > MAX_DEPTH:
        errors.append(f"payload nesting exceeds {MAX_DEPTH} levels")
        return
    if isinstance(value, dict):
        counter[0] += len(value)
        if counter[0] > MAX_KEYS:
            errors.append(f"payload has more than {MAX_KEYS} keys")
            return
        for k, v in value.items():
            if not isinstance(k, str) or len(k) > MAX_KEY_LENGTH:
                errors.append("payload contains an invalid key")
                return
            _walk(v, depth + 1, counter, errors)
    elif isinstance(value, list):
        counter[0] += len(value)
        if counter[0] > MAX_KEYS:
            errors.append(f"payload has more than {MAX_KEYS} keys/items")
            return
        for v in value:
            _walk(v, depth + 1, counter, errors)
    elif isinstance(value, str) and len(value) > MAX_STRING:
        errors.append(f"payload contains a string longer than {MAX_STRING} characters")


def validate_alert_payload(payload: Any) -> List[str]:
    """Kiểm tra cấu trúc tối thiểu của alert Wazuh. Trả danh sách lỗi (rỗng = hợp lệ)."""
    if not isinstance(payload, dict):
        return ["alert must be a JSON object"]
    errors: List[str] = []
    _walk(payload, 0, [0], errors)
    if errors:
        return errors
    rule = payload.get("rule")
    if rule is None:
        return ["alert.rule is missing (native Wazuh alerts carry rule.id, rule.level, rule.description)"]
    if not isinstance(rule, dict):
        return [f"alert.rule must be an object (got {type(rule).__name__})"]
    rid = rule.get("id")
    if rid is None or rid == "":
        errors.append("alert.rule.id is missing")
    elif isinstance(rid, bool) or not isinstance(rid, (str, int)):
        errors.append(f"alert.rule.id must be a string or integer (got {type(rid).__name__})")
    elif not _RULE_ID_RE.match(str(rid)):
        errors.append("alert.rule.id must match [A-Za-z0-9_.-]{1,32}")
    level = rule.get("level")
    if level is not None and (isinstance(level, bool) or not isinstance(level, (int, str)) or not str(level).lstrip("-").isdigit()):
        errors.append("alert.rule.level must be an integer")
    for key in ("data", "agent"):
        if key in payload and payload[key] is not None and not isinstance(payload[key], dict):
            errors.append(f"alert.{key} must be an object")
    ts = payload.get("timestamp")
    if ts is not None and (not isinstance(ts, str) or len(ts) > 64):
        errors.append("alert.timestamp must be a string")
    for key in ("id", "alert_id", "event_id"):
        v = payload.get(key)
        if v is not None and (isinstance(v, (dict, list)) or len(str(v)) > 128):
            errors.append(f"alert.{key} must be a short scalar")
    return errors


NON_LIVE_SOURCE_MODES = ("simulation", "synthetic", "replay", "test", "mock", "demo")
_MISSING = object()


def _declared_mode(container: Any) -> Any:
    if not isinstance(container, dict) or "source_mode" not in container:
        return _MISSING
    value = container.get("source_mode")
    if isinstance(value, str):
        return value.strip().lower() or _MISSING
    return "invalid"


def resolve_source_mode(envelope: Dict[str, Any], alert: Any, *, authenticated: bool) -> Tuple[str, Dict[str, Any]]:
    """
    Xác định source_mode (4N.40) từ cả hai định dạng:
      - envelope (sender Wazuh): {"source": ..., "source_mode": "live", "alert": {...}}
      - alert trần: {"rule": ..., "source_mode": ...}
    Quy tắc (bảo thủ — chỉ "live" khi rõ ràng và đáng tin):
      1. Bất kỳ khai báo non-live nào (source_mode non-live hoặc is_mock=true) thắng -> giữ nguyên nhãn non-live.
      2. "live" chỉ khi có khai báo live tường minh (source_mode="live" hoặc is_mock=false), không có mâu thuẫn,
         KHÔNG có giá trị lạ, VÀ request đã xác thực bằng credential cấu hình (token/HMAC).
      3. Không khai báo, giá trị lạ, mâu thuẫn hoặc live chưa xác thực -> "simulation" (mặc định cũ), kèm lý do.
    Trả (mode, record) — record ghi lại giá trị khai báo gốc để audit (không chứa secret).
    """
    top = _declared_mode(envelope) if envelope is not alert else _MISSING
    inner = _declared_mode(alert)
    is_mock = envelope.get("is_mock", _MISSING) if isinstance(envelope, dict) else _MISSING
    if is_mock is _MISSING and isinstance(alert, dict) and alert is not envelope:
        is_mock = alert.get("is_mock", _MISSING)

    declared = [v for v in (inner, top) if v is not _MISSING]
    non_live = [v for v in declared if v in NON_LIVE_SOURCE_MODES]
    unknown = [v for v in declared if v != "live" and v not in NON_LIVE_SOURCE_MODES]
    live_claim = "live" in declared or is_mock is False

    if non_live or is_mock is True:
        mode, reason = (non_live[0] if non_live else "simulation"), ("conflict" if live_claim else "declared_non_live")
    elif unknown:
        mode, reason = "simulation", "unknown_value"
    elif live_claim and is_mock is not _MISSING and not isinstance(is_mock, bool):
        mode, reason = "simulation", "invalid_is_mock"
    elif live_claim and authenticated:
        mode, reason = "live", "declared_live_authenticated"
    elif live_claim:
        mode, reason = "simulation", "live_claim_unauthenticated"
    else:
        mode, reason = "simulation", "undeclared"

    def _show(v: Any) -> Any:
        return None if v is _MISSING else v

    record = {
        "channel": "webhook_push",
        "declared_source_mode_envelope": _show(top),
        "declared_source_mode_alert": _show(inner),
        "declared_is_mock": None if is_mock is _MISSING else (is_mock if isinstance(is_mock, bool) else "invalid"),
        "authenticated": bool(authenticated),
        "resolved_source_mode": mode,
        "reason": reason,
    }
    return mode, record


def safe_log_value(value: Any, limit: int = 96) -> str:
    """Giá trị an toàn cho log: chỉ ký tự [A-Za-z0-9_.:-/], cắt độ dài (chống log injection)."""
    return _LOG_SAFE_RE.sub("_", str(value))[:limit]


def correlation_id_from(headers: Any) -> Optional[str]:
    """X-Correlation-ID hợp lệ (≤128 ký tự an toàn) hoặc None."""
    value = (headers.get("x-correlation-id") or "").strip()
    return value if _CORRELATION_ID_RE.match(value) else None


def log_event(**fields: Any) -> None:
    """Metadata only — never the payload. Mọi giá trị qua safe_log_value (event_id do client cung cấp).
    OBS-01: rejections (status >= 400) are WARNING — under uvicorn only WARNING+ of app loggers reaches journald, so the
    INFO line made a 401 undiagnosable on the server (2026-11-28 Wazuh integration)."""
    msg = " ".join(f"{k}={safe_log_value(v)}" for k, v in fields.items() if v is not None)
    status = fields.get("status")
    level = logging.WARNING if isinstance(status, int) and status >= 400 else logging.INFO
    logger.log(level, "webhook %s", msg)
