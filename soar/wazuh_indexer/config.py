"""
soar/wazuh_indexer/config.py — cấu hình Wazuh **Indexer** pull (Mission 4N.40).

Tách hoàn toàn khỏi Wazuh **Manager** API (`WAZUH_API_*`, soar/edr/wazuh_client.py): khác cổng (9200 vs 55000),
khác cơ chế xác thực (Basic auth OpenSearch Security vs JWT Wazuh) và khác tài khoản.

Biến môi trường (không có biến nào tắt được xác minh TLS — cố ý):
  WAZUH_PULL_ENABLED          true/false (mặc định false -> trạng thái NOT_CONFIGURED an toàn)
  WAZUH_INDEXER_URL           https://wazuh-indexer.example-tailnet.ts.net:9200  (bắt buộc https, tên phải khớp SAN chứng chỉ)
  WAZUH_INDEXER_USERNAME      tài khoản read-only
  WAZUH_INDEXER_PASSWORD      hoặc WAZUH_INDEXER_PASSWORD_FILE (đường dẫn file chứa mật khẩu, ưu tiên khi có)
  WAZUH_INDEXER_CA_CERT       PEM của CA phát hành chứng chỉ Indexer (bắt buộc)
  WAZUH_INDEX_PATTERN         mặc định wazuh-alerts-*
  WAZUH_PULL_TIME_FIELD       mặc định timestamp
  WAZUH_PULL_TIEBREAK_FIELD   mặc định id (keyword trong template Wazuh — cần xác minh mapping thật)
  WAZUH_PULL_INTERVAL         giây giữa các chu kỳ (mặc định 30)
  WAZUH_PULL_LOOKBACK         giây lùi lại khi chưa có checkpoint (mặc định 900)
  WAZUH_PULL_OVERLAP          giây chồng lấn cửa sổ để bắt alert đến muộn (mặc định 120)
  WAZUH_PULL_BATCH_SIZE       1..1000 (mặc định 200)
  WAZUH_PULL_MAX_PAGES        số trang tối đa mỗi chu kỳ (mặc định 25)
  WAZUH_CONNECT_TIMEOUT       giây (mặc định 5)
  WAZUH_READ_TIMEOUT          giây (mặc định 20 — DERP relay có độ trễ cao)
  WAZUH_PULL_MAX_RETRIES      0..5 (mặc định 3)
  WAZUH_PULL_SOURCE_NAME      khóa logic của checkpoint (mặc định wazuh-indexer)
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import List, Mapping, Optional
from urllib.parse import urlsplit

_TRUE = {"1", "true", "yes", "on"}


class IndexerConfigError(ValueError):
    """Cấu hình không hợp lệ. Thông điệp không bao giờ chứa giá trị credential."""


def _int(env: Mapping[str, str], name: str, default: int, lo: int, hi: int, errors: List[str]) -> int:
    raw = env.get(name, "")
    if raw in ("", None):
        return default
    try:
        val = int(str(raw).strip())
    except ValueError:
        errors.append(f"{name} must be an integer")
        return default
    if not lo <= val <= hi:
        errors.append(f"{name} must be between {lo} and {hi}")
        return default
    return val


@dataclass(frozen=True)
class IndexerConfig:
    enabled: bool
    url: str = ""
    host: str = ""
    port: int = 9200
    base_path: str = ""
    username: str = ""
    password: str = field(default="", repr=False)
    ca_cert: str = ""
    index_pattern: str = "wazuh-alerts-*"
    time_field: str = "timestamp"
    tiebreak_field: str = "id"
    interval_s: int = 30
    lookback_s: int = 900
    overlap_s: int = 120
    batch_size: int = 200
    max_pages: int = 25
    connect_timeout_s: int = 5
    read_timeout_s: int = 20
    max_retries: int = 3
    source_name: str = "wazuh-indexer"
    errors: tuple = ()

    @property
    def is_valid(self) -> bool:
        return self.enabled and not self.errors

    def require_valid(self) -> "IndexerConfig":
        if not self.enabled:
            raise IndexerConfigError("Wazuh Indexer pull is disabled (WAZUH_PULL_ENABLED != true)")
        if self.errors:
            raise IndexerConfigError("; ".join(self.errors))
        return self

    def safe_summary(self) -> dict:
        """Thông tin an toàn để hiển thị (không có username/password)."""
        return {
            "enabled": self.enabled,
            "url": self.url or None,
            "index_pattern": self.index_pattern,
            "ca_cert_configured": bool(self.ca_cert),
            "credentials_configured": bool(self.username and self.password),
            "time_field": self.time_field,
            "tiebreak_field": self.tiebreak_field,
            "batch_size": self.batch_size,
            "overlap_s": self.overlap_s,
            "connect_timeout_s": self.connect_timeout_s,
            "read_timeout_s": self.read_timeout_s,
            "errors": list(self.errors),
        }


def _read_password(env: Mapping[str, str], errors: List[str]) -> str:
    path = (env.get("WAZUH_INDEXER_PASSWORD_FILE") or "").strip()
    if path:
        try:
            with open(path, "r", encoding="utf-8") as fh:
                return fh.read().strip()
        except OSError:
            errors.append("WAZUH_INDEXER_PASSWORD_FILE is not readable")
            return ""
    return env.get("WAZUH_INDEXER_PASSWORD") or ""


_SAFE_NAME = set("abcdefghijklmnopqrstuvwxyz0123456789-_.*,@")


def load_config(env: Optional[Mapping[str, str]] = None) -> IndexerConfig:
    env = os.environ if env is None else env
    enabled = str(env.get("WAZUH_PULL_ENABLED", "")).strip().lower() in _TRUE
    if not enabled:
        return IndexerConfig(enabled=False)

    errors: List[str] = []
    url = (env.get("WAZUH_INDEXER_URL") or "").strip().rstrip("/")
    host, port, base_path = "", 9200, ""
    if not url:
        errors.append("WAZUH_INDEXER_URL is required")
    else:
        parts = urlsplit(url)
        if parts.scheme != "https":
            errors.append("WAZUH_INDEXER_URL must use https:// (plaintext and TLS-less modes are not supported)")
        if parts.username or parts.password:
            errors.append("WAZUH_INDEXER_URL must not embed credentials")
        if parts.query or parts.fragment:
            errors.append("WAZUH_INDEXER_URL must not contain a query or fragment")
        host = parts.hostname or ""
        if not host:
            errors.append("WAZUH_INDEXER_URL has no host")
        try:
            port = parts.port or 9200
        except ValueError:
            errors.append("WAZUH_INDEXER_URL has an invalid port")
        base_path = parts.path.rstrip("/")

    username = (env.get("WAZUH_INDEXER_USERNAME") or "").strip()
    password = _read_password(env, errors)
    if not username or not password:
        errors.append("WAZUH_INDEXER_USERNAME and WAZUH_INDEXER_PASSWORD (or _PASSWORD_FILE) are required")

    ca_cert = (env.get("WAZUH_INDEXER_CA_CERT") or "").strip()
    if not ca_cert:
        errors.append("WAZUH_INDEXER_CA_CERT is required (TLS verification is mandatory)")
    elif not os.path.isfile(ca_cert):
        errors.append("WAZUH_INDEXER_CA_CERT does not point to a readable file")

    if str(env.get("WAZUH_INDEXER_VERIFY_TLS", "true")).strip().lower() in {"0", "false", "no", "off"}:
        errors.append("WAZUH_INDEXER_VERIFY_TLS=false is not supported: certificate verification cannot be disabled")

    pattern = (env.get("WAZUH_INDEX_PATTERN") or "wazuh-alerts-*").strip()
    if not pattern or any(ch not in _SAFE_NAME for ch in pattern.lower()) or pattern.startswith(("_", "-")):
        errors.append("WAZUH_INDEX_PATTERN contains unsupported characters")
    time_field = (env.get("WAZUH_PULL_TIME_FIELD") or "timestamp").strip()
    tiebreak = (env.get("WAZUH_PULL_TIEBREAK_FIELD") or "id").strip()
    for name, val in (("WAZUH_PULL_TIME_FIELD", time_field), ("WAZUH_PULL_TIEBREAK_FIELD", tiebreak)):
        if not val or any(ch not in _SAFE_NAME - {"*", ","} for ch in val.lower()):
            errors.append(f"{name} contains unsupported characters")

    cfg = IndexerConfig(
        enabled=True,
        url=url,
        host=host,
        port=port,
        base_path=base_path,
        username=username,
        password=password,
        ca_cert=ca_cert,
        index_pattern=pattern,
        time_field=time_field,
        tiebreak_field=tiebreak,
        interval_s=_int(env, "WAZUH_PULL_INTERVAL", 30, 5, 3600, errors),
        lookback_s=_int(env, "WAZUH_PULL_LOOKBACK", 900, 0, 30 * 86400, errors),
        overlap_s=_int(env, "WAZUH_PULL_OVERLAP", 120, 0, 86400, errors),
        batch_size=_int(env, "WAZUH_PULL_BATCH_SIZE", 200, 1, 1000, errors),
        max_pages=_int(env, "WAZUH_PULL_MAX_PAGES", 25, 1, 1000, errors),
        connect_timeout_s=_int(env, "WAZUH_CONNECT_TIMEOUT", 5, 1, 120, errors),
        read_timeout_s=_int(env, "WAZUH_READ_TIMEOUT", 20, 1, 600, errors),
        max_retries=_int(env, "WAZUH_PULL_MAX_RETRIES", 3, 0, 5, errors),
        source_name=(env.get("WAZUH_PULL_SOURCE_NAME") or "wazuh-indexer").strip()[:64],
        errors=tuple(errors),
    )
    return cfg
