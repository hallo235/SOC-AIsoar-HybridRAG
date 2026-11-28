"""
soar/wazuh_indexer/client.py — client đọc (read-only) cho Wazuh Indexer (OpenSearch API) qua HTTPS (Mission 4N.40).

- Chỉ dùng thư viện chuẩn (`http.client` + `ssl`), không thêm dependency HTTP.
- TLS: `ssl.create_default_context(cafile=WAZUH_INDEXER_CA_CERT)` -> CERT_REQUIRED + check_hostname, TLS >= 1.2,
  VERIFY_X509_STRICT set explicitly (same RFC 5280 strictness on every supported Python version).
  KHÔNG có tham số/biến nào tắt xác minh chứng chỉ; không có fallback sang HTTP.
- Timeout tách biệt: connect (gồm TLS handshake) và read (mỗi lần đọc socket).
- Lỗi được phân loại (`IndexerError.category`) để health check và retry quyết định đúng; thông điệp không chứa
  credential, header Authorization hay nội dung phản hồi (chỉ status + `error.type` của OpenSearch nếu có).
- Chỉ gọi các API đọc: GET /, GET /_cat/indices, GET /<pattern>/_mapping/field, POST /<pattern>/_search.
"""

from __future__ import annotations

import base64
import http.client
import json
import logging
import random
import socket
import ssl
import time
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple
from urllib.parse import quote

from .config import IndexerConfig

logger = logging.getLogger("soar.wazuh_indexer.client")

MAX_RESPONSE_BYTES = 32 * 1024 * 1024
USER_AGENT = "soc-aisoar-wazuh-indexer-pull/1.0"

# Phân loại lỗi
CONFIG = "CONFIG"
DNS = "DNS"
CONNECTION_REFUSED = "CONNECTION_REFUSED"
TIMEOUT = "TIMEOUT"
NETWORK = "NETWORK"
TLS_VERIFY = "TLS_VERIFY"
TLS = "TLS"
AUTH = "AUTH"
FORBIDDEN = "FORBIDDEN"
NOT_FOUND = "NOT_FOUND"
RATE_LIMITED = "RATE_LIMITED"
SERVER_ERROR = "SERVER_ERROR"
HTTP_ERROR = "HTTP_ERROR"
BAD_RESPONSE = "BAD_RESPONSE"

RETRYABLE = {DNS, CONNECTION_REFUSED, TIMEOUT, NETWORK, RATE_LIMITED, SERVER_ERROR}


class IndexerError(RuntimeError):
    def __init__(self, category: str, message: str, status: Optional[int] = None) -> None:
        super().__init__(f"[{category}] {message}")
        self.category = category
        self.status = status

    @property
    def retryable(self) -> bool:
        return self.category in RETRYABLE


def build_tls_context(ca_cert: str) -> ssl.SSLContext:
    """Ngữ cảnh TLS xác minh bắt buộc. Lỗi nạp CA -> IndexerError(CONFIG)."""
    try:
        ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=ca_cert)
    except (OSError, ssl.SSLError) as exc:
        raise IndexerError(CONFIG, f"cannot load CA bundle ({type(exc).__name__})") from None
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    # W-08 (ADR-26 amendment): the same flags on every Python version. VERIFY_X509_STRICT is set explicitly (Python
    # 3.10 does not enable it; 3.13 does). VERIFY_X509_PARTIAL_CHAIN is cleared explicitly (3.13 enables it): it would
    # let an intermediate in the CA file act as trust anchor. The chain must end at a self-signed root from
    # WAZUH_INDEXER_CA_CERT (Wazuh's certificate tool signs node certificates with root-ca.pem).
    ctx.verify_flags |= ssl.VERIFY_X509_STRICT
    ctx.verify_flags &= ~ssl.VERIFY_X509_PARTIAL_CHAIN
    return ctx


def classify_exception(exc: BaseException) -> IndexerError:
    if isinstance(exc, IndexerError):
        return exc
    if isinstance(exc, socket.gaierror):
        return IndexerError(DNS, "hostname could not be resolved")
    if isinstance(exc, ssl.SSLCertVerificationError):
        reason = getattr(exc, "verify_message", "") or "certificate verification failed"
        return IndexerError(TLS_VERIFY, f"TLS certificate verification failed: {reason}")
    if isinstance(exc, ssl.SSLError):
        return IndexerError(TLS, f"TLS error ({getattr(exc, 'reason', None) or type(exc).__name__})")
    if isinstance(exc, ConnectionRefusedError):
        return IndexerError(CONNECTION_REFUSED, "connection refused")
    if isinstance(exc, (socket.timeout, TimeoutError)):
        return IndexerError(TIMEOUT, "connection or read timed out")
    if isinstance(exc, (http.client.HTTPException, OSError)):
        return IndexerError(NETWORK, f"network error ({type(exc).__name__})")
    return IndexerError(NETWORK, f"unexpected error ({type(exc).__name__})")


def _status_category(status: int) -> str:
    if status == 401:
        return AUTH
    if status == 403:
        return FORBIDDEN
    if status == 404:
        return NOT_FOUND
    if status == 429:
        return RATE_LIMITED
    if status >= 500:
        return SERVER_ERROR
    return HTTP_ERROR


def _safe_error_type(body: bytes) -> str:
    try:
        doc = json.loads(body.decode("utf-8", "replace"))
        err = doc.get("error") if isinstance(doc, dict) else None
        if isinstance(err, dict) and isinstance(err.get("type"), str):
            return err["type"][:64]
    except (ValueError, AttributeError):
        pass
    return ""


class WazuhIndexerClient:
    """Client read-only. `sleep`/`connection_factory` có thể inject cho test."""

    def __init__(
        self,
        config: IndexerConfig,
        *,
        sleep: Callable[[float], None] = time.sleep,
        connection_factory: Optional[Callable[..., http.client.HTTPSConnection]] = None,
    ) -> None:
        self.config = config.require_valid()
        self._ctx = build_tls_context(config.ca_cert)
        token = base64.b64encode(f"{config.username}:{config.password}".encode("utf-8")).decode("ascii")
        self.__auth_header = f"Basic {token}"
        self._sleep = sleep
        self._factory = connection_factory or http.client.HTTPSConnection

    def __repr__(self) -> str:  # không lộ credential
        return f"WazuhIndexerClient(url={self.config.url!r}, index_pattern={self.config.index_pattern!r})"

    # ── transport ────────────────────────────────────────────────────────────
    def _request_once(self, method: str, path: str, body: Optional[Dict[str, Any]]) -> Tuple[int, Any]:
        cfg = self.config
        conn = self._factory(cfg.host, cfg.port, timeout=cfg.connect_timeout_s, context=self._ctx)
        try:
            conn.connect()  # TCP + TLS handshake trong giới hạn connect timeout
            if conn.sock is not None:
                conn.sock.settimeout(cfg.read_timeout_s)
            payload = json.dumps(body, separators=(",", ":")).encode("utf-8") if body is not None else None
            headers = {
                "Authorization": self.__auth_header,
                "Accept": "application/json",
                "User-Agent": USER_AGENT,
            }
            if payload is not None:
                headers["Content-Type"] = "application/json"
            conn.request(method, cfg.base_path + path, body=payload, headers=headers)
            resp = conn.getresponse()
            raw = resp.read(MAX_RESPONSE_BYTES + 1)
            if len(raw) > MAX_RESPONSE_BYTES:
                raise IndexerError(BAD_RESPONSE, "response exceeds size limit", resp.status)
            if resp.status >= 400:
                err_type = _safe_error_type(raw)
                raise IndexerError(_status_category(resp.status),
                                   f"HTTP {resp.status}" + (f" ({err_type})" if err_type else ""), resp.status)
            try:
                return resp.status, json.loads(raw.decode("utf-8")) if raw else None
            except (ValueError, UnicodeDecodeError):
                raise IndexerError(BAD_RESPONSE, "response is not valid JSON", resp.status) from None
        except IndexerError:
            raise
        except Exception as exc:  # noqa: BLE001 — phân loại rồi ném lại
            raise classify_exception(exc) from None
        finally:
            conn.close()

    def request(self, method: str, path: str, body: Optional[Dict[str, Any]] = None, *, retries: Optional[int] = None) -> Any:
        attempts = (self.config.max_retries if retries is None else retries) + 1
        for attempt in range(1, attempts + 1):
            try:
                _status, doc = self._request_once(method, path, body)
                return doc
            except IndexerError as err:
                if not err.retryable or attempt >= attempts:
                    raise
                delay = min(8.0, 0.5 * (2 ** (attempt - 1))) * (0.8 + 0.4 * random.random())
                logger.warning("Wazuh Indexer %s %s failed (%s); retry %d/%d in %.1fs",
                               method, path.split("?")[0], err.category, attempt, attempts - 1, delay)
                self._sleep(delay)
        raise IndexerError(NETWORK, "retry loop exhausted")  # pragma: no cover

    # ── read-only API ────────────────────────────────────────────────────────
    def _pattern(self) -> str:
        return quote(self.config.index_pattern, safe="*,-_.@")

    def info(self) -> Dict[str, Any]:
        doc = self.request("GET", "/", retries=0)
        if not isinstance(doc, dict) or not isinstance(doc.get("version"), dict):
            raise IndexerError(BAD_RESPONSE, "unexpected root response (not an OpenSearch/Indexer API)")
        return doc

    def list_indices(self) -> List[Dict[str, Any]]:
        doc = self.request("GET", f"/_cat/indices/{self._pattern()}?format=json&h=index,health,status,docs.count"
                                  "&expand_wildcards=open", retries=0)
        if not isinstance(doc, list):
            raise IndexerError(BAD_RESPONSE, "unexpected _cat/indices response")
        return [d for d in doc if isinstance(d, dict)]

    def field_mapping(self, field: str) -> Dict[str, Any]:
        doc = self.request("GET", f"/{self._pattern()}/_mapping/field/{quote(field, safe='._@')}", retries=0)
        if not isinstance(doc, dict):
            raise IndexerError(BAD_RESPONSE, "unexpected _mapping response")
        return doc

    def search_alerts(
        self,
        *,
        since_iso: str,
        until_iso: str,
        size: int,
        search_after: Optional[Sequence[Any]] = None,
        newest_first: bool = False,
    ) -> List[Dict[str, Any]]:
        cfg = self.config
        order = "desc" if newest_first else "asc"
        body: Dict[str, Any] = {
            "size": int(size),
            "track_total_hits": False,
            "sort": [{cfg.time_field: {"order": order}}, {cfg.tiebreak_field: {"order": order}}],
            "query": {"bool": {"filter": [{"range": {cfg.time_field: {
                "gte": since_iso, "lte": until_iso, "format": "strict_date_optional_time"}}}]}},
        }
        if search_after:
            body["search_after"] = list(search_after)
        doc = self.request("POST", f"/{self._pattern()}/_search?ignore_unavailable=true&allow_no_indices=true", body)
        return validate_search_response(doc)


def validate_search_response(doc: Any) -> List[Dict[str, Any]]:
    """Kiểm tra cấu trúc phản hồi _search; trả danh sách hit hợp lệ về mặt hình dạng."""
    if not isinstance(doc, dict):
        raise IndexerError(BAD_RESPONSE, "search response is not an object")
    if doc.get("timed_out") is True:
        raise IndexerError(TIMEOUT, "search timed out on the Indexer")
    shards = doc.get("_shards")
    if isinstance(shards, dict) and int(shards.get("failed", 0) or 0) > 0:
        raise IndexerError(SERVER_ERROR, f"{shards.get('failed')} shard(s) failed")
    hits = doc.get("hits")
    if not isinstance(hits, dict) or not isinstance(hits.get("hits"), list):
        raise IndexerError(BAD_RESPONSE, "search response has no hits.hits list")
    return hits["hits"]
