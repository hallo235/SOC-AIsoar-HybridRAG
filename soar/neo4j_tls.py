"""Tạo driver Neo4j với TLS LUÔN được xác minh (CLAUDE.md §3 TLS: không bao giờ tắt xác minh chứng chỉ).

Trước đây ``knowledge_retriever`` và ``entity_extractor`` tự chuyển sang ``neo4j+ssc://`` (bỏ xác minh) khi gặp lỗi
chứng chỉ. Nguyên nhân thực tế trên máy Windows của dự án: kho CA mặc định của Python không xác minh được chuỗi
chứng chỉ Aura (SSL.com), trong khi bộ CA Mozilla của ``certifi`` xác minh được. Cách xử lý đúng là thử lại với
``certifi`` — vẫn mã hoá, vẫn xác minh chuỗi + hostname. URI ``+ssc`` bị từ chối.
"""
from __future__ import annotations

import logging
from typing import Any

logger = logging.getLogger(__name__)

_CERT_ERROR_HINTS = ("ssl", "certificate", "security")


class InsecureNeo4jUriError(ValueError):
    """URI yêu cầu bỏ xác minh chứng chỉ (+ssc) — không được phép."""


def _is_cert_error(exc: BaseException) -> bool:
    seen, cur = 0, exc
    while cur is not None and seen < 8:
        if any(k in repr(cur).lower() for k in _CERT_ERROR_HINTS):
            return True
        cur = cur.__cause__ or cur.__context__
        seen += 1
    # ExceptionGroup (routing) giữ lỗi con trong .exceptions
    for sub in getattr(exc, "exceptions", ()) or ():
        if _is_cert_error(sub):
            return True
    return False


def open_verified_driver(uri: str, user: str, password: str, **kwargs: Any):
    """Trả về driver đã kiểm tra kết nối khi có thể; KHÔNG bao giờ hạ xuống ``+ssc``/TrustAll.

    ``neo4j+s``/``bolt+s``: thử kho CA mặc định; nếu lỗi chứng chỉ thì dựng lại với ``neo4j://`` + ``encrypted=True``
    + ``TrustCustomCAs(certifi)``. Lỗi khác (mạng, auth) giữ nguyên driver ban đầu để caller xử lý/fallback như cũ.
    """
    from neo4j import GraphDatabase

    if "+ssc://" in str(uri):
        raise InsecureNeo4jUriError("Neo4j URI '+ssc' bỏ xác minh chứng chỉ — dùng '+s'.")
    driver = GraphDatabase.driver(uri, auth=(user, password), **kwargs)
    if not str(uri).startswith(("neo4j+s://", "bolt+s://")):
        return driver
    try:
        driver.verify_connectivity()
        return driver
    except Exception as err:  # noqa: BLE001 — phân loại bên dưới
        if not _is_cert_error(err):
            return driver
        try:
            import certifi
            from neo4j import TrustCustomCAs
        except Exception:  # certifi không có -> giữ driver xác minh mặc định (sẽ lỗi rõ ràng, không bỏ xác minh)
            return driver
        try:
            driver.close()
        except Exception:
            pass
        logger.info("Neo4j: kho CA mặc định không xác minh được chứng chỉ; thử lại với bộ CA certifi (vẫn xác minh).")
        plain = str(uri).replace("+s://", "://", 1)
        return GraphDatabase.driver(plain, auth=(user, password), encrypted=True,
                                    trusted_certificates=TrustCustomCAs(certifi.where()), **kwargs)
