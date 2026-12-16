"""
soar/governance/knowledge_service.py
Dịch vụ Quản trị Cơ sở Tri thức An ninh (Knowledge Governance) theo Mission 4N.6.
Phân định rõ ràng giữa Curated SKG (do SOAR Developer sở hữu) và Operational Telemetry.
Kiểm soát nguồn nạp, tính toàn vẹn SHA-256, và quy trình phát hành / rollback có kiểm toán.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import logging
import os
import socket
from typing import Any, Dict, List, Optional, Tuple, Union
from urllib.parse import urlparse

from sqlalchemy.orm import Session as DBSession

from soar.iam.audit_logger import IAMAuditLogger
from soar.iam.models import KnowledgeRelease, KnowledgeSource, utc_now

logger = logging.getLogger("soar.governance.knowledge")
MAX_RELEASE_RECORDS = 5000


def _is_non_public_ip(ip: Union[ipaddress.IPv4Address, ipaddress.IPv6Address]) -> bool:
    """True nếu IP không phải địa chỉ Internet công khai (Mission 4N.32: thêm `not is_global` để chặn cả CGNAT 100.64/10,
    benchmark 198.18/15... mà is_private bỏ sót). IPv4-mapped IPv6 được kiểm tra theo địa chỉ IPv4 bên trong."""
    mapped = getattr(ip, "ipv4_mapped", None)
    if mapped is not None:
        ip = mapped
    return bool(ip.is_loopback or ip.is_private or ip.is_link_local or ip.is_multicast or ip.is_reserved
                or ip.is_unspecified or not ip.is_global)


def validate_safe_url_or_path(url_or_path: str) -> Tuple[bool, Optional[str]]:
    """
    SSRF & Path Traversal Validator for Knowledge Sources (Zero-Trust Security).
    1. Blocks private/loopback/cloud-metadata network destinations.
    2. Enforces permitted URL schemes (http, https).
    3. Blocks path traversal sequences ('..') and sensitive system directories.
    """
    val = (url_or_path or "").strip()
    if not val:
        return False, "url_or_path không được để trống."

    # 1. URL Validation
    if val.startswith("http://") or val.startswith("https://"):
        try:
            parsed = urlparse(val)
            if parsed.scheme not in ("http", "https"):
                return False, f"SSRF Guard: Scheme '{parsed.scheme}' bị cấm. Chỉ cho phép HTTP/HTTPS."

            hostname = parsed.hostname
            if not hostname:
                return False, "SSRF Guard: URL không chứa hostname hợp lệ."

            # Mission 4N.32: chuẩn hóa dấu chấm cuối (FQDN) — "localhost." trước đây lọt qua so khớp chính xác.
            low_host = hostname.lower().rstrip(".")
            forbidden_hosts = {
                "localhost", "127.0.0.1", "::1", "0.0.0.0",
                "169.254.169.254", "metadata.google.internal",
                "instance-data", "metadata"
            }
            if low_host in forbidden_hosts or low_host.endswith(".internal") or low_host.endswith(".local"):
                return False, f"SSRF Guard: Hostname '{hostname}' trỏ vào mạng nội bộ hoặc cloud metadata bị cấm."

            try:
                ip = ipaddress.ip_address(hostname)
                if _is_non_public_ip(ip):
                    return False, f"SSRF Guard: Địa chỉ IP '{hostname}' là dải mạng riêng / nội bộ bị cấm."
            except ValueError:
                # Catch alternate IPv4 encodings (hex, octal, abbreviated 127.1) via socket.inet_aton
                try:
                    packed = socket.inet_aton(hostname)
                    # Ensure it has numbers or octal/hex prefix so standard domains aren't misinterpreted
                    if hostname.count(".") <= 3 and any(c.isdigit() for c in hostname):
                        ip = ipaddress.ip_address(packed)
                        if _is_non_public_ip(ip):
                            return False, f"SSRF Guard: Địa chỉ IP '{hostname}' ({ip}) là dải mạng riêng / nội bộ bị cấm."
                except Exception:
                    pass

                # Hostname is a domain name. If not under offline pytest isolation, resolve DNS to prevent rebinding
                if not os.getenv("PYTEST_CURRENT_TEST"):
                    try:
                        addr_info = socket.getaddrinfo(hostname, None)
                        for _, _, _, _, sockaddr in addr_info:
                            resolved_ip = ipaddress.ip_address(sockaddr[0])
                            if _is_non_public_ip(resolved_ip):
                                return False, f"SSRF Guard: Hostname '{hostname}' phân giải về IP nội bộ bị cấm ({resolved_ip})."
                    except (socket.gaierror, OSError):
                        pass

            return True, None
        except Exception as exc:
            return False, f"SSRF Guard: Lỗi phân tích cú pháp URL ({exc})"

    # 2. Local Filesystem Path Validation
    if "://" in val:
        scheme = val.split("://")[0]
        return False, f"SSRF Guard: Scheme '{scheme}' bị cấm."

    parts = val.replace("\\", "/").split("/")
    if ".." in parts:
        return False, "Path Traversal Guard: Phát hiện ký tự duyệt thư mục '..' bị cấm."

    norm = val.replace("\\", "/").lower()
    for forbidden in ("/etc", "/root", "/boot", "/proc", "/sys", "/dev", "c:/windows", "c:\\windows"):
        if norm.startswith(forbidden):
            return False, f"Path Traversal Guard: Đường dẫn '{val}' trỏ vào thư mục hệ thống nhạy cảm bị cấm."

    return True, None


class KnowledgeGovernanceService:
    """Quản trị nguồn tri thức và bản phát hành an ninh."""

    @classmethod
    def compute_manifest_hash(cls, records_or_manifest: Any) -> str:
        """Tính toán mã SHA-256 của tập dữ liệu tri thức hoặc manifest."""
        if isinstance(records_or_manifest, (dict, list)):
            encoded = json.dumps(records_or_manifest, sort_keys=True, default=str).encode("utf-8")
        else:
            encoded = str(records_or_manifest).encode("utf-8")
        return hashlib.sha256(encoded).hexdigest()

    @classmethod
    def register_or_update_source(
        cls,
        db: DBSession,
        name: str,
        source_type: str,
        url_or_path: str,
        description: Optional[str] = None,
        actor_id: Optional[str] = None,
    ) -> Tuple[bool, Optional[str], Optional[KnowledgeSource]]:
        """Đăng ký nguồn tri thức an ninh mới (Chỉ SOAR_DEVELOPER)."""
        name = (name or "").strip()
        source_type = (source_type or "").strip().upper()
        url_or_path = (url_or_path or "").strip()
        if not name or not source_type or not url_or_path:
            return False, "name, source_type và url_or_path là bắt buộc.", None

        is_safe, sec_err = validate_safe_url_or_path(url_or_path)
        if not is_safe:
            return False, sec_err, None

        source = db.query(KnowledgeSource).filter(KnowledgeSource.name == name).first()
        if not source:
            source = KnowledgeSource(
                name=name,
                source_type=source_type,
                url_or_path=url_or_path,
                description=description or "",
                status="ACTIVE",
            )
            db.add(source)
        else:
            source.source_type = source_type
            source.url_or_path = url_or_path
            source.description = description or source.description
            source.updated_at = utc_now()

        db.flush()

        IAMAuditLogger.log(
            db,
            action="KNOWLEDGE_SOURCE_REGISTERED",
            resource_type="knowledge_source",
            result="SUCCESS",
            actor_user_id=actor_id,
            resource_id=source.id,
            metadata={"name": name, "source_type": source_type},
        )
        return True, None, source

    @classmethod
    def import_source_data(
        cls,
        db: DBSession,
        source_name: str,
        version: str,
        records: List[Dict[str, Any]],
        actor_id: Optional[str] = None,
        notes: Optional[str] = None,
    ) -> Tuple[bool, Optional[str], Optional[KnowledgeRelease]]:
        """
        Nạp dữ liệu tri thức và tạo bản phát hành mới kèm mã băm SHA-256 (Chỉ SOAR_DEVELOPER).
        Đảm bảo dữ liệu operational không xâm phạm nguồn tri thức chuẩn hóa (curated).
        """
        source = db.query(KnowledgeSource).filter(KnowledgeSource.name == source_name).first()
        if not source:
            return False, f"Nguồn tri thức '{source_name}' chưa được đăng ký trong hệ thống.", None

        # Kiểm tra trùng phiên bản
        existing_release = (
            db.query(KnowledgeRelease)
            .filter(KnowledgeRelease.source_id == source.id, KnowledgeRelease.version == version)
            .first()
        )
        if existing_release and existing_release.status == "RELEASED":
            return False, f"Phiên bản tri thức '{version}' đã được phát hành và không thể ghi đè.", None

        # KB-GOV-01: every record is kept (it used to keep 5 samples and drop the rest) so a release is usable data:
        # RELEASED releases are indexed by the Hybrid RAG lexical retriever (soar/hybrid_rag.py).
        if not isinstance(records, list) or not all(isinstance(r, dict) for r in records):
            return False, "records phải là danh sách các object JSON.", None
        if len(records) > MAX_RELEASE_RECORDS:
            return False, f"Tối đa {MAX_RELEASE_RECORDS} bản ghi cho mỗi phiên bản tri thức.", None
        c_hash = cls.compute_manifest_hash(records)
        manifest = {
            "record_count": len(records),
            "records": records,
            "sample_records": records[:5] if records else [],
            "source_type": source.source_type,
            "generated_at": utc_now().isoformat(),
        }

        if existing_release:
            existing_release.content_hash = c_hash
            existing_release.record_count = len(records)
            existing_release.manifest_json = manifest
            existing_release.notes = notes
            release = existing_release
        else:
            release = KnowledgeRelease(
                source_id=source.id,
                version=version,
                content_hash=c_hash,
                record_count=len(records),
                manifest_json=manifest,
                status="RELEASED",
                created_by=actor_id,
                released_at=utc_now(),
                notes=notes,
            )
            db.add(release)

        source.last_imported_at = utc_now()
        source.last_hash = c_hash
        source.updated_at = utc_now()

        db.flush()

        IAMAuditLogger.log(
            db,
            action="KNOWLEDGE_RELEASE_PUBLISHED",
            resource_type="knowledge_release",
            result="SUCCESS",
            actor_user_id=actor_id,
            resource_id=f"{source_name}:{version}",
            metadata={"source_name": source_name, "version": version, "records": len(records), "hash": c_hash},
        )
        return True, None, release

    @classmethod
    def rollback_release(
        cls,
        db: DBSession,
        source_name: str,
        target_version: str,
        actor_id: Optional[str] = None,
        reason: Optional[str] = None,
    ) -> Tuple[bool, Optional[str], Optional[KnowledgeRelease]]:
        """Rollback nguồn tri thức về bản phát hành trước đó có kiểm toán."""
        if not reason:
            return False, "Bắt buộc phải cung cấp lý do khi rollback tri thức.", None

        source = db.query(KnowledgeSource).filter(KnowledgeSource.name == source_name).first()
        if not source:
            return False, f"Nguồn tri thức '{source_name}' không tồn tại.", None

        target_release = (
            db.query(KnowledgeRelease)
            .filter(KnowledgeRelease.source_id == source.id, KnowledgeRelease.version == target_version)
            .first()
        )
        if not target_release:
            return False, f"Không tìm thấy phiên bản mục tiêu '{target_version}'.", None

        # Đánh dấu các bản phát hành sau phiên bản mục tiêu là ROLLED_BACK
        newer_releases = (
            db.query(KnowledgeRelease)
            .filter(
                KnowledgeRelease.source_id == source.id,
                KnowledgeRelease.released_at > target_release.released_at,
                KnowledgeRelease.status == "RELEASED",
            )
            .all()
        )
        for r in newer_releases:
            r.status = "ROLLED_BACK"

        target_release.status = "RELEASED"
        source.last_hash = target_release.content_hash
        source.updated_at = utc_now()

        db.flush()

        IAMAuditLogger.log(
            db,
            action="KNOWLEDGE_ROLLBACK",
            resource_type="knowledge_source",
            result="SUCCESS",
            actor_user_id=actor_id,
            resource_id=f"{source_name}:{target_version}",
            metadata={"source_name": source_name, "target_version": target_version, "reason": reason},
        )
        return True, None, target_release

    @classmethod
    def list_sources_status(cls, db: DBSession) -> List[Dict[str, Any]]:
        """Danh mục trạng thái nguồn tri thức phục vụ cả Developer và Administrator (Read-Only)."""
        sources = db.query(KnowledgeSource).order_by(KnowledgeSource.name).all()
        results = []
        for s in sources:
            item = s.to_dict()
            item["releases"] = [r.to_dict() for r in s.releases]
            active_rel = next((r for r in s.releases if r.status == "RELEASED"), None)
            item["active_version"] = active_rel.version if active_rel else None
            item["active_hash"] = active_rel.content_hash if active_rel else None
            results.append(item)
        return results
