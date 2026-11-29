"""
soar/governance/playbook_service.py
Dịch vụ Quản trị Vòng đời Playbook theo Mission 4N.6.
Vòng đời: DRAFT -> VALIDATING -> TESTING -> TEST_PASSED -> PUBLISHED -> ELIGIBLE_FOR_ACTIVATION -> ENABLED / DISABLED / RETIRED.
Đảm bảo tính Bất biến (Immutability), xác thực trước kích hoạt, và rollback kiểm toán.
"""

from __future__ import annotations

import hashlib
import logging
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy.orm import Session as DBSession

from soar.iam.audit_logger import IAMAuditLogger
from soar.iam.models import (
    PlaybookActivation,
    PlaybookDefinition,
    PlaybookExecutionHistory,
    PlaybookVersion,
    utc_now,
)

logger = logging.getLogger("soar.governance.playbook")


def _invalidate_registry_cache() -> None:
    """PB-GOV-01: the pipeline reads the registry through a short cache; a decision takes effect at once."""
    from soar.governance.playbook_registry import invalidate_cache
    invalidate_cache()


class PlaybookGovernanceService:
    """Quản lý vòng đời và kiểm soát thay đổi Playbook."""

    @classmethod
    def compute_hash(cls, content_yaml: str) -> str:
        """Tính mã SHA-256 của nội dung Playbook."""
        return hashlib.sha256(content_yaml.strip().encode("utf-8")).hexdigest()

    @classmethod
    def create_or_update_draft(
        cls,
        db: DBSession,
        playbook_id: str,
        name: str,
        description: str,
        content_yaml: str,
        version: str,
        author_id: Optional[str] = None,
        security_classification: str = "STANDARD",
        required_permissions: Optional[List[str]] = None,
        allowed_parameters: Optional[List[Dict[str, Any]]] = None,
        allowed_scopes: Optional[List[str]] = None,
        changelog: Optional[str] = None,
    ) -> Tuple[bool, Optional[str], Optional[PlaybookVersion]]:
        """
        Tạo mới hoặc cập nhật một bản DRAFT Playbook (Chỉ SOAR_DEVELOPER).
        Nếu phiên bản đã PUBLISHED thì từ chối sửa đổi để bảo toàn tính bất biến.
        """
        playbook_id = (playbook_id or "").strip()
        version = (version or "").strip()
        if not playbook_id or not version or not content_yaml:
            return False, "playbook_id, version và content_yaml là bắt buộc.", None

        # 1. Kiểm tra phiên bản hiện tại nếu đã tồn tại
        existing_version = (
            db.query(PlaybookVersion)
            .filter(PlaybookVersion.playbook_id == playbook_id, PlaybookVersion.version == version)
            .first()
        )
        if existing_version and existing_version.release_status in {"PUBLISHED", "RELEASED"}:
            return False, f"Phiên bản '{version}' đã được phát hành (PUBLISHED) và là bất biến. Vui lòng tạo phiên bản mới.", None

        # 2. Tạo hoặc nạp Definition
        defn = db.query(PlaybookDefinition).filter(PlaybookDefinition.playbook_id == playbook_id).first()
        if not defn:
            defn = PlaybookDefinition(
                playbook_id=playbook_id,
                name=name or playbook_id,
                description=description or "",
                author_id=author_id,
                current_version=version,
                status="DRAFT",
            )
            db.add(defn)
            db.flush()
        else:
            defn.name = name or defn.name
            defn.description = description or defn.description
            defn.status = "DRAFT"
            defn.updated_at = utc_now()

        # 3. Tính content_hash
        c_hash = cls.compute_hash(content_yaml)

        # 4. Lưu Version
        if existing_version:
            existing_version.content_yaml = content_yaml
            existing_version.content_hash = c_hash
            existing_version.security_classification = security_classification
            existing_version.required_permissions = required_permissions or []
            existing_version.allowed_parameters = allowed_parameters or []
            existing_version.allowed_scopes = allowed_scopes or []
            existing_version.changelog = changelog
            existing_version.test_status = "PENDING"
            existing_version.release_status = "DRAFT"
            pb_ver = existing_version
        else:
            pb_ver = PlaybookVersion(
                playbook_id=playbook_id,
                version=version,
                content_yaml=content_yaml,
                content_hash=c_hash,
                test_status="PENDING",
                security_classification=security_classification,
                required_permissions=required_permissions or [],
                allowed_parameters=allowed_parameters or [],
                allowed_scopes=allowed_scopes or [],
                release_status="DRAFT",
                changelog=changelog,
                created_by=author_id,
            )
            db.add(pb_ver)

        db.flush()

        IAMAuditLogger.log(
            db,
            action="PLAYBOOK_DRAFT_SAVED",
            resource_type="soar_playbook",
            result="SUCCESS",
            actor_user_id=author_id,
            resource_id=f"{playbook_id}:{version}",
            metadata={"playbook_id": playbook_id, "version": version, "content_hash": c_hash},
        )
        return True, None, pb_ver

    @classmethod
    def test_version(
        cls,
        db: DBSession,
        playbook_id: str,
        version: str,
        actor_id: Optional[str] = None,
    ) -> Tuple[bool, Optional[str], Optional[PlaybookVersion]]:
        """Chạy kiểm thử Playbook trong sandbox để chuyển sang trạng thái TEST_PASSED."""
        pb_ver = (
            db.query(PlaybookVersion)
            .filter(PlaybookVersion.playbook_id == playbook_id, PlaybookVersion.version == version)
            .first()
        )
        if not pb_ver:
            return False, f"Không tìm thấy phiên bản Playbook '{playbook_id}:{version}'.", None

        # PB-GOV-01: a real test (structure, identity, steps, advisory-only) instead of an unconditional TEST_PASSED.
        from soar.governance.playbook_registry import validate_playbook_yaml
        ok, errors, _ = validate_playbook_yaml(pb_ver.content_yaml, expected_id=playbook_id)
        pb_ver.test_status = "TEST_PASSED" if ok else "TEST_FAILED"
        defn = db.query(PlaybookDefinition).filter(PlaybookDefinition.playbook_id == playbook_id).first()
        if defn and defn.status not in ("ENABLED",):
            defn.status = "TEST_PASSED" if ok else "DRAFT"

        db.flush()

        IAMAuditLogger.log(
            db,
            action="PLAYBOOK_TEST_PASSED" if ok else "PLAYBOOK_TEST_FAILED",
            resource_type="soar_playbook",
            result="SUCCESS" if ok else "FAILURE",
            actor_user_id=actor_id,
            resource_id=f"{playbook_id}:{version}",
            metadata={"playbook_id": playbook_id, "version": version, "test_status": pb_ver.test_status,
                      "errors": errors},
        )
        if not ok:
            return False, "Kiểm thử thất bại: " + "; ".join(errors), pb_ver
        return True, None, pb_ver

    @classmethod
    def publish_version(
        cls,
        db: DBSession,
        playbook_id: str,
        version: str,
        publisher_id: Optional[str] = None,
    ) -> Tuple[bool, Optional[str], Optional[PlaybookVersion]]:
        """
        Phát hành phiên bản Playbook thành bất biến (PUBLISHED).
        Yêu cầu bắt buộc: test_status phải là TEST_PASSED.
        """
        pb_ver = (
            db.query(PlaybookVersion)
            .filter(PlaybookVersion.playbook_id == playbook_id, PlaybookVersion.version == version)
            .first()
        )
        if not pb_ver:
            return False, f"Không tìm thấy phiên bản Playbook '{playbook_id}:{version}'.", None

        if pb_ver.test_status != "TEST_PASSED":
            return False, f"Chưa thể phát hành: Playbook chưa đạt trạng thái TEST_PASSED (hiện tại: {pb_ver.test_status}).", None

        pb_ver.release_status = "PUBLISHED"
        pb_ver.published_by = publisher_id
        pb_ver.published_at = utc_now()

        defn = db.query(PlaybookDefinition).filter(PlaybookDefinition.playbook_id == playbook_id).first()
        if defn:
            defn.status = "ELIGIBLE_FOR_ACTIVATION"
            defn.current_version = version

        db.flush()

        IAMAuditLogger.log(
            db,
            action="PLAYBOOK_PUBLISHED",
            resource_type="soar_playbook",
            result="SUCCESS",
            actor_user_id=publisher_id,
            resource_id=f"{playbook_id}:{version}",
            metadata={"playbook_id": playbook_id, "version": version, "content_hash": pb_ver.content_hash},
        )
        _invalidate_registry_cache()
        return True, None, pb_ver

    @classmethod
    def activate_version(
        cls,
        db: DBSession,
        playbook_id: str,
        version: str,
        actor_id: Optional[str] = None,
        scope: Optional[Dict[str, Any]] = None,
        runtime_parameters: Optional[Dict[str, Any]] = None,
        reason: Optional[str] = None,
    ) -> Tuple[bool, Optional[str], Optional[PlaybookActivation]]:
        """
        Kích hoạt vận hành Playbook (Chỉ SOAR_ADMINISTRATOR).
        Thẩm định điều kiện: Bản phát hành phải là PUBLISHED và TEST_PASSED.
        """
        pb_ver = (
            db.query(PlaybookVersion)
            .filter(PlaybookVersion.playbook_id == playbook_id, PlaybookVersion.version == version)
            .first()
        )
        if not pb_ver:
            return False, f"Không tìm thấy phiên bản Playbook '{playbook_id}:{version}'.", None

        if pb_ver.release_status != "PUBLISHED":
            return False, f"Không thể kích hoạt: Phiên bản '{version}' chưa được PUBLISHED (trạng thái: {pb_ver.release_status}).", None

        if pb_ver.test_status != "TEST_PASSED":
            return False, f"Không thể kích hoạt: Phiên bản '{version}' chưa vượt qua kiểm thử bắt buộc.", None

        # Vô hiệu hóa kích hoạt cũ nếu có
        old_activations = (
            db.query(PlaybookActivation)
            .filter(PlaybookActivation.playbook_id == playbook_id, PlaybookActivation.status == "ENABLED")
            .all()
        )
        for act in old_activations:
            act.status = "DISABLED"
            act.disabled_by = actor_id
            act.disabled_at = utc_now()

        # Tạo activation mới
        new_act = PlaybookActivation(
            playbook_id=playbook_id,
            version=version,
            status="ENABLED",
            scope=scope or {"environment": "production"},
            runtime_parameters=runtime_parameters or {},
            activated_by=actor_id,
            activated_at=utc_now(),
            reason=reason or "Operational activation by Administrator",
        )
        db.add(new_act)

        defn = db.query(PlaybookDefinition).filter(PlaybookDefinition.playbook_id == playbook_id).first()
        if defn:
            defn.status = "ENABLED"
            defn.current_version = version

        db.flush()

        IAMAuditLogger.log(
            db,
            action="PLAYBOOK_ACTIVATED",
            resource_type="soar_playbook",
            result="SUCCESS",
            actor_user_id=actor_id,
            resource_id=f"{playbook_id}:{version}",
            metadata={"playbook_id": playbook_id, "version": version, "reason": reason},
        )
        _invalidate_registry_cache()
        return True, None, new_act

    @classmethod
    def disable_playbook(
        cls,
        db: DBSession,
        playbook_id: str,
        actor_id: Optional[str] = None,
        reason: Optional[str] = None,
    ) -> Tuple[bool, Optional[str]]:
        """Vô hiệu hóa Playbook đang hoạt động."""
        activations = (
            db.query(PlaybookActivation)
            .filter(PlaybookActivation.playbook_id == playbook_id, PlaybookActivation.status == "ENABLED")
            .all()
        )
        for act in activations:
            act.status = "DISABLED"
            act.disabled_by = actor_id
            act.disabled_at = utc_now()
            act.reason = reason or "Deactivated by Administrator"

        defn = db.query(PlaybookDefinition).filter(PlaybookDefinition.playbook_id == playbook_id).first()
        if defn:
            defn.status = "DISABLED"

        db.flush()

        IAMAuditLogger.log(
            db,
            action="PLAYBOOK_DISABLED",
            resource_type="soar_playbook",
            result="SUCCESS",
            actor_user_id=actor_id,
            resource_id=playbook_id,
            metadata={"playbook_id": playbook_id, "reason": reason},
        )
        _invalidate_registry_cache()
        return True, None

    @classmethod
    def rollback_version(
        cls,
        db: DBSession,
        playbook_id: str,
        target_version: str,
        actor_id: Optional[str] = None,
        reason: Optional[str] = None,
    ) -> Tuple[bool, Optional[str], Optional[PlaybookActivation]]:
        """Rollback Playbook về một bản phát hành hợp lệ trước đó, bảo toàn toàn bộ lịch sử."""
        if not reason:
            return False, "Bắt buộc phải cung cấp lý do giải trình khi rollback Playbook.", None

        pb_ver = (
            db.query(PlaybookVersion)
            .filter(PlaybookVersion.playbook_id == playbook_id, PlaybookVersion.version == target_version)
            .first()
        )
        if not pb_ver:
            return False, f"Không tìm thấy phiên bản mục tiêu '{target_version}'.", None

        if pb_ver.release_status != "PUBLISHED":
            return False, f"Phiên bản mục tiêu '{target_version}' không ở trạng thái PUBLISHED.", None

        # Thực hiện kích hoạt lại target version
        ok, err, act = cls.activate_version(
            db,
            playbook_id=playbook_id,
            version=target_version,
            actor_id=actor_id,
            reason=f"Rollback to {target_version}: {reason}",
        )
        if not ok:
            return False, err, None

        IAMAuditLogger.log(
            db,
            action="PLAYBOOK_ROLLBACK",
            resource_type="soar_playbook",
            result="SUCCESS",
            actor_user_id=actor_id,
            resource_id=f"{playbook_id}:{target_version}",
            metadata={"playbook_id": playbook_id, "target_version": target_version, "reason": reason},
        )
        return True, None, act

    @classmethod
    def list_all_playbooks(cls, db: DBSession) -> List[Dict[str, Any]]:
        """Liệt kê toàn bộ Playbook kèm phiên bản và trạng thái kích hoạt."""
        defns = db.query(PlaybookDefinition).order_by(PlaybookDefinition.created_at.desc()).all()
        results = []
        for d in defns:
            item = d.to_dict()
            item["versions"] = [v.to_dict() for v in d.versions]
            active_act = next((a for a in d.activations if a.status == "ENABLED"), None)
            item["active_version"] = active_act.version if active_act else None
            item["activation_details"] = active_act.to_dict() if active_act else None
            results.append(item)
        return results
