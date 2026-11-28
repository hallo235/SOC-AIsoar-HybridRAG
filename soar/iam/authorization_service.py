"""
soar/iam/authorization_service.py
Dịch vụ Phân quyền tập trung Hybrid RBAC + ABAC theo Mission 4N.6.
Thực thi nguyên tắc Least Privilege, Separation of Duties, Deny by Default,
Dual Control (chống tự phê duyệt), và kiểm soát vòng đời Playbook & Scope.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set

from sqlalchemy.orm import Session as DBSession

from soar.iam.audit_logger import IAMAuditLogger
from soar.iam.models import BreakGlassSession, User, UserScope, utc_now
from soar.iam.permission_catalog import ALL_PERMISSION_CODES, expand_permissions
from soar.iam.rbac_service import RBACService

logger = logging.getLogger("soar.iam.authorization")


@dataclass
class AuthorizationResult:
    """Kết quả thẩm định phân quyền RBAC + ABAC."""
    allowed: bool
    status_code: int = 200  # 200 OK, 401 Unauthorized, 403 Forbidden, 409 Conflict, 422 Unprocessable
    reason: str = "Authorized"
    policy_code: str = "ALLOW"
    context: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "allowed": self.allowed,
            "status_code": self.status_code,
            "reason": self.reason,
            "policy_code": self.policy_code,
            "context": self.context,
        }


class AuthorizationService:
    """Trung tâm Thẩm định Quyền hạn (Policy Decision Point - PDP)."""

    @classmethod
    def get_effective_permissions(cls, db: DBSession, user_id: str) -> Set[str]:
        """Tính toán tập quyền hiệu lực đầy đủ (bao gồm mở rộng các bí danh)."""
        base_perms = RBACService.get_user_permissions(db, user_id)
        return expand_permissions(base_perms)

    @classmethod
    def authorize(
        cls,
        db: DBSession,
        user: Optional[User],
        action: str,
        resource: Optional[Any] = None,
        context: Optional[Dict[str, Any]] = None,
    ) -> AuthorizationResult:
        """
        Thẩm định yêu cầu truy cập theo giao diện:
        authorize(user, action, resource, context) -> AuthorizationResult
        """
        context = context or {}
        actor_id = user.id if user else None
        actor_username = user.username if user else "anonymous"

        # -----------------------------------------------------------------
        # 1. AUTHENTICATION & IDENTITY CHECK (401 / 403)
        # -----------------------------------------------------------------
        if not user:
            return AuthorizationResult(
                allowed=False,
                status_code=401,
                reason="Yêu cầu xác thực: Phiên làm việc không tồn tại hoặc Bearer token không hợp lệ.",
                policy_code="AUTH_REQUIRED",
            )

        if user.status != "ACTIVE":
            cls._log_denial(db, actor_id, actor_username, action, "ACCOUNT_INACTIVE", resource)
            return AuthorizationResult(
                allowed=False,
                status_code=403,
                reason=f"Tài khoản '{user.username}' đang ở trạng thái {user.status} và bị từ chối truy cập.",
                policy_code="ACCOUNT_INACTIVE",
            )

        # -----------------------------------------------------------------
        # 2. RBAC BASE PERMISSION CHECK (403)
        # -----------------------------------------------------------------
        effective_perms = cls.get_effective_permissions(db, user.id)
        roles = [r.name for r in user.roles]

        if action not in effective_perms:
            cls._log_denial(db, actor_id, actor_username, action, "PERMISSION_DENIED", resource)
            return AuthorizationResult(
                allowed=False,
                status_code=403,
                reason=f"Từ chối truy cập: Tài khoản '{user.username}' thiếu quyền hạn '{action}'.",
                policy_code="PERMISSION_DENIED",
                context={"roles": roles, "effective_permissions_count": len(effective_perms)},
            )

        # -----------------------------------------------------------------
        # 3. SEPARATION OF DUTIES (SoD) POLICIES
        # -----------------------------------------------------------------

        # 3.1. SOAR Developer: Không được phê duyệt hành động ứng phó vận hành
        is_dev = "SOAR_DEVELOPER" in roles
        is_senior_soc = "SENIOR_SOC_ANALYST" in roles or "TIER2_SENIOR_ANALYST" in roles
        is_admin = "SOAR_ADMINISTRATOR" in roles or "SUPER_ADMIN" in roles

        if action in {"response.approve", "approval.approve", "response.execute", "approval.execute"}:
            if is_dev and not is_senior_soc:
                cls._log_denial(db, actor_id, actor_username, action, "SOD_DEVELOPER_APPROVAL_RESTRICTION", resource)
                return AuthorizationResult(
                    allowed=False,
                    status_code=403,
                    reason="Vi phạm Phân tách Trách nhiệm (SoD): Kỹ sư SOAR Developer không được phép phê duyệt hành động ứng phó vận hành.",
                    policy_code="SOD_DEVELOPER_APPROVAL_RESTRICTION",
                )

        # 3.2. SOAR Administrator: Không được sửa đổi logic workflow, AI config, hoặc nạp tri thức
        if action in {
            "workflow.create", "workflow.update", "workflow.publish", "workflow.rollback",
            "knowledge.source.import", "knowledge.index", "knowledge.reindex", "knowledge.release",
            "playbook.create", "playbook.update", "playbook.publish", "playbook.author",
        }:
            if is_admin and not is_dev:
                cls._log_denial(db, actor_id, actor_username, action, "SOD_ADMIN_LOGIC_MODIFICATION_RESTRICTION", resource)
                return AuthorizationResult(
                    allowed=False,
                    status_code=403,
                    reason="Vi phạm Phân tách Trách nhiệm (SoD): Quản trị viên SOAR Administrator không được phép sửa đổi logic workflow, mã nguồn Playbook hoặc nạp tri thức.",
                    policy_code="SOD_ADMIN_LOGIC_MODIFICATION_RESTRICTION",
                )

        # 3.3. Dual Control: Nghiêm cấm tự phê duyệt (Self-Approval Prohibition)
        if action in {"response.approve", "approval.approve"}:
            requester_id = cls._extract_field(resource, ["requested_by", "requester_id", "author_id"])
            if requester_id:
                req_str = str(requester_id).strip().lower()
                user_id_str = str(user.id).strip().lower() if user.id else ""
                user_name_str = str(user.username).strip().lower() if user.username else ""
                if req_str in {user_id_str, user_name_str}:
                    cls._log_denial(db, actor_id, actor_username, action, "DUAL_CONTROL_SELF_APPROVAL", resource)
                    return AuthorizationResult(
                        allowed=False,
                        status_code=403,
                        reason="Vi phạm Cơ chế Hai người (Dual Control): Người yêu cầu không được tự phê duyệt phản ứng của chính mình.",
                        policy_code="DUAL_CONTROL_SELF_APPROVAL",
                    )

        # -----------------------------------------------------------------
        # 4. PLAYBOOK LIFECYCLE & IMMUTABILITY POLICIES (409 / 422)
        # -----------------------------------------------------------------
        if action == "playbook.enable":
            pb_status = cls._extract_field(resource, ["status", "lifecycle_status"])
            test_status = cls._extract_field(resource, ["test_status"])

            if pb_status in {"DRAFT", "VALIDATING", "TESTING"}:
                cls._log_denial(db, actor_id, actor_username, action, "PLAYBOOK_LIFECYCLE_UNTESTED", resource)
                return AuthorizationResult(
                    allowed=False,
                    status_code=409,
                    reason=f"Xung đột vòng đời Playbook: Không thể kích hoạt bản Playbook ở trạng thái '{pb_status}'. Yêu cầu bản phát hành đã PUBLISHED.",
                    policy_code="PLAYBOOK_LIFECYCLE_UNTESTED",
                )

            if test_status and test_status.upper() not in {"TEST_PASSED", "PASSED"}:
                cls._log_denial(db, actor_id, actor_username, action, "PLAYBOOK_TESTS_FAILED", resource)
                return AuthorizationResult(
                    allowed=False,
                    status_code=422,
                    reason=f"Thẩm định chính sách thất bại: Playbook chưa vượt qua kiểm thử bắt buộc (test_status={test_status}).",
                    policy_code="PLAYBOOK_TESTS_FAILED",
                )

        if action in {"playbook.update"}:
            release_status = cls._extract_field(resource, ["release_status"])
            if release_status in {"PUBLISHED", "RELEASED"}:
                cls._log_denial(db, actor_id, actor_username, action, "PLAYBOOK_IMMUTABILITY_VIOLATION", resource)
                return AuthorizationResult(
                    allowed=False,
                    status_code=409,
                    reason="Vi phạm tính Bất biến (Immutability): Phiên bản Playbook đã phát hành không thể bị chỉnh sửa trực tiếp. Hãy tạo một bản DRAFT mới.",
                    policy_code="PLAYBOOK_IMMUTABILITY_VIOLATION",
                )

        # -----------------------------------------------------------------
        # 5. ABAC RESOURCE SCOPE BOUNDARIES (403)
        # -----------------------------------------------------------------
        user_scopes = db.query(UserScope).filter(UserScope.user_id == user.id).all()
        if user_scopes:
            allowed_scope_values = {s.scope_value.lower() for s in user_scopes}
            resource_scope = cls._extract_field(resource, ["scope", "tenant", "team", "environment"])
            if resource_scope and isinstance(resource_scope, str):
                if resource_scope.lower() not in allowed_scope_values and "*" not in allowed_scope_values:
                    cls._log_denial(db, actor_id, actor_username, action, "SCOPE_MISMATCH", resource)
                    return AuthorizationResult(
                        allowed=False,
                        status_code=403,
                        reason=f"Giới hạn phạm vi dữ liệu: Tài khoản không có quyền truy cập phạm vi '{resource_scope}'.",
                        policy_code="SCOPE_MISMATCH",
                        context={"assigned_scopes": list(allowed_scope_values)},
                    )

        # -----------------------------------------------------------------
        # 6. BREAK-GLASS EMERGENCY SESSION POLICY
        # -----------------------------------------------------------------
        if "BREAK_GLASS_SUPERUSER" in roles:
            # Kiểm tra phiên khẩn cấp hoạt động có hiệu lực trên máy chủ (server-side TTL)
            active_bg = db.query(BreakGlassSession).filter(
                BreakGlassSession.user_id == user.id,
                BreakGlassSession.status == "ACTIVE",
            ).order_by(BreakGlassSession.activated_at.desc()).first()

            if not active_bg or not active_bg.is_active():
                cls._log_denial(db, actor_id, actor_username, action, "BREAK_GLASS_INACTIVE", resource)
                return AuthorizationResult(
                    allowed=False,
                    status_code=403,
                    reason="Từ chối truy cập Break-Glass: Yêu cầu kích hoạt phiên khẩn cấp với lý do giải trình hợp lệ.",
                    policy_code="BREAK_GLASS_INACTIVE",
                )

        # -----------------------------------------------------------------
        # 7. PASS ALL POLICIES
        # -----------------------------------------------------------------
        return AuthorizationResult(
            allowed=True,
            status_code=200,
            reason="Quyền truy cập hợp lệ.",
            policy_code="ALLOW",
            context={"actor": user.username, "action": action},
        )

    @classmethod
    def _extract_field(cls, resource: Any, field_names: List[str]) -> Optional[Any]:
        if resource is None:
            return None
        if isinstance(resource, dict):
            for f in field_names:
                if f in resource and resource[f] is not None:
                    return resource[f]
        for f in field_names:
            if hasattr(resource, f):
                val = getattr(resource, f)
                if val is not None:
                    return val
        return None

    @classmethod
    def _log_denial(
        cls,
        db: DBSession,
        actor_id: Optional[str],
        actor_username: str,
        action: str,
        policy_code: str,
        resource: Optional[Any],
    ) -> None:
        """Ghi nhận nhật ký kiểm toán cho mọi vi phạm chính sách bảo mật."""
        resource_type = "resource"
        resource_id = None
        if isinstance(resource, dict):
            resource_type = resource.get("type", "resource")
            resource_id = resource.get("id") or resource.get("playbook_id") or resource.get("approval_id")
        elif hasattr(resource, "__tablename__"):
            resource_type = getattr(resource, "__tablename__")
            resource_id = getattr(resource, "id", None) or getattr(resource, "playbook_id", None) or getattr(resource, "approval_id", None)

        try:
            IAMAuditLogger.log(
                db,
                action=f"POLICY_DENIED_{policy_code}",
                resource_type=str(resource_type),
                result="DENIED",
                actor_user_id=actor_id,
                target_user_id=actor_id,
                resource_id=str(resource_id) if resource_id else None,
                metadata={
                    "actor_username": actor_username,
                    "attempted_action": action,
                    "policy_code": policy_code,
                    "timestamp": utc_now().isoformat(),
                },
            )
            db.commit()
        except Exception as e:
            logger.error("Failed to log authorization denial audit: %s", e)
