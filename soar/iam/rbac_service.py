"""
soar/iam/rbac_service.py
Dịch vụ Quản lý Phân quyền theo Vai trò (Hybrid Role-Based Access Control - RBAC).
Cung cấp kiểm tra quyền hạt mịn, quản lý User/Role, và ngăn chặn leo thang đặc quyền (Privilege Escalation).
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional, Set, Tuple

from sqlalchemy.orm import Session as DBSession

from soar.iam.audit_logger import IAMAuditLogger
from soar.iam.models import IAMAuditLog, Permission, Role, RolePermission, Session, User, UserRole, utc_now
from soar.iam.password_service import PasswordService
from soar.iam.permission_catalog import ALL_PERMISSION_CODES, expand_permissions

logger = logging.getLogger(__name__)


class RBACService:
    """Quản trị RBAC và Thực thi Chính sách Truy cập."""

    @classmethod
    def get_user_roles(cls, db: DBSession, user_id: str) -> List[Role]:
        """Lấy danh sách các vai trò đang hoạt động của người dùng."""
        user: Optional[User] = db.query(User).filter(User.id == user_id).first()
        if not user or user.status != "ACTIVE":
            return []
        return user.roles

    @classmethod
    def get_user_permissions(cls, db: DBSession, user_id: str) -> Set[str]:
        """
        Tính toán tập hợp các mã quyền hạn hiệu lực (Effective Permissions) của người dùng.
        Hợp nhất toàn bộ quyền từ các vai trò người dùng được gán và mở rộng bí danh.
        """
        roles = cls.get_user_roles(db, user_id)
        if not roles:
            return set()

        permissions: Set[str] = set()
        for role in roles:
            if role.name == "SUPER_ADMIN":
                return set(ALL_PERMISSION_CODES)
            for perm in role.permissions:
                permissions.add(perm.code)
        return expand_permissions(permissions)

    @classmethod
    def has_permission(cls, db: DBSession, user_id: str, permission_code: str) -> bool:
        """Kiểm tra người dùng có quyền cụ thể hay không."""
        effective_perms = cls.get_user_permissions(db, user_id)
        return permission_code in effective_perms

    @classmethod
    def has_any_permission(cls, db: DBSession, user_id: str, permission_codes: List[str]) -> bool:
        """Kiểm tra người dùng có ít nhất một trong các quyền trong danh sách."""
        effective_perms = cls.get_user_permissions(db, user_id)
        return any(code in effective_perms for code in permission_codes)

    @classmethod
    def has_all_permissions(cls, db: DBSession, user_id: str, permission_codes: List[str]) -> bool:
        """Kiểm tra người dùng có đầy đủ tất cả các quyền trong danh sách."""
        effective_perms = cls.get_user_permissions(db, user_id)
        return all(code in effective_perms for code in permission_codes)

    # -------------------------------------------------------------
    # User Management
    # -------------------------------------------------------------

    @classmethod
    def create_user(
        cls,
        db: DBSession,
        username: str,
        email: str,
        password: str,
        display_name: str = "",
        role_names: Optional[List[str]] = None,
        must_change_password: bool = False,
        actor_user_id: Optional[str] = None,
    ) -> Tuple[bool, Optional[str], Optional[User]]:
        """Tạo mới một tài khoản người dùng và gán vai trò ban đầu."""
        username = (username or "").strip().lower()
        email = (email or "").strip().lower()

        if not username or not email or not password:
            return False, "Username, Email và Password là bắt buộc.", None

        # Kiểm tra trùng username hoặc email
        if db.query(User).filter(User.username == username).first():
            return False, f"Username '{username}' đã tồn tại trong hệ thống.", None
        if db.query(User).filter(User.email == email).first():
            return False, f"Email '{email}' đã được đăng ký cho tài khoản khác.", None

        # Kiểm tra độ phức tạp mật khẩu
        is_valid_pw, err_msg = PasswordService.validate_complexity(password)
        if not is_valid_pw:
            return False, err_msg, None

        # Kiểm tra phòng chống leo thang đặc quyền (Privilege Escalation Check)
        if actor_user_id and role_names:
            actor_roles = {r.name for r in cls.get_user_roles(db, actor_user_id)}
            actor_perms = cls.get_user_permissions(db, actor_user_id)
            if "role.assign" not in actor_perms and "iam.role.assign" not in actor_perms and "SUPER_ADMIN" not in actor_roles:
                return False, "Bạn không có quyền gán vai trò người dùng (cần role.assign hoặc iam.role.assign).", None
            if "SOAR_DEVELOPER" in role_names and "SOAR_DEVELOPER" not in actor_roles and "SUPER_ADMIN" not in actor_roles:
                return False, "SOAR Administrator không được phép tạo tài khoản có vai trò SOAR_DEVELOPER (Separation of Duties).", None
            if "BREAK_GLASS_SUPERUSER" in role_names and "BREAK_GLASS_SUPERUSER" not in actor_roles and "SUPER_ADMIN" not in actor_roles:
                return False, "Không được phép tự ý gán vai trò BREAK_GLASS_SUPERUSER.", None

        # Hash mật khẩu
        pw_hash = PasswordService.hash_password(password)

        new_user = User(
            username=username,
            email=email,
            password_hash=pw_hash,
            display_name=display_name or username,
            status="ACTIVE",
            must_change_password=must_change_password,
            failed_login_attempts=0,
        )
        db.add(new_user)
        db.flush()

        # Gán vai trò nếu có
        assigned_roles = []
        if role_names:
            for rname in role_names:
                role = db.query(Role).filter(Role.name == rname, Role.is_active.is_(True)).first()
                if role:
                    assoc = UserRole(user_id=new_user.id, role_id=role.id, assigned_by=actor_user_id)
                    db.add(assoc)
                    assigned_roles.append(role.name)

        IAMAuditLogger.log(
            db,
            action="USER_CREATE",
            resource_type="iam_user",
            result="SUCCESS",
            actor_user_id=actor_user_id,
            target_user_id=new_user.id,
            resource_id=new_user.id,
            metadata={"username": username, "email": email, "roles": assigned_roles},
        )

        return True, None, new_user

    @classmethod
    def update_user(
        cls,
        db: DBSession,
        user_id: str,
        display_name: Optional[str] = None,
        email: Optional[str] = None,
        status: Optional[str] = None,
        must_change_password: Optional[bool] = None,
        actor_user_id: Optional[str] = None,
    ) -> Tuple[bool, Optional[str], Optional[User]]:
        """Cập nhật thông tin cơ bản hoặc trạng thái của người dùng."""
        user = db.query(User).filter(User.id == user_id).first()
        if not user:
            return False, "Người dùng không tồn tại.", None

        changes = {}
        if display_name is not None and display_name != user.display_name:
            changes["display_name"] = {"old": user.display_name, "new": display_name}
            user.display_name = display_name

        if email is not None and email != user.email:
            existing = db.query(User).filter(User.email == email, User.id != user_id).first()
            if existing:
                return False, f"Email '{email}' đã thuộc về người dùng khác.", None
            changes["email"] = {"old": user.email, "new": email}
            user.email = email

        if status is not None and status in ("ACTIVE", "DISABLED", "LOCKED") and status != user.status:
            # Không cho phép tự vô hiệu hóa tài khoản Super Admin cuối cùng
            if status != "ACTIVE" and "SUPER_ADMIN" in [r.name for r in user.roles]:
                other_super_admins = (
                    db.query(User)
                    .join(UserRole)
                    .join(Role)
                    .filter(Role.name == "SUPER_ADMIN", User.id != user.id, User.status == "ACTIVE")
                    .count()
                )
                if other_super_admins == 0:
                    return False, "Không thể vô hiệu hóa tài khoản SUPER_ADMIN duy nhất còn hoạt động.", None

            if status != "ACTIVE" and actor_user_id and actor_user_id == user.id:
                return False, "Không thể tự khóa hoặc vô hiệu hóa tài khoản của chính mình.", None
            changes["status"] = {"old": user.status, "new": status}
            user.status = status
            if status in ("DISABLED", "LOCKED"):
                # Thu hồi toàn bộ session khi tài khoản bị tắt hoặc bị khóa (ADM-01: khóa có hiệu lực ngay)
                db.query(Session).filter(Session.user_id == user.id, Session.revoked_at.is_(None)).update(
                    {"revoked_at": utc_now()}, synchronize_session=False
                )
            # ADM-01: an administrator's lock has no expiry (locked_until None) — only an unlock lifts it;
            # re-activating clears any lockout counters.
            if status in ("LOCKED", "ACTIVE"):
                user.locked_until = None
                user.failed_login_attempts = 0

        if must_change_password is not None and must_change_password != user.must_change_password:
            changes["must_change_password"] = {"old": user.must_change_password, "new": must_change_password}
            user.must_change_password = must_change_password

        user.updated_at = utc_now()

        IAMAuditLogger.log(
            db,
            action="USER_UPDATE",
            resource_type="iam_user",
            result="SUCCESS",
            actor_user_id=actor_user_id,
            target_user_id=user.id,
            resource_id=user.id,
            metadata=changes,
        )

        return True, None, user

    @classmethod
    def unlock_user(cls, db: DBSession, user_id: str, actor_user_id: Optional[str] = None) -> Tuple[bool, Optional[str]]:
        """Mở khóa một tài khoản bị khóa do đăng nhập sai."""
        user = db.query(User).filter(User.id == user_id).first()
        if not user:
            return False, "Người dùng không tồn tại."

        # Anti-Self-Unlock Check (Dual-Control Invariant)
        if actor_user_id and actor_user_id == user.id:
            return False, "Không thể tự mở khóa tài khoản của chính mình theo chính sách Dual-Control."

        user.failed_login_attempts = 0
        user.locked_until = None
        if user.status == "LOCKED":
            user.status = "ACTIVE"
        user.updated_at = utc_now()

        IAMAuditLogger.log(
            db,
            action="USER_UNLOCK",
            resource_type="iam_user",
            result="SUCCESS",
            actor_user_id=actor_user_id,
            target_user_id=user.id,
            resource_id=user.id,
        )

        return True, None

    @staticmethod
    def _revoke_sessions(db: DBSession, user_id: str) -> int:
        return db.query(Session).filter(Session.user_id == user_id, Session.revoked_at.is_(None)).update(
            {"revoked_at": utc_now()}, synchronize_session=False)

    @classmethod
    def set_user_status(cls, db: DBSession, user_id: str, status: str,
                        actor_user_id: Optional[str] = None) -> Tuple[bool, Optional[str]]:
        """A-04: DISABLE (and revoke every session) or re-ENABLE an account. The last active SUPER_ADMIN cannot be
        disabled (lock-out guard); an actor cannot disable itself."""
        status = str(status).upper()
        if status not in ("ACTIVE", "DISABLED"):
            return False, "status must be ACTIVE or DISABLED"
        user = db.query(User).filter(User.id == user_id).first()
        if not user:
            return False, "Người dùng không tồn tại."
        if status == "DISABLED":
            if actor_user_id and actor_user_id == user.id:
                return False, "Không thể tự vô hiệu hóa tài khoản của chính mình."
            if any(r.name == "SUPER_ADMIN" for r in user.roles):
                other_admins = [u for u in db.query(User).filter(User.status == "ACTIVE", User.id != user.id).all()
                                if any(r.name == "SUPER_ADMIN" for r in u.roles)]
                if not other_admins:
                    return False, "Không thể vô hiệu hóa SUPER_ADMIN đang hoạt động cuối cùng (tạo admin mới trước)."
        previous = user.status
        user.status = status
        if status == "ACTIVE":
            user.failed_login_attempts = 0
            user.locked_until = None
        user.updated_at = utc_now()
        revoked = cls._revoke_sessions(db, user.id) if status == "DISABLED" else 0
        IAMAuditLogger.log(
            db,
            action="USER_DISABLE" if status == "DISABLED" else "USER_ENABLE",
            resource_type="iam_user",
            result="SUCCESS",
            actor_user_id=actor_user_id,
            target_user_id=user.id,
            resource_id=user.id,
            metadata={"previous_status": previous, "sessions_revoked": revoked},
        )
        return True, None

    @classmethod
    def admin_reset_password(cls, db: DBSession, user_id: str, new_password: str,
                             actor_user_id: Optional[str] = None,
                             must_change_password: bool = True) -> Tuple[bool, Optional[str]]:
        """A-04: operator-side password reset (e.g. after credentials were published). Enforces the complexity
        policy, revokes every session and, by default, forces a change at next login."""
        user = db.query(User).filter(User.id == user_id).first()
        if not user:
            return False, "Người dùng không tồn tại."
        ok, err = PasswordService.validate_complexity(new_password)
        if not ok:
            return False, err
        if PasswordService.verify_password(new_password, user.password_hash):
            return False, "Mật khẩu mới không được trùng với mật khẩu hiện tại."
        user.password_hash = PasswordService.hash_password(new_password)
        user.must_change_password = bool(must_change_password)
        user.failed_login_attempts = 0
        user.locked_until = None
        user.updated_at = utc_now()
        revoked = cls._revoke_sessions(db, user.id)
        IAMAuditLogger.log(
            db,
            action="USER_PASSWORD_RESET",
            resource_type="iam_user",
            result="SUCCESS",
            actor_user_id=actor_user_id,
            target_user_id=user.id,
            resource_id=user.id,
            metadata={"sessions_revoked": revoked, "must_change_password": bool(must_change_password)},
        )
        return True, None

    @staticmethod
    def _history_references(db: DBSession, user_id: str) -> Dict[str, int]:
        """Rows that record what this user did: IAM audit entries as actor, plus every table whose foreign key to
        iam_users is ON DELETE SET NULL (audit log, approvals requested/decided, cases, playbooks, …)."""
        from sqlalchemy import inspect as sa_inspect, text

        refs: Dict[str, int] = {}
        n = db.query(IAMAuditLog).filter(IAMAuditLog.actor_user_id == user_id).count()
        if n:
            refs["iam_audit_logs.actor_user_id"] = n
        insp = sa_inspect(db.get_bind())
        for table in insp.get_table_names():
            for fk in insp.get_foreign_keys(table):
                if fk.get("referred_table") != "iam_users":
                    continue
                if str((fk.get("options") or {}).get("ondelete", "")).upper() != "SET NULL":
                    continue
                for col in fk.get("constrained_columns") or []:
                    cnt = db.execute(text(f'SELECT COUNT(*) FROM "{table}" WHERE "{col}" = :uid'),
                                     {"uid": user_id}).scalar() or 0
                    if cnt:
                        refs[f"{table}.{col}"] = int(cnt)
        return refs

    @classmethod
    def delete_user(cls, db: DBSession, user_id: str,
                    actor_user_id: Optional[str] = None) -> Tuple[bool, Optional[str], Optional[Dict[str, Any]]]:
        """IAM-DEL-01: delete an account.

        An account that never acted (no audit entry as actor, no approval/case/playbook reference) is removed. An
        account with history is RETIRED instead: disabled, every session revoked and every role removed, so it can no
        longer do anything, while the audit trail and Four-Eyes evidence keep its identity (the SOAR audit log is
        append-only, and erasing who requested/decided an approval would destroy the evidence).
        Guards: nobody deletes their own account; the last active SUPER_ADMIN cannot be deleted.
        """
        user = db.query(User).filter(User.id == user_id).first()
        if not user:
            return False, "Người dùng không tồn tại.", None
        if actor_user_id and actor_user_id == user.id:
            return False, "Không thể tự xóa tài khoản của chính mình.", None
        if any(r.name == "SUPER_ADMIN" for r in user.roles):
            others = [u for u in db.query(User).filter(User.status == "ACTIVE", User.id != user.id).all()
                      if any(r.name == "SUPER_ADMIN" for r in u.roles)]
            if not others:
                return False, "Không thể xóa SUPER_ADMIN đang hoạt động cuối cùng.", None

        username, roles = user.username, sorted(r.name for r in user.roles)
        refs = cls._history_references(db, user.id)
        if refs:
            revoked = cls._revoke_sessions(db, user.id)
            db.query(UserRole).filter(UserRole.user_id == user.id).delete(synchronize_session=False)
            user.status = "DISABLED"
            user.updated_at = utc_now()
            result = {"result": "RETIRED", "username": username, "user_id": user.id, "sessions_revoked": revoked,
                      "history": refs}
        else:
            db.delete(user)
            result = {"result": "DELETED", "username": username, "user_id": user_id}
        db.flush()
        IAMAuditLogger.log(
            db,
            action="USER_DELETE",
            resource_type="iam_user",
            result="SUCCESS",
            actor_user_id=actor_user_id,
            target_user_id=user_id,
            resource_id=user_id,
            metadata={"username": username, "roles": roles, "outcome": result["result"], "history": refs},
        )
        return True, None, result

    @classmethod
    def assign_roles_to_user(
        cls,
        db: DBSession,
        user_id: str,
        role_names: List[str],
        actor_user_id: Optional[str] = None,
    ) -> Tuple[bool, Optional[str]]:
        """
        Gán danh sách vai trò mới cho người dùng (thay thế vai trò cũ).
        Kiểm tra ngăn chặn Privilege Escalation và bảo vệ Super Admin cuối cùng.
        """
        user = db.query(User).filter(User.id == user_id).first()
        if not user:
            return False, "Người dùng không tồn tại."

        # Kiểm tra ngăn chặn tự leo thang đặc quyền (Self-Role Escalation)
        if actor_user_id and actor_user_id == user.id:
            return False, "Tự nâng cấp hoặc gán lại vai trò cho chính mình bị nghiêm cấm theo chính sách bảo mật."

        # Kiểm tra bảo vệ Super Admin cuối cùng
        current_role_names = {r.name for r in user.roles}
        if "SUPER_ADMIN" in current_role_names and "SUPER_ADMIN" not in role_names:
            other_super_admins = (
                db.query(User)
                .join(UserRole)
                .join(Role)
                .filter(Role.name == "SUPER_ADMIN", User.id != user.id, User.status == "ACTIVE")
                .count()
            )
            if other_super_admins == 0:
                return False, "Không thể gỡ vai trò SUPER_ADMIN khỏi người dùng Quản trị viên duy nhất."

        # Kiểm tra Privilege Escalation & Separation of Duties
        if actor_user_id:
            actor_roles = {r.name for r in cls.get_user_roles(db, actor_user_id)}
            if "SUPER_ADMIN" in role_names and "SUPER_ADMIN" not in actor_roles:
                return False, "Chỉ SUPER_ADMIN mới có quyền gán vai trò SUPER_ADMIN cho tài khoản khác."
            if "SOAR_DEVELOPER" in role_names and "SOAR_DEVELOPER" not in actor_roles and "SUPER_ADMIN" not in actor_roles:
                return False, "SOAR Administrator không được phép gán vai trò SOAR_DEVELOPER (Separation of Duties)."
            if "BREAK_GLASS_SUPERUSER" in role_names and "BREAK_GLASS_SUPERUSER" not in actor_roles and "SUPER_ADMIN" not in actor_roles:
                return False, "Không được phép tự ý gán vai trò BREAK_GLASS_SUPERUSER mà không có ủy quyền cứu nạn."

        # Xóa các liên kết vai trò cũ
        db.query(UserRole).filter(UserRole.user_id == user.id).delete(synchronize_session=False)

        # Gán vai trò mới
        new_assigned = []
        for rname in role_names:
            role = db.query(Role).filter(Role.name == rname, Role.is_active.is_(True)).first()
            if role:
                db.add(UserRole(user_id=user.id, role_id=role.id, assigned_by=actor_user_id))
                new_assigned.append(role.name)

        user.updated_at = utc_now()

        IAMAuditLogger.log(
            db,
            action="USER_ROLE_ASSIGN",
            resource_type="iam_user",
            result="SUCCESS",
            actor_user_id=actor_user_id,
            target_user_id=user.id,
            resource_id=user.id,
            metadata={"old_roles": list(current_role_names), "new_roles": new_assigned},
        )

        return True, None

    # -------------------------------------------------------------
    # Role & Permission Management
    # -------------------------------------------------------------

    @classmethod
    def list_roles(cls, db: DBSession) -> List[dict]:
        """Lấy danh sách tất cả vai trò kèm danh sách quyền hạn."""
        roles = db.query(Role).all()
        return [r.to_dict(include_permissions=True) for r in roles]

    @classmethod
    def list_permissions(cls, db: DBSession) -> List[dict]:
        """Lấy danh mục tất cả quyền hạn có trong hệ thống."""
        perms = db.query(Permission).order_by(Permission.module, Permission.code).all()
        return [p.to_dict() for p in perms]

    @classmethod
    def create_custom_role(
        cls,
        db: DBSession,
        name: str,
        description: str,
        permission_codes: List[str],
        actor_user_id: Optional[str] = None,
    ) -> Tuple[bool, Optional[str], Optional[Role]]:
        """Tạo một vai trò tùy chỉnh mới."""
        name = (name or "").strip().upper()
        if not name:
            return False, "Tên vai trò không được để trống.", None

        if db.query(Role).filter(Role.name == name).first():
            return False, f"Vai trò '{name}' đã tồn tại trong hệ thống.", None

        # Kiểm tra các quyền hạn yêu cầu
        valid_perms = db.query(Permission).filter(Permission.code.in_(permission_codes)).all()
        if len(valid_perms) != len(permission_codes):
            valid_codes = {p.code for p in valid_perms}
            missing = set(permission_codes) - valid_codes
            return False, f"Một số mã quyền không hợp lệ: {list(missing)}", None

        role = Role(
            name=name,
            description=description,
            is_system=False,
            is_active=True,
        )
        db.add(role)
        db.flush()

        for perm in valid_perms:
            db.add(RolePermission(role_id=role.id, permission_id=perm.id))

        IAMAuditLogger.log(
            db,
            action="ROLE_CREATE",
            resource_type="iam_role",
            result="SUCCESS",
            actor_user_id=actor_user_id,
            resource_id=role.id,
            metadata={"name": name, "permissions": permission_codes},
        )

        return True, None, role

    @classmethod
    def delete_custom_role(
        cls,
        db: DBSession,
        role_name: str,
        actor_user_id: Optional[str] = None,
    ) -> Tuple[bool, Optional[str]]:
        """Xóa một vai trò tùy chỉnh (Không được xóa vai trò hệ thống is_system)."""
        role = db.query(Role).filter(Role.name == role_name).first()
        if not role:
            return False, f"Vai trò '{role_name}' không tồn tại."

        if role.is_system:
            return False, f"Không thể xóa vai trò hệ thống mặc định '{role_name}'."

        # Kiểm tra xem có người dùng nào đang giữ vai trò này không
        assigned_count = db.query(UserRole).filter(UserRole.role_id == role.id).count()
        if assigned_count > 0:
            return False, f"Không thể xóa vai trò '{role_name}' vì đang có {assigned_count} người dùng được gán vai trò này."

        db.delete(role)

        IAMAuditLogger.log(
            db,
            action="ROLE_DELETE",
            resource_type="iam_role",
            result="SUCCESS",
            actor_user_id=actor_user_id,
            resource_id=role.id,
            metadata={"role_name": role_name},
        )

        return True, None
