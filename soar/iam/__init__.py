"""
soar/iam
Hệ thống Quản lý Danh tính và Phân quyền Tập trung (IAM Subsystem).
Tuân thủ tiêu chuẩn NIST SP 800-63B và OWASP ASVS v4.0.
"""

from soar.iam.models import Base, User, Role, Permission, UserRole, RolePermission, Session, IAMAuditLog
from soar.iam.db import get_iam_db, init_db
from soar.iam.password_service import PasswordService
from soar.iam.auth_service import AuthService
from soar.iam.rbac_service import RBACService
from soar.iam.audit_logger import IAMAuditLogger
from soar.iam.permission_catalog import ALL_PERMISSION_CODES, DEFAULT_ROLES_DEFINITIONS, seed_permissions_and_roles
from soar.iam.bootstrap import bootstrap_iam

__all__ = [
    "Base",
    "User",
    "Role",
    "Permission",
    "UserRole",
    "RolePermission",
    "Session",
    "IAMAuditLog",
    "get_iam_db",
    "init_db",
    "PasswordService",
    "AuthService",
    "RBACService",
    "IAMAuditLogger",
    "ALL_PERMISSION_CODES",
    "DEFAULT_ROLES_DEFINITIONS",
    "seed_permissions_and_roles",
    "bootstrap_iam",
]
