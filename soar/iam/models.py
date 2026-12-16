"""
soar/iam/models.py
Mô hình thực thể quan hệ ORM (SQLAlchemy 2.0) cho Hệ thống IAM.
Source of Truth cho Users, Roles, Permissions, Sessions và IAM Audit Logs.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any, List, Optional

from sqlalchemy import (
    Boolean,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    JSON,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, declarative_base, mapped_column, relationship

Base = declarative_base()
JSON_DOCUMENT = JSON().with_variant(JSONB(), "postgresql")


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def ensure_utc(dt: Optional[datetime]) -> Optional[datetime]:
    """Đảm bảo datetime luôn có timezone UTC kể cả khi SQLite trả về offset-naive."""
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def gen_id(prefix: str = "id") -> str:
    return f"{prefix}-{uuid.uuid4().hex[:12]}"


class UserRole(Base):
    """Bảng liên kết Nhiều-Nhiều giữa Người dùng và Vai trò."""
    __tablename__ = "iam_user_roles"

    user_id: Mapped[str] = mapped_column(String(64), ForeignKey("iam_users.id", ondelete="CASCADE"), primary_key=True)
    role_id: Mapped[str] = mapped_column(String(64), ForeignKey("iam_roles.id", ondelete="CASCADE"), primary_key=True)
    assigned_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)
    assigned_by: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)

    user: Mapped["User"] = relationship("User", back_populates="role_associations")
    role: Mapped["Role"] = relationship("Role", back_populates="user_associations")


class RolePermission(Base):
    """Bảng liên kết Nhiều-Nhiều giữa Vai trò và Quyền hạn."""
    __tablename__ = "iam_role_permissions"

    role_id: Mapped[str] = mapped_column(String(64), ForeignKey("iam_roles.id", ondelete="CASCADE"), primary_key=True)
    permission_id: Mapped[str] = mapped_column(String(64), ForeignKey("iam_permissions.id", ondelete="CASCADE"), primary_key=True)
    granted_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)

    role: Mapped["Role"] = relationship("Role", back_populates="permission_associations")
    permission: Mapped["Permission"] = relationship("Permission", back_populates="role_associations")


class User(Base):
    """Thực thể Người dùng (Users)."""
    __tablename__ = "iam_users"

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=lambda: gen_id("usr"))
    username: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    email: Mapped[str] = mapped_column(String(128), unique=True, nullable=False, index=True)
    password_hash: Mapped[str] = mapped_column(String(256), nullable=False)
    display_name: Mapped[str] = mapped_column(String(128), nullable=False, default="")
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="ACTIVE")  # ACTIVE, DISABLED, LOCKED
    must_change_password: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    failed_login_attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    locked_until: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, onupdate=utc_now, nullable=False)
    last_login_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)

    role_associations: Mapped[List["UserRole"]] = relationship("UserRole", back_populates="user", cascade="all, delete-orphan")
    sessions: Mapped[List["Session"]] = relationship("Session", back_populates="user", cascade="all, delete-orphan")
    scopes: Mapped[List["UserScope"]] = relationship("UserScope", back_populates="user", cascade="all, delete-orphan")
    break_glass_sessions: Mapped[List["BreakGlassSession"]] = relationship("BreakGlassSession", back_populates="user", cascade="all, delete-orphan")

    @property
    def roles(self) -> List[Role]:
        return [assoc.role for assoc in self.role_associations if assoc.role and assoc.role.is_active]

    def to_dict(self, include_roles: bool = True, include_scopes: bool = True) -> dict:
        data = {
            "id": self.id,
            "username": self.username,
            "email": self.email,
            "display_name": self.display_name,
            "status": self.status,
            "must_change_password": self.must_change_password,
            "failed_login_attempts": self.failed_login_attempts,
            "locked_until": self.locked_until.isoformat() if self.locked_until else None,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "updated_at": self.updated_at.isoformat() if self.updated_at else None,
            "last_login_at": self.last_login_at.isoformat() if self.last_login_at else None,
        }
        if include_roles:
            data["roles"] = [r.name for r in self.roles]
        if include_scopes:
            data["scopes"] = [s.to_dict() for s in self.scopes] if hasattr(self, "scopes") and self.scopes else []
        return data


class Role(Base):
    """Thực thể Vai trò (Roles)."""
    __tablename__ = "iam_roles"

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=lambda: gen_id("role"))
    name: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    description: Mapped[str] = mapped_column(String(256), nullable=False, default="")
    is_system: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)  # Khóa cấm xóa vai trò hệ thống
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, onupdate=utc_now, nullable=False)

    user_associations: Mapped[List["UserRole"]] = relationship("UserRole", back_populates="role", cascade="all, delete-orphan")
    permission_associations: Mapped[List["RolePermission"]] = relationship("RolePermission", back_populates="role", cascade="all, delete-orphan")

    @property
    def permissions(self) -> List[Permission]:
        return [assoc.permission for assoc in self.permission_associations if assoc.permission]

    def to_dict(self, include_permissions: bool = True) -> dict:
        data = {
            "id": self.id,
            "name": self.name,
            "description": self.description,
            "is_system": self.is_system,
            "is_active": self.is_active,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "updated_at": self.updated_at.isoformat() if self.updated_at else None,
        }
        if include_permissions:
            data["permissions"] = [p.code for p in self.permissions]
        return data


class Permission(Base):
    """Thực thể Quyền hạn Hạt mịn (Permissions)."""
    __tablename__ = "iam_permissions"

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=lambda: gen_id("perm"))
    code: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    description: Mapped[str] = mapped_column(String(256), nullable=False, default="")
    module: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)

    role_associations: Mapped[List["RolePermission"]] = relationship("RolePermission", back_populates="permission", cascade="all, delete-orphan")

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "code": self.code,
            "description": self.description,
            "module": self.module,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }


class Session(Base):
    """Thực thể Phiên làm việc (Sessions)."""
    __tablename__ = "iam_sessions"

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=lambda: gen_id("sess"))
    user_id: Mapped[str] = mapped_column(String(64), ForeignKey("iam_users.id", ondelete="CASCADE"), nullable=False, index=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)  # SHA-256 of raw bearer token
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)  # Absolute timeout
    last_activity_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)  # Idle timeout check
    revoked_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)  # Set on logout or revoke
    client_ip: Mapped[Optional[str]] = mapped_column(String(45), nullable=True)
    user_agent: Mapped[Optional[str]] = mapped_column(String(256), nullable=True)

    user: Mapped["User"] = relationship("User", back_populates="sessions")

    def is_valid(self, idle_timeout_seconds: int = 1800) -> bool:
        if self.revoked_at is not None:
            return False
        now = utc_now()
        exp = ensure_utc(self.expires_at)
        if exp and now > exp:
            return False
        last_act = ensure_utc(self.last_activity_at)
        if last_act:
            idle_seconds = (now - last_act).total_seconds()
            if idle_seconds > idle_timeout_seconds:
                return False
        return True


class IAMAuditLog(Base):
    """Nhật ký Kiểm toán Quản trị Danh tính (IAM Audit Logs)."""
    __tablename__ = "iam_audit_logs"

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=lambda: gen_id("iam-audit"))
    actor_user_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True, index=True)
    actor_username: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    target_user_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True, index=True)
    action: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    resource_type: Mapped[str] = mapped_column(String(64), nullable=False)
    resource_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    result: Mapped[str] = mapped_column(String(32), nullable=False)  # SUCCESS, FAILED, DENIED
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False, index=True)
    sanitized_metadata: Mapped[Optional[str]] = mapped_column(Text, nullable=True)  # JSON-encoded string

    __table_args__ = (
        Index("ix_iam_audit_actor_time", "actor_user_id", "timestamp"),
    )


class UserScope(Base):
    """Phạm vi gán cho người dùng theo mô hình ABAC (Tenant/Team/Environment Scope)."""
    __tablename__ = "iam_user_scopes"

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=lambda: gen_id("scp"))
    user_id: Mapped[str] = mapped_column(String(64), ForeignKey("iam_users.id", ondelete="CASCADE"), nullable=False, index=True)
    scope_type: Mapped[str] = mapped_column(String(32), nullable=False)  # TENANT, TEAM, ENVIRONMENT, RESOURCE
    scope_value: Mapped[str] = mapped_column(String(128), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)

    user: Mapped["User"] = relationship("User", back_populates="scopes")

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "user_id": self.user_id,
            "scope_type": self.scope_type,
            "scope_value": self.scope_value,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }


class BreakGlassSession(Base):
    """Phiên truy cập khẩn cấp có đặc quyền (Break-Glass Superuser Sessions)."""
    __tablename__ = "iam_break_glass_sessions"

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=lambda: gen_id("bg"))
    user_id: Mapped[str] = mapped_column(String(64), ForeignKey("iam_users.id", ondelete="CASCADE"), nullable=False, index=True)
    session_id: Mapped[Optional[str]] = mapped_column(String(64), ForeignKey("iam_sessions.id", ondelete="CASCADE"), nullable=True, index=True)
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    ticket_ref: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="ACTIVE")  # ACTIVE, REVOKED, EXPIRED
    activated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    revoked_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_by: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)

    user: Mapped["User"] = relationship("User", back_populates="break_glass_sessions")

    def is_active(self) -> bool:
        if self.status != "ACTIVE" or self.revoked_at is not None:
            return False
        now = utc_now()
        exp = ensure_utc(self.expires_at)
        return exp is not None and now <= exp

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "user_id": self.user_id,
            "session_id": self.session_id,
            "reason": self.reason,
            "ticket_ref": self.ticket_ref,
            "status": self.status,
            "activated_at": self.activated_at.isoformat() if self.activated_at else None,
            "expires_at": self.expires_at.isoformat() if self.expires_at else None,
            "revoked_at": self.revoked_at.isoformat() if self.revoked_at else None,
            "revoked_by": self.revoked_by,
            "is_active": self.is_active(),
        }


class PlaybookDefinition(Base):
    """Định nghĩa quy trình phản ứng SOAR (Playbook Definitions)."""
    __tablename__ = "soar_playbook_definitions"

    playbook_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    author_id: Mapped[Optional[str]] = mapped_column(String(64), ForeignKey("iam_users.id", ondelete="SET NULL"), nullable=True)
    current_version: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="DRAFT", index=True)  # DRAFT, VALIDATING, TESTING, TEST_PASSED, PUBLISHED, ELIGIBLE_FOR_ACTIVATION, ENABLED, DISABLED, RETIRED
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, onupdate=utc_now, nullable=False)

    versions: Mapped[List["PlaybookVersion"]] = relationship("PlaybookVersion", back_populates="definition", cascade="all, delete-orphan", order_by="desc(PlaybookVersion.created_at)")
    activations: Mapped[List["PlaybookActivation"]] = relationship("PlaybookActivation", back_populates="definition", cascade="all, delete-orphan", order_by="desc(PlaybookActivation.activated_at)")

    def to_dict(self) -> dict:
        return {
            "playbook_id": self.playbook_id,
            "name": self.name,
            "description": self.description,
            "author_id": self.author_id,
            "current_version": self.current_version,
            "status": self.status,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "updated_at": self.updated_at.isoformat() if self.updated_at else None,
        }


class PlaybookVersion(Base):
    """Phiên bản bất biến (Immutable) của Playbook sau khi Release."""
    __tablename__ = "soar_playbook_versions"

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=lambda: gen_id("pbv"))
    playbook_id: Mapped[str] = mapped_column(String(128), ForeignKey("soar_playbook_definitions.playbook_id", ondelete="CASCADE"), nullable=False, index=True)
    version: Mapped[str] = mapped_column(String(32), nullable=False)
    content_yaml: Mapped[str] = mapped_column(Text, nullable=False)
    content_hash: Mapped[str] = mapped_column(String(64), nullable=False)  # SHA-256
    test_status: Mapped[str] = mapped_column(String(32), nullable=False, default="PENDING")  # PENDING, PASSED, FAILED
    security_classification: Mapped[str] = mapped_column(String(32), nullable=False, default="STANDARD")  # STANDARD, RESTRICTED, CRITICAL
    required_permissions: Mapped[Any] = mapped_column(JSON_DOCUMENT, nullable=False, default=list)
    allowed_parameters: Mapped[Any] = mapped_column(JSON_DOCUMENT, nullable=False, default=list)
    allowed_scopes: Mapped[Any] = mapped_column(JSON_DOCUMENT, nullable=False, default=list)
    release_status: Mapped[str] = mapped_column(String(32), nullable=False, default="DRAFT")  # DRAFT, PUBLISHED, RETIRED
    changelog: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    created_by: Mapped[Optional[str]] = mapped_column(String(64), ForeignKey("iam_users.id", ondelete="SET NULL"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)
    published_by: Mapped[Optional[str]] = mapped_column(String(64), ForeignKey("iam_users.id", ondelete="SET NULL"), nullable=True)
    published_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)

    definition: Mapped["PlaybookDefinition"] = relationship("PlaybookDefinition", back_populates="versions")

    __table_args__ = (
        UniqueConstraint("playbook_id", "version", name="uq_playbook_version"),
        Index("ix_playbook_version_hash", "playbook_id", "content_hash"),
    )

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "playbook_id": self.playbook_id,
            "version": self.version,
            "content_hash": self.content_hash,
            "test_status": self.test_status,
            "security_classification": self.security_classification,
            "required_permissions": self.required_permissions,
            "allowed_parameters": self.allowed_parameters,
            "allowed_scopes": self.allowed_scopes,
            "release_status": self.release_status,
            "changelog": self.changelog,
            "created_by": self.created_by,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "published_by": self.published_by,
            "published_at": self.published_at.isoformat() if self.published_at else None,
        }


class PlaybookActivation(Base):
    """Trạng thái kích hoạt vận hành Playbook do SOAR Administrator phê duyệt."""
    __tablename__ = "soar_playbook_activations"

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=lambda: gen_id("pba"))
    playbook_id: Mapped[str] = mapped_column(String(128), ForeignKey("soar_playbook_definitions.playbook_id", ondelete="CASCADE"), nullable=False, index=True)
    version: Mapped[str] = mapped_column(String(32), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="ENABLED")  # ENABLED, DISABLED, MAINTENANCE
    scope: Mapped[Any] = mapped_column(JSON_DOCUMENT, nullable=False, default=dict)
    runtime_parameters: Mapped[Any] = mapped_column(JSON_DOCUMENT, nullable=False, default=dict)
    activated_by: Mapped[Optional[str]] = mapped_column(String(64), ForeignKey("iam_users.id", ondelete="SET NULL"), nullable=True)
    activated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)
    disabled_by: Mapped[Optional[str]] = mapped_column(String(64), ForeignKey("iam_users.id", ondelete="SET NULL"), nullable=True)
    disabled_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    reason: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    definition: Mapped["PlaybookDefinition"] = relationship("PlaybookDefinition", back_populates="activations")

    __table_args__ = (
        Index("ix_playbook_activations_status", "playbook_id", "status"),
    )

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "playbook_id": self.playbook_id,
            "version": self.version,
            "status": self.status,
            "scope": self.scope,
            "runtime_parameters": self.runtime_parameters,
            "activated_by": self.activated_by,
            "activated_at": self.activated_at.isoformat() if self.activated_at else None,
            "disabled_by": self.disabled_by,
            "disabled_at": self.disabled_at.isoformat() if self.disabled_at else None,
            "reason": self.reason,
        }


class PlaybookExecutionHistory(Base):
    """Nhật ký thực thi Playbook phục vụ kiểm toán và governance."""
    __tablename__ = "soar_playbook_execution_history"

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=lambda: gen_id("pb-exec"))
    playbook_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    version: Mapped[str] = mapped_column(String(32), nullable=False)
    execution_id: Mapped[Optional[str]] = mapped_column(String(256), nullable=True, index=True)
    actor: Mapped[str] = mapped_column(String(128), nullable=False)
    outcome: Mapped[str] = mapped_column(String(32), nullable=False)  # SUCCESS, FAILED, BLOCKED
    parameters: Mapped[Any] = mapped_column(JSON_DOCUMENT, nullable=False, default=dict)
    executed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)


class KnowledgeSource(Base):
    """Đăng ký nguồn tri thức an ninh (MITRE, Sigma, NVD, CISA KEV)."""
    __tablename__ = "soar_knowledge_sources"

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=lambda: gen_id("kns"))
    name: Mapped[str] = mapped_column(String(128), unique=True, nullable=False)
    source_type: Mapped[str] = mapped_column(String(64), nullable=False)  # MITRE_ATTACK, SIGMA_RULES, NVD_CVE, CISA_KEV
    description: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    url_or_path: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="ACTIVE")
    last_imported_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    last_hash: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, onupdate=utc_now, nullable=False)

    releases: Mapped[List["KnowledgeRelease"]] = relationship("KnowledgeRelease", back_populates="source", cascade="all, delete-orphan", order_by="desc(KnowledgeRelease.released_at)")

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "name": self.name,
            "source_type": self.source_type,
            "description": self.description,
            "url_or_path": self.url_or_path,
            "status": self.status,
            "last_imported_at": self.last_imported_at.isoformat() if self.last_imported_at else None,
            "last_hash": self.last_hash,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "updated_at": self.updated_at.isoformat() if self.updated_at else None,
        }


class KnowledgeRelease(Base):
    """Bản phát hành tri thức đã xác thực, có SHA-256 hash và manifest kiểm toán."""
    __tablename__ = "soar_knowledge_releases"

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=lambda: gen_id("knr"))
    source_id: Mapped[str] = mapped_column(String(64), ForeignKey("soar_knowledge_sources.id", ondelete="CASCADE"), nullable=False, index=True)
    version: Mapped[str] = mapped_column(String(32), nullable=False)
    content_hash: Mapped[str] = mapped_column(String(64), nullable=False)  # SHA-256
    record_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    manifest_json: Mapped[Any] = mapped_column(JSON_DOCUMENT, nullable=False, default=dict)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="RELEASED")  # STAGED, RELEASED, ROLLED_BACK
    created_by: Mapped[Optional[str]] = mapped_column(String(64), ForeignKey("iam_users.id", ondelete="SET NULL"), nullable=True)
    released_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)
    notes: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    source: Mapped["KnowledgeSource"] = relationship("KnowledgeSource", back_populates="releases")

    __table_args__ = (
        UniqueConstraint("source_id", "version", name="uq_knowledge_release_version"),
        Index("ix_knowledge_release_hash", "source_id", "content_hash"),
    )

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "source_id": self.source_id,
            "version": self.version,
            "content_hash": self.content_hash,
            "record_count": self.record_count,
            "status": self.status,
            "created_by": self.created_by,
            "released_at": self.released_at.isoformat() if self.released_at else None,
            "notes": self.notes,
        }
