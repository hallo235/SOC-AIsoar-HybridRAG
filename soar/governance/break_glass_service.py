"""
soar/governance/break_glass_service.py
Dịch vụ Quản trị Truy cập Khẩn cấp Break-Glass theo Mission 4N.6.
Yêu cầu lý do giải trình, phiên làm việc ngắn hạn, thông báo kiểm toán,
và cơ chế thu hồi tức thì.
"""

from __future__ import annotations

import logging
from datetime import timedelta
from typing import Any, Dict, Optional, Tuple

from sqlalchemy.orm import Session as DBSession

from soar.iam.audit_logger import IAMAuditLogger
from soar.iam.models import BreakGlassSession, Session, User, utc_now  # noqa: F401  (re-exported)

logger = logging.getLogger("soar.governance.break_glass")


class BreakGlassService:
    """Quản trị phiên làm việc cứu nạn đặc quyền (Break-Glass Sessions)."""

    DEFAULT_DURATION_MINUTES = 15

    @classmethod
    def activate_emergency_session(
        cls,
        db: DBSession,
        user_id: str,
        reason: str,
        ticket_ref: Optional[str] = None,
        duration_minutes: int = DEFAULT_DURATION_MINUTES,
        session_id: Optional[str] = None,
    ) -> Tuple[bool, Optional[str], Optional[BreakGlassSession]]:
        """
        Kích hoạt phiên Break-Glass cho tài khoản có vai trò BREAK_GLASS_SUPERUSER.
        Bắt buộc phải có lý do giải trình rõ ràng.
        """
        reason = (reason or "").strip()
        if not reason or len(reason) < 10:
            return False, "Lý do kích hoạt Break-Glass là bắt buộc và phải có ít nhất 10 ký tự giải trình sự cố.", None

        ticket_ref = (ticket_ref or "").strip()
        if not ticket_ref:
            return False, "Mã tham chiếu sự cố (ticket_ref) là bắt buộc.", None

        import re
        if not re.match(r"^(INC|EMERG|SEC|TKT)-\d{4}-[A-Za-z0-9]+$", ticket_ref, re.IGNORECASE):
            return False, f"Mã sự cố '{ticket_ref}' không đúng định dạng chuẩn (ví dụ: INC-2026-9912).", None

        # Hard server-side enforcement: max duration is 15 minutes
        if duration_minutes > cls.DEFAULT_DURATION_MINUTES or duration_minutes <= 0:
            duration_minutes = cls.DEFAULT_DURATION_MINUTES

        user = db.query(User).filter(User.id == user_id, User.status == "ACTIVE").first()
        if not user:
            return False, "Người dùng không tồn tại hoặc đã bị vô hiệu hóa.", None

        roles = [r.name for r in user.roles]
        if "BREAK_GLASS_SUPERUSER" not in roles and "SUPER_ADMIN" not in roles:
            return False, "Tài khoản không sở hữu vai trò BREAK_GLASS_SUPERUSER hoặc SUPER_ADMIN.", None

        # Thu hồi các phiên Break-Glass cũ chưa kết thúc
        active_sessions = (
            db.query(BreakGlassSession)
            .filter(BreakGlassSession.user_id == user_id, BreakGlassSession.status == "ACTIVE")
            .all()
        )
        for s in active_sessions:
            s.status = "EXPIRED"
            s.revoked_at = utc_now()
            s.revoked_by = "SYSTEM_ROTATION"

        now = utc_now()
        expires_at = now + timedelta(minutes=duration_minutes)

        bg_session = BreakGlassSession(
            user_id=user_id,
            session_id=session_id,
            reason=reason,
            ticket_ref=ticket_ref,
            status="ACTIVE",
            activated_at=now,
            expires_at=expires_at,
        )
        db.add(bg_session)
        db.flush()

        IAMAuditLogger.log(
            db,
            action="BREAK_GLASS_ACTIVATED",
            resource_type="iam_break_glass",
            result="SUCCESS",
            actor_user_id=user_id,
            resource_id=bg_session.id,
            metadata={
                "username": user.username,
                "reason": reason,
                "ticket_ref": ticket_ref,
                "expires_at": expires_at.isoformat(),
                "duration_minutes": duration_minutes,
            },
        )
        return True, None, bg_session

    @classmethod
    def revoke_emergency_session(
        cls,
        db: DBSession,
        session_id: str,
        actor_id: Optional[str] = None,
        reason: Optional[str] = None,
    ) -> Tuple[bool, Optional[str]]:
        """Thu hồi ngay lập tức phiên Break-Glass."""
        bg_sess = db.query(BreakGlassSession).filter(BreakGlassSession.id == session_id).first()
        if not bg_sess:
            return False, "Không tìm thấy phiên Break-Glass chỉ định."

        bg_sess.status = "REVOKED"
        bg_sess.revoked_at = utc_now()
        bg_sess.revoked_by = actor_id

        db.flush()

        IAMAuditLogger.log(
            db,
            action="BREAK_GLASS_REVOKED",
            resource_type="iam_break_glass",
            result="SUCCESS",
            actor_user_id=actor_id,
            resource_id=session_id,
            metadata={"session_id": session_id, "reason": reason or "Revoked by user"},
        )
        return True, None

    @classmethod
    def get_active_session_info(cls, db: DBSession, user_id: str) -> Optional[Dict[str, Any]]:
        """Lấy thông tin phiên Break-Glass đang hoạt động."""
        active = (
            db.query(BreakGlassSession)
            .filter(BreakGlassSession.user_id == user_id, BreakGlassSession.status == "ACTIVE")
            .order_by(BreakGlassSession.activated_at.desc())
            .first()
        )
        if not active or not active.is_active():
            return None
        return active.to_dict()
