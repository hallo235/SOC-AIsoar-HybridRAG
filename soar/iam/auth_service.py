"""
soar/iam/auth_service.py
Dịch vụ Xác thực người dùng (Authentication Service).
Quản lý Đăng nhập, Khóa tài khoản chống Brute-force, Phiên làm việc (Session), Đổi mật khẩu.
"""

from __future__ import annotations

import hashlib
import logging
import secrets
from datetime import timedelta
from typing import Optional, Tuple

from sqlalchemy.orm import Session as DBSession

from soar.iam.audit_logger import IAMAuditLogger
from soar.iam.models import Session, User, utc_now, ensure_utc
from soar.iam.password_service import PasswordService

logger = logging.getLogger(__name__)

# Cấu hình bảo mật phiên và chống tấn công dò mật khẩu
MAX_FAILED_ATTEMPTS = 5
LOCKOUT_MINUTES = 15
SESSION_ABSOLUTE_TIMEOUT_HOURS = 12
SESSION_IDLE_TIMEOUT_SECONDS = 1800  # 30 phút

# Dummy hash để chống timing attack khi tài khoản không tồn tại
DUMMY_HASH = "$argon2id$v=19$m=65536,t=2,p=1$abcdefghijklmnopqrstuvwxyz012345$abcdefghijklmnopqrstuvwxyz01234567890123456789"


class AuthService:
    """Xử lý xác thực tài khoản và quản trị phiên làm việc."""

    @staticmethod
    def hash_token(raw_token: str) -> str:
        """Tạo chuỗi băm SHA-256 từ Bearer token để lưu vào CSDL."""
        return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()

    @classmethod
    def login(
        cls,
        db: DBSession,
        username: str,
        password: str,
        client_ip: Optional[str] = None,
        user_agent: Optional[str] = None,
    ) -> Tuple[bool, Optional[str], Optional[User], Optional[str]]:
        """
        Đăng nhập người dùng:
        - Kiểm tra trạng thái tài khoản (ACTIVE, DISABLED, LOCKED).
        - Kiểm tra lockout do đăng nhập sai nhiều lần.
        - Kiểm tra mật khẩu (Argon2id).
        - Tạo phiên làm việc mới với token ngẫu nhiên CSPRNG.
        
        Returns:
            (success: bool, error_msg: Optional[str], user: Optional[User], raw_token: Optional[str])
        """
        username = (username or "").strip().lower()
        if not username or not password:
            return False, "Vui lòng nhập đầy đủ tên đăng nhập và mật khẩu.", None, None

        user: Optional[User] = db.query(User).filter(User.username == username).first()

        if user is None:
            # Chống timing attack
            try:
                PasswordService.verify_password(password, DUMMY_HASH)
            except Exception:
                pass
            IAMAuditLogger.log(
                db,
                action="USER_LOGIN_FAILED",
                resource_type="iam_user",
                result="FAILED",
                actor_username=username,
                metadata={"reason": "User not found", "client_ip": client_ip},
            )
            return False, "Tên đăng nhập hoặc mật khẩu không chính xác.", None, None

        # Kiểm tra tài khoản bị vô hiệu hóa
        if user.status == "DISABLED":
            IAMAuditLogger.log(
                db,
                action="USER_LOGIN_DENIED",
                resource_type="iam_user",
                result="DENIED",
                actor_user_id=user.id,
                actor_username=user.username,
                target_user_id=user.id,
                metadata={"reason": "Account is disabled", "client_ip": client_ip},
            )
            return False, "Tài khoản của bạn đã bị vô hiệu hóa. Vui lòng liên hệ Quản trị viên.", None, None

        now = utc_now()

        # Kiểm tra khóa tài khoản (Lockout)
        locked_until = ensure_utc(user.locked_until)
        if user.status == "LOCKED" or (locked_until and now < locked_until):
            if user.status == "LOCKED" and locked_until is None:
                # ADM-01: a lock set by the administrator has no expiry; only an unlock by another person lifts it.
                IAMAuditLogger.log(
                    db,
                    action="USER_LOGIN_DENIED",
                    resource_type="iam_user",
                    result="DENIED",
                    actor_user_id=user.id,
                    actor_username=user.username,
                    target_user_id=user.id,
                    metadata={"reason": "Account is locked by an administrator", "client_ip": client_ip},
                )
                return False, "Tài khoản đã bị Quản trị viên khóa. Vui lòng liên hệ Quản trị viên.", None, None
            if locked_until and now < locked_until:
                remaining_mins = int((locked_until - now).total_seconds() / 60) + 1
                return False, f"Tài khoản đang bị tạm khóa. Vui lòng thử lại sau {remaining_mins} phút.", None, None
            else:
                # Đã qua thời gian lockout, tự động mở khóa
                user.status = "ACTIVE"
                user.failed_login_attempts = 0
                user.locked_until = None

        # Xác thực mật khẩu
        is_valid_pw = PasswordService.verify_password(password, user.password_hash)

        if not is_valid_pw:
            user.failed_login_attempts += 1
            metadata = {
                "failed_attempts": user.failed_login_attempts,
                "client_ip": client_ip,
            }

            if user.failed_login_attempts >= MAX_FAILED_ATTEMPTS:
                user.status = "LOCKED"
                locked_until = now + timedelta(minutes=LOCKOUT_MINUTES)
                user.locked_until = locked_until
                IAMAuditLogger.log(
                    db,
                    action="USER_ACCOUNT_LOCKED",
                    resource_type="iam_user",
                    result="SUCCESS",
                    actor_user_id=user.id,
                    actor_username=user.username,
                    target_user_id=user.id,
                    metadata={"reason": f"Exceeded {MAX_FAILED_ATTEMPTS} failed attempts", "locked_until": locked_until.isoformat()},
                )
                return False, f"Tài khoản bị khóa trong {LOCKOUT_MINUTES} phút do nhập sai mật khẩu quá 5 lần.", None, None

            IAMAuditLogger.log(
                db,
                action="USER_LOGIN_FAILED",
                resource_type="iam_user",
                result="FAILED",
                actor_user_id=user.id,
                actor_username=user.username,
                target_user_id=user.id,
                metadata=metadata,
            )
            return False, "Tên đăng nhập hoặc mật khẩu không chính xác.", None, None

        # Đăng nhập thành công -> Reset số lần đăng nhập sai
        user.failed_login_attempts = 0
        user.locked_until = None
        user.status = "ACTIVE"
        user.last_login_at = now

        # Tự động Rehash mật khẩu nếu cần nâng cấp thuật toán
        if PasswordService.needs_rehash(user.password_hash):
            user.password_hash = PasswordService.hash_password(password)

        # Tạo Bearer token ngẫu nhiên an toàn 256-bit CSPRNG
        raw_token = secrets.token_urlsafe(32)
        token_hash = cls.hash_token(raw_token)

        # Lưu session vào DB
        expires_at = now + timedelta(hours=SESSION_ABSOLUTE_TIMEOUT_HOURS)
        session_entry = Session(
            user_id=user.id,
            token_hash=token_hash,
            created_at=now,
            expires_at=expires_at,
            last_activity_at=now,
            client_ip=client_ip,
            user_agent=(user_agent[:250] if user_agent else None),
        )
        db.add(session_entry)

        IAMAuditLogger.log(
            db,
            action="USER_LOGIN_SUCCESS",
            resource_type="iam_user",
            result="SUCCESS",
            actor_user_id=user.id,
            actor_username=user.username,
            target_user_id=user.id,
            metadata={"client_ip": client_ip, "expires_at": expires_at.isoformat()},
        )

        return True, None, user, raw_token

    @classmethod
    def authenticate_token(
        cls,
        db: DBSession,
        raw_token: str,
        idle_timeout_seconds: int = SESSION_IDLE_TIMEOUT_SECONDS,
    ) -> Optional[Tuple[User, Session]]:
        """
        Xác thực Bearer token:
        - Tính SHA-256 của token.
        - Kiểm tra session trong DB.
        - Kiểm tra tính hợp lệ (revoked, idle timeout, absolute timeout).
        - Cập nhật thời gian hoạt động cuối (last_activity_at).
        
        Returns:
            (User, Session) nếu hợp lệ, ngược lại trả về None.
        """
        if not raw_token:
            return None

        token_hash = cls.hash_token(raw_token.strip())
        sess: Optional[Session] = db.query(Session).filter(Session.token_hash == token_hash).first()

        if not sess:
            return None

        if not sess.is_valid(idle_timeout_seconds=idle_timeout_seconds):
            return None

        user = sess.user
        if not user or user.status != "ACTIVE":
            return None

        # Trượt thời gian hoạt động cuối (Idle activity update)
        sess.last_activity_at = utc_now()
        return user, sess

    @classmethod
    def logout(cls, db: DBSession, raw_token: str) -> bool:
        """Thu hồi (revoke) phiên làm việc hiện tại."""
        if not raw_token:
            return False

        token_hash = cls.hash_token(raw_token.strip())
        sess: Optional[Session] = db.query(Session).filter(Session.token_hash == token_hash).first()

        if not sess:
            return False

        sess.revoked_at = utc_now()
        IAMAuditLogger.log(
            db,
            action="USER_LOGOUT",
            resource_type="iam_session",
            result="SUCCESS",
            actor_user_id=sess.user_id,
            actor_username=(sess.user.username if sess.user else "UNKNOWN"),
            resource_id=sess.id,
        )
        return True

    @classmethod
    def change_password(
        cls,
        db: DBSession,
        user_id: str,
        old_password: str,
        new_password: str,
        actor_user_id: Optional[str] = None,
    ) -> Tuple[bool, Optional[str]]:
        """Đổi mật khẩu người dùng, kiểm tra độ phức tạp và thu hồi tất cả phiên cũ."""
        user: Optional[User] = db.query(User).filter(User.id == user_id).first()
        if not user:
            return False, "Người dùng không tồn tại."

        # Nếu người tự đổi (không phải admin reset), phải kiểm tra mật khẩu cũ
        if actor_user_id == user_id or actor_user_id is None:
            if not PasswordService.verify_password(old_password, user.password_hash):
                return False, "Mật khẩu hiện tại không chính xác."

        # Kiểm tra độ phức tạp mật khẩu mới
        is_valid, err_msg = PasswordService.validate_complexity(new_password)
        if not is_valid:
            return False, err_msg

        # Không cho phép đặt trùng mật khẩu cũ
        if PasswordService.verify_password(new_password, user.password_hash):
            return False, "Mật khẩu mới không được trùng với mật khẩu hiện tại."

        # Cập nhật mật khẩu mới
        user.password_hash = PasswordService.hash_password(new_password)
        user.must_change_password = False
        user.updated_at = utc_now()

        # Thu hồi tất cả các phiên làm việc hiện tại của user này để buộc đăng nhập lại
        db.query(Session).filter(
            Session.user_id == user.id,
            Session.revoked_at.is_(None)
        ).update({"revoked_at": utc_now()}, synchronize_session=False)

        IAMAuditLogger.log(
            db,
            action="USER_PASSWORD_CHANGE",
            resource_type="iam_user",
            result="SUCCESS",
            actor_user_id=actor_user_id or user.id,
            target_user_id=user.id,
            metadata={"reason": "User password successfully updated"},
        )

        return True, None
