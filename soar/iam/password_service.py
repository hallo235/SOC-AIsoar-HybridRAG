"""
soar/iam/password_service.py
Dịch vụ băm mật khẩu chuẩn NIST SP 800-63B và OWASP ASVS v4.0.
Sử dụng Argon2id (ưu tiên) với cơ chế fallback sang bcrypt nếu cần.
"""

from __future__ import annotations

import logging
import re
from typing import Optional, Tuple, Type

logger = logging.getLogger(__name__)

# Thử import Argon2id
_HAS_ARGON2 = False
_ARGON2_VERIFY_ERRORS: Tuple[Type[BaseException], ...] = ()
try:
    from argon2 import PasswordHasher
    from argon2.exceptions import VerifyMismatchError, VerificationError
    _ARGON2_VERIFY_ERRORS = (VerifyMismatchError, VerificationError)
    # Thông số khuyến nghị NIST: memory_cost=65536 (64MB), time_cost=2, parallelism=1
    _hasher = PasswordHasher(
        time_cost=2,
        memory_cost=65536,
        parallelism=1,
        hash_len=32,
        salt_len=16,
    )
    _HAS_ARGON2 = True
except ImportError:
    _hasher = None
    logger.warning("argon2-cffi not installed; falling back to bcrypt for password hashing.")

# Thử import bcrypt làm phương án dự phòng
try:
    import bcrypt
except ImportError:
    bcrypt = None
_HAS_BCRYPT = bcrypt is not None


class PasswordService:
    """Quản lý băm, kiểm tra mật khẩu và kiểm tra độ phức tạp."""

    MIN_LENGTH = 10
    REGEX_UPPER = re.compile(r"[A-Z]")
    REGEX_LOWER = re.compile(r"[a-z]")
    REGEX_DIGIT = re.compile(r"[0-9]")
    REGEX_SPECIAL = re.compile(r"[!@#$%^&*(),.?\":{}|<>\-_+=\[\]\\;'/`~]")

    @classmethod
    def validate_complexity(cls, password: str) -> Tuple[bool, Optional[str]]:
        """
        Kiểm tra độ phức tạp mật khẩu:
        - Tối thiểu 10 ký tự
        - Chứa ít nhất 1 chữ hoa
        - Chứa ít nhất 1 chữ thường
        - Chứa ít nhất 1 số
        - Chứa ít nhất 1 ký tự đặc biệt
        """
        if not password or len(password) < cls.MIN_LENGTH:
            return False, f"Mật khẩu phải có tối thiểu {cls.MIN_LENGTH} ký tự."
        if not cls.REGEX_UPPER.search(password):
            return False, "Mật khẩu phải chứa ít nhất một chữ hoa (A-Z)."
        if not cls.REGEX_LOWER.search(password):
            return False, "Mật khẩu phải chứa ít nhất một chữ thường (a-z)."
        if not cls.REGEX_DIGIT.search(password):
            return False, "Mật khẩu phải chứa ít nhất một chữ số (0-9)."
        if not cls.REGEX_SPECIAL.search(password):
            return False, "Mật khẩu phải chứa ít nhất một ký tự đặc biệt (!@#$%^&*...)."
        return True, None

    @classmethod
    def hash_password(cls, password: str) -> str:
        """Băm mật khẩu sử dụng Argon2id (hoặc bcrypt dự phòng)."""
        if _HAS_ARGON2 and _hasher is not None:
            return _hasher.hash(password)
        elif bcrypt is not None:
            salt = bcrypt.gensalt(rounds=12)
            hashed = bcrypt.hashpw(password.encode("utf-8"), salt)
            return hashed.decode("utf-8")
        else:
            raise RuntimeError("Không tìm thấy thư viện hashing hợp lệ (cần argon2-cffi hoặc bcrypt).")

    @classmethod
    def verify_password(cls, password: str, password_hash: str) -> bool:
        """Kiểm tra mật khẩu so với chuỗi băm lưu trữ."""
        if not password or not password_hash:
            return False

        # Kiểm tra nếu là hash Argon2id ($argon2id$...)
        if password_hash.startswith("$argon2"):
            if not _HAS_ARGON2 or _hasher is None:
                logger.error("Mật khẩu được băm bằng Argon2 nhưng argon2-cffi không khả dụng.")
                return False
            try:
                return _hasher.verify(password_hash, password)
            except _ARGON2_VERIFY_ERRORS:
                return False
            except Exception as e:
                logger.error(f"Lỗi kiểm tra Argon2: {e}")
                return False

        # Kiểm tra nếu là hash Bcrypt ($2a$, $2b$, $2y$)
        if password_hash.startswith(("$2a$", "$2b$", "$2y$")):
            if bcrypt is None:
                logger.error("Mật khẩu được băm bằng Bcrypt nhưng thư viện bcrypt không khả dụng.")
                return False
            try:
                return bcrypt.checkpw(password.encode("utf-8"), password_hash.encode("utf-8"))
            except Exception as e:
                logger.error(f"Lỗi kiểm tra Bcrypt: {e}")
                return False

        logger.warning("Định dạng password_hash không được hỗ trợ.")
        return False

    @classmethod
    def needs_rehash(cls, password_hash: str) -> bool:
        """Kiểm tra xem chuỗi băm có cần rehash lên thông số mới nhất của Argon2id hay không."""
        if _HAS_ARGON2 and _hasher is not None:
            if not password_hash.startswith("$argon2"):
                return True
            return _hasher.check_needs_rehash(password_hash)
        return False
