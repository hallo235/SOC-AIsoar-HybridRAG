"""
tests/test_iam_core.py
Bộ kiểm thử toàn diện cho hệ thống Quản lý Danh tính và Phân quyền (IAM Core).
Kiểm thử Password Hashing (Argon2id), Auth Service, Brute-force lockout, Sessions, RBAC và Audit Logger.
"""

from contextlib import contextmanager
from datetime import timedelta
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from soar.iam.models import Base, User, Session, utc_now
from soar.iam.password_service import PasswordService
from soar.iam.auth_service import AuthService
from soar.iam.rbac_service import RBACService
from soar.iam.audit_logger import IAMAuditLogger, sanitize_dict
from soar.iam.permission_catalog import seed_permissions_and_roles, ALL_PERMISSION_CODES
from soar.iam import bootstrap as iam_bootstrap


@pytest.fixture(scope="function")
def test_db():
    """Tạo CSDL SQLite in-memory độc lập cho mỗi test case."""
    engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False})
    Base.metadata.create_all(bind=engine)
    TestingSession = sessionmaker(bind=engine, autocommit=False, autoflush=False)
    db = TestingSession()
    
    # Nạp Permissions & Roles mặc định
    seed_permissions_and_roles(db)
    
    yield db
    
    db.close()
    Base.metadata.drop_all(bind=engine)


class TestPasswordService:
    def test_password_complexity(self):
        # Quá ngắn
        valid, msg = PasswordService.validate_complexity("Short1!")
        assert not valid
        
        # Thiếu chữ hoa
        valid, msg = PasswordService.validate_complexity("lowercase123!")
        assert not valid
        
        # Thiếu chữ thường
        valid, msg = PasswordService.validate_complexity("UPPERCASE123!")
        assert not valid
        
        # Thiếu số
        valid, msg = PasswordService.validate_complexity("NoDigitsHere!")
        assert not valid
        
        # Thiếu ký tự đặc biệt
        valid, msg = PasswordService.validate_complexity("NoSpecialChar123")
        assert not valid
        
        # Mật khẩu hợp lệ
        valid, msg = PasswordService.validate_complexity("SecureP@ssw0rd2026")
        assert valid
        assert msg is None

    def test_argon2_hash_and_verify(self):
        raw_pw = "SuperSecret@2026!"
        pw_hash = PasswordService.hash_password(raw_pw)
        
        assert pw_hash.startswith("$argon2") or pw_hash.startswith("$2")
        assert PasswordService.verify_password(raw_pw, pw_hash) is True
        assert PasswordService.verify_password("WrongPassword@123", pw_hash) is False
        assert PasswordService.verify_password("", pw_hash) is False


class TestAuthService:
    def test_login_success(self, test_db):
        success, err, user = RBACService.create_user(
            test_db,
            username="analyst_test",
            email="test@soc.local",
            password="TestPassword@2026",
            role_names=["TIER1_ANALYST"],
        )
        assert success is True
        test_db.commit()

        ok, err_msg, logged_user, raw_token = AuthService.login(
            test_db, "analyst_test", "TestPassword@2026", client_ip="10.0.0.1"
        )
        assert ok is True
        assert err_msg is None
        assert logged_user.username == "analyst_test"
        assert len(raw_token) > 20
        test_db.commit()

        # Kiểm tra xác thực token
        auth = AuthService.authenticate_token(test_db, raw_token)
        assert auth is not None
        auth_user, sess = auth
        assert auth_user is not None
        assert auth_user.id == logged_user.id
        assert sess.client_ip == "10.0.0.1"

    def test_brute_force_lockout(self, test_db):
        success, err, user = RBACService.create_user(
            test_db,
            username="victim_user",
            email="victim@soc.local",
            password="VictimPassword@2026",
            role_names=["TIER1_ANALYST"],
        )
        test_db.commit()

        # Thử sai 4 lần
        for i in range(4):
            ok, msg, u, tok = AuthService.login(test_db, "victim_user", "WrongPw@999")
            assert ok is False
            test_db.commit()

        user = test_db.query(User).filter(User.username == "victim_user").first()
        assert user.failed_login_attempts == 4
        assert user.status == "ACTIVE"

        # Lần thứ 5 sai -> Phải bị khóa tài khoản
        ok, msg, u, tok = AuthService.login(test_db, "victim_user", "WrongPw@999")
        assert ok is False
        assert "khóa" in msg.lower()
        test_db.commit()

        user = test_db.query(User).filter(User.username == "victim_user").first()
        assert user.status == "LOCKED"
        assert user.locked_until is not None

        # Kể cả nhập đúng mật khẩu trong lúc đang bị khóa cũng bị từ chối
        ok, msg, u, tok = AuthService.login(test_db, "victim_user", "VictimPassword@2026")
        assert ok is False
        assert "khóa" in msg.lower()

        # Mở khóa tài khoản bởi Admin
        unlock_ok, _ = RBACService.unlock_user(test_db, user.id)
        assert unlock_ok is True
        test_db.commit()

        # Sau khi mở khóa thì đăng nhập thành công
        ok, msg, u, tok = AuthService.login(test_db, "victim_user", "VictimPassword@2026")
        assert ok is True

    def test_session_idle_and_revocation(self, test_db):
        RBACService.create_user(
            test_db,
            username="sess_user",
            email="sess@soc.local",
            password="SessPassword@2026",
            role_names=["TIER1_ANALYST"],
        )
        test_db.commit()

        ok, _, user, raw_token = AuthService.login(test_db, "sess_user", "SessPassword@2026")
        assert ok is True
        test_db.commit()

        # Token hợp lệ
        res = AuthService.authenticate_token(test_db, raw_token, idle_timeout_seconds=1800)
        assert res is not None

        # Giả lập idle quá 30 phút (1801 giây)
        sess = test_db.query(Session).first()
        sess.last_activity_at = utc_now() - timedelta(seconds=1805)
        test_db.commit()

        res_expired = AuthService.authenticate_token(test_db, raw_token, idle_timeout_seconds=1800)
        assert res_expired is None

        # Phục hồi activity, kiểm tra Logout thu hồi token
        sess.last_activity_at = utc_now()
        test_db.commit()
        assert AuthService.authenticate_token(test_db, raw_token) is not None

        AuthService.logout(test_db, raw_token)
        test_db.commit()

        # Sau khi logout token bị vô hiệu hóa vĩnh viễn
        assert AuthService.authenticate_token(test_db, raw_token) is None


class TestRBACService:
    def test_super_admin_has_all_permissions(self, test_db):
        RBACService.create_user(
            test_db,
            username="big_boss",
            email="boss@soc.local",
            password="BossPassword@2026",
            role_names=["SUPER_ADMIN"],
        )
        test_db.commit()

        user = test_db.query(User).filter(User.username == "big_boss").first()
        perms = RBACService.get_user_permissions(test_db, user.id)
        
        # Super Admin có đầy đủ toàn bộ mã quyền
        assert perms == ALL_PERMISSION_CODES
        assert RBACService.has_permission(test_db, user.id, "alert.view")
        assert RBACService.has_permission(test_db, user.id, "response.override")
        assert RBACService.has_permission(test_db, user.id, "user.delete")

    def test_operator_permissions_follow_least_privilege(self, test_db):
        success, _, operator = RBACService.create_user(
            test_db,
            username="operator_user",
            email="operator@soc.local",
            password="OperatorPassword@2026",
            role_names=["SOAR_OPERATOR"],
        )
        assert success
        test_db.flush()

        assert RBACService.has_permission(test_db, operator.id, "case.update")
        assert RBACService.has_permission(test_db, operator.id, "playbook.run")
        assert not RBACService.has_permission(test_db, operator.id, "response.approve")
        assert not RBACService.has_permission(test_db, operator.id, "user.create")
        assert not RBACService.has_permission(test_db, operator.id, "role.assign")

    def test_bootstrap_seeds_catalog_without_creating_accounts(self, test_db, monkeypatch):
        @contextmanager
        def test_session():
            yield test_db

        monkeypatch.setattr(iam_bootstrap, "init_db", lambda: None)
        monkeypatch.setattr(iam_bootstrap, "get_iam_db", test_session)

        assert iam_bootstrap.bootstrap_iam()
        assert test_db.query(User).count() == 0

    def test_tier1_analyst_permissions_boundary(self, test_db):
        RBACService.create_user(
            test_db,
            username="l1_user",
            email="l1@soc.local",
            password="L1Password@2026",
            role_names=["TIER1_ANALYST"],
        )
        test_db.commit()

        user = test_db.query(User).filter(User.username == "l1_user").first()
        
        # L1 được phép
        assert RBACService.has_permission(test_db, user.id, "alert.view")
        assert RBACService.has_permission(test_db, user.id, "response.recommend")
        assert RBACService.has_permission(test_db, user.id, "playbook.run")
        
        # L1 BỊ CẤM: Phê duyệt hành động, ghi đè phản ứng, quản lý user
        assert not RBACService.has_permission(test_db, user.id, "response.approve")
        assert not RBACService.has_permission(test_db, user.id, "response.override")
        assert not RBACService.has_permission(test_db, user.id, "user.create")
        assert not RBACService.has_permission(test_db, user.id, "role.delete")

    def test_prevent_escalation_and_last_super_admin_protection(self, test_db):
        # Tạo 1 Super Admin duy nhất
        RBACService.create_user(
            test_db,
            username="only_admin",
            email="admin@soc.local",
            password="AdminPassword@2026",
            role_names=["SUPER_ADMIN"],
        )
        test_db.commit()

        admin = test_db.query(User).filter(User.username == "only_admin").first()

        # Không cho phép gỡ vai trò SUPER_ADMIN của quản trị viên duy nhất
        ok, err = RBACService.assign_roles_to_user(test_db, admin.id, ["TIER1_ANALYST"])
        assert ok is False
        assert "không thể gỡ vai trò super_admin" in err.lower()

        # Không cho phép vô hiệu hóa SUPER_ADMIN duy nhất
        ok, err, _ = RBACService.update_user(test_db, admin.id, status="DISABLED")
        assert ok is False
        assert "không thể vô hiệu hóa" in err.lower()

    def test_custom_role_lifecycle(self, test_db):
        # Tạo custom role
        ok, err, role = RBACService.create_custom_role(
            test_db,
            name="CUSTOM_SOC_VIEWER",
            description="Chỉ xem alert và graph",
            permission_codes=["alert.view", "graph.view"],
        )
        assert ok is True
        assert role.name == "CUSTOM_SOC_VIEWER"
        assert not role.is_system
        test_db.commit()

        # Không được phép xóa system role
        del_ok, del_err = RBACService.delete_custom_role(test_db, "SUPER_ADMIN")
        assert del_ok is False
        assert "vai trò hệ thống" in del_err.lower()

        # Được phép xóa custom role khi chưa có ai được gán
        del_custom_ok, _ = RBACService.delete_custom_role(test_db, "CUSTOM_SOC_VIEWER")
        assert del_custom_ok is True


class TestAuditLogger:
    def test_audit_sanitization(self, test_db):
        raw_meta = {
            "username": "attacker",
            "password": "CleartextSecretPassword123!",
            "token": "secret_bearer_token",
            "normal_field": "safe_value",
            "nested": {
                "api_key": "private_key_xyz",
                "ip": "192.168.1.100"
            }
        }
        sanitized = sanitize_dict(raw_meta)
        
        assert sanitized["password"] == "[REDACTED]"
        assert sanitized["token"] == "[REDACTED]"
        assert sanitized["normal_field"] == "safe_value"
        assert sanitized["nested"]["api_key"] == "[REDACTED]"
        assert sanitized["nested"]["ip"] == "192.168.1.100"

        # Ghi log vào DB
        log_entry = IAMAuditLogger.log(
            test_db,
            action="TEST_ACTION",
            resource_type="iam_test",
            result="SUCCESS",
            metadata=raw_meta
        )
        test_db.commit()

        assert "CleartextSecretPassword123!" not in log_entry.sanitized_metadata
        assert "secret_bearer_token" not in log_entry.sanitized_metadata
        assert "safe_value" in log_entry.sanitized_metadata
