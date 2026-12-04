"""
tests/test_unified_frontend_iam.py
Bộ kiểm thử toàn diện cho Trải nghiệm Hợp nhất Frontend & Hệ thống IAM Dùng chung (Mission 7).
Kiểm tra rào chắn đăng nhập, bảo vệ cả hai frontend (8501 & 8765), chia sẻ phiên (SSO),
phân quyền 5 vai trò, thu hồi phiên khi logout/disable, và webhook M2M.
"""

import os
import pytest
from starlette.testclient import TestClient

from soc_dashboard.server import app
from soar.iam.db import get_iam_db
from soar.iam.models import User
from soar.iam.auth_service import AuthService
from soar.iam.rbac_service import RBACService
from iam_test_support import TEST_IAM_USERS


@pytest.fixture(scope="module")
def unified_client(test_iam_accounts):
    """TestClient cho Starlette ASGI Server (Port 8765)."""
    old = os.environ.get("SOC_IAM_STRICT")
    os.environ["SOC_IAM_STRICT"] = "true"
    with TestClient(app, raise_server_exceptions=False) as client:
        yield client
    if old is None:
        os.environ.pop("SOC_IAM_STRICT", None)
    else:
        os.environ["SOC_IAM_STRICT"] = old


class TestUnifiedFrontendProtection:
    """Kiểm tra Mission 4: Bảo vệ cả hai frontend và các API nhạy cảm khi chưa đăng nhập."""

    def test_unauthenticated_access_to_web_pages_redirects_to_login(self, unified_client):
        # 1. Truy cập trang chủ Ingestion & Knowledge Dashboard (GET /)
        res_index = unified_client.get("/", follow_redirects=False)
        assert res_index.status_code == 303
        assert "/login" in res_index.headers["location"]

        # 2. Truy cập SOC1 Analyst Board (GET /soc1)
        res_soc1 = unified_client.get("/soc1", follow_redirects=False)
        assert res_soc1.status_code == 303
        assert "/login" in res_soc1.headers["location"]

        # 3. Truy cập Cấu hình SOAR (GET /config)
        res_config = unified_client.get("/config", follow_redirects=False)
        assert res_config.status_code == 303
        assert "/login" in res_config.headers["location"]

    def test_unauthenticated_access_to_internal_apis_returns_401(self, unified_client):
        # Sử dụng client không mang cookie để kiểm tra
        unauthed = TestClient(app, raise_server_exceptions=False)
        assert unauthed.get("/api/v1/iam/users").status_code == 401
        assert unauthed.get("/api/v1/auth/me").status_code == 401
        assert unauthed.get("/api/alerts").status_code == 401
        assert unauthed.get("/api/v1/recommendations").status_code == 401
        assert unauthed.get("/api/catalog").status_code == 401


class TestSharedIAMSessionsAndSSO:
    """Kiểm tra Mission 3 & 5: Dùng chung một IAM, phiên cookie SSO và đồng bộ danh tính giữa 2 cổng."""

    def test_login_sets_sso_cookie_and_grants_access_to_pages(self, unified_client):
        # Đăng nhập qua API
        login_res = unified_client.post("/api/v1/auth/login", json={
            "username": TEST_IAM_USERS["admin"]["username"],
            "password": TEST_IAM_USERS["admin"]["password"],
        })
        assert login_res.status_code == 200
        token = login_res.json()["token"]
        assert token is not None

        # Kiểm tra Cookie SSO 'soc_session_token' được cấp
        cookies = login_res.cookies
        assert "soc_session_token" in cookies
        assert cookies["soc_session_token"] == token

        # Sử dụng cookie SSO để mở trang Ingestion Dashboard (GET /) mà KHÔNG cần header Authorization
        client_with_cookie = TestClient(app, cookies={"soc_session_token": token})
        res_index = client_with_cookie.get("/", follow_redirects=False)
        assert res_index.status_code == 200
        assert b"Ingestion &" in res_index.content

        # Mở SOC1 Board bằng Cookie SSO
        res_soc1 = client_with_cookie.get("/soc1", follow_redirects=False)
        assert res_soc1.status_code == 200
        assert b"SOC1 Analyst Board" in res_soc1.content

        # Mở SOAR Config bằng Cookie SSO
        res_config = client_with_cookie.get("/config", follow_redirects=False)
        assert res_config.status_code == 200

    def test_shared_identity_verification_across_frontends(self, unified_client):
        # Giả lập người dùng đăng nhập tại một nơi (ví dụ: Streamlit hoặc Web)
        with get_iam_db() as db:
            ok, err, user, raw_token = AuthService.login(
                db, TEST_IAM_USERS["analyst2"]["username"], TEST_IAM_USERS["analyst2"]["password"], client_ip="127.0.0.1"
            )
            assert ok is True

        # Cổng 8765 nhận diện đúng danh tính từ token này (SSO qua Query Param hoặc Cookie)
        client = TestClient(app)
        me_res = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {raw_token}"})
        assert me_res.status_code == 200
        assert me_res.json()["user"]["username"] == "analyst2"
        assert "TIER2_SENIOR_ANALYST" in [r for r in me_res.json()["user"]["roles"]]

        # Cổng 8501 (Streamlit backend) xác thực cùng token từ CSDL
        with get_iam_db() as db:
            auth_res = AuthService.authenticate_token(db, raw_token)
            assert auth_res is not None
            st_user, _ = auth_res
            assert st_user.username == "analyst2"
            assert "TIER2_SENIOR_ANALYST" in [r.name for r in st_user.roles]


class TestRBACPermissionsAcrossRoles:
    """Kiểm tra Mission 3: Phân quyền theo 5 vai trò trên cả 2 cổng."""

    def test_tier1_vs_tier2_approval_permission(self, unified_client):
        # L1 Analyst (analyst1)
        l1_tok = unified_client.post("/api/v1/auth/login", json={
            "username": TEST_IAM_USERS["analyst1"]["username"], "password": TEST_IAM_USERS["analyst1"]["password"]
        }).json()["token"]

        # L1 thử duyệt khuyến nghị SOAR -> Bị từ chối 403 Forbidden
        appr_l1 = unified_client.post(
            "/api/v1/approvals/appr-001/decision",
            json={"decision": "APPROVED"},
            headers={"Authorization": f"Bearer {l1_tok}"}
        )
        assert appr_l1.status_code == 403

        # L2 Senior Analyst (analyst2)
        l2_tok = unified_client.post("/api/v1/auth/login", json={
            "username": TEST_IAM_USERS["analyst2"]["username"], "password": TEST_IAM_USERS["analyst2"]["password"]
        }).json()["token"]

        # L2 thử duyệt khuyến nghị SOAR -> Vượt qua kiểm tra RBAC (trả về 404 vì record giả định không tồn tại)
        appr_l2 = unified_client.post(
            "/api/v1/approvals/appr-001/decision",
            json={"decision": "APPROVED"},
            headers={"Authorization": f"Bearer {l2_tok}"}
        )
        assert appr_l2.status_code == 404  # Thông qua rào cản 403

    def test_auditor_cannot_update_recommendations(self, unified_client):
        aud_tok = unified_client.post("/api/v1/auth/login", json={
            "username": TEST_IAM_USERS["auditor"]["username"], "password": TEST_IAM_USERS["auditor"]["password"]
        }).json()["token"]

        # Auditor có quyền xem danh sách cảnh báo
        assert unified_client.get("/api/v1/recommendations", headers={"Authorization": f"Bearer {aud_tok}"}).status_code == 200

        # Nhưng BỊ CẤM cập nhật trạng thái (cần alert.update)
        patch_res = unified_client.patch(
            "/api/v1/recommendations/rec-001/status",
            json={"status": "ACKNOWLEDGED"},
            headers={"Authorization": f"Bearer {aud_tok}"}
        )
        assert patch_res.status_code == 403


class TestSessionRevocationAndAccountDisabling:
    """Kiểm tra Mission 3 & 4: Thu hồi session khi đăng xuất hoặc tài khoản bị vô hiệu hóa."""

    def test_logout_revokes_session_for_both_frontends(self, unified_client):
        # Đăng nhập lấy token
        login_res = unified_client.post("/api/v1/auth/login", json={
            "username": TEST_IAM_USERS["manager"]["username"], "password": TEST_IAM_USERS["manager"]["password"]
        })
        token = login_res.json()["token"]

        # Xác nhận token hoạt động trên Starlette
        assert unified_client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {token}"}).status_code == 200

        # Đăng xuất
        logout_res = unified_client.post("/api/v1/auth/logout", headers={"Authorization": f"Bearer {token}"})
        assert logout_res.status_code == 200

        # Token bị thu hồi trên Starlette
        assert unified_client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {token}"}).status_code == 401

        # Token cũng bị thu hồi trên Streamlit (tra cứu cùng CSDL quan hệ)
        with get_iam_db() as db:
            assert AuthService.authenticate_token(db, token) is None

    def test_disabling_user_immediately_blocks_all_sessions(self, unified_client):
        import uuid
        uid = uuid.uuid4().hex[:6]
        uname = f"temp_analyst_{uid}"
        uemail = f"temp_{uid}@soc.local"

        # Tạo user phụ để kiểm tra disable
        with get_iam_db() as db:
            ok, _, test_user = RBACService.create_user(
                db, uname, uemail, "TempPass@2026!Secure", role_names=["TIER1_ANALYST"]
            )
            assert ok is True

        # User đăng nhập
        login_res = unified_client.post("/api/v1/auth/login", json={
            "username": uname, "password": "TempPass@2026!Secure"
        })
        assert login_res.status_code == 200
        temp_token = login_res.json()["token"]

        # Admin vô hiệu hóa tài khoản
        with get_iam_db() as db:
            RBACService.update_user(db, test_user.id, status="DISABLED")

        # Session đang hoạt động bị từ chối ngay lập tức
        res = unified_client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {temp_token}"})
        assert res.status_code == 401

        # Đăng nhập mới bị từ chối
        new_login = unified_client.post("/api/v1/auth/login", json={
            "username": uname, "password": "TempPass@2026!Secure"
        })
        assert new_login.status_code == 403
        assert "vô hiệu hóa" in new_login.json()["detail"].lower()


class TestM2MWebhookIntegrity:
    """Kiểm tra Mission 6: Webhook Ingestion hoạt động độc lập không bị ảnh hưởng bởi user session."""

    def test_webhook_ingestion_accepts_valid_machine_keys(self, unified_client):
        # Webhook không cần Bearer token của user người dùng
        # Chấp nhận payload hợp lệ từ sensor Wazuh
        sample_wazuh_alert = {
            "id": "test-wazuh-alert-001",
            "timestamp": "2026-11-07T08:00:00Z",
            "rule": {
                "id": "100201",
                "level": 12,
                "description": "SQL Injection attempt detected by WAF",
                "groups": ["web", "waf", "sqli"]
            },
            "agent": {"id": "001", "name": "waf-edge-router"},
            "data": {
                "srcip": "198.51.100.44",
                "dstip": "10.0.1.20",
                "url": "/login.php?user=' OR 1=1--",
                "http_method": "POST"
            }
        }

        # Gửi tới /api/webhook/wazuh
        res = unified_client.post("/api/webhook/wazuh", json=sample_wazuh_alert)
        assert res.status_code in (200, 202)
        data = res.json()
        assert "event_id" in data or "status" in data
