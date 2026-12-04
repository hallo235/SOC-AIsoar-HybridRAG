"""
tests/test_iam_api_guards.py
Kiểm thử bộ định tuyến API IAM, Xác thực Bearer Token và Rào chắn RBAC trên Starlette ASGI Server.
"""

import os
import pytest
from starlette.testclient import TestClient

from soc_dashboard.server import app
from soar.iam.db import get_iam_db
from soar.iam.models import User
from soar.iam.rbac_service import RBACService
from iam_test_support import TEST_IAM_USERS


@pytest.fixture(scope="module")
def api_client(test_iam_accounts):
    """Tạo TestClient cho ứng dụng Starlette."""
    # Bật chế độ kiểm tra nghiêm ngặt IAM cho test suite
    old = os.environ.get("SOC_IAM_STRICT")
    os.environ["SOC_IAM_STRICT"] = "true"
    with TestClient(app, raise_server_exceptions=False) as client:
        yield client
    if old is None:
        os.environ.pop("SOC_IAM_STRICT", None)
    else:
        os.environ["SOC_IAM_STRICT"] = old


class TestIAMAuthAPI:
    def test_login_success_and_me(self, api_client):
        # Đăng nhập bằng tài khoản Quản trị viên khởi tạo
        resp = api_client.post("/api/v1/auth/login", json={
            "username": TEST_IAM_USERS["admin"]["username"],
            "password": TEST_IAM_USERS["admin"]["password"],
        })
        assert resp.status_code == 200, resp.text
        data = resp.json()
        assert data["status"] == "success"
        token = data["token"]
        assert token is not None
        assert "SUPER_ADMIN" in data["user"]["roles"]
        assert "user.create" in data["permissions"]

        # Gọi endpoint /api/v1/auth/me với Bearer token
        me_resp = api_client.get(
            "/api/v1/auth/me",
            headers={"Authorization": f"Bearer {token}"}
        )
        assert me_resp.status_code == 200
        me_data = me_resp.json()
        assert me_data["user"]["username"] == "admin"
        assert "user.create" in me_data["permissions"]

    def test_login_failure_and_missing_token(self, api_client):
        api_client.cookies.clear()
        # Đăng nhập sai mật khẩu
        resp = api_client.post("/api/v1/auth/login", json={
            "username": "admin",
            "password": "WrongPassword@123",
        })
        assert resp.status_code == 401

        # Gọi /api/v1/auth/me không có token -> 401
        api_client.cookies.clear()
        me_resp = api_client.get("/api/v1/auth/me")
        assert me_resp.status_code == 401

    def test_logout_revocation(self, api_client):
        # Đăng nhập lấy token mới
        resp = api_client.post("/api/v1/auth/login", json={
            "username": TEST_IAM_USERS["manager"]["username"],
            "password": TEST_IAM_USERS["manager"]["password"],
        })
        assert resp.status_code == 200
        token = resp.json()["token"]

        # Xác minh token hoạt động
        assert api_client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {token}"}).status_code == 200

        # Đăng xuất
        logout_resp = api_client.post("/api/v1/auth/logout", headers={"Authorization": f"Bearer {token}"})
        assert logout_resp.status_code == 200

        # Token đã bị thu hồi -> 401
        assert api_client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {token}"}).status_code == 401


class TestIAMRBACGuards:
    def test_tier1_vs_super_admin_user_management(self, api_client):
        # 1. Đăng nhập L1 Analyst (Nguyễn Trực Ban)
        l1_resp = api_client.post("/api/v1/auth/login", json={
            "username": TEST_IAM_USERS["analyst1"]["username"],
            "password": TEST_IAM_USERS["analyst1"]["password"],
        })
        assert l1_resp.status_code == 200
        l1_token = l1_resp.json()["token"]

        # L1 cố gắng xem danh sách User -> 403 Forbidden (thiếu user.view)
        users_resp_l1 = api_client.get(
            "/api/v1/iam/users",
            headers={"Authorization": f"Bearer {l1_token}"}
        )
        assert users_resp_l1.status_code == 403
        assert "user.view" in users_resp_l1.json()["detail"]

        # L1 cố gắng tạo người dùng mới -> 403 Forbidden (thiếu user.create)
        create_resp_l1 = api_client.post(
            "/api/v1/iam/users",
            json={"username": "hacker", "password": "Password123!", "email": "h@soc.local"},
            headers={"Authorization": f"Bearer {l1_token}"}
        )
        assert create_resp_l1.status_code == 403

        # 2. Đăng nhập Admin
        admin_resp = api_client.post("/api/v1/auth/login", json={
            "username": TEST_IAM_USERS["admin"]["username"],
            "password": TEST_IAM_USERS["admin"]["password"],
        })
        admin_token = admin_resp.json()["token"]

        # Admin xem danh sách User -> 200 OK
        users_resp_admin = api_client.get(
            "/api/v1/iam/users",
            headers={"Authorization": f"Bearer {admin_token}"}
        )
        assert users_resp_admin.status_code == 200
        assert len(users_resp_admin.json()["users"]) >= 5

    def test_response_approval_rbac_guard(self, api_client):
        # L1 Analyst thử gọi duyệt hành động ứng phó -> 403 Forbidden (cần response.approve)
        l1_resp = api_client.post("/api/v1/auth/login", json={
            "username": TEST_IAM_USERS["analyst1"]["username"],
            "password": TEST_IAM_USERS["analyst1"]["password"],
        })
        l1_token = l1_resp.json()["token"]

        appr_resp_l1 = api_client.post(
            "/api/v1/approvals/appr-test-dummy/decision",
            json={"decision": "APPROVED", "note": "L1 attempting unauthorized approval"},
            headers={"Authorization": f"Bearer {l1_token}"}
        )
        assert appr_resp_l1.status_code == 403
        assert "response.approve" in appr_resp_l1.json()["detail"]

        # Senior Analyst L2 (có quyền response.approve) -> Vượt qua kiểm tra RBAC (404 vì dummy approval không tìm thấy)
        l2_resp = api_client.post("/api/v1/auth/login", json={
            "username": TEST_IAM_USERS["analyst2"]["username"],
            "password": TEST_IAM_USERS["analyst2"]["password"],
        })
        l2_token = l2_resp.json()["token"]

        appr_resp_l2 = api_client.post(
            "/api/v1/approvals/appr-test-dummy/decision",
            json={"decision": "APPROVED", "note": "L2 authorized approval attempt"},
            headers={"Authorization": f"Bearer {l2_token}"}
        )
        # Không bị 403! Mã trả về là 404 (do dummy record không tồn tại) chứng minh RBAC check đã thông qua thành công
        assert appr_resp_l2.status_code == 404

    def test_audit_log_view_guard(self, api_client):
        # Auditor (có quyền audit.view)
        auditor_resp = api_client.post("/api/v1/auth/login", json={
            "username": TEST_IAM_USERS["auditor"]["username"],
            "password": TEST_IAM_USERS["auditor"]["password"],
        })
        auditor_token = auditor_resp.json()["token"]

        audit_res = api_client.get(
            "/api/v1/iam/audit-logs",
            headers={"Authorization": f"Bearer {auditor_token}"}
        )
        assert audit_res.status_code == 200
        logs = audit_res.json()["audit_logs"]
        assert len(logs) > 0
        # Kiểm tra không có password hay secret trong metadata
        for l in logs:
            meta_str = str(l["metadata"])
            assert "password" not in meta_str.lower()
