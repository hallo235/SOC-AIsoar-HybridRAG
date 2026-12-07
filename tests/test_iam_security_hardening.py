"""
tests/test_iam_security_hardening.py
Bộ kiểm thử hồi quy bảo mật IAM: HttpOnly cookies, SSO ticket exchange,
loại bỏ token trên query string, fail-closed strict mode và phòng chống Open-Redirect.
"""

import os
import pytest
from starlette.testclient import TestClient

from soc_dashboard.server import app
from iam_test_support import TEST_IAM_USERS


@pytest.fixture(scope="module")
def hardened_client(test_iam_accounts):
    """TestClient cho Starlette ASGI Server với IAM Strict kích hoạt."""
    old_strict = os.environ.get("SOC_IAM_STRICT")
    os.environ["SOC_IAM_STRICT"] = "true"
    with TestClient(app, raise_server_exceptions=False) as client:
        yield client
    if old_strict is None:
        os.environ.pop("SOC_IAM_STRICT", None)
    else:
        os.environ["SOC_IAM_STRICT"] = old_strict


class TestIAMSecurityHardening:
    """Kiểm thử hồi quy bảo vệ an toàn danh tính và phiên (Phase 2)."""

    def test_login_cookie_has_httponly_and_samesite(self, hardened_client):
        """Kiểm tra cookie soc_session_token phải có cờ HttpOnly và SameSite=Lax (SEC-01)."""
        resp = hardened_client.post("/api/v1/auth/login", json={
            "username": TEST_IAM_USERS["analyst1"]["username"],
            "password": TEST_IAM_USERS["analyst1"]["password"],
        })
        assert resp.status_code == 200
        set_cookie = resp.headers.get("set-cookie", "")
        assert "soc_session_token=" in set_cookie
        # HttpOnly ngăn chặn JavaScript độc hại truy cập đánh cắp session
        assert "httponly" in set_cookie.lower()
        # SameSite=lax chống CSRF
        assert "samesite=lax" in set_cookie.lower()

    def test_sso_exchange_endpoint_valid_token(self, hardened_client):
        """Kiểm tra endpoint đổi token SSO thành HttpOnly cookie và redirect tới clean URL."""
        # 1. Đăng nhập lấy token hợp lệ
        login_resp = hardened_client.post("/api/v1/auth/login", json={
            "username": TEST_IAM_USERS["analyst2"]["username"],
            "password": TEST_IAM_USERS["analyst2"]["password"],
        })
        token = login_resp.json()["token"]

        # 2. Gọi SSO exchange với next=/soc1
        client_clean = TestClient(app, raise_server_exceptions=False)
        sso_resp = client_clean.get(
            f"/api/v1/auth/sso-exchange?token={token}&next=/soc1",
            follow_redirects=False,
        )
        assert sso_resp.status_code == 303
        assert sso_resp.headers["location"] == "/soc1"
        assert "token=" not in sso_resp.headers["location"]

        set_cookie = sso_resp.headers.get("set-cookie", "")
        assert f"soc_session_token={token}" in set_cookie
        assert "httponly" in set_cookie.lower()

    def test_sso_exchange_open_redirect_defense(self, hardened_client):
        """Kiểm tra chống lỗi Open Redirect khi tham số next trỏ ra ngoài hệ thống."""
        login_resp = hardened_client.post("/api/v1/auth/login", json={
            "username": TEST_IAM_USERS["admin"]["username"],
            "password": TEST_IAM_USERS["admin"]["password"],
        })
        token = login_resp.json()["token"]

        client_clean = TestClient(app, raise_server_exceptions=False)

        # Thử lừa đảo chuyển hướng tới domain độc hại
        for malicious_next in ["https://evil.com", "//evil.com/phish", "javascript:alert(1)"]:
            sso_resp = client_clean.get(
                f"/api/v1/auth/sso-exchange?token={token}&next={malicious_next}",
                follow_redirects=False,
            )
            assert sso_resp.status_code == 303
            # Phải được chuẩn hóa an toàn về "/"
            assert sso_resp.headers["location"] == "/"

    def test_ui_query_token_stripping_and_cookie_installation(self, hardened_client):
        """Kiểm tra khi truy cập UI với ?token=..., hệ thống strip token khỏi URL và cấp HttpOnly cookie."""
        login_resp = hardened_client.post("/api/v1/auth/login", json={
            "username": TEST_IAM_USERS["manager"]["username"],
            "password": TEST_IAM_USERS["manager"]["password"],
        })
        token = login_resp.json()["token"]

        client_clean = TestClient(app, raise_server_exceptions=False)
        ui_resp = client_clean.get(f"/soc1?token={token}", follow_redirects=False)
        assert ui_resp.status_code == 303
        assert ui_resp.headers["location"] == "/soc1"
        assert "token=" not in ui_resp.headers["location"]
        set_cookie = ui_resp.headers.get("set-cookie", "")
        assert "soc_session_token=" in set_cookie
        assert "httponly" in set_cookie.lower()

    def test_logout_deletes_httponly_cookie(self, hardened_client):
        """Kiểm tra đăng xuất xóa sạch cookie với đầy đủ thuộc tính an toàn."""
        login_resp = hardened_client.post("/api/v1/auth/login", json={
            "username": TEST_IAM_USERS["auditor"]["username"],
            "password": TEST_IAM_USERS["auditor"]["password"],
        })
        token = login_resp.json()["token"]

        logout_resp = hardened_client.post(
            "/api/v1/auth/logout",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert logout_resp.status_code == 200
        set_cookie = logout_resp.headers.get("set-cookie", "")
        assert 'soc_session_token=""' in set_cookie or "soc_session_token=;" in set_cookie or 'Max-Age=0' in set_cookie
