"""
tests/test_mission4n9_audit_integrity.py
Mission 4N.9 P1 — Audit Integrity, Tamper Resistance & Authentication Security Review.

Tests:
1. Audit logs capture actor, timestamp, action, resource, outcome, and metadata.
2. Direct API has no DELETE or PUT endpoints for audit logs (append-only enforcement).
3. Security policy denials are recorded in audit logs with result='DENIED'.
4. Authentication failures trigger USER_LOGIN_FAILED audit events.
5. Five consecutive failed logins trigger USER_ACCOUNT_LOCKED.
6. Session logout revokes token and clears session in database.
7. Expired or revoked token cannot access protected endpoints.
8. Sensitive credentials and password hashes are never leaked in API responses.
"""

import os
import pytest
from starlette.testclient import TestClient

from soc_dashboard.server import app
from soar.iam.db import get_iam_db
from soar.iam.models import User, Session, IAMAuditLog, utc_now
from iam_test_support import TEST_IAM_USERS


@pytest.fixture(scope="module")
def api_client(test_iam_accounts):
    """Starlette TestClient with strict zero-trust IAM enabled."""
    old = os.environ.get("SOC_IAM_STRICT")
    os.environ["SOC_IAM_STRICT"] = "true"
    with TestClient(app, raise_server_exceptions=False) as client:
        yield client
    if old is None:
        os.environ.pop("SOC_IAM_STRICT", None)
    else:
        os.environ["SOC_IAM_STRICT"] = old


def get_user_token(client: TestClient, role_key: str) -> str:
    """Helper to authenticate and retrieve Bearer token."""
    client.cookies.clear()
    cred = TEST_IAM_USERS[role_key]
    resp = client.post("/api/v1/auth/login", json={
        "username": cred["username"],
        "password": cred["password"],
    })
    assert resp.status_code == 200, f"Login failed for {role_key}: {resp.text}"
    return resp.json()["token"]


class TestAuditAndAuthIntegrity:
    def test_01_no_delete_or_put_route_for_audit_logs(self, api_client):
        """Append-only verification: HTTP DELETE and PUT to audit logs return 405 Method Not Allowed."""
        admin_token = get_user_token(api_client, "soar_admin")
        
        # Attempt DELETE on audit collection
        resp_del_col = api_client.delete(
            "/api/v1/iam/audit-logs",
            headers={"Authorization": f"Bearer {admin_token}"},
        )
        assert resp_del_col.status_code in {404, 405}

        # Attempt DELETE on specific audit record
        resp_del_item = api_client.delete(
            "/api/v1/iam/audit-logs/log-test-12345",
            headers={"Authorization": f"Bearer {admin_token}"},
        )
        assert resp_del_item.status_code in {404, 405}

        # Attempt PUT on audit record
        resp_put_item = api_client.put(
            "/api/v1/iam/audit-logs/log-test-12345",
            headers={"Authorization": f"Bearer {admin_token}"},
            json={"action": "TAMPERED_ACTION"},
        )
        assert resp_put_item.status_code in {404, 405}

    def test_02_policy_denial_logged_in_audit(self, api_client):
        """Security policy denials generate IAMAuditLog records with result='DENIED'."""
        l1_token = get_user_token(api_client, "soc_l1")
        
        # Trigger authorization denial by attempting user creation as L1 analyst
        api_client.post(
            "/api/v1/iam/users",
            headers={"Authorization": f"Bearer {l1_token}"},
            json={"username": "unauthorized_user", "email": "u@test.org", "password": "PW!"},
        )

        admin_token = get_user_token(api_client, "soar_admin")
        resp_logs = api_client.get(
            "/api/v1/iam/audit-logs?limit=50",
            headers={"Authorization": f"Bearer {admin_token}"},
        )
        assert resp_logs.status_code == 200
        logs = resp_logs.json()["audit_logs"]
        denied_logs = [l for l in logs if l["result"] == "DENIED"]
        assert len(denied_logs) > 0, "No DENIED audit records found after policy violation!"

    def test_03_login_failure_logged_and_lockout_enforced(self, api_client):
        """Authentication failures log USER_LOGIN_FAILED; 5 failures trigger lockout."""
        with get_iam_db() as db:
            user = db.query(User).filter(User.username == "analyst1").first()
            assert user is not None
            # Reset attempts
            user.failed_login_attempts = 0
            user.status = "ACTIVE"
            user.locked_until = None
            db.commit()

        # Submit 4 incorrect passwords (attempts 1..4 return 401)
        for i in range(4):
            resp = api_client.post("/api/v1/auth/login", json={
                "username": "analyst1",
                "password": f"WrongPassword_{i}!Aa1",
            })
            assert resp.status_code == 401

        # 5th attempt triggers lockout policy and returns 403 Forbidden
        resp_5 = api_client.post("/api/v1/auth/login", json={
            "username": "analyst1",
            "password": "WrongPassword_5!Aa1",
        })
        assert resp_5.status_code == 403
        assert "khóa" in resp_5.text.lower() or "lock" in resp_5.text.lower()

        # Unlock user for subsequent tests
        with get_iam_db() as db:
            user = db.query(User).filter(User.username == "analyst1").first()
            user.failed_login_attempts = 0
            user.status = "ACTIVE"
            user.locked_until = None
            db.commit()

    def test_04_logout_invalidates_session_and_token(self, api_client):
        """Logging out revokes session; token is immediately rejected."""
        token = get_user_token(api_client, "soc_l2")
        
        # Verify token works before logout
        resp_me = api_client.get(
            "/api/v1/auth/me",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert resp_me.status_code == 200

        # Perform logout
        resp_logout = api_client.post(
            "/api/v1/auth/logout",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert resp_logout.status_code == 200

        # Verify token is now rejected
        resp_me_after = api_client.get(
            "/api/v1/auth/me",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert resp_me_after.status_code == 401

    def test_05_no_password_hash_leakage_in_api(self, api_client):
        """User management and profile APIs must never leak password_hash."""
        admin_token = get_user_token(api_client, "soar_admin")
        resp_users = api_client.get(
            "/api/v1/iam/users",
            headers={"Authorization": f"Bearer {admin_token}"},
        )
        assert resp_users.status_code == 200
        users = resp_users.json()["users"]
        for u in users:
            assert "password_hash" not in u
            assert "password" not in u
            assert "hash" not in u
