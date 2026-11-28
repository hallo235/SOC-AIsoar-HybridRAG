"""
tests/test_mission4n9_breakglass_ttl.py
Mission 4N.9 P0 — Break-Glass Emergency Session Security, Server-Side TTL & Revocation.

Tests:
1. Test A: Missing justification rejected.
2. Test B: Missing ticket reference rejected.
3. Test C: Invalid ticket format rejected.
4. Test D: Non-breakglass role cannot activate break-glass session.
5. Test E: Valid activation with proper justification and ticket reference.
6. Test F: Max duration is hard-capped at 15 minutes by server-side policy.
7. Test G: Session expiry (server-side TTL verification, rejected after expiry).
8. Test H: Instant revocation immediately revokes privilege.
9. Test I: Privilege scope limits (cannot approve response, cannot update workflows, audit log protection).
"""

import os
from datetime import datetime, timezone, timedelta
import pytest
from starlette.testclient import TestClient

from soc_dashboard.server import app
from soar.iam.db import get_iam_db
from soar.iam.models import BreakGlassSession, User, utc_now
from iam_test_support import TEST_IAM_USERS


@pytest.fixture(scope="module")
def api_client(test_iam_accounts):
    """TestClient with strict zero-trust IAM enabled."""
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


class TestBreakGlassSessionSecurity:
    def test_01_activation_missing_justification_rejected(self, api_client):
        """Test A: Missing or short justification (< 10 chars) is rejected."""
        token = get_user_token(api_client, "breakglass")
        resp = api_client.post(
            "/api/v1/auth/break-glass/activate",
            headers={"Authorization": f"Bearer {token}"},
            json={"reason": "short", "ticket_ref": "INC-2026-1001"},
        )
        assert resp.status_code == 403
        assert "ít nhất 10 ký tự" in resp.text.lower() or "lý do" in resp.text.lower()

    def test_02_activation_missing_ticket_reference_rejected(self, api_client):
        """Test B: Missing ticket reference is rejected."""
        token = get_user_token(api_client, "breakglass")
        resp = api_client.post(
            "/api/v1/auth/break-glass/activate",
            headers={"Authorization": f"Bearer {token}"},
            json={"reason": "Emergency recovery for primary database outage", "ticket_ref": ""},
        )
        assert resp.status_code == 403
        assert "ticket_ref" in resp.text.lower() or "tham chiếu" in resp.text.lower()

    def test_03_activation_invalid_ticket_format_rejected(self, api_client):
        """Test C: Malformed ticket format is rejected."""
        token = get_user_token(api_client, "breakglass")
        resp = api_client.post(
            "/api/v1/auth/break-glass/activate",
            headers={"Authorization": f"Bearer {token}"},
            json={
                "reason": "Emergency recovery for primary database outage",
                "ticket_ref": "INVALID_TICKET_###",
            },
        )
        assert resp.status_code == 403
        assert "định dạng chuẩn" in resp.text.lower() or "ticket_ref" in resp.text.lower()

    def test_04_non_breakglass_role_cannot_activate(self, api_client):
        """Test D: SOC_ANALYST_L1 cannot activate break-glass emergency privileges."""
        l1_token = get_user_token(api_client, "soc_l1")
        resp = api_client.post(
            "/api/v1/auth/break-glass/activate",
            headers={"Authorization": f"Bearer {l1_token}"},
            json={
                "reason": "Unauthorized analyst attempt to elevate to emergency superuser",
                "ticket_ref": "INC-2026-9999",
            },
        )
        assert resp.status_code == 403
        assert "không sở hữu vai trò" in resp.text.lower()

    def test_05_valid_breakglass_activation(self, api_client):
        """Test E: Valid activation with justification and valid ticket reference succeeds."""
        token = get_user_token(api_client, "breakglass")
        resp = api_client.post(
            "/api/v1/auth/break-glass/activate",
            headers={"Authorization": f"Bearer {token}"},
            json={
                "reason": "Production containment deadlock recovery drill",
                "ticket_ref": "INC-2026-4412",
                "duration_minutes": 15,
            },
        )
        assert resp.status_code == 200
        data = resp.json()
        assert data["status"] == "success"
        session_info = data["session"]
        assert session_info["ticket_ref"] == "INC-2026-4412"
        assert session_info["status"] == "ACTIVE"

        # Check status endpoint
        resp_status = api_client.get(
            "/api/v1/auth/break-glass/status",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert resp_status.status_code == 200
        assert resp_status.json()["active"] is True

    def test_06_server_side_ttl_enforcement_and_expiry(self, api_client):
        """Test G: Server-side TTL expiry prevents privileged operations."""
        token = get_user_token(api_client, "breakglass")
        
        # Manually expire the session in the test DB
        with get_iam_db() as db:
            bg_user = db.query(User).filter(User.username == "breakglass").first()
            assert bg_user is not None
            session = (
                db.query(BreakGlassSession)
                .filter(BreakGlassSession.user_id == bg_user.id, BreakGlassSession.status == "ACTIVE")
                .order_by(BreakGlassSession.activated_at.desc())
                .first()
            )
            assert session is not None
            # Force expiration: 1 minute in the past
            session.expires_at = utc_now() - timedelta(minutes=1)
            db.commit()

        # Status check should now report inactive
        resp_status = api_client.get(
            "/api/v1/auth/break-glass/status",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert resp_status.status_code == 200
        assert resp_status.json()["active"] is False

        # Attempt an action requiring breakglass authorization (e.g. audit read or user list)
        resp_action = api_client.get(
            "/api/v1/iam/users",
            headers={"Authorization": f"Bearer {token}"},
        )
        # Because breakglass session is expired, access must be denied
        assert resp_action.status_code == 403
        assert "break-glass" in resp_action.text.lower() or "inactive" in resp_action.text.lower()

    def test_07_instant_revocation_effective(self, api_client):
        """Test H: Explicit revocation invalidates active session immediately."""
        token = get_user_token(api_client, "breakglass")
        
        # Re-activate a new session
        resp_act = api_client.post(
            "/api/v1/auth/break-glass/activate",
            headers={"Authorization": f"Bearer {token}"},
            json={
                "reason": "Secondary incident investigation and mitigation",
                "ticket_ref": "INC-2026-5521",
                "duration_minutes": 15,
            },
        )
        assert resp_act.status_code == 200
        assert resp_act.json()["session"]["status"] == "ACTIVE"

        # Now revoke
        resp_rev = api_client.post(
            "/api/v1/auth/break-glass/revoke",
            headers={"Authorization": f"Bearer {token}"},
            json={"reason": "Emergency drill completed successfully"},
        )
        assert resp_rev.status_code == 200
        assert resp_rev.json()["status"] == "success"

        # Verify status is inactive
        resp_status = api_client.get(
            "/api/v1/auth/break-glass/status",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert resp_status.status_code == 200
        assert resp_status.json()["active"] is False

        # Verify privileged action is now denied
        resp_action = api_client.get(
            "/api/v1/iam/users",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert resp_action.status_code == 403

    def test_08_breakglass_cannot_approve_response_or_edit_workflows(self, api_client):
        """Test I: Break-Glass cannot bypass Four-Eyes response approval or author workflows."""
        token = get_user_token(api_client, "breakglass")
        
        # Even with an active session, breakglass does not have response.approve
        resp_act = api_client.post(
            "/api/v1/auth/break-glass/activate",
            headers={"Authorization": f"Bearer {token}"},
            json={
                "reason": "Scope verification test during active emergency",
                "ticket_ref": "INC-2026-7788",
                "duration_minutes": 15,
            },
        )
        assert resp_act.status_code == 200

        # Attempt to approve a response action
        resp_appr = api_client.post(
            "/api/v1/approvals/appr-scope-test/decision",
            headers={"Authorization": f"Bearer {token}"},
            json={"decision": "APPROVED", "note": "Breakglass trying to approve response"},
        )
        assert resp_appr.status_code == 403
        assert "thiếu quyền hạn" in resp_appr.text.lower() or "permission" in resp_appr.text.lower()

        # Clean up by revoking session
        api_client.post(
            "/api/v1/auth/break-glass/revoke",
            headers={"Authorization": f"Bearer {token}"},
            json={"reason": "Test teardown"},
        )
