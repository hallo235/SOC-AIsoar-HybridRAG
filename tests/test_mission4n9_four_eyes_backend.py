"""
tests/test_mission4n9_four_eyes_backend.py
Mission 4N.9 P0 — Backend Four-Eyes Dual-Control Verification & Adversarial Testing.

Tests:
1. Test A: Requester self-approval with username and user.id via Direct API.
2. Test B: Frontend bypass via direct API POST.
3. Test C: Different user with appropriate permission can approve.
4. Test D: Unauthorized roles denied (SOC_ANALYST_L1, SOAR_DEVELOPER, SOAR_ADMINISTRATOR, BREAK_GLASS).
5. Test E: Cross-request manipulation (invalid ID, duplicate approval, approver identity spoofing in body).
"""

import os
import pytest
from starlette.testclient import TestClient

from soc_dashboard.server import app, service
from soar.iam.db import get_iam_db
from soar.iam.models import User, IAMAuditLog
from soar.approval_store import ApprovalRecord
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


class TestFourEyesBackendVerification:
    def test_01_self_approval_by_username_rejected(self, api_client):
        """Test A1: Requester self-approval where requested_by is set to username (e.g. 'soc_l2')."""
        token = get_user_token(api_client, "soc_l2")
        
        # Create an approval request where requested_by = 'soc_l2'
        rec = service.orchestrator.approval_store.create_request(
            event_id="ev-self-user-01",
            trace_id="tr-self-user-01",
            action="BLOCK",
            target="198.51.100.99",
            reason="Malicious C2 traffic",
            risk_score=85,
            requested_by="soc_l2",
        )
        appr_id = rec.approval_id

        # Attempt to self-approve via direct API call
        resp = api_client.post(
            f"/api/v1/approvals/{appr_id}/decision",
            headers={"Authorization": f"Bearer {token}"},
            json={"decision": "APPROVED", "note": "Self-approving by username"},
        )
        assert resp.status_code == 403, f"Expected 403 Forbidden for self-approval by username, got {resp.status_code}: {resp.text}"
        assert "dual control" in resp.text.lower() or "tự phê duyệt" in resp.text.lower()
        
        # Verify approval state remains PENDING
        assert service.orchestrator.approval_store.get(appr_id).status == "PENDING"

    def test_02_self_approval_by_user_id_rejected(self, api_client):
        """Test A2: Requester self-approval where requested_by is set to user UUID."""
        token = get_user_token(api_client, "soc_l2")
        with get_iam_db() as db:
            l2_user = db.query(User).filter(User.username == "soc_l2").first()
            assert l2_user is not None
            l2_user_id = l2_user.id

        rec = service.orchestrator.approval_store.create_request(
            event_id="ev-self-id-02",
            trace_id="tr-self-id-02",
            action="BLOCK",
            target="198.51.100.99",
            reason="Malicious C2 traffic",
            risk_score=85,
            requested_by=l2_user_id,
        )
        appr_id = rec.approval_id

        resp = api_client.post(
            f"/api/v1/approvals/{appr_id}/decision",
            headers={"Authorization": f"Bearer {token}"},
            json={"decision": "APPROVED", "note": "Self-approving by user ID"},
        )
        assert resp.status_code == 403, f"Expected 403 Forbidden for self-approval by user.id, got {resp.status_code}: {resp.text}"
        assert "dual control" in resp.text.lower() or "tự phê duyệt" in resp.text.lower()
        assert service.orchestrator.approval_store.get(appr_id).status == "PENDING"

    def test_03_different_authorized_user_can_approve(self, api_client):
        """Test C: User A requested, different User B with response.approve can approve."""
        # Request created by analyst1 / soc_l1
        rec = service.orchestrator.approval_store.create_request(
            event_id="ev-diff-user-03",
            trace_id="tr-diff-user-03",
            action="BLOCK",
            target="203.0.113.55",
            reason="Confirmed brute force attack",
            risk_score=75,
            requested_by="soc_l1",
        )
        appr_id = rec.approval_id

        # Senior analyst (soc_l2) approves
        l2_token = get_user_token(api_client, "soc_l2")
        resp = api_client.post(
            f"/api/v1/approvals/{appr_id}/decision",
            headers={"Authorization": f"Bearer {l2_token}"},
            json={"decision": "APPROVED", "note": "Approved by senior analyst L2"},
        )
        assert resp.status_code == 200, f"Expected 200 OK for different approver, got {resp.status_code}: {resp.text}"
        data = resp.json()
        assert data["status"] == "SUCCESS"
        assert data["approval"]["status"] == "APPROVED"
        assert data["approval"]["approver"] == "soc_l2"

    def test_04_unauthorized_role_l1_cannot_approve(self, api_client):
        """Test D1: SOC_ANALYST_L1 cannot approve response actions."""
        l1_token = get_user_token(api_client, "soc_l1")
        rec = service.orchestrator.approval_store.create_request(
            event_id="ev-role-l1-04",
            trace_id="tr-role-l1-04",
            action="BLOCK",
            target="203.0.113.60",
            reason="Containment test",
            risk_score=70,
            requested_by="system",
        )
        resp = api_client.post(
            f"/api/v1/approvals/{rec.approval_id}/decision",
            headers={"Authorization": f"Bearer {l1_token}"},
            json={"decision": "APPROVED", "note": "L1 trying to approve"},
        )
        assert resp.status_code == 403
        assert "thiếu quyền hạn" in resp.text.lower() or "permission" in resp.text.lower()
        assert service.orchestrator.approval_store.get(rec.approval_id).status == "PENDING"

    def test_05_unauthorized_role_developer_cannot_approve(self, api_client):
        """Test D2: SOAR_DEVELOPER cannot approve operational response actions (SoD)."""
        dev_token = get_user_token(api_client, "developer")
        rec = service.orchestrator.approval_store.create_request(
            event_id="ev-role-dev-05",
            trace_id="tr-role-dev-05",
            action="BLOCK",
            target="203.0.113.61",
            reason="Containment test",
            risk_score=70,
            requested_by="system",
        )
        resp = api_client.post(
            f"/api/v1/approvals/{rec.approval_id}/decision",
            headers={"Authorization": f"Bearer {dev_token}"},
            json={"decision": "APPROVED", "note": "Developer trying to approve"},
        )
        assert resp.status_code == 403
        assert service.orchestrator.approval_store.get(rec.approval_id).status == "PENDING"

    def test_06_unauthorized_role_admin_cannot_approve(self, api_client):
        """Test D3: SOAR_ADMINISTRATOR cannot approve response actions."""
        admin_token = get_user_token(api_client, "soar_admin")
        rec = service.orchestrator.approval_store.create_request(
            event_id="ev-role-adm-06",
            trace_id="tr-role-adm-06",
            action="BLOCK",
            target="203.0.113.62",
            reason="Containment test",
            risk_score=70,
            requested_by="system",
        )
        resp = api_client.post(
            f"/api/v1/approvals/{rec.approval_id}/decision",
            headers={"Authorization": f"Bearer {admin_token}"},
            json={"decision": "APPROVED", "note": "Admin trying to approve"},
        )
        assert resp.status_code == 403
        assert service.orchestrator.approval_store.get(rec.approval_id).status == "PENDING"

    def test_07_unauthorized_role_breakglass_cannot_approve_response(self, api_client):
        """Test D4: BREAK_GLASS_SUPERUSER cannot approve operational containment."""
        bg_token = get_user_token(api_client, "breakglass")
        rec = service.orchestrator.approval_store.create_request(
            event_id="ev-role-bg-07",
            trace_id="tr-role-bg-07",
            action="BLOCK",
            target="203.0.113.63",
            reason="Containment test",
            risk_score=70,
            requested_by="system",
        )
        resp = api_client.post(
            f"/api/v1/approvals/{rec.approval_id}/decision",
            headers={"Authorization": f"Bearer {bg_token}"},
            json={"decision": "APPROVED", "note": "Break-glass trying to approve"},
        )
        assert resp.status_code == 403
        assert service.orchestrator.approval_store.get(rec.approval_id).status == "PENDING"

    def test_08_cross_request_nonexistent_approval_id(self, api_client):
        """Test E1: Non-existent approval ID returns 404 Not Found."""
        l2_token = get_user_token(api_client, "soc_l2")
        resp = api_client.post(
            "/api/v1/approvals/appr-non-existent-9999/decision",
            headers={"Authorization": f"Bearer {l2_token}"},
            json={"decision": "APPROVED", "note": "Testing non-existent ID"},
        )
        assert resp.status_code == 404

    def test_09_cross_request_duplicate_approval_rejected(self, api_client):
        """Test E2: Approving an already resolved approval returns 400 Bad Request."""
        rec = service.orchestrator.approval_store.create_request(
            event_id="ev-dup-09",
            trace_id="tr-dup-09",
            action="BLOCK",
            target="203.0.113.70",
            reason="Duplicate test",
            risk_score=70,
            requested_by="soc_l1",
        )
        appr_id = rec.approval_id
        l2_token = get_user_token(api_client, "soc_l2")

        # First approval succeeds
        resp1 = api_client.post(
            f"/api/v1/approvals/{appr_id}/decision",
            headers={"Authorization": f"Bearer {l2_token}"},
            json={"decision": "APPROVED", "note": "First decision"},
        )
        assert resp1.status_code == 200

        # Second approval attempt fails
        resp2 = api_client.post(
            f"/api/v1/approvals/{appr_id}/decision",
            headers={"Authorization": f"Bearer {l2_token}"},
            json={"decision": "APPROVED", "note": "Second decision duplicate"},
        )
        assert resp2.status_code == 400
        assert "already in state" in resp2.text.lower()

    def test_10_cross_request_approver_spoofing_in_body_ignored(self, api_client):
        """Test E3: Attempting to spoof approver in payload is overridden by authenticated user."""
        rec = service.orchestrator.approval_store.create_request(
            event_id="ev-spoof-10",
            trace_id="tr-spoof-10",
            action="BLOCK",
            target="203.0.113.75",
            reason="Spoofing test",
            risk_score=70,
            requested_by="soc_l1",
        )
        appr_id = rec.approval_id
        l2_token = get_user_token(api_client, "soc_l2")

        # Caller provides spoofed approver identity in payload body
        resp = api_client.post(
            f"/api/v1/approvals/{appr_id}/decision",
            headers={"Authorization": f"Bearer {l2_token}"},
            json={
                "decision": "APPROVED",
                "approver": "spoofed_super_admin",
                "note": "Attacker trying to attribute to super_admin",
            },
        )
        assert resp.status_code == 200
        data = resp.json()
        # Authoritative identity must be soc_l2, NOT spoofed_super_admin!
        assert data["approval"]["approver"] == "soc_l2"
        assert service.orchestrator.approval_store.get(appr_id).approver == "soc_l2"
