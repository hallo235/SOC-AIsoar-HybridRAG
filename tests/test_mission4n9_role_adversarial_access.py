"""
tests/test_mission4n9_role_adversarial_access.py
Mission 4N.9 P0 — Comprehensive Five-Role RBAC/ABAC Adversarial Testing.

Verifies strict boundaries across the five enterprise roles:
1. SOAR_DEVELOPER: Can author workflows/playbooks; CANNOT activate playbooks or approve containment.
2. SOAR_ADMINISTRATOR: Can govern playbooks and users; CANNOT edit workflows, playbook YAML, or import knowledge.
3. SOC_ANALYST_L1: Can triage and investigate; CANNOT approve containment or manage users.
4. SENIOR_SOC_ANALYST: Can investigate and approve; CANNOT self-approve or edit workflows.
5. BREAK_GLASS_SUPERUSER: Emergency access with active session; CANNOT approve containment or edit workflows.
"""

import os
import pytest
from starlette.testclient import TestClient

from soc_dashboard.server import app, service
from soar.iam.db import get_iam_db
from soar.iam.models import User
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


class TestDeveloperRestrictions:
    def test_01_developer_cannot_activate_playbook(self, api_client):
        """SOAR_DEVELOPER cannot activate playbooks in production."""
        token = get_user_token(api_client, "developer")
        resp = api_client.post(
            "/api/v1/governance/playbooks/WAF-001/activate",
            headers={"Authorization": f"Bearer {token}"},
            json={"version": "1.0.0", "scope": {"environment": "production"}},
        )
        assert resp.status_code == 403
        assert "thiếu quyền hạn" in resp.text.lower() or "permission" in resp.text.lower()

    def test_02_developer_cannot_approve_response_containment(self, api_client):
        """SOAR_DEVELOPER cannot approve containment actions (SoD)."""
        token = get_user_token(api_client, "developer")
        rec = service.orchestrator.approval_store.create_request(
            event_id="ev-dev-rest-02",
            trace_id="tr-dev-rest-02",
            action="BLOCK",
            target="10.0.0.1",
            reason="Test SoD",
            risk_score=90,
            requested_by="soc_l1",
        )
        resp = api_client.post(
            f"/api/v1/approvals/{rec.approval_id}/decision",
            headers={"Authorization": f"Bearer {token}"},
            json={"decision": "APPROVED", "note": "Dev trying to approve"},
        )
        assert resp.status_code == 403

    def test_03_developer_cannot_manage_users(self, api_client):
        """SOAR_DEVELOPER cannot create or update users in IAM."""
        token = get_user_token(api_client, "developer")
        resp = api_client.post(
            "/api/v1/iam/users",
            headers={"Authorization": f"Bearer {token}"},
            json={
                "username": "escalated_user",
                "email": "escalated@test.org",
                "password": "Password123!@#",
                "roles": ["SUPER_ADMIN"],
            },
        )
        assert resp.status_code == 403


class TestAdministratorRestrictions:
    def test_04_admin_cannot_edit_workflow_logic(self, api_client):
        """SOAR_ADMINISTRATOR cannot edit or create workflow logic (Least Privilege & SoD)."""
        token = get_user_token(api_client, "soar_admin")
        with get_iam_db() as db:
            user = db.query(User).filter(User.username == "soar_admin").first()
            from soar.iam.authorization_service import AuthorizationService
            res = AuthorizationService.authorize(
                db, user=user, action="workflow.update", resource={"workflow_id": "WF_TEST"}
            )
            assert res.allowed is False
            assert res.status_code == 403
            assert res.policy_code in {"PERMISSION_DENIED", "SOD_ADMIN_LOGIC_MODIFICATION_RESTRICTION"}

    def test_05_admin_cannot_edit_playbook_yaml(self, api_client):
        """SOAR_ADMINISTRATOR cannot edit or author playbook YAML (Least Privilege & SoD)."""
        token = get_user_token(api_client, "soar_admin")
        resp = api_client.post(
            "/api/v1/governance/playbooks/draft",
            headers={"Authorization": f"Bearer {token}"},
            json={
                "playbook_id": "WAF-001",
                "name": "Tampered Playbook",
                "description": "Admin attempting to alter YAML",
                "content_yaml": "name: tampered\nsteps: []",
                "version": "1.0.1",
            },
        )
        assert resp.status_code == 403
        assert "thiếu quyền hạn" in resp.text.lower() or "permission" in resp.text.lower()

    def test_06_admin_cannot_import_knowledge(self, api_client):
        """SOAR_ADMINISTRATOR cannot import or modify curated knowledge sources (Least Privilege & SoD)."""
        token = get_user_token(api_client, "soar_admin")
        with get_iam_db() as db:
            user = db.query(User).filter(User.username == "soar_admin").first()
            from soar.iam.authorization_service import AuthorizationService
            res = AuthorizationService.authorize(
                db, user=user, action="knowledge.source.import", resource={"source": "MITRE"}
            )
            assert res.allowed is False
            assert res.status_code == 403
            assert res.policy_code in {"PERMISSION_DENIED", "SOD_ADMIN_LOGIC_MODIFICATION_RESTRICTION"}

    def test_07_admin_cannot_approve_response_containment(self, api_client):
        """SOAR_ADMINISTRATOR cannot approve containment actions (Operations vs Governance)."""
        token = get_user_token(api_client, "soar_admin")
        rec = service.orchestrator.approval_store.create_request(
            event_id="ev-adm-rest-07",
            trace_id="tr-adm-rest-07",
            action="BLOCK",
            target="10.0.0.2",
            reason="Test SoD",
            risk_score=90,
            requested_by="soc_l1",
        )
        resp = api_client.post(
            f"/api/v1/approvals/{rec.approval_id}/decision",
            headers={"Authorization": f"Bearer {token}"},
            json={"decision": "APPROVED", "note": "Admin trying to approve"},
        )
        assert resp.status_code == 403


class TestAnalystRestrictions:
    def test_08_analyst_l1_cannot_approve_containment(self, api_client):
        """SOC_ANALYST_L1 cannot approve containment actions."""
        token = get_user_token(api_client, "soc_l1")
        rec = service.orchestrator.approval_store.create_request(
            event_id="ev-l1-rest-08",
            trace_id="tr-l1-rest-08",
            action="BLOCK",
            target="10.0.0.3",
            reason="Triage test",
            risk_score=60,
            requested_by="system",
        )
        resp = api_client.post(
            f"/api/v1/approvals/{rec.approval_id}/decision",
            headers={"Authorization": f"Bearer {token}"},
            json={"decision": "APPROVED", "note": "L1 trying to approve"},
        )
        assert resp.status_code == 403

    def test_09_analyst_l1_cannot_activate_playbook(self, api_client):
        """SOC_ANALYST_L1 cannot activate playbooks."""
        token = get_user_token(api_client, "soc_l1")
        resp = api_client.post(
            "/api/v1/governance/playbooks/WAF-001/activate",
            headers={"Authorization": f"Bearer {token}"},
            json={"version": "1.0.0"},
        )
        assert resp.status_code == 403

    def test_10_analyst_l2_cannot_self_approve(self, api_client):
        """SENIOR_SOC_ANALYST cannot self-approve requests they created."""
        token = get_user_token(api_client, "soc_l2")
        rec = service.orchestrator.approval_store.create_request(
            event_id="ev-l2-self-10",
            trace_id="tr-l2-self-10",
            action="BLOCK",
            target="10.0.0.4",
            reason="Self-approval test",
            risk_score=95,
            requested_by="soc_l2",
        )
        resp = api_client.post(
            f"/api/v1/approvals/{rec.approval_id}/decision",
            headers={"Authorization": f"Bearer {token}"},
            json={"decision": "APPROVED", "note": "L2 self approval attempt"},
        )
        assert resp.status_code == 403
        assert "dual control" in resp.text.lower() or "tự phê duyệt" in resp.text.lower()


class TestBreakGlassPrivilegeScope:
    def test_11_breakglass_cannot_approve_response(self, api_client):
        """BREAK_GLASS_SUPERUSER cannot approve containment even with active session."""
        token = get_user_token(api_client, "breakglass")
        # Activate session
        api_client.post(
            "/api/v1/auth/break-glass/activate",
            headers={"Authorization": f"Bearer {token}"},
            json={"reason": "Testing breakglass scope limitations", "ticket_ref": "INC-2026-8801"},
        )
        rec = service.orchestrator.approval_store.create_request(
            event_id="ev-bg-scope-11",
            trace_id="tr-bg-scope-11",
            action="BLOCK",
            target="10.0.0.5",
            reason="Testing breakglass approval attempt",
            risk_score=80,
            requested_by="soc_l1",
        )
        resp = api_client.post(
            f"/api/v1/approvals/{rec.approval_id}/decision",
            headers={"Authorization": f"Bearer {token}"},
            json={"decision": "APPROVED", "note": "Breakglass attempt"},
        )
        assert resp.status_code == 403

        # Revoke session
        api_client.post(
            "/api/v1/auth/break-glass/revoke",
            headers={"Authorization": f"Bearer {token}"},
            json={"reason": "Teardown test"},
        )
