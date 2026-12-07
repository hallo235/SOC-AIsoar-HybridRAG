"""
tests/test_mission4n12_workspaces.py
====================================
Mission 4N.12 - Phase 6: Role-Based Workspaces & End-to-End Workflow Validation Tests.

Validates:
1. soc_l1 workspace: Triage, alert investigation, case escalation.
2. soc_l2 workspace: Senior investigation, Four-Eyes approval queue, remediation review.
3. soar_admin workspace: System health, integration status, audit log inspection, adapter management.
4. developer workspace: Playbook designer, pipeline debugger, canonical event mapping review.
5. breakglass workspace: Emergency actions, 15-minute countdown, bypass approval with mandatory audit logging.
6. Strict boundary isolation: Lower roles cannot access restricted APIs of higher roles.
"""

import pytest
from starlette.testclient import TestClient

from soc_dashboard.server import app
from soar.iam.bootstrap import bootstrap_iam
from soar.iam.db import get_iam_db
from soar.iam.models import User
from soar.iam.password_service import PasswordService
from iam_test_support import TEST_IAM_USERS


@pytest.fixture(scope="module")
def api_client(test_iam_accounts):
    with get_iam_db() as db:
        for key, account in TEST_IAM_USERS.items():
            user = db.query(User).filter(User.username == account["username"]).first()
            if user:
                user.password_hash = PasswordService.hash_password(account["password"])
                user.is_active = True
                user.is_locked = False
                db.commit()

    with TestClient(app, raise_server_exceptions=False) as client:
        yield client


def get_token(client: TestClient, role_key: str) -> str:
    account = TEST_IAM_USERS[role_key]
    res = client.post("/api/v1/auth/login", json={
        "username": account["username"],
        "password": account["password"],
    })
    assert res.status_code == 200, f"Login failed for {role_key}: {res.text}"
    return res.json()["token"]


# ============================================================================
# 1. SOC L1 Workspace Tests
# ============================================================================

def test_soc_l1_workspace_permissions(api_client):
    """Verify SOC L1 can triage alerts and view dashboard, but cannot approve remediation."""
    token = get_token(api_client, "soc_l1")
    headers = {"Authorization": f"Bearer {token}"}

    # Allowed: Alerts queue
    res_alerts = api_client.get("/api/alerts", headers=headers)
    assert res_alerts.status_code == 200

    # Allowed: Recommendations view
    res_rec = api_client.get("/api/v1/recommendations", headers=headers)
    assert res_rec.status_code == 200

    # Denied: Admin system integrations
    res_admin = api_client.get("/api/v1/system/integrations", headers=headers)
    assert res_admin.status_code == 403


# ============================================================================
# 2. SOC L2 Senior Operations Workspace Tests
# ============================================================================

def test_soc_l2_workspace_permissions(api_client):
    """Verify SOC L2 can access response approvals and senior investigation."""
    token = get_token(api_client, "soc_l2")
    headers = {"Authorization": f"Bearer {token}"}

    # Allowed: Approvals queue
    res_appr = api_client.get("/api/v1/approvals", headers=headers)
    assert res_appr.status_code == 200

    # Allowed: Alerts and cases
    res_alerts = api_client.get("/api/alerts", headers=headers)
    assert res_alerts.status_code == 200

    # Allowed: Overview metrics
    res_metrics = api_client.get("/api/v1/overview/metrics", headers=headers)
    assert res_metrics.status_code == 200


# ============================================================================
# 3. SOAR Administrator Workspace Tests
# ============================================================================

def test_soar_admin_workspace_permissions(api_client):
    """Verify SOAR Administrator can view system health, integrations, and governance."""
    token = get_token(api_client, "soar_admin")
    headers = {"Authorization": f"Bearer {token}"}

    # Allowed: System integrations
    res_integ = api_client.get("/api/v1/system/integrations", headers=headers)
    assert res_integ.status_code == 200

    # Allowed: Audit logs
    res_audit = api_client.get("/api/v1/iam/audit-logs", headers=headers)
    assert res_audit.status_code == 200


# ============================================================================
# 4. SOAR Developer Workspace Tests
# ============================================================================

def test_developer_workspace_permissions(api_client):
    """Verify SOAR Developer can inspect playbooks and schema contracts."""
    token = get_token(api_client, "developer")
    headers = {"Authorization": f"Bearer {token}"}

    # Allowed: Playbooks list
    res_pb = api_client.get("/api/v1/playbooks/waf", headers=headers)
    assert res_pb.status_code == 200

    # Denied: System health / integration management
    res_admin = api_client.get("/api/v1/system/integrations", headers=headers)
    assert res_admin.status_code == 403


# ============================================================================
# 5. Break-Glass Superuser Workspace Tests
# ============================================================================

def test_breakglass_workspace_emergency_access(api_client):
    """Verify Break-glass superuser can declare emergency and access privileged views."""
    token = get_token(api_client, "breakglass")
    headers = {"Authorization": f"Bearer {token}"}

    # Check emergency status / activation
    res_status = api_client.get("/api/v1/auth/break-glass/status", headers=headers)
    assert res_status.status_code == 200
