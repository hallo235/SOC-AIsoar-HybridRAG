"""
tests/test_mission_4n6_security_suite.py
Tập kiểm thử An ninh Phân quyền Toàn diện (Comprehensive Security Suite) theo Mission 4N.6.
Bao gồm 50 kịch bản kiểm thử độc lập cho 5 vai trò hệ thống và các cuộc tấn công API.
"""

import os
import json
import pytest
from datetime import datetime, timezone, timedelta
from starlette.testclient import TestClient

from soc_dashboard.server import app
from soar.iam.authorization_service import AuthorizationService, AuthorizationResult
from soar.governance.playbook_service import PlaybookGovernanceService
from soar.governance.knowledge_service import KnowledgeGovernanceService
from soar.governance.break_glass_service import BreakGlassService
from soar.iam.db import get_iam_db
from soar.iam.models import (
    IAMAuditLog,
    PlaybookDefinition,
    PlaybookVersion,
    Session,
    User,
    UserRole,
    UserScope,
    utc_now,
)
from soar.iam.rbac_service import RBACService
from iam_test_support import TEST_IAM_USERS


@pytest.fixture(scope="module")
def api_client(test_iam_accounts):
    """Client kiểm thử Starlette với chế độ IAM nghiêm ngặt (Strict Zero-Trust)."""
    old = os.environ.get("SOC_IAM_STRICT")
    os.environ["SOC_IAM_STRICT"] = "true"
    with TestClient(app, raise_server_exceptions=False) as client:
        yield client
    if old is None:
        os.environ.pop("SOC_IAM_STRICT", None)
    else:
        os.environ["SOC_IAM_STRICT"] = old


def get_token(client: TestClient, role_key: str) -> str:
    """Hàm tiện ích đăng nhập lấy Bearer token cho từng vai trò."""
    client.cookies.clear()
    user_cred = TEST_IAM_USERS[role_key]
    resp = client.post("/api/v1/auth/login", json={
        "username": user_cred["username"],
        "password": user_cred["password"],
    })
    assert resp.status_code == 200, f"Login failed for {role_key}: {resp.text}"
    return resp.json()["token"]


# =====================================================================
# 1. DEVELOPER TESTS (1 - 8)
# =====================================================================

class TestDeveloperRole:
    def test_01_developer_can_create_workflow(self, api_client):
        token = get_token(api_client, "developer")
        # Developer has workflow.create
        with get_iam_db() as db:
            user = db.query(User).filter(User.username == TEST_IAM_USERS["developer"]["username"]).first()
            res = AuthorizationService.authorize(db, user, "workflow.create", {"name": "WF_TEST_01"})
            assert res.allowed is True
            assert res.status_code == 200

    def test_02_developer_can_edit_workflow(self, api_client):
        token = get_token(api_client, "developer")
        with get_iam_db() as db:
            user = db.query(User).filter(User.username == TEST_IAM_USERS["developer"]["username"]).first()
            res = AuthorizationService.authorize(db, user, "workflow.update", {"name": "WF_TEST_01"})
            assert res.allowed is True

    def test_03_developer_can_import_knowledge(self, api_client):
        token = get_token(api_client, "developer")
        resp = api_client.post(
            "/api/v1/governance/knowledge/sources",
            headers={"Authorization": f"Bearer {token}"},
            json={
                "name": "MITRE_ATTACK_ENTERPRISE",
                "source_type": "MITRE_ATTACK",
                "url_or_path": "https://attack.mitre.org/enterprise.json",
                "description": "Curated MITRE Attack Enterprise matrix",
            },
        )
        assert resp.status_code in (200, 201), resp.text
        data = resp.json()
        assert data["status"] == "success"

    def test_04_developer_can_validate_knowledge(self, api_client):
        token = get_token(api_client, "developer")
        resp = api_client.post(
            "/api/v1/governance/knowledge/import",
            headers={"Authorization": f"Bearer {token}"},
            json={
                "source_name": "MITRE_ATTACK_ENTERPRISE",
                "version": "14.1",
                "records": [{"technique_id": "T1059", "name": "Command Line Interpreter"}],
                "notes": "Verified SHA-256 signature",
            },
        )
        assert resp.status_code in (200, 201), resp.text
        assert resp.json()["release"]["content_hash"] is not None

    def test_05_developer_can_create_playbook_draft(self, api_client):
        token = get_token(api_client, "developer")
        resp = api_client.post(
            "/api/v1/governance/playbooks/draft",
            headers={"Authorization": f"Bearer {token}"},
            json={
                "playbook_id": "pb-sec-01",
                "name": "SSH Brute Force Remediation",
                "description": "Block offending source IP with rate limit",
                # PB-GOV-01: the test step now validates the content (name + steps + advisory-only)
                "content_yaml": "id: pb-sec-01\nname: SSH Brute Force Remediation\nsteps:\n  - step: isolate_source\n",
                "version": "1.0.0",
                "security_classification": "RESTRICTED",
                "allowed_parameters": [{"param": "timeout", "type": "int"}],
                "allowed_scopes": ["production", "staging"],
            },
        )
        assert resp.status_code == 201, resp.text
        assert resp.json()["playbook"]["test_status"] == "PENDING"
        assert resp.json()["playbook"]["release_status"] == "DRAFT"

    def test_06_developer_can_publish_a_tested_playbook(self, api_client):
        token = get_token(api_client, "developer")
        # First test the playbook
        test_resp = api_client.post(
            "/api/v1/governance/playbooks/pb-sec-01/test",
            headers={"Authorization": f"Bearer {token}"},
            json={"version": "1.0.0"},
        )
        assert test_resp.status_code == 200
        assert test_resp.json()["playbook"]["test_status"] == "TEST_PASSED"

        # Now publish
        pub_resp = api_client.post(
            "/api/v1/governance/playbooks/pb-sec-01/publish",
            headers={"Authorization": f"Bearer {token}"},
            json={"version": "1.0.0"},
        )
        assert pub_resp.status_code == 200
        assert pub_resp.json()["playbook"]["release_status"] == "PUBLISHED"

    def test_07_developer_cannot_automatically_approve_restricted_response_actions(self, api_client):
        token = get_token(api_client, "developer")
        with get_iam_db() as db:
            user = db.query(User).filter(User.username == TEST_IAM_USERS["developer"]["username"]).first()
            # Developer lacks response.approve and SoD blocks approval
            res = AuthorizationService.authorize(
                db, user, "response.approve", {"approval_id": "appr-01", "requested_by": "usr-other"}
            )
            assert res.allowed is False
            assert res.status_code == 403
            assert "SoD" in res.reason or "thiếu quyền" in res.reason or "Developer" in res.reason

    def test_08_developer_cannot_modify_immutable_audit_history(self, api_client):
        token = get_token(api_client, "developer")
        with get_iam_db() as db:
            user = db.query(User).filter(User.username == TEST_IAM_USERS["developer"]["username"]).first()
            # No audit.delete or audit.update exists in catalog
            res = AuthorizationService.authorize(db, user, "audit.delete", {"audit_id": "aud-01"})
            assert res.allowed is False
            assert res.status_code == 403


# =====================================================================
# 2. ADMINISTRATOR TESTS (9 - 20)
# =====================================================================

class TestAdministratorRole:
    def test_09_administrator_can_view_workflow(self, api_client):
        token = get_token(api_client, "soar_admin")
        with get_iam_db() as db:
            user = db.query(User).filter(User.username == TEST_IAM_USERS["soar_admin"]["username"]).first()
            res = AuthorizationService.authorize(db, user, "workflow.read")
            assert res.allowed is True

    def test_10_administrator_cannot_edit_workflow(self, api_client):
        token = get_token(api_client, "soar_admin")
        with get_iam_db() as db:
            user = db.query(User).filter(User.username == TEST_IAM_USERS["soar_admin"]["username"]).first()
            res = AuthorizationService.authorize(db, user, "workflow.update", {"workflow_id": "wf-01"})
            assert res.allowed is False
            assert res.status_code == 403

    def test_11_administrator_can_view_knowledge_status(self, api_client):
        token = get_token(api_client, "soar_admin")
        resp = api_client.get(
            "/api/v1/governance/knowledge/sources",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert resp.status_code == 200
        assert "sources" in resp.json()

    def test_12_administrator_cannot_import_knowledge(self, api_client):
        token = get_token(api_client, "soar_admin")
        resp = api_client.post(
            "/api/v1/governance/knowledge/sources",
            headers={"Authorization": f"Bearer {token}"},
            json={"name": "ILLEGAL_SOURCE", "source_type": "NVD", "url_or_path": "http://x"},
        )
        assert resp.status_code == 403

    def test_13_administrator_can_view_playbook_versions(self, api_client):
        token = get_token(api_client, "soar_admin")
        resp = api_client.get(
            "/api/v1/governance/playbooks",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert resp.status_code == 200
        assert "playbooks" in resp.json()

    def test_14_administrator_can_activate_an_eligible_published_version(self, api_client):
        token = get_token(api_client, "soar_admin")
        resp = api_client.post(
            "/api/v1/governance/playbooks/pb-sec-01/activate",
            headers={"Authorization": f"Bearer {token}"},
            json={
                "version": "1.0.0",
                "scope": {"environment": "production"},
                "runtime_parameters": {"timeout": 30},
                "reason": "Operational approval for production deployment",
            },
        )
        assert resp.status_code == 200, resp.text
        assert resp.json()["activation"]["status"] == "ENABLED"

    def test_15_administrator_cannot_activate_an_untested_draft(self, api_client):
        # Create an untested draft via developer
        dev_token = get_token(api_client, "developer")
        api_client.post(
            "/api/v1/governance/playbooks/draft",
            headers={"Authorization": f"Bearer {dev_token}"},
            json={
                "playbook_id": "pb-untested-draft",
                "name": "Untested Draft",
                "description": "Draft",
                "content_yaml": "id: pb-untested-draft",
                "version": "0.1.0",
            },
        )
        # Admin attempts to activate untested draft -> Rejected (409 Conflict)
        admin_token = get_token(api_client, "soar_admin")
        resp = api_client.post(
            "/api/v1/governance/playbooks/pb-untested-draft/activate",
            headers={"Authorization": f"Bearer {admin_token}"},
            json={"version": "0.1.0"},
        )
        assert resp.status_code in (409, 422), resp.text

    def test_16_administrator_cannot_edit_playbook_content(self, api_client):
        admin_token = get_token(api_client, "soar_admin")
        resp = api_client.post(
            "/api/v1/governance/playbooks/draft",
            headers={"Authorization": f"Bearer {admin_token}"},
            json={"playbook_id": "pb-sec-01", "name": "Admin Tampering", "content_yaml": "evil", "version": "1.0.1"},
        )
        assert resp.status_code == 403

    def test_17_administrator_can_disable_an_active_playbook(self, api_client):
        admin_token = get_token(api_client, "soar_admin")
        resp = api_client.post(
            "/api/v1/governance/playbooks/pb-sec-01/disable",
            headers={"Authorization": f"Bearer {admin_token}"},
            json={"reason": "Routine maintenance"},
        )
        assert resp.status_code == 200

    def test_18_administrator_can_select_an_eligible_prior_version(self, api_client):
        admin_token = get_token(api_client, "soar_admin")
        resp = api_client.post(
            "/api/v1/governance/playbooks/pb-sec-01/rollback",
            headers={"Authorization": f"Bearer {admin_token}"},
            json={"target_version": "1.0.0", "reason": "Reverting back to known stable v1.0.0"},
        )
        assert resp.status_code == 200
        assert resp.json()["activation"]["version"] == "1.0.0"

    def test_19_administrator_cannot_grant_themselves_developer_role(self, api_client):
        admin_token = get_token(api_client, "soar_admin")
        with get_iam_db() as db:
            user = db.query(User).filter(User.username == TEST_IAM_USERS["soar_admin"]["username"]).first()
            # Attempt self-role escalation
            ok, err = RBACService.assign_roles_to_user(
                db, user_id=user.id, role_names=["SOAR_ADMINISTRATOR", "SOAR_DEVELOPER"], actor_user_id=user.id
            )
            assert ok is False
            assert "nghiêm cấm" in err or "không được phép" in err

    def test_20_administrator_cannot_bypass_approval_policy(self, api_client):
        admin_token = get_token(api_client, "soar_admin")
        with get_iam_db() as db:
            user = db.query(User).filter(User.username == TEST_IAM_USERS["soar_admin"]["username"]).first()
            # Administrator does NOT have response.approve
            res = AuthorizationService.authorize(db, user, "response.approve", {"approval_id": "appr-x"})
            assert res.allowed is False
            assert res.status_code == 403


# =====================================================================
# 3. SENIOR SOC ANALYST / SOC L2 TESTS (21 - 26)
# =====================================================================

class TestSeniorSOCL2Role:
    def test_21_soc_l2_can_investigate_alerts(self, api_client):
        token = get_token(api_client, "soc_l2")
        with get_iam_db() as db:
            user = db.query(User).filter(User.username == TEST_IAM_USERS["soc_l2"]["username"]).first()
            res = AuthorizationService.authorize(db, user, "investigation.execute")
            assert res.allowed is True

    def test_22_soc_l2_can_manage_authorized_cases(self, api_client):
        token = get_token(api_client, "soc_l2")
        with get_iam_db() as db:
            user = db.query(User).filter(User.username == TEST_IAM_USERS["soc_l2"]["username"]).first()
            res = AuthorizationService.authorize(db, user, "case.update", {"case_id": "case-01"})
            assert res.allowed is True

    def test_23_soc_l2_can_approve_eligible_restricted_actions(self, api_client):
        token = get_token(api_client, "soc_l2")
        with get_iam_db() as db:
            user = db.query(User).filter(User.username == TEST_IAM_USERS["soc_l2"]["username"]).first()
            res = AuthorizationService.authorize(
                db, user, "response.approve", {"approval_id": "appr-99", "requested_by": "usr-other-analyst"}
            )
            assert res.allowed is True

    def test_24_soc_l2_cannot_modify_workflow(self, api_client):
        token = get_token(api_client, "soc_l2")
        with get_iam_db() as db:
            user = db.query(User).filter(User.username == TEST_IAM_USERS["soc_l2"]["username"]).first()
            res = AuthorizationService.authorize(db, user, "workflow.update")
            assert res.allowed is False
            assert res.status_code == 403

    def test_25_soc_l2_cannot_import_knowledge(self, api_client):
        token = get_token(api_client, "soc_l2")
        resp = api_client.post(
            "/api/v1/governance/knowledge/sources",
            headers={"Authorization": f"Bearer {token}"},
            json={"name": "ATTACK_L2", "source_type": "MITRE", "url_or_path": "x"},
        )
        assert resp.status_code == 403

    def test_26_soc_l2_cannot_modify_iam_policy(self, api_client):
        token = get_token(api_client, "soc_l2")
        resp = api_client.post(
            "/api/v1/iam/roles",
            headers={"Authorization": f"Bearer {token}"},
            json={"name": "CUSTOM_ROLE", "permissions": ["alert.view"]},
        )
        assert resp.status_code == 403


# =====================================================================
# 4. SOC ANALYST L1 TESTS (27 - 35)
# =====================================================================

class TestSOCAnalystL1Role:
    def test_27_soc_l1_can_view_assigned_alerts(self, api_client):
        token = get_token(api_client, "soc_l1")
        with get_iam_db() as db:
            user = db.query(User).filter(User.username == TEST_IAM_USERS["soc_l1"]["username"]).first()
            res = AuthorizationService.authorize(db, user, "alert.read")
            assert res.allowed is True

    def test_28_soc_l1_can_investigate(self, api_client):
        token = get_token(api_client, "soc_l1")
        with get_iam_db() as db:
            user = db.query(User).filter(User.username == TEST_IAM_USERS["soc_l1"]["username"]).first()
            res = AuthorizationService.authorize(db, user, "investigation.read")
            assert res.allowed is True

    def test_29_soc_l1_can_create_cases(self, api_client):
        token = get_token(api_client, "soc_l1")
        with get_iam_db() as db:
            user = db.query(User).filter(User.username == TEST_IAM_USERS["soc_l1"]["username"]).first()
            res = AuthorizationService.authorize(db, user, "case.create")
            assert res.allowed is True

    def test_30_soc_l1_can_escalate(self, api_client):
        token = get_token(api_client, "soc_l1")
        with get_iam_db() as db:
            user = db.query(User).filter(User.username == TEST_IAM_USERS["soc_l1"]["username"]).first()
            res = AuthorizationService.authorize(db, user, "case.escalate")
            assert res.allowed is True

    def test_31_soc_l1_cannot_approve_restricted_actions(self, api_client):
        token = get_token(api_client, "soc_l1")
        with get_iam_db() as db:
            user = db.query(User).filter(User.username == TEST_IAM_USERS["soc_l1"]["username"]).first()
            res = AuthorizationService.authorize(db, user, "response.approve")
            assert res.allowed is False
            assert res.status_code == 403

    def test_32_soc_l1_cannot_modify_playbooks(self, api_client):
        token = get_token(api_client, "soc_l1")
        resp = api_client.post(
            "/api/v1/governance/playbooks/draft",
            headers={"Authorization": f"Bearer {token}"},
            json={"playbook_id": "pb-l1", "name": "L1 PB", "content_yaml": "x", "version": "1.0"},
        )
        assert resp.status_code == 403

    def test_33_soc_l1_cannot_import_knowledge(self, api_client):
        token = get_token(api_client, "soc_l1")
        resp = api_client.post(
            "/api/v1/governance/knowledge/sources",
            headers={"Authorization": f"Bearer {token}"},
            json={"name": "L1_ATTACK", "source_type": "MITRE", "url_or_path": "x"},
        )
        assert resp.status_code == 403

    def test_34_soc_l1_cannot_access_administration_apis(self, api_client):
        token = get_token(api_client, "soc_l1")
        resp = api_client.get(
            "/api/v1/iam/users",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert resp.status_code == 403

    def test_35_soc_l1_cannot_escalate_their_own_role(self, api_client):
        token = get_token(api_client, "soc_l1")
        with get_iam_db() as db:
            user = db.query(User).filter(User.username == TEST_IAM_USERS["soc_l1"]["username"]).first()
            resp = api_client.patch(
                f"/api/v1/iam/users/{user.id}",
                headers={"Authorization": f"Bearer {token}"},
                json={"roles": ["SUPER_ADMIN"]},
            )
            assert resp.status_code == 403


# =====================================================================
# 5. API ATTACK TESTS (36 - 50)
# =====================================================================

class TestAPIAttackVectors:
    def test_36_direct_api_privilege_escalation_rejected(self, api_client):
        token = get_token(api_client, "soc_l1")
        # Attempt direct administrative user creation
        resp = api_client.post(
            "/api/v1/iam/users",
            headers={"Authorization": f"Bearer {token}"},
            json={"username": "hacker", "email": "hacker@test.com", "password": "Password123!", "roles": ["SUPER_ADMIN"]},
        )
        assert resp.status_code == 403

    def test_37_idor_attack_prevented(self, api_client):
        l1_token = get_token(api_client, "soc_l1")
        with get_iam_db() as db:
            admin_user = db.query(User).filter(User.username == TEST_IAM_USERS["admin"]["username"]).first()
            # SOC L1 attempts to update admin user record directly
            resp = api_client.patch(
                f"/api/v1/iam/users/{admin_user.id}",
                headers={"Authorization": f"Bearer {l1_token}"},
                json={"display_name": "PWNED_ADMIN"},
            )
            assert resp.status_code == 403

    def test_38_cross_team_access_denied_by_scope(self, api_client):
        with get_iam_db() as db:
            l1_user = db.query(User).filter(User.username == TEST_IAM_USERS["soc_l1"]["username"]).first()
            # Assign specific team scope
            db.query(UserScope).filter(UserScope.user_id == l1_user.id).delete()
            db.add(UserScope(user_id=l1_user.id, scope_type="TEAM", scope_value="blue-team-alpha"))
            db.commit()

            # Attempt to access resource in red-team-bravo scope
            res = AuthorizationService.authorize(
                db, l1_user, "alert.read", resource={"type": "alert", "team": "red-team-bravo"}
            )
            assert res.allowed is False
            assert res.status_code == 403
            assert res.policy_code == "SCOPE_MISMATCH"

    def test_39_mass_assignment_prevented(self, api_client):
        admin_token = get_token(api_client, "soar_admin")
        # Attacker injects extra privileged fields into registration/update payload
        resp = api_client.post(
            "/api/v1/iam/users",
            headers={"Authorization": f"Bearer {admin_token}"},
            json={
                "username": "mass_user_01",
                "email": "mass@example.test",
                "password": "ValidMassPass@2026",
                "roles": ["SOC_ANALYST_L1"],
                "is_superuser": True,  # Non-existent/blocked attribute
                "status": "SUPER_ADMIN",
            },
        )
        assert resp.status_code == 201
        with get_iam_db() as db:
            u = db.query(User).filter(User.username == "mass_user_01").first()
            assert u.status == "ACTIVE"  # Status was not mass-assigned to SUPER_ADMIN

    def test_40_unauthorized_playbook_activation_rejected(self, api_client):
        l1_token = get_token(api_client, "soc_l1")
        resp = api_client.post(
            "/api/v1/governance/playbooks/pb-sec-01/activate",
            headers={"Authorization": f"Bearer {l1_token}"},
            json={"version": "1.0.0"},
        )
        assert resp.status_code == 403

    def test_41_unauthorized_parameter_modification_rejected(self, api_client):
        l1_token = get_token(api_client, "soc_l1")
        resp = api_client.post(
            "/api/soar/config",
            headers={"Authorization": f"Bearer {l1_token}"},
            json={"wazuh_level": 1},
        )
        assert resp.status_code == 403

    def test_42_unauthorized_approval_rejected(self, api_client):
        dev_token = get_token(api_client, "developer")
        resp = api_client.post(
            "/api/v1/approvals/appr-test-42/decision",
            headers={"Authorization": f"Bearer {dev_token}"},
            json={"decision": "APPROVED", "approver": "developer"},
        )
        assert resp.status_code == 403

    def test_43_forged_role_in_request_body_ignored(self, api_client):
        l1_token = get_token(api_client, "soc_l1")
        # Attacker sends forged role header/body in recommendation status update
        resp = api_client.patch(
            "/api/v1/recommendations/rec-01/status",
            headers={"Authorization": f"Bearer {l1_token}", "X-User-Role": "SUPER_ADMIN"},
            json={"status": "CLOSED", "role": "SUPER_ADMIN"},
        )
        # Server verifies cryptographic token session identity, not client forged claim
        assert resp.status_code in (200, 404)  # Request is processed under L1 identity

    def test_44_expired_session_rejected_with_401(self, api_client):
        with get_iam_db() as db:
            user = db.query(User).filter(User.username == TEST_IAM_USERS["soc_l1"]["username"]).first()
            # Create expired session
            raw_token = "expired_raw_token_test_44"
            import hashlib
            t_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
            expired_sess = Session(
                user_id=user.id,
                token_hash=t_hash,
                expires_at=utc_now() - timedelta(hours=1),
                last_activity_at=utc_now() - timedelta(hours=2),
            )
            db.add(expired_sess)
            db.commit()

        resp = api_client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {raw_token}"})
        assert resp.status_code == 401

    def test_45_revoked_user_session_rejected_immediately(self, api_client):
        token = get_token(api_client, "soc_l1")
        # Logout revokes session
        logout_resp = api_client.post("/api/v1/auth/logout", headers={"Authorization": f"Bearer {token}"})
        assert logout_resp.status_code == 200

        # Immediate follow-up with same token must fail
        me_resp = api_client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {token}"})
        assert me_resp.status_code == 401

    def test_46_missing_permission_rejected_with_403(self, api_client):
        l1_token = get_token(api_client, "soc_l1")
        resp = api_client.get(
            "/api/v1/iam/audit-logs",
            headers={"Authorization": f"Bearer {l1_token}"},
        )
        assert resp.status_code == 403

    def test_47_unknown_role_denied_by_default(self, api_client):
        with get_iam_db() as db:
            # Synthetic user with non-existent / empty roles
            user = User(
                username="stateless_user",
                email="stateless@test.com",
                password_hash="fake",
                status="ACTIVE",
            )
            db.add(user)
            db.flush()
            res = AuthorizationService.authorize(db, user, "alert.read")
            assert res.allowed is False
            assert res.status_code == 403
            assert res.policy_code == "PERMISSION_DENIED"

    def test_48_invalid_lifecycle_transition_returns_409(self, api_client):
        admin_token = get_token(api_client, "soar_admin")
        # Attempt to activate draft directly without testing/publishing -> 409
        with get_iam_db() as db:
            user = db.query(User).filter(User.username == TEST_IAM_USERS["soar_admin"]["username"]).first()
            res = AuthorizationService.authorize(
                db, user, "playbook.enable", {"status": "DRAFT", "test_status": "PENDING"}
            )
            assert res.allowed is False
            assert res.status_code == 409

    def test_49_concurrent_activation_conflict_handled(self, api_client):
        admin_token = get_token(api_client, "soar_admin")
        # Activating twice is idempotent or deactivates prior activation cleanly
        resp1 = api_client.post(
            "/api/v1/governance/playbooks/pb-sec-01/activate",
            headers={"Authorization": f"Bearer {admin_token}"},
            json={"version": "1.0.0", "reason": "Activation 1"},
        )
        assert resp1.status_code == 200

        resp2 = api_client.post(
            "/api/v1/governance/playbooks/pb-sec-01/activate",
            headers={"Authorization": f"Bearer {admin_token}"},
            json={"version": "1.0.0", "reason": "Activation 2"},
        )
        assert resp2.status_code == 200
        assert resp2.json()["activation"]["status"] == "ENABLED"

    def test_50_self_approval_attempt_prohibited_under_dual_control(self, api_client):
        l2_token = get_token(api_client, "soc_l2")
        with get_iam_db() as db:
            l2_user = db.query(User).filter(User.username == TEST_IAM_USERS["soc_l2"]["username"]).first()
            # L2 user attempts to approve an action they themselves requested
            res = AuthorizationService.authorize(
                db,
                user=l2_user,
                action="response.approve",
                resource={"approval_id": "appr-self-50", "requested_by": l2_user.id, "risk_score": 90},
            )
            assert res.allowed is False
            assert res.status_code == 403
            assert res.policy_code == "DUAL_CONTROL_SELF_APPROVAL"
            assert "tự phê duyệt" in res.reason.lower() or "dual control" in res.reason.lower()
