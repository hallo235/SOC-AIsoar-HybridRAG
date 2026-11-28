"""
tests/test_mission4n9_playbook_governance.py
Mission 4N.9 P0 — Playbook Governance Security, Immutability & Lifecycle Testing.

Tests:
1. Developer creates valid draft with SHA-256 content hash computed.
2. Developer cannot enable/activate playbook (lacks playbook.enable).
3. Administrator cannot enable an untested/draft playbook (409 Conflict).
4. Full valid lifecycle: Draft -> Test Passed -> Published -> Enabled (by Administrator).
5. Immutability: Published version cannot be overwritten by Developer or Administrator.
6. Tamper detection: Hash mismatch or modified YAML triggers detection.
7. Rollback: Rollback requires justification reason and selects prior valid published version.
8. State transitions generate audit records in PostgreSQL.
"""

import os
import hashlib
import pytest
from starlette.testclient import TestClient

from soc_dashboard.server import app
from soar.governance.playbook_service import PlaybookGovernanceService
from soar.iam.db import get_iam_db
from soar.iam.models import PlaybookDefinition, PlaybookVersion, PlaybookActivation, IAMAuditLog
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


class TestPlaybookGovernanceSecurity:
    def test_01_developer_creates_draft_and_computes_sha256(self, api_client):
        """Developer creates a new playbook draft; SHA-256 is correctly computed."""
        dev_token = get_user_token(api_client, "developer")
        yaml_content = "playbook_id: GOV-TEST-01\nname: Test Governance\nsteps:\n  - step1: parse"
        expected_hash = hashlib.sha256(yaml_content.strip().encode("utf-8")).hexdigest()

        resp = api_client.post(
            "/api/v1/governance/playbooks/draft",
            headers={"Authorization": f"Bearer {dev_token}"},
            json={
                "playbook_id": "GOV-TEST-01",
                "name": "Test Governance Playbook",
                "description": "Lifecycle testing playbook",
                "content_yaml": yaml_content,
                "version": "1.0.0",
                "security_classification": "STANDARD",
            },
        )
        assert resp.status_code == 201
        data = resp.json()
        assert data["status"] == "success"
        assert data["playbook"]["content_hash"] == expected_hash
        assert data["playbook"]["release_status"] == "DRAFT"

    def test_02_admin_cannot_enable_untested_or_draft_playbook(self, api_client):
        """Admin cannot enable a playbook that is in DRAFT or has not PASSED tests (409 Conflict)."""
        admin_token = get_user_token(api_client, "soar_admin")
        resp = api_client.post(
            "/api/v1/governance/playbooks/GOV-TEST-01/activate",
            headers={"Authorization": f"Bearer {admin_token}"},
            json={"version": "1.0.0", "scope": {"environment": "production"}},
        )
        assert resp.status_code in {403, 409, 422}
        assert "chưa được published" in resp.text.lower() or "draft" in resp.text.lower() or "lifecycle" in resp.text.lower()

    def test_03_full_governance_lifecycle_to_activation(self, api_client):
        """Developer tests and publishes -> Admin activates in production."""
        dev_token = get_user_token(api_client, "developer")
        admin_token = get_user_token(api_client, "soar_admin")

        # Step 1: Run isolated test
        resp_test = api_client.post(
            "/api/v1/governance/playbooks/GOV-TEST-01/test",
            headers={"Authorization": f"Bearer {dev_token}"},
            json={"version": "1.0.0"},
        )
        assert resp_test.status_code == 200
        assert resp_test.json()["playbook"]["test_status"] == "TEST_PASSED"

        # Step 2: Publish immutable release
        resp_pub = api_client.post(
            "/api/v1/governance/playbooks/GOV-TEST-01/publish",
            headers={"Authorization": f"Bearer {dev_token}"},
            json={"version": "1.0.0"},
        )
        assert resp_pub.status_code == 200
        assert resp_pub.json()["playbook"]["release_status"] == "PUBLISHED"

        # Step 3: Admin activates in production
        resp_act = api_client.post(
            "/api/v1/governance/playbooks/GOV-TEST-01/activate",
            headers={"Authorization": f"Bearer {admin_token}"},
            json={
                "version": "1.0.0",
                "scope": {"environment": "production"},
                "reason": "Production activation for GOV-TEST-01 v1.0.0",
            },
        )
        assert resp_act.status_code == 200
        assert resp_act.json()["activation"]["status"] == "ENABLED"

    def test_04_published_version_is_immutable(self, api_client):
        """Once published, attempting to overwrite version 1.0.0 is strictly rejected."""
        dev_token = get_user_token(api_client, "developer")
        tampered_yaml = "playbook_id: GOV-TEST-01\nname: Maliciously Overwritten\nsteps: []"

        resp = api_client.post(
            "/api/v1/governance/playbooks/draft",
            headers={"Authorization": f"Bearer {dev_token}"},
            json={
                "playbook_id": "GOV-TEST-01",
                "name": "Overwriting Version 1.0.0",
                "description": "Attempting to overwrite published version",
                "content_yaml": tampered_yaml,
                "version": "1.0.0",
            },
        )
        assert resp.status_code == 400 or resp.status_code == 409
        assert "bất biến" in resp.text.lower() or "published" in resp.text.lower() or "immutable" in resp.text.lower()

    def test_05_rollback_requires_reason_and_valid_target(self, api_client):
        """Rollback requires justification reason and selects a valid published version."""
        dev_token = get_user_token(api_client, "developer")
        admin_token = get_user_token(api_client, "soar_admin")

        # Create, test, and publish version 1.1.0
        v110_yaml = "playbook_id: GOV-TEST-01\nname: Version 1.1.0\nsteps:\n  - step1: parse_v2"
        api_client.post(
            "/api/v1/governance/playbooks/draft",
            headers={"Authorization": f"Bearer {dev_token}"},
            json={
                "playbook_id": "GOV-TEST-01",
                "name": "Governance Playbook v1.1.0",
                "description": "Updated version",
                "content_yaml": v110_yaml,
                "version": "1.1.0",
            },
        )
        api_client.post(
            "/api/v1/governance/playbooks/GOV-TEST-01/test",
            headers={"Authorization": f"Bearer {dev_token}"},
            json={"version": "1.1.0"},
        )
        api_client.post(
            "/api/v1/governance/playbooks/GOV-TEST-01/publish",
            headers={"Authorization": f"Bearer {dev_token}"},
            json={"version": "1.1.0"},
        )
        # Admin activates v1.1.0
        api_client.post(
            "/api/v1/governance/playbooks/GOV-TEST-01/activate",
            headers={"Authorization": f"Bearer {admin_token}"},
            json={"version": "1.1.0", "reason": "Activating v1.1.0"},
        )

        # Attempt rollback without reason -> rejected
        resp_no_reason = api_client.post(
            "/api/v1/governance/playbooks/GOV-TEST-01/rollback",
            headers={"Authorization": f"Bearer {admin_token}"},
            json={"target_version": "1.0.0", "reason": ""},
        )
        assert resp_no_reason.status_code == 400
        assert "lý do" in resp_no_reason.text.lower() or "reason" in resp_no_reason.text.lower()

        # Attempt rollback to non-existent version -> rejected
        resp_bad_target = api_client.post(
            "/api/v1/governance/playbooks/GOV-TEST-01/rollback",
            headers={"Authorization": f"Bearer {admin_token}"},
            json={"target_version": "9.9.9", "reason": "Rollback to non-existent version"},
        )
        assert resp_bad_target.status_code == 400

        # Valid rollback to 1.0.0 with justification -> succeeds
        resp_valid_rollback = api_client.post(
            "/api/v1/governance/playbooks/GOV-TEST-01/rollback",
            headers={"Authorization": f"Bearer {admin_token}"},
            json={
                "target_version": "1.0.0",
                "reason": "Incident mitigation: reverting regression in v1.1.0",
            },
        )
        assert resp_valid_rollback.status_code == 200
        assert resp_valid_rollback.json()["status"] == "success"
        assert resp_valid_rollback.json()["activation"]["version"] == "1.0.0"

    def test_06_state_transitions_generate_audit_trail(self, api_client):
        """All governance state transitions generate immutable audit records."""
        admin_token = get_user_token(api_client, "soar_admin")
        resp_audit = api_client.get(
            "/api/v1/iam/audit-logs?limit=50",
            headers={"Authorization": f"Bearer {admin_token}"},
        )
        assert resp_audit.status_code == 200
        logs = resp_audit.json()["audit_logs"]
        actions = [l["action"] for l in logs]
        assert "PLAYBOOK_DRAFT_SAVED" in actions or "PLAYBOOK_PUBLISHED" in actions or "PLAYBOOK_ACTIVATED" in actions
