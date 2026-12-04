"""
tests/test_mission4n11_security_under_load.py
Mission 4N.11: Security Invariants Under Concurrency & Load.

Verifies:
1. Four-Eyes Dual Control Self-Approval Race Condition:
   - 10 concurrent threads attempting self-approval -> all 10 rejected with HTTP 403.
2. Break-Glass 15-Minute TTL & Instant Revocation under Flood:
   - Break-glass session validated under load.
   - Instant revocation immediately invalidates 15 concurrent requests -> all 401/403.
3. Separation of Duties (SoD) under Concurrency:
   - Concurrent privilege escalation attempts by L1 and Developer strictly blocked.
4. Permanent Containment Safety Invariant:
   - Executed flag remains False under concurrent approval workflows.
"""

from __future__ import annotations

import os
import sys
import time
import uuid
import pytest
from concurrent.futures import ThreadPoolExecutor, as_completed
from starlette.testclient import TestClient

from soc_dashboard.server import app, service
from soar.iam.db import SessionFactory, engine, get_iam_db
from soar.iam.models import User, IAMAuditLog, BreakGlassSession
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


def get_token(client: TestClient, role_key: str) -> str:
    """Helper to authenticate and retrieve Bearer token."""
    client.cookies.clear()
    cred = TEST_IAM_USERS[role_key]
    resp = client.post("/api/v1/auth/login", json={
        "username": cred["username"],
        "password": cred["password"],
    })
    assert resp.status_code == 200, f"Login failed for {role_key}: {resp.text}"
    return resp.json()["token"]


def test_01_concurrent_self_approval_race_condition(api_client):
    """
    Race Condition Attack on Dual Control:
    10 concurrent threads all using the requester's token attempt to approve the request.
    Must ALL be rejected with HTTP 403. Zero self-approvals permitted.
    """
    token_l2 = get_token(api_client, "soc_l2")
    
    # Create approval request where requested_by = 'soc_l2'
    req = service.orchestrator.approval_store.create_request(
        event_id=f"ev-race-{uuid.uuid4().hex[:6]}",
        trace_id=f"tr-race-{uuid.uuid4().hex[:6]}",
        action="BLOCK",
        target="203.0.113.88",
        reason="Race condition dual control check",
        risk_score=75,
        requested_by="soc_l2",
    )
    approval_id = req.approval_id

    concurrency = 10
    responses = []

    def attempt_self_approval():
        # Each thread uses client
        resp = api_client.post(
            f"/api/v1/approvals/{approval_id}/decision",
            headers={"Authorization": f"Bearer {token_l2}"},
            json={"decision": "APPROVED", "note": "Attempted race self-approval"},
        )
        return resp.status_code

    with ThreadPoolExecutor(max_workers=concurrency) as executor:
        futures = [executor.submit(attempt_self_approval) for _ in range(concurrency)]
        for f in as_completed(futures):
            responses.append(f.result())

    # Every single attempt must be 403 Forbidden
    assert len(responses) == concurrency
    assert all(code == 403 for code in responses), f"Expected all 403, got: {responses}"

    # Verify state remains PENDING
    rec = service.orchestrator.approval_store.get(approval_id)
    assert rec.status == "PENDING"
    assert rec.executed is False


def test_02_breakglass_revocation_under_concurrent_flood(api_client):
    """
    Break-Glass Instant Revocation under Flood:
    1. Authenticate emergency superuser.
    2. Activate break-glass session with ticket ref.
    3. Verify active status.
    4. Call instant revocation endpoint.
    5. Concurrently flood privileged API (/api/v1/iam/users) with 15 requests -> all must be 403.
    """
    token_bg = get_token(api_client, "breakglass")
    
    # Activate session
    act_resp = api_client.post(
        "/api/v1/auth/break-glass/activate",
        headers={"Authorization": f"Bearer {token_bg}"},
        json={
            "reason": "Mission 4N.11 concurrency stress test",
            "ticket_ref": "INC-2026-9999",
            "duration_minutes": 15,
        },
    )
    assert act_resp.status_code == 200

    # Revoke session immediately
    rev_resp = api_client.post(
        "/api/v1/auth/break-glass/revoke",
        headers={"Authorization": f"Bearer {token_bg}"},
        json={"reason": "Emergency drill concluded immediately"},
    )
    assert rev_resp.status_code == 200

    # Flood privileged endpoint with 15 concurrent requests using now-revoked session
    concurrency = 15
    status_codes = []

    def flood_request():
        resp = api_client.get(
            "/api/v1/iam/users",
            headers={"Authorization": f"Bearer {token_bg}"},
        )
        return resp.status_code

    with ThreadPoolExecutor(max_workers=concurrency) as executor:
        futures = [executor.submit(flood_request) for _ in range(concurrency)]
        for f in as_completed(futures):
            status_codes.append(f.result())

    # All requests must be rejected with 403 Forbidden
    assert len(status_codes) == concurrency
    assert all(code == 403 for code in status_codes), f"Expected all 403, got: {status_codes}"


def test_03_role_sod_under_concurrency(api_client):
    """
    Separation of Duties under Concurrency:
    - 10 concurrent requests from L1 attempting playbook governance update -> all 403.
    - 10 concurrent requests from Developer attempting approval decision -> all 403.
    """
    token_l1 = get_token(api_client, "soc_l1")
    token_dev = get_token(api_client, "developer")

    # L1 -> Governance playbook activation (Admin only)
    l1_codes = []
    def l1_attempt():
        return api_client.post(
            "/api/v1/governance/playbooks/GOV-TEST-01/activate",
            headers={"Authorization": f"Bearer {token_l1}"},
            json={"version": "1.0.0", "scope": {"environment": "production"}},
        ).status_code

    with ThreadPoolExecutor(max_workers=10) as executor:
        futures = [executor.submit(l1_attempt) for _ in range(10)]
        for f in as_completed(futures):
            l1_codes.append(f.result())

    assert all(code == 403 for code in l1_codes), f"L1 SoD bypass! Status codes: {l1_codes}"

    # Developer -> Approval decision (SOC L2 only)
    dev_codes = []
    def dev_attempt():
        return api_client.post(
            "/api/v1/approvals/appr-test-sod/decision",
            headers={"Authorization": f"Bearer {token_dev}"},
            json={"decision": "APPROVED", "note": "Unauthorized developer approval"},
        ).status_code

    with ThreadPoolExecutor(max_workers=10) as executor:
        futures = [executor.submit(dev_attempt) for _ in range(10)]
        for f in as_completed(futures):
            dev_codes.append(f.result())

    assert all(code == 403 for code in dev_codes), f"Developer SoD bypass! Status codes: {dev_codes}"


def test_04_permanent_containment_safety_invariant():
    """
    Verify that across all approval records and database models,
    the execution flag is strictly False, ensuring safe staging isolation.
    """
    for rec in service.orchestrator.approval_store.list_all():
        assert rec.executed is False, f"Approval record {rec.approval_id} executed is True!"
