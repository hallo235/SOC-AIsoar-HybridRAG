"""
scripts/verify_live_staging_e2e.py
Mission 3: Complete 13-step SOC L1 End-to-End Pipeline Verification
"""

import io
import os
import sys
import uuid

# Force UTF-8 on stdout for Windows consoles
if isinstance(sys.stdout, io.TextIOWrapper):
    sys.stdout.reconfigure(encoding="utf-8")

# Ensure project root in sys.path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from starlette.testclient import TestClient
from soc_dashboard.server import app
from soar.durable_queue import durable_queue
from soar.worker import SoarEventWorker
from soar.iam.db import get_iam_db
from soar.iam.rbac_service import RBACService
from soar.iam.bootstrap import bootstrap_iam
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _test_env_guard import ephemeral_credentials, require_isolated_database  # noqa: E402  (4N.38 CRED-01)

# 4N.38 CRED-01: per-run random identities instead of fixed passwords published in this public repo.
SENIOR_USER, SENIOR_PASSWORD = ephemeral_credentials("e2e_senior")
JUNIOR_USER, JUNIOR_PASSWORD = ephemeral_credentials("e2e_junior")


def setup_users():
    require_isolated_database("verify_live_staging_e2e")  # wipes the durable queue below
    bootstrap_iam()
    with get_iam_db() as db:
        # Create senior analyst / admin
        RBACService.create_user(
            db,
            username=SENIOR_USER,
            email=f"{SENIOR_USER}@example.invalid",
            password=SENIOR_PASSWORD,
            display_name="Senior Analyst",
            role_names=["TIER2_SENIOR_ANALYST", "SUPER_ADMIN"],
            must_change_password=False,
        )
        # Create junior analyst (TIER1 only, no response.approve)
        RBACService.create_user(
            db,
            username=JUNIOR_USER,
            email=f"{JUNIOR_USER}@example.invalid",
            password=JUNIOR_PASSWORD,
            display_name="Junior Analyst",
            role_names=["TIER1_ANALYST"],
            must_change_password=False,
        )


def run_e2e_verification():
    print("=" * 80)
    print("MISSION 3: LIVE STAGING END-TO-END SOC L1 INVESTIGATION VERIFICATION")
    print("=" * 80)

    setup_users()
    client = TestClient(app, raise_server_exceptions=False)

    # Login Senior Analyst
    r_login = client.post("/api/v1/auth/login", json={"username": SENIOR_USER, "password": SENIOR_PASSWORD})
    assert r_login.status_code == 200, f"Senior login failed: {r_login.text}"
    token_senior = r_login.json()["token"]
    headers_senior = {"Authorization": f"Bearer {token_senior}", "X-SOC-Delivery": "async"}

    # Login Junior Analyst
    r_login_jr = client.post("/api/v1/auth/login", json={"username": JUNIOR_USER, "password": JUNIOR_PASSWORD})
    assert r_login_jr.status_code == 200, f"Junior login failed: {r_login_jr.text}"
    token_junior = r_login_jr.json()["token"]
    headers_junior = {"Authorization": f"Bearer {token_junior}", "X-SOC-Delivery": "async"}

    durable_queue.clear()
    alert_uid = f"e2e-{uuid.uuid4().hex[:8]}"
    alert_payload = {
        "id": alert_uid,
        "event_id": alert_uid,
        "timestamp": "2026-11-10T02:30:00.000000Z",
        "source": "wazuh",
        "source_type": "wazuh",
        "source_mode": "simulation",
        "rule": {
            "id": "100201",
            "level": 12,
            "description": "SQL Injection attempt against production API",
            "mitre": {"id": ["T1190"]},
        },
        "agent": {"id": "wazuh-agent-01", "name": "srv-prod-api", "ip": "10.0.1.50"},
        "data": {
            "srcip": "198.51.100.88",
            "dstip": "10.0.1.50",
            "url": "/api/v1/users?id=1' UNION SELECT username,password FROM users--",
            "status": 200,
            "method": "GET",
        },
    }

    # Step 1: Continuous Ingestion API
    print("\n[Step 1] Ingesting alert into Ingestion API (Webhook)...")
    r_ingest = client.post("/api/webhook/wazuh", json=alert_payload, headers=headers_senior)
    assert r_ingest.status_code == 202, f"Ingestion failed: {r_ingest.text}"
    ingest_data = r_ingest.json()
    ingress_id = ingest_data["ingress_id"]
    print(f"  -> HTTP 202 Accepted | ingress_id={ingress_id} | delivery={ingest_data.get('delivery')}")

    # Step 2: Durable Persistence
    print("\n[Step 2] Verifying Durable Persistence in PostgreSQL...")
    r_st1 = client.get(f"/api/v1/ingest/status/{ingress_id}", headers=headers_senior)
    assert r_st1.status_code == 200
    st1_data = r_st1.json()
    assert st1_data["status"] == "QUEUED"
    assert st1_data["lifecycle_stage"] == "2_DURABLY_PERSISTED"
    print(f"  -> Verified Stage: {st1_data['lifecycle_stage']} | Status: {st1_data['status']}")

    # Step 3: Dedicated Worker Claiming with Fencing Token
    print("\n[Step 3] Worker claims item from PostgreSQL Queue...")
    worker = SoarEventWorker(worker_id="dedicated-worker-prod-01", lease_seconds=60)
    claimed_item = durable_queue.claim_next(worker_id=worker.worker_id)
    assert claimed_item is not None
    assert claimed_item.ingress_id == ingress_id

    r_st2 = client.get(f"/api/v1/ingest/status/{ingress_id}", headers=headers_senior)
    st2_data = r_st2.json()
    assert st2_data["status"] == "PROCESSING"
    assert st2_data["lifecycle_stage"] == "3_WORKER_CLAIMED"
    assert st2_data["lease_worker_id"] == "dedicated-worker-prod-01"
    assert st2_data["fencing_token"] == 1
    print(f"  -> Verified Stage: {st2_data['lifecycle_stage']} | Worker: {st2_data['lease_worker_id']} | Fence: {st2_data['fencing_token']}")

    # Step 4, 5, 6, 7, 8: Worker Investigation Pipeline Execution
    print("\n[Steps 4-8] Worker executes Investigation (Normalization -> Hybrid RAG -> Rules -> Playbook -> Case)...")
    ok, orch_res, err = worker.process_claimed_item(claimed_item)
    assert ok, f"Worker processing failed: {err}"
    assert orch_res is not None
    print(f"  -> Pipeline Result: status={orch_res.status} | event_id={orch_res.event_id}")

    # Step 9: Verify Investigation Completed State
    print("\n[Step 9] Verifying Finalized Lifecycle Status...")
    r_st3 = client.get(f"/api/v1/ingest/status/{ingress_id}", headers=headers_senior)
    st3_data = r_st3.json()
    assert st3_data["status"] == "PROCESSED"
    assert st3_data["lifecycle_stage"] == "5_INVESTIGATION_COMPLETED"
    rec_id = st3_data["recommendation_id"]
    print(f"  -> Verified Stage: {st3_data['lifecycle_stage']} | Recommendation ID: {rec_id}")

    # Step 10: Inspect Structured Recommendation
    print("\n[Step 10] Querying Recommendation Details from Backend...")
    r_rec = client.get(f"/api/v1/recommendations/{rec_id}", headers=headers_senior)
    assert r_rec.status_code == 200
    rec_detail = r_rec.json()
    print(f"  -> Attack Type: {rec_detail.get('attack_type')} | Severity: {rec_detail.get('severity')} | Risk Score: {rec_detail.get('risk_score')}")
    print(f"  -> Provenance RAG Mode: {rec_detail.get('rag_mode')} | AI Mode: {rec_detail.get('ai_mode')}")

    appr = rec_detail.get("approval") or rec_detail.get("analyst_review", {}).get("approval")
    assert appr is not None, "Expected approval record in recommendation"
    approval_id = appr["approval_id"]
    print(f"  -> Approval Request Generated: {approval_id} | Action: {appr.get('action')} | Target: {appr.get('target')}")

    # Step 11: Enforce RBAC (Junior Analyst Denied)
    print("\n[Step 11] Enforcing RBAC Authorization Boundary (Junior Analyst Attempt)...")
    r_deny = client.post(f"/api/v1/approvals/{approval_id}/decision", json={"decision": "APPROVED", "note": "Junior unauthorized approve"}, headers=headers_junior)
    assert r_deny.status_code == 403, f"Expected 403 Forbidden for Junior Analyst, got {r_deny.status_code}"
    print("  -> Correctly Rejected: HTTP 403 Forbidden (Missing permission response.approve)")

    # Step 12: Authorized Approval Decision (Senior Analyst)
    print("\n[Step 12] Authorized Approval Decision by Senior Analyst...")
    r_allow = client.post(f"/api/v1/approvals/{approval_id}/decision", json={"decision": "APPROVED", "note": "Verified malicious SQLi, approve block."}, headers=headers_senior)
    assert r_allow.status_code == 200, f"Senior approval failed: {r_allow.text}"
    appr_res = r_allow.json()
    print(f"  -> Approval Recorded: status={appr_res['approval']['status']} | decided_by={appr_res['approval'].get('approver')}")

    # Step 13: Verify Incident State Transition and Case Tasks
    print("\n[Step 13] Verifying Incident State Transition & Case Tasks...")
    r_rec_post = client.get(f"/api/v1/recommendations/{rec_id}", headers=headers_senior)
    rec_post = r_rec_post.json()
    assert rec_post["status"] == "IN_REVIEW"
    # 4N.38: both recommendation stores nest the case under analyst_review.case_file (top-level key never existed).
    case_file = (rec_post.get("analyst_review") or {}).get("case_file") or rec_post.get("case_file") or {}
    assert case_file.get("status") == "IN_PROGRESS"
    tasks = case_file.get("tasks") or []
    print(f"  -> Incident Case: {case_file.get('case_id')} | Status: {case_file.get('status')} | Total Tasks: {len(tasks)}")
    for t in tasks[:3]:
        print(f"     * [{t.get('task_id')}] {t.get('title')} -> {t.get('status')}")

    print("\n" + "=" * 80)
    print("SUCCESS: ALL 13 STEPS OF THE SOC L1 PIPELINE FULLY VERIFIED END-TO-END!")
    print("=" * 80)


if __name__ == "__main__":
    run_e2e_verification()
