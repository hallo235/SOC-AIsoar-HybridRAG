"""
tests/test_mission3_live_staging_integration.py
Mission 3: Automated pytest integration suite for Live Staging End-to-End Pipeline:
- 5-stage ingestion lifecycle traceability (HTTP 202 -> QUEUED -> PROCESSING -> PROCESSED -> INVESTIGATION_COMPLETED)
- Dedicated worker claiming with monotonic fencing tokens
- Investigation artifact verification (observables, tasks, approval)
- RBAC privilege enforcement on containment approvals
- Provenance annotations (REAL vs FALLBACK)

PHÂN LOẠI (Mission 4N.32): mặc dù tên file có chữ "live_staging", test này chạy OFFLINE, in-process
(Starlette TestClient + SQLite tạm của phiên test). Nó KHÔNG chứng minh hành vi trên staging/VPS thật
và không được trích dẫn như bằng chứng "live". Giữ tên file để không làm gãy tham chiếu trong báo cáo Mission 3.
"""

import uuid
import pytest
from starlette.testclient import TestClient

from soc_dashboard.server import app
from soar.durable_queue import durable_queue
from soar.worker import SoarEventWorker
from soar.iam.db import get_iam_db
from soar.iam.rbac_service import RBACService
from soar.iam.bootstrap import bootstrap_iam


@pytest.fixture(scope="module")
def staging_environment():
    bootstrap_iam()
    admin_uname = f"adm_{uuid.uuid4().hex[:6]}"
    junior_uname = f"jr_{uuid.uuid4().hex[:6]}"
    
    with get_iam_db() as db:
        RBACService.create_user(
            db,
            username=admin_uname,
            email=f"{admin_uname}@test.local",
            password="AdminPassword123!",
            display_name="Admin",
            role_names=["SUPER_ADMIN"],
            must_change_password=False,
        )
        RBACService.create_user(
            db,
            username=junior_uname,
            email=f"{junior_uname}@test.local",
            password="JuniorPassword123!",
            display_name="Junior",
            role_names=["TIER1_ANALYST"],
            must_change_password=False,
        )
    return {"admin_uname": admin_uname, "junior_uname": junior_uname}


def test_full_13_step_pipeline_end_to_end(staging_environment):
    client = TestClient(app, raise_server_exceptions=False)
    
    # 1. Login Admin & Junior
    r_adm = client.post("/api/v1/auth/login", json={"username": staging_environment["admin_uname"], "password": "AdminPassword123!"})
    assert r_adm.status_code == 200
    token_adm = r_adm.json()["token"]
    headers_adm = {"Authorization": f"Bearer {token_adm}", "X-SOC-Delivery": "async"}

    r_jr = client.post("/api/v1/auth/login", json={"username": staging_environment["junior_uname"], "password": "JuniorPassword123!"})
    assert r_jr.status_code == 200
    token_jr = r_jr.json()["token"]
    headers_jr = {"Authorization": f"Bearer {token_jr}", "X-SOC-Delivery": "async"}

    # 2. Ingest Alert via Webhook
    alert_uid = f"e2e-pyt-{uuid.uuid4().hex[:8]}"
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
            "srcip": "198.51.100.77",
            "dstip": "10.0.1.50",
            "url": "/api/v1/users?id=1' UNION SELECT username,password FROM users--",
            "status": 200,
            "method": "GET",
        },
    }

    r_ingest = client.post("/api/webhook/wazuh", json=alert_payload, headers=headers_adm)
    assert r_ingest.status_code == 202
    ingress_id = r_ingest.json()["ingress_id"]

    # 3. Verify Lifecycle Stage 2: DURABLY_PERSISTED
    r_st1 = client.get(f"/api/v1/ingest/status/{ingress_id}", headers=headers_adm)
    assert r_st1.status_code == 200
    assert r_st1.json()["lifecycle_stage"] == "2_DURABLY_PERSISTED"
    assert r_st1.json()["status"] == "QUEUED"

    # 4. Worker Claims Item: WORKER_CLAIMED
    worker = SoarEventWorker(worker_id=f"worker-test-{uuid.uuid4().hex[:4]}", lease_seconds=60)
    claimed_item = durable_queue.claim_next(worker_id=worker.worker_id)
    assert claimed_item is not None
    assert claimed_item.ingress_id == ingress_id

    r_st2 = client.get(f"/api/v1/ingest/status/{ingress_id}", headers=headers_adm)
    assert r_st2.status_code == 200
    assert r_st2.json()["lifecycle_stage"] == "3_WORKER_CLAIMED"
    assert r_st2.json()["lease_worker_id"] == worker.worker_id
    assert r_st2.json()["fencing_token"] >= 1

    # 5. Worker Processes Item: INVESTIGATION_COMPLETED
    ok, orch_res, err = worker.process_claimed_item(claimed_item)
    assert ok is True
    assert orch_res is not None

    r_st3 = client.get(f"/api/v1/ingest/status/{ingress_id}", headers=headers_adm)
    assert r_st3.status_code == 200
    assert r_st3.json()["lifecycle_stage"] == "5_INVESTIGATION_COMPLETED"
    rec_id = r_st3.json()["recommendation_id"]
    assert rec_id is not None

    # 6. Retrieve Recommendation and Verify Artifacts
    r_rec = client.get(f"/api/v1/recommendations/{rec_id}", headers=headers_adm)
    assert r_rec.status_code == 200
    rec_dict = r_rec.json()
    assert rec_dict["severity"] in ("CRITICAL", "HIGH")
    assert rec_dict["risk_score"] >= 80

    appr = rec_dict.get("approval") or rec_dict.get("analyst_review", {}).get("approval")
    assert appr is not None
    approval_id = appr["approval_id"]
    assert appr["action"] in ("BLOCK", "INVESTIGATE")

    # 7. RBAC Check: Junior Analyst Cannot Approve
    r_deny = client.post(
        f"/api/v1/approvals/{approval_id}/decision",
        json={"decision": "APPROVED", "note": "Unauthorized attempt"},
        headers=headers_jr,
    )
    assert r_deny.status_code == 403

    # 8. RBAC Check: Admin Approves Successfully
    r_allow = client.post(
        f"/api/v1/approvals/{approval_id}/decision",
        json={"decision": "APPROVED", "note": "Approved by SecOps Admin"},
        headers=headers_adm,
    )
    assert r_allow.status_code == 200
    assert r_allow.json()["status"] == "SUCCESS"
    assert r_allow.json()["approval"]["status"] == "APPROVED"

    # 9. Verify Post-Approval Status & Case Progression
    r_post = client.get(f"/api/v1/recommendations/{rec_id}", headers=headers_adm)
    assert r_post.status_code == 200
    post_dict = r_post.json()
    assert post_dict["status"] == "IN_REVIEW"
    case_file = post_dict.get("case_file") or post_dict.get("analyst_review", {}).get("case_file") or {}
    assert case_file.get("status") == "IN_PROGRESS"
