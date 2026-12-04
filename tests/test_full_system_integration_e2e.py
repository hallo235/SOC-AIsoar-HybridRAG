"""
tests/test_full_system_integration_e2e.py
End-to-End Integration Verification Suite covering Scenarios A through G:
- Scenario A: Normal Event Processing (Webhook -> Queue -> Dedicated Worker -> RAG -> AI Analyst -> SOAR)
- Scenario B: Duplicate Event Ingestion & Idempotency
- Scenario C: Database Outage & Fail-Closed Behavior
- Scenario D: Worker Crash & Lease Recovery
- Scenario E: AI Service Outage & Deterministic Fallback
- Scenario F: Multi-Worker Concurrency & Fencing Token
- Scenario G: Frontend API Consistency & IAM Workflow
"""

import json
import time
import uuid
from datetime import datetime, timedelta, timezone
from unittest.mock import Mock, patch

import pytest
from starlette.testclient import TestClient

from soar.ai_analyst import AIAnalyst
from soar.durable_queue import durable_queue
from soar.iam.auth_service import AuthService
from soar.iam.bootstrap import bootstrap_iam
from soar.iam.db import SessionFactory, engine
from soar.orchestrator import SOAROrchestrator
from soar.persistence.models import SoarApproval, SoarCase, SoarIngestQueue, SoarRecommendation
from soar.worker import SoarEventWorker
from soc_dashboard.server import app, service


@pytest.fixture(autouse=True)
def setup_integration_env():
    durable_queue.clear()
    bootstrap_iam()
    yield
    durable_queue.clear()


class TestE2EScenarioA_NormalEvent:
    def test_scenario_a_normal_event_flow(self):
        """Scenario A: Full pipeline from Webhook to Worker to SOAR Recommendations."""
        alert_payload = {
            "id": f"scen-a-{uuid.uuid4().hex[:8]}",
            "rule": {
                "id": "100210",
                "level": 12,
                "description": "SQL Injection attempt detected via ModSecurity CRS 942100",
            },
            "data": {
                "srcip": "203.0.113.195",
                "url": "/login.php?user=admin' UNION SELECT null, password FROM users--",
                "status": 403,
            },
            "timestamp": "2026-11-10T01:00:00Z",
        }

        with TestClient(app) as client:
            login_client(client, "soc_l2")
            resp = client.post(
                "/api/webhook/wazuh",
                json=alert_payload,
                headers={"X-SOC-Delivery": "async"},
            )
            assert resp.status_code == 202
            data = resp.json()
            assert data["status"] == "ACCEPTED"
            assert data["mode"] == "ASYNC_WORKER"
            ingress_id = data["ingress_id"]

            # Worker claims and processes
            worker = SoarEventWorker(worker_id="e2e-worker-a", lease_seconds=30)
            processed = worker.run_once()
            assert processed is True

            # Verify queue state
            metrics = durable_queue.get_metrics()
            assert metrics["breakdown"]["PROCESSED"] >= 1
            assert metrics["queued_count"] == 0

            # Verify recommendation was recorded
            recs_resp = client.get("/api/v1/recommendations")
            assert recs_resp.status_code == 200
            recs = recs_resp.json().get("recommendations", [])
            assert len(recs) >= 1
            latest = recs[0]
            assert "recommendation_id" in latest
            assert latest["severity"] in ("HIGH", "CRITICAL", "MEDIUM")


class TestE2EScenarioB_DuplicateEvent:
    def test_scenario_b_duplicate_suppression(self):
        """Scenario B: Duplicate alert payload returns idempotent response."""
        alert_payload = {
            "id": f"scen-b-{uuid.uuid4().hex[:8]}",
            "rule": {"id": "100201", "description": "Duplicate detection test"},
            "data": {"srcip": "198.51.100.22", "url": "/search?q=test"},
            "timestamp": "2026-11-10T01:00:00Z",
        }

        with TestClient(app) as client:
            # First submission
            resp1 = client.post("/api/webhook/wazuh", json=alert_payload, headers={"X-SOC-Delivery": "async"})
            assert resp1.status_code == 202

            # Second identical submission
            resp2 = client.post("/api/webhook/wazuh", json=alert_payload, headers={"X-SOC-Delivery": "async"})
            assert resp2.status_code == 200
            data2 = resp2.json()
            assert data2["status"] == "DUPLICATE"
            assert data2["ingress_id"] == resp1.json()["ingress_id"]


class TestE2EScenarioC_DatabaseOutage:
    def test_scenario_c_database_outage_fail_closed(self):
        """Scenario C: Ingestion fails closed with HTTP 503 when durable queue encounters failure."""
        alert_payload = {"id": "scen-c-outage", "rule": {"id": "100201", "description": "DB Outage Test"}}
        with patch("soar.durable_queue.DurableEventQueue.enqueue", side_effect=RuntimeError("Connection refused")):
            with TestClient(app) as client:
                resp = client.post("/api/webhook/wazuh", json=alert_payload, headers={"X-SOC-Delivery": "async"})
                assert resp.status_code == 503
                assert resp.json()["status"] == "ERROR"


class TestE2EScenarioD_WorkerCrashAndRecovery:
    def test_scenario_d_lease_expiration_and_crash_recovery(self):
        """Scenario D: Terminated/stalled worker's task is safely reclaimed by another worker."""
        item, _ = durable_queue.enqueue({
            "id": f"scen-d-{uuid.uuid4().hex[:8]}",
            "rule": {"id": "100201", "description": "Crash recovery"},
            "timestamp": "2026-11-10T01:00:00Z",
        }, source="wazuh", source_mode="simulation")

        # Worker 1 claims with very short lease (1s) and crashes (stops)
        w1 = SoarEventWorker(worker_id="worker-crashed", lease_seconds=1)
        claimed_w1 = durable_queue.claim_next(worker_id=w1.worker_id, lease_seconds=1)
        assert claimed_w1 is not None
        assert claimed_w1.ingress_id == item.ingress_id

        # Wait for lease to expire
        time.sleep(1.1)

        # Worker 2 discovers and reclaims the abandoned task
        w2 = SoarEventWorker(worker_id="worker-survivor", lease_seconds=30)
        claimed_w2 = durable_queue.claim_next(worker_id=w2.worker_id, lease_seconds=30)
        assert claimed_w2 is not None
        assert claimed_w2.ingress_id == item.ingress_id

        # Worker 2 finishes task successfully
        ok, res, err = w2.process_claimed_item(claimed_w2)
        assert ok is True


class TestE2EScenarioE_AIServiceOutage:
    def test_scenario_e_gemini_outage_fallback(self):
        """Scenario E: LLM API error triggers deterministic offline fallback without crashing."""
        mock_client = Mock()
        mock_client.invoke.side_effect = TimeoutError("Deadline exceeded connecting to generativelanguage.googleapis.com")

        analyst = AIAnalyst(client=mock_client)
        alert = {
            "alert_id": "scen-e-alert",
            "rule_id": "100210",
            "severity": "HIGH",
            "description": "SQLi attempt during AI outage",
            "ip": "203.0.113.88",
        }

        result = analyst.analyze(alert, context=None)
        # Mission 4N.33 / AGENTS.md §2.1: Gemini outage -> AI_DEGRADED
        assert result.status == "AI_DEGRADED"
        assert "timeout" in result.model_metadata.get("llm_error_kind", "")
        assert len(result.recommendations) >= 1
        assert result.model_metadata["analysis_mode"] == "deterministic_fallback_after_llm_error"


class TestE2EScenarioF_MultiWorkerConcurrency:
    def test_scenario_f_multi_worker_fencing(self):
        """Scenario F: Multi-worker concurrency prevents duplicate execution via fencing tokens."""
        item, _ = durable_queue.enqueue({
            "id": f"scen-f-{uuid.uuid4().hex[:8]}",
            "rule": {"id": "100201", "description": "Fencing test"},
            "timestamp": "2026-11-10T01:00:00Z",
        }, source="wazuh", source_mode="simulation")

        # Worker 1 claims item
        w1_item = durable_queue.claim_next("worker-1", lease_seconds=1)
        assert w1_item is not None

        time.sleep(1.1)

        # Worker 2 steals item after lease expiration
        w2_item = durable_queue.claim_next("worker-2", lease_seconds=10)
        assert w2_item is not None

        # Worker 1 wakes up and tries to finalize -> Rejected!
        fenced = durable_queue.mark_completed(item.ingress_id, {"status": "STALE"}, worker_id="worker-1",
                                              fencing_token=w1_item.fencing_token)  # 4N.40: fencing_token bắt buộc
        assert fenced is False

        # Worker 2 finalizes -> Accepted!
        valid = durable_queue.mark_completed(item.ingress_id, {"status": "VALID"}, worker_id="worker-2",
                                             fencing_token=w2_item.fencing_token)
        assert valid is True


from iam_test_support import TEST_IAM_USERS
from iam_test_support import login_client  # strict IAM (production mode) needs a session


class TestE2EScenarioG_FrontendConsistency:
    def test_scenario_g_frontend_session_and_recommendations(self, test_iam_accounts):
        """Scenario G: Frontend auth token flow, recommendations list, and approval execution."""
        with TestClient(app) as client:
            # Login as analyst1
            login_resp = client.post("/api/v1/auth/login", json={
                "username": TEST_IAM_USERS["analyst1"]["username"],
                "password": TEST_IAM_USERS["analyst1"]["password"],
            })
            assert login_resp.status_code == 200
            token = login_resp.json()["token"]
            auth_headers = {"Authorization": f"Bearer {token}"}

            # Enqueue and process a test recommendation
            payload = {
                "id": f"scen-g-{uuid.uuid4().hex[:8]}",
                "rule": {"id": "100210", "level": 10, "description": "Frontend E2E SQLi"},
                "data": {"srcip": "192.0.2.11", "url": "/login.php?id=1' OR '1'='1"},
                "timestamp": "2026-11-10T01:00:00Z",
            }
            client.post("/api/webhook/wazuh", json=payload, headers={"X-SOC-Delivery": "async"})
            worker = SoarEventWorker(worker_id="worker-g", lease_seconds=30)
            worker.run_once()

            # Verify recommendations endpoint returns the alert with proper schema
            rec_resp = client.get("/api/v1/recommendations", headers=auth_headers)
            assert rec_resp.status_code == 200
            recs = rec_resp.json().get("recommendations", [])
            assert len(recs) >= 1
            rec_id = recs[0]["recommendation_id"]

            # Add case note
            note_resp = client.post(
                f"/api/v1/recommendations/{rec_id}/case-note",
                headers=auth_headers,
                json={"note": "Verified by Analyst", "author": "analyst1"},
            )
            assert note_resp.status_code == 200

            # Update recommendation status
            status_resp = client.post(
                f"/api/v1/recommendations/{rec_id}/status",
                headers=auth_headers,
                json={"status": "IN_PROGRESS", "reviewed_by": "analyst1", "decision_note": "Triage started"},
            )
            assert status_resp.status_code == 200
            assert status_resp.json()["status"] == "IN_PROGRESS"
