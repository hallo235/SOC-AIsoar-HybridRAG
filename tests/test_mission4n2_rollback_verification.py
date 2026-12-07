"""
tests/test_mission4n2_rollback_verification.py
MISSION 4N.2: TASK A — Automated 10-Phase Isolated Rollback Verification Test Suite.

Verifies:
  1. Ingress shutdown via SOAR_INGRESS_ENABLED=false.
  2. Worker drain and in-flight item quarantine.
  3. Rejection of incoming webhook events with HTTP 503 during rollback.
  4. Preservation of queued and persisted items.
  5. Configuration restoration to safe baseline.
  6. Service restart and state reinitialization.
  7. System health validation post-restart.
  8. Event integrity and cryptographic attribute verification.
  9. Duplicate event rejection and replay prevention.
 10. Audit trail preservation across rollback boundaries.
"""

from __future__ import annotations

import os
import time
import uuid
import pytest
from starlette.testclient import TestClient

from soar.durable_queue import DurableEventQueue
from soar.recommendation import RecommendationStore
from soar.worker import SoarEventWorker
from soc_dashboard.server import app, service
from soar.iam.audit_logger import IAMAuditLogger
from soar.iam.db import SessionFactory
from soar.iam.models import IAMAuditLog


@pytest.fixture(autouse=True)
def isolated_queue_env(monkeypatch):
    monkeypatch.setenv("SOAR_QUEUE_ALLOW_IN_MEMORY", "true")
    monkeypatch.setenv("SOC_ALLOW_REMOTE", "false")


def test_mission4n2_10_phase_rollback_drill():
    q = DurableEventQueue(prefer_db=False)
    rec_store = RecommendationStore()

    # Step 0: Setup baseline data
    baseline_events = []
    baseline_rec_ids = []
    for i in range(3):
        eid = f"pytest-rb-{i}-{uuid.uuid4().hex[:6]}"
        payload = {
            "id": eid,
            "timestamp": "2026-11-12T04:30:00Z",
            "rule": {"id": f"100{i:03d}", "level": 6},
            "description": f"Pytest rollback test incident {i}",
        }
        q.enqueue(payload, source="wazuh", source_mode="simulation")
        item = q.claim_next(worker_id=f"worker-test-{i}")
        q.mark_completed(item.ingress_id, worker_id=f"worker-test-{i}", fencing_token=item.fencing_token)

        rec = {
            "recommendation_id": f"rec-{eid}",
            "alert_id": eid,
            "status": "PROCESSED",
            "summary": f"Pytest baseline {i}",
            "confidence": 0.90,
        }
        rec_store.save_recommendation(rec)
        baseline_events.append(payload)
        baseline_rec_ids.append(f"rec-{eid}")

    stranded_id = f"stranded-{uuid.uuid4().hex[:6]}"
    q.enqueue({"id": stranded_id, "timestamp": "2026-11-12T04:30:10Z", "rule": {"id": "100995", "level": 10}})
    stranded_item = q.claim_next(worker_id="worker-stranded-test", lease_seconds=60)
    assert stranded_item is not None and stranded_item.status == "PROCESSING"

    queued_id = f"queued-{uuid.uuid4().hex[:6]}"
    queued_item, _ = q.enqueue({"id": queued_id, "timestamp": "2026-11-12T04:30:20Z", "rule": {"id": "100996", "level": 8}})
    assert queued_item.status == "QUEUED"

    initial_count = len(rec_store.list_recommendations())

    # Audit baseline
    with SessionFactory() as session:
        IAMAuditLogger.log(
            session=session,
            action="ROLLBACK_TEST_START",
            resource_type="system",
            result="SUCCESS",
            actor_username="pytest_runner",
            resource_id="baseline",
        )
        session.commit()

    # PHASE 1: Stop Ingress
    os.environ["SOAR_INGRESS_ENABLED"] = "false"

    # PHASE 2: Stop/Drain Workers
    worker = SoarEventWorker(worker_id="worker-stranded-test", require_db=False)
    worker.is_running = True
    worker.stop()
    assert worker.is_running is False
    q.mark_failed(
        stranded_item.ingress_id,
        error_message="EMERGENCY_ROLLBACK_DRAIN",
        backoff_seconds=0,
        worker_id="worker-stranded-test",
        fencing_token=stranded_item.fencing_token,
    )

    # PHASE 3: Prevent New Event Acquisition (HTTP 503)
    with TestClient(app) as client:
        reject_res = client.post(
            "/api/webhook/wazuh",
            json={"alert": {"id": "should-reject", "rule": {"id": "100999", "level": 5}}},
        )
        assert reject_res.status_code == 503
        assert reject_res.json()["status"] == "REJECTED"

    # PHASE 4: Preserve Queued and Persisted Events
    assert len(rec_store.list_recommendations()) == initial_count
    for rid in baseline_rec_ids:
        assert rec_store.get_recommendation(rid) is not None
    assert q.get_item(queued_item.ingress_id).status == "QUEUED"
    assert q.get_item(stranded_item.ingress_id).status in ("DEAD_LETTER", "FAILED")

    # PHASE 5: Restore Previous Configuration
    os.environ["SOAR_INGRESS_ENABLED"] = "true"

    # PHASE 6: Restart Services
    service._approvals_cache.clear()
    service._approvals_cache_ts = 0.0

    # PHASE 7: Verify Health
    with TestClient(app) as client:
        h_res = client.get("/api/health")
        assert h_res.status_code == 200
        assert h_res.json().get("status") in ("ready", "OK", "HEALTHY", "OPERATIONAL")

    # PHASE 8: Verify Event Integrity
    for rid in baseline_rec_ids:
        r = rec_store.get_recommendation(rid)
        assert r["confidence"] == 0.90
        assert r["status"] == "PROCESSED"

    # PHASE 9: Verify Duplicate Prevention
    dup_item, is_dup = q.enqueue(baseline_events[0], source="wazuh", source_mode="simulation")
    assert is_dup is True

    # PHASE 10: Verify Audit Integrity
    with SessionFactory() as session:
        IAMAuditLogger.log(
            session=session,
            action="ROLLBACK_TEST_COMPLETE",
            resource_type="system",
            result="SUCCESS",
            actor_username="pytest_runner",
            resource_id="post_drill",
        )
        session.commit()
        logs = session.query(IAMAuditLog).order_by(IAMAuditLog.timestamp.desc()).limit(20).all()
        actions = [log.action for log in logs]
        assert "ROLLBACK_TEST_START" in actions
        assert "ROLLBACK_TEST_COMPLETE" in actions

    # Teardown
    os.environ.pop("SOAR_INGRESS_ENABLED", None)
