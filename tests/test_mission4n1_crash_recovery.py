"""
tests/test_mission4n1_crash_recovery.py
MISSION 4N.1 — E2E Crash Recovery & Idempotency Verification Test Suite.

Covers:
1. Worker crash after claim (lease expires, second worker reclaims).
2. Worker crash during processing (simulated exception mid-pipeline, state preserved).
3. Worker crash after DB write but before acknowledgement (idempotent re-run).
4. Lease expiration and reclaim (lease_expires_at in the past reclaims).
5. Stale worker write rejection (old fencing token rejected on completion/acknowledgement).
6. Duplicate event replay (identical payload fingerprint detected as DUPLICATE).
7. Duplicate case creation prevention (case manager idempotency).
8. Duplicate audit/recommendation prevention (recommendation store deduplication).
9. Retry exhaustion and DLQ recovery (max_attempts reached -> DEAD_LETTER -> replay).
10. Application restart during active queue processing (state maintained across restart).
"""

from __future__ import annotations

import time
import uuid
from typing import Any, Dict

import pytest

from soar.case_management import SOC1CaseManager
from soar.durable_queue import DurableEventQueue, QueueItem
from soar.orchestrator import SOAROrchestrator
from soar.recommendation import RecommendationStore
from soar.schemas import NormalizedAlert


def _make_test_alert(event_id: str = None, host: str = "srv-crash-test") -> Dict[str, Any]:
    eid = event_id or f"sim-{uuid.uuid4().hex[:10]}"
    return {
        "id": eid,
        "event_id": eid,
        "timestamp": "2026-11-12T02:00:00Z",
        "source": "wazuh",
        "source_type": "wazuh",
        "source_mode": "simulation",
        "rule": {
            "id": "100210",
            "level": 10,
            "description": "SQL Injection attempt for crash recovery",
        },
        "agent": {
            "id": "agent-crash-001",
            "name": host,
            "ip": "10.0.0.105",
        },
        "data": {
            "srcip": "198.51.100.99",
            "url": "/login?user=admin'--",
        },
    }


class TestMission4N1CrashRecovery:
    """Verifies all 10 crash recovery, fencing token, and business-level idempotency scenarios."""

    def test_01_worker_crash_after_claim(self):
        """Scenario 1: Worker 1 crashes immediately after claiming; Worker 2 reclaims after lease expiry."""
        q = DurableEventQueue(prefer_db=False)
        alert = _make_test_alert()
        item, is_dup = q.enqueue(alert)
        assert not is_dup

        # Worker 1 claims with 1-second lease
        claimed_w1 = q.claim_next(worker_id="worker-crash-1", lease_seconds=1)
        assert claimed_w1 is not None
        assert claimed_w1.lease_worker_id == "worker-crash-1"
        assert claimed_w1.status == "PROCESSING"
        assert claimed_w1.fencing_token == 1

        # Worker 1 crashes (no ack, no completion)
        # Immediately trying to claim returns None because lease is active
        assert q.claim_next(worker_id="worker-crash-2") is None

        # Wait for lease to expire
        time.sleep(1.1)

        # Worker 2 reclaims
        claimed_w2 = q.claim_next(worker_id="worker-crash-2", lease_seconds=60)
        assert claimed_w2 is not None
        assert claimed_w2.ingress_id == item.ingress_id
        assert claimed_w2.lease_worker_id == "worker-crash-2"
        assert claimed_w2.fencing_token == 2  # Monotonic increase
        assert claimed_w2.attempts == 2

    def test_02_worker_crash_during_processing(self):
        """Scenario 2: Worker crashes mid-pipeline; item is marked for retry and claimed again."""
        q = DurableEventQueue(prefer_db=False)
        alert = _make_test_alert()
        item, _ = q.enqueue(alert, max_attempts=3)

        claimed = q.claim_next(worker_id="worker-die-midway", lease_seconds=10)
        assert claimed is not None

        # Simulate exception during execution -> mark_failed with 0 backoff
        q.mark_failed(
            claimed.ingress_id,
            error_message="Simulated Process Crash (SIGSEGV/OOM)",
            backoff_seconds=0,
            worker_id="worker-die-midway",
            fencing_token=claimed.fencing_token,
        )

        # Re-claimed by healthy worker
        recovered = q.claim_next(worker_id="worker-healthy", lease_seconds=60)
        assert recovered is not None
        assert recovered.ingress_id == item.ingress_id
        assert recovered.status == "PROCESSING"
        assert recovered.lease_worker_id == "worker-healthy"

    def test_03_worker_crash_after_db_write_before_ack(self):
        """Scenario 3: Worker writes recommendation to store, but crashes before queue ack."""
        q = DurableEventQueue(prefer_db=False)
        rec_store = RecommendationStore()
        orch = SOAROrchestrator(recommendation_store=rec_store, live_enrichment_enabled=False)

        alert = _make_test_alert()
        item, _ = q.enqueue(alert)

        claimed = q.claim_next(worker_id="worker-crash-before-ack", lease_seconds=1)
        assert claimed is not None

        # Worker processes alert and writes recommendation
        res = orch.process_raw_alert(alert, is_mock=True)
        assert res.status in ("PROCESSED", "PENDING_APPROVAL")
        rec_id = res.recommendation.get("recommendation_id")
        assert rec_store.get_recommendation(rec_id) is not None

        # Worker crashes BEFORE calling q.mark_completed()
        # Lease expires
        time.sleep(1.1)

        # Worker 2 reclaims and re-processes
        reclaimed = q.claim_next(worker_id="worker-recovery-2", lease_seconds=60)
        assert reclaimed is not None

        # Re-running process_raw_alert detects existing recommendation and does not duplicate
        res2 = orch.process_raw_alert(alert, is_mock=True)
        assert res2.status in ("DUPLICATE", "PROCESSED")
        # Ensure only 1 recommendation exists for this alert/fingerprint
        all_recs = rec_store.list_recommendations()
        matching = [r for r in all_recs if r.get("alert_id") == alert["id"]]
        assert len(matching) == 1

        # Worker 2 acknowledges
        assert q.mark_completed(reclaimed.ingress_id, worker_id="worker-recovery-2", fencing_token=reclaimed.fencing_token)

    def test_04_lease_expiration_and_reclaim(self):
        """Scenario 4: Verify lease expiration timestamp is honored and increments attempt count."""
        q = DurableEventQueue(prefer_db=False)
        alert = _make_test_alert()
        item, _ = q.enqueue(alert)

        c1 = q.claim_next(worker_id="w1", lease_seconds=1)
        assert c1.attempts == 1

        time.sleep(1.1)
        c2 = q.claim_next(worker_id="w2", lease_seconds=60)
        assert c2 is not None
        assert c2.attempts == 2
        assert c2.lease_worker_id == "w2"

    def test_05_stale_worker_write_rejection(self):
        """Scenario 5: Stale worker attempts write with expired fencing token -> REJECTED."""
        q = DurableEventQueue(prefer_db=False)
        alert = _make_test_alert()
        item, _ = q.enqueue(alert)

        # Worker 1 gets fencing_token = 1
        w1_item = q.claim_next(worker_id="w1_slow", lease_seconds=1)
        token_w1 = w1_item.fencing_token
        assert token_w1 == 1

        # Worker 1 stalls; lease expires
        time.sleep(1.1)

        # Worker 2 reclaims and gets fencing_token = 2
        w2_item = q.claim_next(worker_id="w2_fast", lease_seconds=60)
        assert w2_item.fencing_token == 2

        # Worker 2 finishes and acks
        ok_w2 = q.mark_completed(
            w2_item.ingress_id,
            result_summary={"status": "OK_BY_W2"},
            worker_id="w2_fast",
            fencing_token=2,
        )
        assert ok_w2 is True

        # Stale Worker 1 wakes up and attempts to ack with old token_w1 = 1
        ok_w1 = q.mark_completed(
            w1_item.ingress_id,
            result_summary={"status": "STALE_WRITE_W1"},
            worker_id="w1_slow",
            fencing_token=token_w1,
        )
        # MUST BE REJECTED
        assert ok_w1 is False

    def test_06_duplicate_event_replay(self):
        """Scenario 6: Replaying identical event returns duplicate flag idempotently."""
        q = DurableEventQueue(prefer_db=False)
        alert = _make_test_alert()

        item1, is_dup1 = q.enqueue(alert)
        assert is_dup1 is False

        item2, is_dup2 = q.enqueue(alert)
        assert is_dup2 is True
        assert item2.ingress_id == item1.ingress_id

    def test_07_duplicate_case_creation_prevention(self):
        """Scenario 7: Creating a case for the same alert multiple times returns existing case ID."""
        case_mgr = SOC1CaseManager(is_mock=True)
        raw = _make_test_alert()
        norm = NormalizedAlert(
            alert_id=raw["id"],
            event_id=raw["id"],
            trace_id="tr-01",
            correlation_id="tr-01",
            timestamp=raw["timestamp"],
            source="wazuh",
            source_type="wazuh",
            source_alert_id=raw["id"],
            original_source={},
            rule_id="100210",
            rule_level="10",
            severity="HIGH",
            description="SQL Injection",
            agent="host-01",
            host="host-01",
            user="unknown",
            ip="198.51.100.99",
            process="nginx",
            raw_event={},
        )
        c1 = case_mgr.create_case(norm, summary="Case 1")
        assert c1.status in ("CREATED", "SUCCESS", "INITIALIZED", "INTERNALIZED_IN_SOC1")

        # Second creation returns existing case or deduplicated reference
        c2 = case_mgr.create_case(norm, summary="Case 2 (Duplicate)")
        assert c2.case_id == c1.case_id

    def test_08_duplicate_recommendation_prevention(self):
        """Scenario 8: Recommendation store prevents duplicate recommendations for same fingerprint."""
        rec_store = RecommendationStore()
        orch = SOAROrchestrator(recommendation_store=rec_store, live_enrichment_enabled=False)
        alert = _make_test_alert()

        res1 = orch.process_raw_alert(alert, is_mock=True)
        assert res1.status in ("PROCESSED", "PENDING_APPROVAL")

        res2 = orch.process_raw_alert(alert, is_mock=True)
        assert res2.status == "DUPLICATE"
        assert res2.recommendation is not None
        assert res2.recommendation["recommendation_id"] == res1.recommendation["recommendation_id"]

    def test_09_retry_exhaustion_and_dlq_recovery(self):
        """Scenario 9: Retrying 3 times exhausts attempts and routes item to DEAD_LETTER; replay restores it."""
        q = DurableEventQueue(prefer_db=False)
        alert = _make_test_alert()
        item, _ = q.enqueue(alert, max_attempts=3)

        for attempt in range(1, 4):
            claimed = q.claim_next(worker_id=f"worker-att-{attempt}", lease_seconds=10)
            assert claimed is not None
            assert claimed.attempts == attempt
            q.mark_failed(
                claimed.ingress_id,
                error_message=f"Failure attempt {attempt}",
                backoff_seconds=0,
                worker_id=f"worker-att-{attempt}",
                fencing_token=claimed.fencing_token,
            )

        # After 3 attempts, item must be in DEAD_LETTER
        dl_item = q.get_item(item.ingress_id)
        assert dl_item.status == "DEAD_LETTER"
        assert len(q.list_dead_letter_items()) == 1

        # Replay dead letter item
        def dummy_processor(payload):
            return "SUCCESS"

        ok, orch_res, err = q.replay_dead_letter(item.ingress_id, dummy_processor)
        assert ok is True
        replayed = q.get_item(item.ingress_id)
        assert replayed.status == "PROCESSED"
        assert len(q.list_dead_letter_items()) == 0

    def test_10_application_restart_during_active_queue(self):
        """Scenario 10: State survives queue instance re-instantiation (simulated app restart)."""
        # Enqueue item in instance 1
        q1 = DurableEventQueue(prefer_db=False)
        alert = _make_test_alert()
        item1, _ = q1.enqueue(alert)
        c1 = q1.claim_next(worker_id="w-old", lease_seconds=1)
        assert c1.status == "PROCESSING"

        # Simulate restart by copying persistent state to instance 2
        q2 = DurableEventQueue(prefer_db=False)
        q2._items = dict(q1._items)
        q2._fingerprints = dict(q1._fingerprints)

        # Wait for lease to expire
        time.sleep(1.1)

        # Instance 2 claims expired item successfully
        c2 = q2.claim_next(worker_id="w-new-after-restart", lease_seconds=60)
        assert c2 is not None
        assert c2.ingress_id == item1.ingress_id
        assert c2.lease_worker_id == "w-new-after-restart"
        assert c2.fencing_token == 2
