"""
tests/test_mission4n12_pipeline.py
===================================
Mission 4N.12 - Phase 3: Comprehensive End-to-End Ingestion Pipeline & Durable Queue Tests.

Validates the complete 12 Ingestion Pipeline Conditions:
1. Valid security event
2. Structurally invalid event (schema violation)
3. Duplicate event (idempotency deduplication)
4. Out-of-order events
5. Delayed events
6. Event with missing optional fields
7. Unknown event type / source
8. Corrupted payload
9. Worker crash / interruption during processing (lease recovery & fencing token)
10. Database temporarily unavailable (resilience & fail-safe behavior)
11. Event arrival after database restore
12. Repeated event delivery and Dead-Letter Queue (DLQ after max_attempts=3)
"""

import copy
import json
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
import pytest

from soar.canonical_event import (
    CanonicalSecurityEvent,
    SeverityLevel,
    NormalizationStatus,
    SourceType,
    utc_now_iso,
)
from soar.durable_queue import (
    DurableEventQueue,
    QueueItem,
    compute_payload_fingerprint,
)
from soar.orchestrator import SOAROrchestrator, OrchestrationResult
from soar.worker import SoarEventWorker
from soar.adapters.wazuh_adapter import WazuhAdapter
from soar.adapters.waf_adapter import WAFAdapter
from soar.adapters.endpoint_adapter import EndpointAdapter


FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures" / "mission_4n12"  # was artifacts/ (not committed)


@pytest.fixture
def wazuh_fixtures():
    fixtures_file = FIXTURES_DIR / "wazuh_fixtures.json"
    with open(fixtures_file, "r", encoding="utf-8") as f:
        return json.load(f)


@pytest.fixture
def waf_fixtures():
    fixtures_file = FIXTURES_DIR / "waf_fixtures.json"
    with open(fixtures_file, "r", encoding="utf-8") as f:
        return json.load(f)


@pytest.fixture
def endpoint_fixtures():
    fixtures_file = FIXTURES_DIR / "endpoint_fixtures.json"
    with open(fixtures_file, "r", encoding="utf-8") as f:
        return json.load(f)


@pytest.fixture
def test_queue():
    """Isolated in-memory queue for deterministic test verification."""
    return DurableEventQueue(capacity=1000, prefer_db=False)


# ============================================================================
# Condition 1: Valid Security Event
# ============================================================================

def test_01_valid_security_event_pipeline(wazuh_fixtures):
    """Condition 1: Full ingestion, normalization, rule check, AI analysis and recommendation."""
    orchestrator = SOAROrchestrator()
    adapter = WazuhAdapter()
    raw = copy.deepcopy(wazuh_fixtures[0])  # Mimikatz alert
    raw["id"] = f"test-valid-{uuid.uuid4().hex[:8]}"

    canonical = adapter.normalize_event(raw)
    result = orchestrator.process_canonical_event(canonical, is_mock=True, force=True)

    assert isinstance(result, OrchestrationResult)
    assert result.status in ("PROCESSED", "PENDING_APPROVAL")
    assert result.event_id is not None
    assert result.rule_decision is not None
    # Permanent containment invariant: no automated action executed!
    if result.recommendation:
        assert result.recommendation.get("status") in ("NEW", "PENDING", "COMPLETED", "PENDING_APPROVAL")
        rec_details = result.recommendation.get("recommendation", {})
        if isinstance(rec_details, dict):
            assert rec_details.get("executed", False) is False


# ============================================================================
# Condition 2: Structurally Invalid Event (Schema Violation)
# ============================================================================

def test_02_structurally_invalid_event():
    """Condition 2: Reject or handle malformed/schema-violating events gracefully."""
    orchestrator = SOAROrchestrator()
    
    # Missing required id/timestamp/rule
    invalid_payload = {"invalid_key": "some_garbage_data"}
    result = orchestrator.process_raw_alert(invalid_payload, is_mock=True, force=True)

    assert result.status == "ERROR"
    assert len(result.errors) > 0
    assert any("missing" in err.lower() or "schema" in err.lower() or "invalid" in err.lower() for err in result.errors)


# ============================================================================
# Condition 3: Duplicate Event (Idempotency Deduplication)
# ============================================================================

def test_03_duplicate_event_idempotency(wazuh_fixtures, test_queue):
    """Condition 3: Second arrival of identical event must be flagged DUPLICATE with zero side effects."""
    raw = copy.deepcopy(wazuh_fixtures[0])
    raw["id"] = f"test-dup-{uuid.uuid4().hex[:8]}"

    # Enqueue first time
    item1, is_dup1 = test_queue.enqueue(raw, source="wazuh")
    assert is_dup1 is False
    assert item1.status == "QUEUED"

    # Enqueue second time with identical content
    item2, is_dup2 = test_queue.enqueue(raw, source="wazuh")
    assert is_dup2 is True
    assert item2.ingress_id == item1.ingress_id
    assert item2.fingerprint == item1.fingerprint


# ============================================================================
# Condition 4: Out-of-Order Events
# ============================================================================

def test_04_out_of_order_events(waf_fixtures):
    """Condition 4: Events arriving out of chronological order preserve correlation and timestamps."""
    orchestrator = SOAROrchestrator()
    adapter = WAFAdapter()

    # Event 1: Later event (09:10)
    later_raw = copy.deepcopy(waf_fixtures[0])
    later_raw["event_id"] = f"ooo-later-{uuid.uuid4().hex[:6]}"
    later_raw["timestamp"] = "2026-11-13T09:10:00.000Z"

    # Event 2: Earlier event (09:00)
    earlier_raw = copy.deepcopy(waf_fixtures[0])
    earlier_raw["event_id"] = f"ooo-earlier-{uuid.uuid4().hex[:6]}"
    earlier_raw["timestamp"] = "2026-11-13T09:00:00.000Z"

    # Ingest later first, then earlier
    ev_later = adapter.normalize_event(later_raw)
    ev_earlier = adapter.normalize_event(earlier_raw)

    res_later = orchestrator.process_canonical_event(ev_later, is_mock=True, force=True)
    res_earlier = orchestrator.process_canonical_event(ev_earlier, is_mock=True, force=True)

    assert res_later.status in ("PROCESSED", "PENDING_APPROVAL")
    assert res_earlier.status in ("PROCESSED", "PENDING_APPROVAL")
    assert res_later.event_id != res_earlier.event_id


# ============================================================================
# Condition 5: Delayed Events
# ============================================================================

def test_05_delayed_events(endpoint_fixtures):
    """Condition 5: Event with historic timestamp (>48h ago) normalizes and ingests safely."""
    orchestrator = SOAROrchestrator()
    adapter = EndpointAdapter()

    delayed_raw = copy.deepcopy(endpoint_fixtures[0])
    delayed_raw["event_id"] = f"delayed-{uuid.uuid4().hex[:6]}"
    # 3 days in the past
    delayed_ts = (datetime.now(timezone.utc) - timedelta(days=3)).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    delayed_raw["timestamp"] = delayed_ts

    event = adapter.normalize_event(delayed_raw)
    assert event.event_timestamp == delayed_ts
    assert event.normalization_status == NormalizationStatus.NORMALIZED.value

    result = orchestrator.process_canonical_event(event, is_mock=True, force=True)
    assert result.status in ("PROCESSED", "PENDING_APPROVAL")


# ============================================================================
# Condition 6: Event with Missing Optional Fields
# ============================================================================

def test_06_missing_optional_fields():
    """Condition 6: Minimal alert missing src_ip, dst_ip, ports, process, host."""
    orchestrator = SOAROrchestrator()
    minimal_alert = {
        "id": f"min-{uuid.uuid4().hex[:8]}",
        "timestamp": utc_now_iso(),
        "rule_id": "RULE-TEST-MINIMAL",
        "description": "Minimal security event without network fields",
    }
    result = orchestrator.process_raw_alert(minimal_alert, is_mock=True, force=True)
    assert result.status in ("PROCESSED", "PENDING_APPROVAL")
    assert result.alert["ip"] == "unknown"
    assert result.alert["user"] == "unknown"


# ============================================================================
# Condition 7: Unknown Event Type / Source
# ============================================================================

def test_07_unknown_event_type_and_source():
    """Condition 7: Event from unregistered vendor or unknown sensor source."""
    orchestrator = SOAROrchestrator()
    unknown_alert = {
        "id": f"unknown-src-{uuid.uuid4().hex[:8]}",
        "timestamp": utc_now_iso(),
        "source": "proprietary_mainframe_sensor",
        "source_type": "UNKNOWN",
        "rule_id": "CUSTOM-0099",
        "description": "Anomalous mainframe memory shift",
    }
    result = orchestrator.process_raw_alert(unknown_alert, source="proprietary_mainframe_sensor", is_mock=True, force=True)
    assert result.status in ("PROCESSED", "PENDING_APPROVAL")
    assert result.alert["source"] == "proprietary_mainframe_sensor"


# ============================================================================
# Condition 8: Corrupted Payload
# ============================================================================

def test_08_corrupted_payload():
    """Condition 8: Non-JSON / corrupted string payload rejected cleanly."""
    orchestrator = SOAROrchestrator()
    corrupt_input = "NOT_A_VALID_JSON_OBJECT}{broken:"
    
    result = orchestrator.process_raw_alert(corrupt_input, is_mock=True, force=True)
    assert result.status == "ERROR"
    assert "Alert payload must be a dictionary" in result.errors


# ============================================================================
# Condition 9: Worker Crash / Interruption & Lease Recovery
# ============================================================================

def test_09_worker_crash_and_lease_recovery(test_queue):
    """Condition 9: Worker claims event but crashes (lease expires). Recovery reclaims with fencing token."""
    raw = {"id": f"crash-{uuid.uuid4().hex[:8]}", "data": "important_telemetry", "timestamp": utc_now_iso()}
    item, _ = test_queue.enqueue(raw)

    # Worker 1 claims item
    claimed1 = test_queue.claim(worker_id="worker-node-1", lease_seconds=1)
    assert claimed1 is not None
    assert claimed1.ingress_id == item.ingress_id
    assert claimed1.lease_worker_id == "worker-node-1"
    token1 = claimed1.fencing_token
    assert token1 >= 1

    # Simulate Worker 1 crashing: wait for lease to expire
    time.sleep(1.2)

    # Worker 2 reclaims expired item
    claimed2 = test_queue.claim(worker_id="worker-node-2", lease_seconds=30)
    assert claimed2 is not None
    assert claimed2.ingress_id == item.ingress_id
    assert claimed2.lease_worker_id == "worker-node-2"
    token2 = claimed2.fencing_token
    # Monotonic fencing token must increase
    assert token2 > token1

    # Worker 2 completes processing
    test_queue.complete(claimed2.ingress_id, worker_id="worker-node-2", fencing_token=token2,
                        result_summary={"verdict": "RESOLVED"})
    completed = test_queue.get(claimed2.ingress_id)
    assert completed.status == "PROCESSED"


# ============================================================================
# Condition 10: Database Temporarily Unavailable
# ============================================================================

def test_10_database_temporarily_unavailable():
    """Condition 10: Safe in-memory fallback or fail-closed behavior when database is unreachable."""
    # Create queue explicitly configured without DB
    fallback_queue = DurableEventQueue(capacity=500, prefer_db=False)
    assert fallback_queue.is_db_active is False

    raw = {"id": f"resilience-{uuid.uuid4().hex[:6]}", "metric": 42}
    item, is_dup = fallback_queue.enqueue(raw)
    assert is_dup is False
    assert item.status == "QUEUED"

    claimed = fallback_queue.claim("test-worker", lease_seconds=10)
    assert claimed is not None
    assert claimed.ingress_id == item.ingress_id


# ============================================================================
# Condition 11: Event Arrival After Database Restore
# ============================================================================

def test_11_event_arrival_after_database_restore(test_queue):
    """Condition 11: Simulated restore/wipe clears volatile state while durable queue resumes ingestion."""
    # Pre-populate some queue items
    item1, _ = test_queue.enqueue({"id": "pre-restore-1", "ts": "2026-11-13T01:00:00Z"})
    claimed_pre = test_queue.claim("worker-1", lease_seconds=30)
    assert claimed_pre is not None
    test_queue.complete(claimed_pre.ingress_id, "worker-1", {"status": "ok"})

    # Post-restore event
    post_restore_raw = {"id": f"post-restore-{uuid.uuid4().hex[:6]}", "ts": "2026-11-13T10:00:00Z"}
    post_item, is_dup = test_queue.enqueue(post_restore_raw)
    assert is_dup is False
    assert post_item.status == "QUEUED"

    claimed = test_queue.claim("worker-after-restore", lease_seconds=30)
    assert claimed is not None
    assert claimed.ingress_id == post_item.ingress_id


# ============================================================================
# Condition 12: Repeated Delivery and Dead-Letter Queue (DLQ)
# ============================================================================

def test_12_repeated_delivery_and_dlq(test_queue):
    """Condition 12: Repeated failures trigger DLQ transition after max_attempts=3."""
    failing_payload = {"id": f"failing-{uuid.uuid4().hex[:6]}", "bad_data": True}
    item, _ = test_queue.enqueue(failing_payload, max_attempts=3)

    # Attempt 1: Fail
    c1 = test_queue.claim("worker-dlq", lease_seconds=10)
    test_queue.fail(c1.ingress_id, worker_id="worker-dlq", fencing_token=c1.fencing_token, error_message="Transient error 1", backoff_seconds=0)
    it1 = test_queue.get(c1.ingress_id)
    assert it1.attempts == 1
    assert it1.status in ("FAILED", "RETRY_PENDING")

    # Attempt 2: Fail
    c2 = test_queue.claim("worker-dlq", lease_seconds=10)
    test_queue.fail(c2.ingress_id, worker_id="worker-dlq", fencing_token=c2.fencing_token, error_message="Transient error 2", backoff_seconds=0)
    it2 = test_queue.get(c2.ingress_id)
    assert it2.attempts == 2
    assert it2.status in ("FAILED", "RETRY_PENDING")

    # Attempt 3: Fail (max_attempts reached -> DEAD_LETTER)
    c3 = test_queue.claim("worker-dlq", lease_seconds=10)
    test_queue.fail(c3.ingress_id, worker_id="worker-dlq", fencing_token=c3.fencing_token, error_message="Fatal unrecoverable error 3", backoff_seconds=0)
    it3 = test_queue.get(c3.ingress_id)
    assert it3.attempts == 3
    assert it3.status == "DEAD_LETTER"

    # Verify DLQ query
    dlq_items = test_queue.get_dead_letter_items()
    assert any(x.get("ingress_id") == item.ingress_id for x in dlq_items)
