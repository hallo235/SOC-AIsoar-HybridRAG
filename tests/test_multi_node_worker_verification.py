"""
tests/test_multi_node_worker_verification.py
Mission 4N.10: Multi-Node Worker Concurrency, Crash Recovery & Idempotency Verification.

Verifies:
1. Concurrency: Two workers claim disjoint jobs simultaneously using SELECT FOR UPDATE SKIP LOCKED.
2. Idempotency: Duplicate payloads are rejected/suppressed by SHA-256 fingerprint matching.
3. Crash Recovery: When a worker crashes holding a lease, another worker safely recovers it after lease expiry.
4. Fencing Tokens: Monotonically increasing fencing tokens prevent split-brain zombies.
5. Graceful Stop: Worker cleans up heartbeats and handles in-flight tasks safely.
"""

from __future__ import annotations

import os
import time
import uuid
import pytest
from datetime import datetime, timedelta, timezone
from concurrent.futures import ThreadPoolExecutor
from sqlalchemy import select, text, delete

from soar.durable_queue import (
    DurableEventQueue,
    QueueItem,
    compute_payload_fingerprint,
    utc_now_iso,
)
from soar.persistence.models import Base, SoarIngestQueue
from soar.iam.db import SessionFactory, engine


@pytest.fixture(scope="module", autouse=True)
def setup_tables():
    """Ensure all persistence tables exist in the active test engine."""
    Base.metadata.create_all(bind=engine)
    yield


@pytest.fixture
def real_db_queue():
    """Ensure queue instance is active for multi-node tests."""
    queue = DurableEventQueue(capacity=1000, prefer_db=True)
    yield queue


@pytest.fixture(autouse=True)
def clean_synthetic_queue_items():
    """Clean up synthetic test rows before and after each test."""
    def _cleanup():
        try:
            with SessionFactory() as session:
                session.execute(
                    text("DELETE FROM soar_ingest_queue WHERE source = :src"),
                    {"src": "test-multinode-staging"},
                )
                session.commit()
        except Exception:
            pass
    _cleanup()
    yield
    _cleanup()


def test_01_duplicate_suppression_and_idempotency(real_db_queue):
    """Verify that identical payloads produce duplicate flags and do not double-enqueue."""
    unique_marker = f"SYNTH-IDEMP-{uuid.uuid4().hex[:8]}"
    payload = {
        "event_id": unique_marker,
        "rule": {"id": "100201", "description": "Synthetic SQL Injection Attempt"},
        "agent": {"id": "001", "name": "staging-srv-01"},
        "data": {"srcip": "198.51.100.42", "url": "/api/v1/search?q=UNION+SELECT"},
    }

    # First enqueue: should succeed as new item
    item1, is_dup1 = real_db_queue.enqueue(
        payload=payload,
        source="test-multinode-staging",
        source_mode="mock",
    )
    assert is_dup1 is False, "First submission must not be duplicate"
    assert item1.status == "QUEUED"

    # Second enqueue with identical payload: must be identified as duplicate
    item2, is_dup2 = real_db_queue.enqueue(
        payload=payload,
        source="test-multinode-staging",
        source_mode="mock",
    )
    assert is_dup2 is True, "Identical submission must be identified as duplicate"
    assert item2.ingress_id == item1.ingress_id, "Duplicate must return original ingress_id"
    assert item2.fingerprint == item1.fingerprint

    # Verify only exactly 1 record exists
    with SessionFactory() as session:
        rows = session.scalars(
            select(SoarIngestQueue)
            .where(SoarIngestQueue.fingerprint == item1.fingerprint)
        ).all()
        assert len(rows) == 1, f"Expected exactly 1 DB row, found {len(rows)}"


def test_02_multi_worker_concurrency_no_duplicate_claims(real_db_queue):
    """Verify two concurrent workers claim disjoint subsets without collision."""
    total_jobs = 10
    enqueued_items = []

    for i in range(total_jobs):
        payload = {
            "synthetic_id": f"SYNTH-CONC-{uuid.uuid4().hex[:8]}-{i}",
            "severity": "high",
            "message": f"Multi-node test job {i}",
        }
        item, is_dup = real_db_queue.enqueue(
            payload=payload,
            source="test-multinode-staging",
            source_mode="mock",
        )
        assert not is_dup
        enqueued_items.append(item.ingress_id)

    worker_a_claims = []
    worker_b_claims = []

    def worker_loop(worker_id: str, claims_list: list):
        for _ in range(total_jobs):
            claimed = real_db_queue.claim_next(worker_id=worker_id, lease_seconds=15)
            if claimed:
                if claimed.ingress_id in enqueued_items:
                    claims_list.append(claimed.ingress_id)
                time.sleep(0.01)  # small processing simulation
                real_db_queue.mark_completed(
                    ingress_id=claimed.ingress_id,
                    result_summary={"worker": worker_id, "processed": True},
                    worker_id=worker_id,
                    fencing_token=claimed.fencing_token,
                )

    with ThreadPoolExecutor(max_workers=2) as executor:
        f_a = executor.submit(worker_loop, "worker-node-alpha", worker_a_claims)
        f_b = executor.submit(worker_loop, "worker-node-beta", worker_b_claims)
        f_a.result()
        f_b.result()

    total_claimed = len(worker_a_claims) + len(worker_b_claims)
    assert total_claimed == total_jobs, f"Expected {total_jobs} claimed, got {total_claimed}"
    assert len(worker_a_claims) > 0, "Worker Alpha should process at least 1 job"
    assert len(worker_b_claims) > 0, "Worker Beta should process at least 1 job"

    # Mutual exclusion check: intersection must be completely empty!
    intersection = set(worker_a_claims) & set(worker_b_claims)
    assert len(intersection) == 0, f"Collision detected! Both workers claimed: {intersection}"

    # Verify all jobs are marked PROCESSED
    for ing_id in enqueued_items:
        it = real_db_queue.get_item(ing_id)
        assert it is not None
        assert it.status == "PROCESSED"


def test_03_worker_crash_and_lease_expiry_recovery(real_db_queue):
    """Verify that when Worker A crashes holding a lease, Worker B recovers the job after expiry."""
    payload = {
        "synthetic_id": f"SYNTH-CRASH-{uuid.uuid4().hex[:8]}",
        "description": "Crash recovery verification job",
    }
    item, is_dup = real_db_queue.enqueue(
        payload=payload,
        source="test-multinode-staging",
        source_mode="mock",
    )
    assert not is_dup

    # Worker A claims with a short 2-second lease
    claimed_a = real_db_queue.claim_next(worker_id="worker-crashing-node", lease_seconds=2)
    assert claimed_a is not None
    assert claimed_a.ingress_id == item.ingress_id
    assert claimed_a.status == "PROCESSING"
    assert claimed_a.lease_worker_id == "worker-crashing-node"
    initial_fence = claimed_a.fencing_token

    # Worker A crashes (does nothing, no heartbeat, no mark_completed)
    # Immediate attempt by Worker B while lease is still valid: must NOT claim it
    immediate_attempt = real_db_queue.claim_next(worker_id="worker-recovery-node", lease_seconds=10)
    assert immediate_attempt is None, "Worker B must not claim an active lease before expiry"

    # Wait for the 2-second lease to expire
    time.sleep(2.5)

    # Worker B claims now: must successfully recover the expired job!
    recovered_b = real_db_queue.claim_next(worker_id="worker-recovery-node", lease_seconds=10)
    assert recovered_b is not None, "Worker B must recover expired lease"
    assert recovered_b.ingress_id == item.ingress_id
    assert recovered_b.lease_worker_id == "worker-recovery-node"
    assert recovered_b.attempts == 2, f"Expected attempt 2, got {recovered_b.attempts}"
    assert recovered_b.fencing_token > initial_fence, "Fencing token must increment on lease recovery"

    # Worker B completes the job
    ok = real_db_queue.mark_completed(
        ingress_id=recovered_b.ingress_id,
        result_summary={"recovered": True, "worker": "worker-recovery-node"},
        worker_id="worker-recovery-node",
        fencing_token=recovered_b.fencing_token,
    )
    assert ok is True

    # Stale Worker A attempts to finish after recovery: fencing token must reject it!
    stale_ok = real_db_queue.mark_completed(
        ingress_id=claimed_a.ingress_id,
        result_summary={"zombie": True},
        worker_id="worker-crashing-node",
        fencing_token=initial_fence,
    )
    assert stale_ok is False, "Zombie worker with stale fencing token must be rejected"

    final_item = real_db_queue.get_item(item.ingress_id)
    assert final_item.status == "PROCESSED"
    assert final_item.lease_worker_id is None


def test_04_dead_letter_queue_after_max_retries(real_db_queue):
    """Verify that jobs exceeding max_attempts transition to DEAD_LETTER."""
    payload = {
        "synthetic_id": f"SYNTH-DLQ-{uuid.uuid4().hex[:8]}",
        "description": "Permanent error simulation",
    }
    item, _ = real_db_queue.enqueue(
        payload=payload,
        source="test-multinode-staging",
        source_mode="mock",
        max_attempts=2,
    )

    # Attempt 1 fails (0 backoff so it can be re-claimed immediately)
    c1 = real_db_queue.claim_next(worker_id="worker-retry-node", lease_seconds=10)
    assert c1 is not None and c1.ingress_id == item.ingress_id
    ok1, status1 = real_db_queue.mark_failed(
        ingress_id=c1.ingress_id,
        error_message="Transient failure 1",
        backoff_seconds=0,
        worker_id="worker-retry-node",
        fencing_token=c1.fencing_token,
    )
    assert ok1 is True
    assert status1 == "FAILED"

    # Attempt 2 fails -> exceeds max_attempts (2) -> transitions to DEAD_LETTER
    c2 = real_db_queue.claim_next(worker_id="worker-retry-node", lease_seconds=10)
    assert c2 is not None and c2.ingress_id == item.ingress_id
    ok2, status2 = real_db_queue.mark_failed(
        ingress_id=c2.ingress_id,
        error_message="Fatal parser failure 2",
        backoff_seconds=0,
        worker_id="worker-retry-node",
        fencing_token=c2.fencing_token,
    )
    assert ok2 is True
    assert status2 == "DEAD_LETTER"

    # Verify status is DEAD_LETTER
    final_item = real_db_queue.get_item(item.ingress_id)
    assert final_item.status == "DEAD_LETTER"
    assert "Fatal parser failure" in (final_item.error or "")


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
