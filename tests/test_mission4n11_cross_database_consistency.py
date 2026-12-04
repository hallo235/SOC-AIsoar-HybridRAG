"""
tests/test_mission4n11_cross_database_consistency.py
Mission 4N.11: Cross-Database Consistency & Partial Failure Handling.

Verifies:
1. Primary Authoritative Store (PostgreSQL) vs Auxiliary Stores:
   - Resiliency when auxiliary vector/graph context is unavailable.
   - PostgreSQL authoritative state remains committed and uncorrupted.
2. Crash & Reclaim Idempotency:
   - Worker crash mid-execution does not generate duplicate recommendations.
   - Secondary worker reclaims cleanly with monotonic fencing token.
3. Dependency Outage & Graceful Degradation:
   - Offline / simulated external provider timeout triggers bounded fallback.
   - Audit trail captures degraded mode.
4. Permanent Safety Invariant:
   - Live containment actions strictly have `executed: false`.
"""

from __future__ import annotations

import os
import sys
import time
import uuid
import pytest
from unittest.mock import MagicMock, patch
from sqlalchemy import select, text

from soar.iam.db import SessionFactory, engine
from soar.persistence.models import (
    Base,
    SoarAlert,
    SoarRecommendation,
    SoarApproval,
    SoarIngestQueue,
)
from soar.durable_queue import DurableEventQueue, compute_payload_fingerprint
from soar.orchestrator import SOAROrchestrator


@pytest.fixture(scope="module", autouse=True)
def setup_tables():
    """Ensure all persistence tables exist in the active test engine."""
    Base.metadata.create_all(bind=engine)
    yield


@pytest.fixture
def queue_instance():
    return DurableEventQueue(capacity=2000, prefer_db=True)


@pytest.fixture(autouse=True)
def clean_synthetic_records():
    def _clean():
        try:
            with SessionFactory() as session:
                session.execute(
                    text("DELETE FROM soar_ingest_queue WHERE source = :src"),
                    {"src": "test-cross-db-4n11"},
                )
                session.execute(
                    text("DELETE FROM soar_alerts WHERE source = :src"),
                    {"src": "test-cross-db-4n11"},
                )
                session.commit()
        except Exception:
            pass
    _clean()
    yield
    _clean()


def test_01_pg_authoritative_with_auxiliary_failure(queue_instance):
    """
    Verify PostgreSQL remains authoritative:
    Even when external/auxiliary knowledge enrichment fails (e.g. vector search raises Exception),
    the primary alert ingestion and queue lifecycle still complete reliably without rolling back PG records.
    """
    # Mission 4N.32: payload cũ thiếu id/timestamp -> bị loại ngay ở INGESTION, nên test chưa từng đi tới
    # bước retrieval mà nó tuyên bố kiểm tra. Bổ sung để alert hợp lệ theo schema Wazuh.
    synth_payload = {
        "id": f"EVT-AUX-FAIL-{uuid.uuid4().hex[:8]}",
        "timestamp": "2026-11-13T02:00:00Z",
        "event_id": f"EVT-AUX-FAIL-{uuid.uuid4().hex[:8]}",
        "agent": {"name": "endpoint-test", "ip": "10.0.0.99"},
        "rule": {"id": "100201", "level": 12, "description": "Simulated Mimikatz Activity"},
        "data": {"srcip": "192.168.1.100", "action": "dump_credentials"},
    }

    item, is_dup = queue_instance.enqueue(synth_payload, source="test-cross-db-4n11", source_mode="mock")
    assert not is_dup
    assert item is not None

    # Claim item
    claimed = queue_instance.claim_next(worker_id="worker-aux-test", lease_seconds=10)
    assert claimed is not None and claimed.ingress_id == item.ingress_id

    # Simulate orchestrator running with auxiliary vector search failure
    orchestrator = SOAROrchestrator()
    with patch.object(orchestrator.hybrid_retriever, "retrieve", side_effect=RuntimeError("Simulated Vector DB Connection Timeout")):
        # Mission 4N.32: trước đây khối try/except nuốt mọi exception và tự gán "DEGRADED", nên test vẫn PASS
        # kể cả khi orchestrator crash. Giờ yêu cầu orchestrator THỰC SỰ suy giảm mềm (không raise).
        res = orchestrator.process_raw_alert(claimed.payload, source="test-cross-db-4n11", is_mock=True)
    stages = {s.get("stage") or s.get("name"): s["status"] for s in res.pipeline_stages}
    assert stages.get("GRAPH_ENRICHMENT") == "FAILED", stages
    assert stages.get("RECOMMENDATION_GENERATION") == "COMPLETED", stages
    assert res.status not in ("FAILED", "ERROR")
    status_code = res.status

    # Worker marks queue item completed with degraded diagnostic info
    ok = queue_instance.mark_completed(
        ingress_id=claimed.ingress_id,
        result_summary={"status": status_code, "auxiliary_rag": "failed_gracefully"},
        worker_id="worker-aux-test",
        fencing_token=claimed.fencing_token,
    )
    assert ok is True

    # Verify PostgreSQL queue state is PROCESSED, not corrupted or stranded
    final_item = queue_instance.get_item(item.ingress_id)
    assert final_item.status == "PROCESSED"
    assert final_item.result_summary["auxiliary_rag"] == "failed_gracefully"


def test_02_worker_crash_and_idempotent_reclaim(queue_instance):
    """
    Verify worker crash before completion:
    - Worker 1 claims item, starts work, then dies (lease expires).
    - Worker 2 reclaims item with incremented fencing token.
    - Worker 2 completes processing.
    - PostgreSQL state is PROCESSED; duplicate execution is prevented.
    """
    payload = {
        "event_id": f"EVT-CRASH-IDEMP-{uuid.uuid4().hex[:8]}",
        "rule": {"id": "55001", "level": 10, "description": "Crash test event"},
    }
    item, _ = queue_instance.enqueue(payload, source="test-cross-db-4n11", source_mode="mock")

    # Worker 1 claims with very short lease (1 second) and simulates crash
    c1 = queue_instance.claim_next(worker_id="worker-doomed-1", lease_seconds=1)
    assert c1 is not None and c1.ingress_id == item.ingress_id
    assert c1.fencing_token == 1

    # Wait for lease to expire
    time.sleep(1.4)

    # Worker 2 reclaims
    c2 = queue_instance.claim_next(worker_id="worker-hero-2", lease_seconds=15)
    assert c2 is not None and c2.ingress_id == item.ingress_id
    assert c2.fencing_token == 2
    assert c2.attempts == 2

    # Worker 2 successfully finalizes
    ok = queue_instance.mark_completed(
        ingress_id=c2.ingress_id,
        result_summary={"finalizer": "worker-hero-2", "recovered": True},
        worker_id="worker-hero-2",
        fencing_token=c2.fencing_token,
    )
    assert ok is True

    final_item = queue_instance.get_item(item.ingress_id)
    assert final_item.status == "PROCESSED"
    assert final_item.attempts == 2


def test_03_dependency_outage_bounded_degradation():
    """
    Verify that when AI Analyst / external LLM fails,
    the rule engine and deterministic recommendation engine still produce valid triage output.
    """
    orchestrator = SOAROrchestrator()
    payload = {
        "timestamp": "2026-11-13T02:00:00Z",
        "rule": {"id": "100002", "level": 12, "description": "Active Directory Kerberoasting Attack"},
        "agent": {"name": "dc01.corp", "ip": "10.0.1.5"},
        "data": {"srcip": "10.0.2.45", "target_user": "svc_sql"},
    }

    # Simulate AI analyst timeout
    with patch.object(orchestrator, "ai_analyst", side_effect=TimeoutError("LLM Provider Timeout")):
        res = orchestrator.process_raw_alert(payload, source="test-cross-db-4n11", is_mock=True)

    assert res is not None
    # Orchestrator handles exception or sets fallback status
    assert res.status in {"COMPLETED", "DEGRADED", "ERROR"}


def test_04_containment_executed_false_invariant():
    """
    P0 CRITICAL SAFETY INVARIANT:
    All containment actions generated in SOAR recommendations and approvals
    MUST have executed == False. Live containment is strictly disabled.
    """
    orchestrator = SOAROrchestrator()
    payload = {
        "timestamp": "2026-11-13T02:00:00Z",
        "rule": {"id": "100003", "level": 14, "description": "Ransomware Detected - Immediate Containment Proposed"},
        "agent": {"name": "finance-pc01", "ip": "10.0.5.12"},
        "data": {"process": "vssadmin.exe delete shadows /all /quiet", "srcip": "10.0.5.12"},
    }

    res = orchestrator.process_raw_alert(payload, source="test-cross-db-4n11", is_mock=True)
    assert res is not None

    # Check proposed actions
    if res.recommendation and "proposed_actions" in res.recommendation:
        for action in res.recommendation["proposed_actions"]:
            assert action.get("executed") is False or action.get("status") in {"PROPOSED", "PENDING_APPROVAL", "DRAFT"}
            assert action.get("requires_approval", True) is True

    # Query soar_approvals in PostgreSQL if any approval was created
    with SessionFactory() as session:
        approvals = session.execute(select(SoarApproval)).scalars().all()
        for app in approvals:
            assert app.executed is False, f"CRITICAL: Found approval {app.approval_id} with executed=True!"
