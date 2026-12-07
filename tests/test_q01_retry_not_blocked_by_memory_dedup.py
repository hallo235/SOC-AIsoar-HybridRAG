"""
Q-01: the orchestrator's in-memory `seen_alerts` set is filled during ingestion, BEFORE the recommendation is persisted.
If a later step fails, the worker retries in the same process; the retry must re-process the alert (the persisted
recommendation store is the source of truth), not short-circuit to DUPLICATE and let the worker mark the queue item
PROCESSED without any recommendation. A genuine duplicate (recommendation already persisted) must still be DUPLICATE
and must not create a second recommendation. Hermetic: tests/conftest.py database; no live Gemini/Neo4j/Wazuh.
"""

from __future__ import annotations

import random
import time
from datetime import datetime, timedelta, timezone

import pytest

import soar.durable_queue as dq
from soar.iam.db import SessionFactory, engine
from soar.iam.models import Base
from soar.orchestrator import SOAROrchestrator
from soar.persistence.models import SoarIngestQueue
from soar.worker import SoarEventWorker


@pytest.fixture(autouse=True)
def _clean():
    Base.metadata.create_all(bind=engine)
    dq.durable_queue.clear()
    _wipe()
    yield
    dq.durable_queue.clear()
    _wipe()


def _wipe():
    with SessionFactory() as s:
        s.query(SoarIngestQueue).delete()
        s.commit()


def _alert():
    return {
        "timestamp": "2026-11-27T17:59:28.760+0000",
        "id": f"{int(time.time())}.{random.randint(1, 10**9)}",
        "rule": {"id": "5712", "level": 10, "description": "sshd: brute force"},
        "agent": {"id": "001", "name": "web01"},
        "manager": {"name": "wazuh01"},
        "data": {"srcip": "203.0.113.7"},
        "location": "/var/log/auth.log",
    }


def _save_method_name(orch):
    return "save_execution" if callable(getattr(orch.recommendation_store, "save_execution", None)) \
        else "save_recommendation"


def _make_ready(ingress_id):
    with SessionFactory() as s:
        s.get(SoarIngestQueue, ingress_id).available_at = datetime.now(timezone.utc) - timedelta(seconds=1)
        s.commit()


def test_retry_after_persistence_failure_creates_recommendation(monkeypatch):
    orch = SOAROrchestrator()
    store = orch.recommendation_store
    name = _save_method_name(orch)
    real = getattr(store, name)
    calls = {"n": 0}

    def flaky(*a, **k):
        calls["n"] += 1
        if calls["n"] == 1:
            raise RuntimeError("simulated transient persistence failure")
        return real(*a, **k)

    # calls made by one normal, successful run (measured, not assumed)
    normal = {"n": 0}

    def counting(*a, **k):
        normal["n"] += 1
        return real(*a, **k)

    monkeypatch.setattr(store, name, counting)
    assert orch.process_raw_alert(_alert(), source="wazuh", is_mock=True).status != "DUPLICATE"
    assert normal["n"] >= 1

    monkeypatch.setattr(store, name, flaky)
    alert = _alert()
    item, _ = dq.durable_queue.enqueue(alert, source="wazuh", source_mode="simulation", max_attempts=3)
    worker = SoarEventWorker(worker_id="q01-worker", lease_seconds=30, orchestrator=orch)  # SAME process + orchestrator

    assert worker.run_once() is True
    first = dq.durable_queue.get_item(item.ingress_id)
    assert first.status in ("FAILED", "RETRY_PENDING"), first.status

    _make_ready(item.ingress_id)
    assert worker.run_once() is True
    done = dq.durable_queue.get_item(item.ingress_id)
    assert done.status == "PROCESSED", done.error
    assert done.result_summary["status"] != "DUPLICATE"
    rec_id = done.result_summary["recommendation_id"]
    assert rec_id and store.get_recommendation(rec_id) is not None
    assert calls["n"] == 1 + normal["n"]  # one failed call, then exactly one normal run


def test_true_duplicate_still_duplicate_without_second_recommendation():
    orch = SOAROrchestrator()
    alert = _alert()
    first = orch.process_raw_alert(dict(alert), source="wazuh", is_mock=True)
    assert first.status != "DUPLICATE" and first.recommendation
    again = orch.process_raw_alert(dict(alert), source="wazuh", is_mock=True)
    assert again.status == "DUPLICATE"
    assert again.recommendation and again.recommendation["recommendation_id"] == first.recommendation["recommendation_id"]
    # a fresh orchestrator (worker restart: empty memory) also sees the persisted duplicate
    restarted = SOAROrchestrator().process_raw_alert(dict(alert), source="wazuh", is_mock=True)
    assert restarted.status == "DUPLICATE"


def test_memory_dedup_kept_when_no_store_is_configured():
    orch = SOAROrchestrator()
    orch.recommendation_store = None
    alert = _alert()
    assert orch.process_raw_alert(dict(alert), source="wazuh", is_mock=True).status != "DUPLICATE"
    assert orch.process_raw_alert(dict(alert), source="wazuh", is_mock=True).status == "DUPLICATE"


def test_retry_after_worker_restart_creates_recommendation(monkeypatch):
    first_orch = SOAROrchestrator()
    store = first_orch.recommendation_store
    name = _save_method_name(first_orch)
    real = getattr(store, name)
    monkeypatch.setattr(store, name, lambda *a, **k: (_ for _ in ()).throw(RuntimeError("db blip")))
    item, _ = dq.durable_queue.enqueue(_alert(), source="wazuh", source_mode="simulation", max_attempts=3)
    assert SoarEventWorker(worker_id="q01-before-restart", lease_seconds=30, orchestrator=first_orch).run_once()
    assert dq.durable_queue.get_item(item.ingress_id).status in ("FAILED", "RETRY_PENDING")

    monkeypatch.setattr(store, name, real)
    _make_ready(item.ingress_id)
    restarted = SoarEventWorker(worker_id="q01-after-restart", lease_seconds=30, orchestrator=SOAROrchestrator())
    assert restarted.run_once() is True
    done = dq.durable_queue.get_item(item.ingress_id)
    assert done.status == "PROCESSED" and done.result_summary["status"] != "DUPLICATE"


def test_two_workers_same_alert_one_recommendation(monkeypatch):
    """Both orchestrators pass the store dedup check before either saves (forced by a barrier): exactly one
    recommendation row may exist afterwards; the loser must not create a second one."""
    import threading
    alert = _alert()
    a, b = SOAROrchestrator(), SOAROrchestrator()
    barrier = threading.Barrier(2, timeout=10)
    store = a.recommendation_store
    real_lookup = store.get_by_fingerprint
    calls = {"n": 0}
    lock = threading.Lock()

    def racing_lookup(fp):
        res = real_lookup(fp)
        with lock:
            calls["n"] += 1
            first_two = calls["n"] <= 2
        if first_two:
            barrier.wait()
        return res

    monkeypatch.setattr(store, "get_by_fingerprint", racing_lookup)
    results, errors = [], []

    def run(orch):
        try:
            results.append(orch.process_raw_alert(dict(alert), source="wazuh", is_mock=True))
        except Exception as exc:  # a lost race may surface as an error -> the worker would retry (queue semantics)
            errors.append(type(exc).__name__)

    ts = [threading.Thread(target=run, args=(o,)) for o in (a, b)]
    [t.start() for t in ts]
    [t.join(30) for t in ts]
    con = store._get_connection()
    try:
        n = con.execute("SELECT COUNT(*) FROM recommendations WHERE alert_id = ?", (alert["id"],)).fetchone()[0]
    finally:
        con.close()
    assert n == 1, (n, [r.status for r in results], errors)


def test_lease_expiry_after_worker_crash_is_reclaimed():
    item, _ = dq.durable_queue.enqueue(_alert(), source="wazuh", source_mode="simulation")
    claimed = dq.durable_queue.claim_next("crashed-worker", lease_seconds=60)
    assert claimed and claimed.ingress_id == item.ingress_id
    with SessionFactory() as s:  # simulate the crashed worker's lease running out
        s.get(SoarIngestQueue, item.ingress_id).lease_expires_at = datetime.now(timezone.utc) - timedelta(seconds=5)
        s.commit()
    assert SoarEventWorker(worker_id="recovery-worker", lease_seconds=30, orchestrator=SOAROrchestrator()).run_once()
    done = dq.durable_queue.get_item(item.ingress_id)
    assert done.status == "PROCESSED" and done.fencing_token > claimed.fencing_token
    # the crashed worker can no longer complete with its stale token
    ok = dq.durable_queue.mark_completed(item.ingress_id, {"status": "stale"}, worker_id="crashed-worker",
                                            fencing_token=claimed.fencing_token)
    assert ok is False
