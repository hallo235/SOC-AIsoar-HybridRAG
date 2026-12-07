"""
WQ-01 (2026-12-07, ADR-68) — a hung handler must not block the ingest queue.

VM evidence: one item stayed PROCESSING for 11+ minutes (the heartbeat kept renewing its lease) while the three AR S4
alerts behind it stayed QUEUED. The worker now abandons a handler after its processing deadline, marks the item
FAILED (retry after a full deadline, DEAD_LETTER after max_attempts) and processes the next item.
Hermetic: in-memory/SQLite test queue, mocked orchestrator; no network.
"""

from __future__ import annotations

import threading
import uuid
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

from soar import worker as worker_mod
from soar.durable_queue import durable_queue
from soar.iam.db import SessionFactory, engine
from soar.iam.models import Base
from soar.persistence.models import SoarIngestQueue
from soar.worker import SoarEventWorker


@pytest.fixture(autouse=True)
def clean_queue_state():
    durable_queue.clear()
    if engine is not None:
        Base.metadata.create_all(bind=engine)
        with SessionFactory() as session:
            session.query(SoarIngestQueue).delete()
            session.commit()
    yield
    durable_queue.clear()
    if engine is not None:
        with SessionFactory() as session:
            session.query(SoarIngestQueue).delete()
            session.commit()


class _Orchestrator:
    """Hangs on payloads marked `hang` until released; returns a PROCESSED-like result otherwise."""

    def __init__(self):
        self.release = threading.Event()
        self.calls = []

    def process_raw_alert(self, payload, source=None, is_mock=False, force=False):
        self.calls.append(payload["id"])
        if payload.get("hang"):
            self.release.wait(10)
        return SimpleNamespace(status="PROCESSED", event_id=payload["id"], trace_id=payload["id"],
                               rule_decision={"rule_id": "r"}, recommendation={"recommendation_id": "rec-" + payload["id"]},
                               errors=[])


def _status(ingress_id):
    with SessionFactory() as session:
        row = session.get(SoarIngestQueue, ingress_id)
        return row.status, row.available_at, row.last_error


def _enqueue(payload, **kw):
    item, _ = durable_queue.enqueue(payload, source="wazuh", source_mode="live", **kw)
    return item


def test_hung_item_is_abandoned_and_the_next_item_is_processed():
    orch = _Orchestrator()
    w = SoarEventWorker(worker_id="wq01", orchestrator=orch, lease_seconds=10, max_processing_s=0.3)
    stuck = _enqueue({"id": f"hang-{uuid.uuid4().hex[:6]}", "hang": True})
    nxt = _enqueue({"id": f"ok-{uuid.uuid4().hex[:6]}"})
    try:
        assert w.run_once() is True
        st, avail, err = _status(stuck.ingress_id)
        assert st == "FAILED" and err.startswith("PROCESSING_TIMEOUT")
        assert w.stats["timeout_count"] == 1 and w.stats["retried_count"] == 1
        assert w.stats["abandoned_threads_alive"] == 1

        assert w.run_once() is True  # the queue moves on instead of waiting behind the hung item
        assert _status(nxt.ingress_id)[0] == "PROCESSED"
        assert orch.calls[-1] == nxt.payload["id"]
    finally:
        orch.release.set()


def test_late_result_of_an_abandoned_run_is_discarded():
    orch = _Orchestrator()
    w = SoarEventWorker(worker_id="wq01-late", orchestrator=orch, lease_seconds=10, max_processing_s=0.2)
    stuck = _enqueue({"id": f"hang-{uuid.uuid4().hex[:6]}", "hang": True})
    w.run_once()
    orch.release.set()
    for t in list(w._abandoned):
        t.join(5)
    assert _status(stuck.ingress_id)[0] == "FAILED"  # never flipped to PROCESSED by the abandoned thread


def test_repeated_timeouts_reach_dead_letter():
    orch = _Orchestrator()
    w = SoarEventWorker(worker_id="wq01-dlq", orchestrator=orch, lease_seconds=10, max_processing_s=0.2)
    stuck = _enqueue({"id": f"hang-{uuid.uuid4().hex[:6]}", "hang": True}, max_attempts=2)
    try:
        w.run_once()
        with SessionFactory() as session:  # skip the retry backoff
            session.get(SoarIngestQueue, stuck.ingress_id).available_at = datetime.now(timezone.utc) - timedelta(seconds=1)
            session.commit()
        w.run_once()
        assert _status(stuck.ingress_id)[0] == "DEAD_LETTER"
        assert w.stats["dead_letter_count"] == 1
    finally:
        orch.release.set()


def test_fast_items_and_errors_keep_their_previous_behaviour():
    class Boom:
        def process_raw_alert(self, *a, **k):
            raise RuntimeError("boom")

    w = SoarEventWorker(worker_id="wq01-err", orchestrator=Boom(), lease_seconds=10, max_processing_s=5)
    item = _enqueue({"id": f"err-{uuid.uuid4().hex[:6]}"})
    assert w.run_once() is True
    st, _, err = _status(item.ingress_id)
    assert st == "FAILED" and err == "RuntimeError: boom" and w.stats["timeout_count"] == 0


@pytest.mark.parametrize("raw,expected", [("", 300), ("120", 120), ("3", 10), ("abc", 300)])
def test_deadline_from_environment(monkeypatch, raw, expected):
    monkeypatch.setenv("SOAR_WORKER_MAX_PROCESSING_SECONDS", raw)
    assert worker_mod.max_processing_seconds() == expected
    assert SoarEventWorker(worker_id="wq01-env", orchestrator=_Orchestrator()).max_processing_s == expected
