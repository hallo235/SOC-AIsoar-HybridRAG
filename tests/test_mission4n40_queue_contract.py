"""
Mission 4N.40 — hợp đồng lease/fencing của durable queue + fingerprint idempotency.
Chạy trên engine test của conftest (SQLite) và backend in-memory. Hành vi khóa/đồng thời của PostgreSQL được kiểm
riêng trong tests/test_mission4n40_pg_queue_concurrency.py (cần SOAR_EPHEMERAL_PG_URL).
"""

from __future__ import annotations

import hashlib
import json
import time
import uuid

import pytest

import soar.durable_queue as dq
from soar.durable_queue import (
    DurableEventQueue,
    QueuePersistenceError,
    compute_payload_fingerprint,
    fingerprint_candidates,
    legacy_content_fingerprint,
)


def _alert(**extra):
    base = {"id": f"q40-{uuid.uuid4().hex[:10]}", "rule": {"id": "100201", "description": "4N.40"}}
    base.update(extra)
    return base


def _wazuh(alert_id="1794330626.4419", agent="002", manager="lab-wazuh-server", ts="2026-11-11T00:10:26.692+0700", **extra):
    a = {
        "timestamp": ts,
        "rule": {"id": "92004", "level": 4},
        "agent": {"id": agent, "name": "lab-win-client"},
        "manager": {"name": manager},
        "id": alert_id,
        "decoder": {"name": "windows_eventchannel"},
    }
    a.update(extra)
    return a


@pytest.fixture(autouse=True)
def _queue_schema():
    from soar.iam.db import SessionFactory, engine
    from soar.iam.models import Base
    from soar.persistence.models import SoarIngestQueue

    Base.metadata.create_all(bind=engine)
    with SessionFactory() as s:
        s.query(SoarIngestQueue).delete()
        s.commit()
    yield
    with SessionFactory() as s:  # không để lại hàng QUEUED cho các test khác
        s.query(SoarIngestQueue).delete()
        s.commit()


@pytest.fixture(params=["db", "memory"])
def queue(request):
    q = DurableEventQueue(prefer_db=(request.param == "db"))
    yield q


# ── lease ownership / fencing ──────────────────────────────────────────────────
class TestLeaseContract:
    def test_normal_claim_and_complete(self, queue):
        item, dup = queue.enqueue(_alert())
        assert dup is False
        c = queue.claim_next("w-normal", lease_seconds=30)
        assert c.ingress_id == item.ingress_id and c.status == "PROCESSING" and c.fencing_token >= 1
        assert queue.mark_completed(c.ingress_id, {"status": "OK"}, worker_id="w-normal", fencing_token=c.fencing_token)
        assert queue.get_item(c.ingress_id).status == "PROCESSED"

    def test_stale_worker_cannot_complete_renew_or_fail_after_reclaim(self, queue):
        item, _ = queue.enqueue(_alert())
        a = queue.claim_next("worker-A", lease_seconds=1)
        time.sleep(1.2)  # lease A hết hạn (worker A "crash")
        b = queue.claim_next("worker-B", lease_seconds=60)
        assert b is not None and b.ingress_id == item.ingress_id
        assert b.fencing_token > a.fencing_token
        assert a.fencing_token == 1, "snapshot của A không được bị lần claim của B ghi đè"

        assert queue.renew_lease(item.ingress_id, "worker-A", 60, fencing_token=a.fencing_token) is False
        assert queue.mark_completed(item.ingress_id, {"by": "A"}, worker_id="worker-A", fencing_token=a.fencing_token) is False
        ok, st = queue.mark_failed(item.ingress_id, "stale", worker_id="worker-A", fencing_token=a.fencing_token)
        assert (ok, st) == (False, "STALE_WORKER")
        # Cùng worker_id nhưng token cũ cũng bị từ chối (token là bằng chứng sở hữu)
        assert queue.mark_completed(item.ingress_id, {}, worker_id="worker-B", fencing_token=a.fencing_token) is False

        assert queue.renew_lease(item.ingress_id, "worker-B", 60, fencing_token=b.fencing_token) is True
        assert queue.mark_completed(item.ingress_id, {"by": "B"}, worker_id="worker-B", fencing_token=b.fencing_token) is True
        final = queue.get_item(item.ingress_id)
        assert final.status == "PROCESSED" and final.result_summary == {"by": "B"} and final.attempts == 2

    def test_missing_ownership_proof_is_rejected(self, queue):
        item, _ = queue.enqueue(_alert())
        c = queue.claim_next("w-proof", lease_seconds=30)
        assert queue.mark_completed(item.ingress_id, {}, worker_id="w-proof") is False
        assert queue.mark_completed(item.ingress_id, {}, fencing_token=c.fencing_token) is False
        assert queue.mark_failed(item.ingress_id, "x", worker_id="w-proof") == (False, dq.OWNERSHIP_PROOF_REQUIRED)
        assert queue.renew_lease(item.ingress_id, "w-proof", 30) is False
        assert queue.complete_owned(item.ingress_id, None, c.fencing_token) == (False, dq.OWNERSHIP_PROOF_REQUIRED)
        assert queue.get_item(item.ingress_id).status == "PROCESSING"

    def test_completion_after_terminal_state_rejected(self, queue):
        queue.enqueue(_alert())
        c = queue.claim_next("w-term", lease_seconds=30)
        assert queue.mark_completed(c.ingress_id, {}, worker_id="w-term", fencing_token=c.fencing_token)
        assert queue.mark_completed(c.ingress_id, {}, worker_id="w-term", fencing_token=c.fencing_token) is False
        assert queue.mark_failed(c.ingress_id, "late", worker_id="w-term", fencing_token=c.fencing_token)[0] is False

    def test_retry_exhaustion_dead_letter_and_replay_keeps_fencing_monotonic(self, queue):
        item, _ = queue.enqueue(_alert(), max_attempts=2)
        tokens = []
        for expected in ("FAILED", "DEAD_LETTER"):
            ok, _res, err = queue.process_sync(item.ingress_id, lambda p: (_ for _ in ()).throw(RuntimeError("boom")))
            assert ok is False and "RuntimeError" in err
            cur = queue.get_item(item.ingress_id)
            assert cur.status == expected
            tokens.append(cur.fencing_token)
        ok, _r, _e = queue.replay_dead_letter(item.ingress_id)
        assert ok is True and queue.get_item(item.ingress_id).status == "QUEUED"
        c = queue.claim_next("w-after-replay", lease_seconds=30)
        assert c.fencing_token > tokens[-1] and c.attempts == 1

    def test_process_sync_refuses_live_lease_of_other_worker(self, queue):
        item, _ = queue.enqueue(_alert())
        holder = queue.claim_next("w-holder", lease_seconds=60)
        calls = []
        ok, res, err = queue.process_sync(item.ingress_id, lambda p: calls.append(p) or {"status": "OK"})
        assert (ok, res, err) == (False, None, dq.LEASE_HELD) and calls == []
        assert queue.mark_completed(item.ingress_id, {}, worker_id="w-holder", fencing_token=holder.fencing_token)

    def test_process_sync_success_and_handler_error_status(self, queue):
        ok_item, _ = queue.enqueue(_alert())
        ok, res, err = queue.process_sync(ok_item.ingress_id, lambda p: {"status": "PROCESSED", "event_id": p["id"]})
        assert ok is True and err is None
        assert queue.get_item(ok_item.ingress_id).status == "PROCESSED"

        bad_item, _ = queue.enqueue(_alert())
        ok, res, err = queue.process_sync(bad_item.ingress_id, lambda p: {"status": "ERROR", "errors": ["bad schema"]})
        assert ok is False and res["status"] == "ERROR" and "bad schema" in err
        assert queue.get_item(bad_item.ingress_id).status == "FAILED"

    def test_concurrent_claims_in_process_never_double_claim(self, queue):
        import threading
        ids = {queue.enqueue(_alert(n=i))[0].ingress_id for i in range(25)}
        seen, lock = [], threading.Lock()

        def run(n):
            while True:
                c = queue.claim_next(f"t{n}", lease_seconds=60)
                if c is None:
                    return
                with lock:
                    seen.append(c.ingress_id)

        ts = [threading.Thread(target=run, args=(n,)) for n in range(6)]
        [t.start() for t in ts]
        [t.join() for t in ts]
        mine = [i for i in seen if i in ids]
        assert sorted(mine) == sorted(set(mine)) and set(mine) == ids


# ── database failures ──────────────────────────────────────────────────────────
class _BrokenSession:
    def __call__(self, *a, **k):
        raise dq.OperationalError("SELECT 1", {}, Exception("simulated outage"))


class TestDatabaseFailures:
    def test_enqueue_failure_production_raises(self, monkeypatch):
        monkeypatch.setenv("SOAR_QUEUE_REQUIRE_DB", "1")
        monkeypatch.setattr(dq, "SessionFactory", _BrokenSession())
        with pytest.raises(QueuePersistenceError):
            DurableEventQueue().enqueue(_alert())

    def test_enqueue_failure_dev_is_marked_non_durable(self, monkeypatch):
        monkeypatch.delenv("SOAR_QUEUE_REQUIRE_DB", raising=False)
        monkeypatch.setattr(dq, "SessionFactory", _BrokenSession())
        item, dup = DurableEventQueue().enqueue(_alert())
        assert dup is False and item.storage == "in_memory" and item.is_durable is False

    def test_completion_and_claim_db_errors_never_report_success(self, monkeypatch):
        q = DurableEventQueue()
        item, _ = q.enqueue(_alert())
        c = q.claim_next("w-dberr", lease_seconds=30)
        monkeypatch.setattr(dq, "SessionFactory", _BrokenSession())
        assert q.complete_owned(item.ingress_id, "w-dberr", c.fencing_token) == (False, dq.QUEUE_DB_ERROR)
        assert q.mark_failed(item.ingress_id, "x", worker_id="w-dberr", fencing_token=c.fencing_token) == (False, "ERROR")
        assert q.renew_lease(item.ingress_id, "w-dberr", 30, fencing_token=c.fencing_token) is False
        assert q.claim_next("w-other") is None  # không fallback sang bản mirror trong RAM
        monkeypatch.undo()
        assert q.get_item(item.ingress_id).status == "PROCESSING"


# ── fingerprint / idempotency ──────────────────────────────────────────────────
def _old_algorithm(payload):
    content = {k: v for k, v in payload.items() if k not in ("correlation_id", "trace_id")}
    return hashlib.sha256(json.dumps(content, sort_keys=True, separators=(",", ":"), default=str).encode()).hexdigest()


class TestFingerprint:
    def test_same_alert_twice_and_transient_ids(self):
        a = _wazuh()
        assert compute_payload_fingerprint(a) == compute_payload_fingerprint(dict(a))
        assert compute_payload_fingerprint(a) == compute_payload_fingerprint({**a, "correlation_id": "c-1", "trace_id": "t-1"})
        assert compute_payload_fingerprint(a) == compute_payload_fingerprint({**a, "_ingest_provenance": {"channel": "x"}})

    def test_push_and_pull_delivery_match(self):
        push = _wazuh()
        pulled_source = {**push, "@timestamp": "2026-11-10T17:10:26.692Z", "input": {"type": "log"},
                         "location": "EventChannel", "GeoLocation": {}}
        hit = {"_index": "wazuh-alerts-4.x-2026.11.10", "_id": "AbC123", "_source": pulled_source}
        fp = compute_payload_fingerprint(push)
        assert compute_payload_fingerprint(pulled_source) == fp
        assert compute_payload_fingerprint(hit) == fp
        # cùng thời điểm, biểu diễn múi giờ khác
        assert compute_payload_fingerprint({**push, "timestamp": "2026-11-10T17:10:26.692Z"}) == fp

    def test_distinct_events_and_agents_differ(self):
        base = compute_payload_fingerprint(_wazuh())
        assert compute_payload_fingerprint(_wazuh(alert_id="1794330626.4420")) != base
        assert compute_payload_fingerprint(_wazuh(agent="003")) != base
        assert compute_payload_fingerprint(_wazuh(manager="other-manager")) != base

    def test_missing_source_id_falls_back_to_legacy_bytes(self):
        no_id = {"rule": {"id": "100201"}, "data": {"srcip": "10.0.0.5"}, "correlation_id": "zz"}
        non_wazuh_id = {"id": "alert-ok-1", "rule": {"id": "100202"}}
        unscoped = {**_wazuh(), "agent": {}, "manager": {}}
        for p in (no_id, non_wazuh_id, unscoped):
            assert compute_payload_fingerprint(p) == _old_algorithm(p) == legacy_content_fingerprint(p)
        assert fingerprint_candidates(non_wazuh_id) == [_old_algorithm(non_wazuh_id)]

    def test_explicit_idempotency_key(self):
        assert compute_payload_fingerprint({"a": 1}, idempotency_key="k-1") == "k-1"
        long_key = "x" * 200
        fp = compute_payload_fingerprint({"a": 1}, idempotency_key=long_key)
        assert len(fp) == 64 and fp == hashlib.sha256(long_key.encode()).hexdigest()

    def test_historical_legacy_row_is_still_a_duplicate(self):
        """Alert lưu trước 4N.40 bằng fingerprint legacy không được coi là mới khi giao lại sau nâng cấp."""
        from soar.iam.db import SessionFactory
        from soar.persistence.models import SoarIngestQueue
        from datetime import datetime, timezone

        alert = _wazuh(alert_id=f"17943{uuid.uuid4().int % 10**5:05d}.1")
        legacy = _old_algorithm(alert)
        assert compute_payload_fingerprint(alert) != legacy
        now = datetime.now(timezone.utc)
        with SessionFactory() as s:
            s.add(SoarIngestQueue(ingress_id=f"ing-hist-{uuid.uuid4().hex[:8]}", fingerprint=legacy, source="wazuh",
                                  source_mode="live", status="PROCESSED", payload=alert, attempts=1, max_attempts=3,
                                  enqueued_at=now, updated_at=now, available_at=now))
            s.commit()
        item, dup = DurableEventQueue().enqueue(dict(alert))
        assert dup is True and item.fingerprint == legacy

    def test_concurrent_identical_enqueue_single_row(self):
        import threading
        alert = _alert()
        out = []
        ts = [threading.Thread(target=lambda: out.append(DurableEventQueue().enqueue(dict(alert)))) for _ in range(8)]
        [t.start() for t in ts]
        [t.join() for t in ts]
        assert len({i.ingress_id for i, _ in out}) == 1
        assert sum(1 for _, d in out if not d) == 1
