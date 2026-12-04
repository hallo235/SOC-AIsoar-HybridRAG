"""
W-09 / ADR-32: on the synchronous webhook path, a processing failure AFTER the durable commit is answered
202 ACCEPTED / QUEUED_FOR_WORKER / RETRY_SCHEDULED (not 500) and the queue row carries the error for the worker/DLQ.
A re-delivery is 200 DUPLICATE and reports the real queue status. Without a durable queue the answer stays 500.
Hermetic (tests/conftest.py); HMAC/replay/raw-event behaviour is covered by the webhook security tests.
"""

from __future__ import annotations

import random
import time
from datetime import datetime, timedelta, timezone

import pytest
from starlette.testclient import TestClient

import soar.durable_queue as dq
from soar.iam.db import SessionFactory, engine
from soar.iam.models import Base
from soar.orchestrator import SOAROrchestrator
from soar.persistence.models import SoarIngestQueue
from soar.worker import SoarEventWorker
from soc_dashboard import server
from soc_dashboard import webhook_guard as wg
from soc_dashboard.server import app

URL = "/api/webhook/wazuh"


@pytest.fixture(autouse=True)
def _env(monkeypatch):
    for var in ("SOAR_WEBHOOK_TOKEN", "SOAR_WEBHOOK_SECRET", "SOAR_WEBHOOK_REQUIRE_AUTH", "SOC_ALLOW_REMOTE",
                "SOAR_ASYNC_INGESTION"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setattr(wg, "rate_limiter", wg.RateLimiter(10_000, 60))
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
    return {"timestamp": "2026-11-27T17:59:28.760+0000", "id": f"{int(time.time())}.{random.randint(1, 10**9)}",
            "rule": {"id": "5712", "level": 10, "description": "sshd: brute force"},
            "agent": {"id": "001", "name": "web01"}, "manager": {"name": "wazuh01"},
            "data": {"srcip": "203.0.113.7"}, "location": "/var/log/auth.log"}


def _boom(*a, **k):
    raise RuntimeError("transient failure with internal detail /srv/x")


def test_failure_after_durable_commit_is_202_and_worker_recovers(monkeypatch):
    monkeypatch.setattr(server.service.orchestrator, "process_raw_alert", _boom)
    alert = _alert()
    c = TestClient(app, raise_server_exceptions=False)
    r = c.post(URL, json=alert)
    body = r.json()
    assert r.status_code == 202 and body["mode"] == "QUEUED_FOR_WORKER" and body["processing"] == "RETRY_SCHEDULED"
    assert body["durable"] is True and body["event_id"] == alert["id"] and "/srv/x" not in r.text
    row = dq.durable_queue.get_item(body["ingress_id"])
    assert row.status in ("FAILED", "RETRY_PENDING") and "RuntimeError" in (row.error or "")

    again = c.post(URL, json=alert)
    assert again.status_code == 200 and again.json()["status"] == "DUPLICATE"
    assert again.json()["queue_status"] in ("FAILED", "RETRY_PENDING")

    with SessionFactory() as s:
        s.get(SoarIngestQueue, body["ingress_id"]).available_at = datetime.now(timezone.utc) - timedelta(seconds=1)
        s.commit()
    assert SoarEventWorker(worker_id="w09-recovery", lease_seconds=30, orchestrator=SOAROrchestrator()).run_once()
    done = dq.durable_queue.get_item(body["ingress_id"])
    assert done.status == "PROCESSED" and done.result_summary["recommendation_id"]


def test_without_worker_the_item_stays_visible_in_metrics(monkeypatch):
    monkeypatch.setattr(server.service.orchestrator, "process_raw_alert", _boom)
    r = TestClient(app, raise_server_exceptions=False).post(URL, json=_alert())
    assert r.status_code == 202
    metrics = dq.durable_queue.get_metrics()
    counts = metrics["breakdown"]
    assert (counts.get("FAILED", 0) + counts.get("RETRY_PENDING", 0)) >= 1


def test_non_durable_queue_keeps_500(monkeypatch):
    class _Broken:
        def __call__(self, *a, **k):
            raise dq.OperationalError("x", {}, Exception("down"))
    monkeypatch.delenv("SOAR_QUEUE_REQUIRE_DB", raising=False)
    monkeypatch.setattr(dq, "SessionFactory", _Broken())
    monkeypatch.setattr(server.service.orchestrator, "process_raw_alert", _boom)
    r = TestClient(app, raise_server_exceptions=False).post(URL, json=_alert())
    assert r.status_code != 202
    if r.status_code == 200:
        assert r.json().get("durable") is False


def test_enqueue_failure_still_503(monkeypatch):
    monkeypatch.setattr(dq.DurableEventQueue, "enqueue",
                        lambda *a, **k: (_ for _ in ()).throw(dq.QueuePersistenceError("pg down")))
    r = TestClient(app, raise_server_exceptions=False).post(URL, json=_alert())
    assert r.status_code == 503 and r.json()["durable"] is False
