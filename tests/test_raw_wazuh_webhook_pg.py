"""
Raw Wazuh webhook ingestion (ADR-29) on a real, ISOLATED PostgreSQL — JSONB storage of the envelope, idempotency
under concurrent delivery, worker consumption. Opt-in:

    SOAR_EPHEMERAL_PG_URL=postgresql+psycopg://ephemeral_owner@127.0.0.1:55432/<name>_ephemeral

The database name MUST contain "ephemeral". Writes only soar_ingest_queue. Never point this at soar_db.
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import threading
from pathlib import Path

import pytest
from starlette.testclient import TestClient

from tests.test_raw_wazuh_webhook_ingestion import native_aws_alert, native_sshd_alert

ROOT = Path(__file__).resolve().parents[1]
URL = os.getenv("SOAR_EPHEMERAL_PG_URL", "")
WEBHOOK = "/api/webhook/wazuh"
ASYNC = {"X-SOC-Delivery": "async"}

pytestmark = pytest.mark.skipif(
    not URL, reason="Set SOAR_EPHEMERAL_PG_URL to an *ephemeral* PostgreSQL database to run (NOT VERIFIED otherwise)."
)


@pytest.fixture(scope="module")
def pg_engine():
    from sqlalchemy import create_engine
    from sqlalchemy.engine import make_url

    if "ephemeral" not in (make_url(URL).database or ""):
        pytest.fail("Refusing to run: database name must contain 'ephemeral'.")
    env = {k: v for k, v in os.environ.items() if not k.startswith("POSTGRES_")}
    env.update({"IAM_DATABASE_URL": URL, "GOOGLE_API_KEY": "", "GEMINI_API_KEY": "", "NEO4J_URI": ""})
    env.pop("PYTEST_CURRENT_TEST", None)
    proc = subprocess.run([sys.executable, "-m", "alembic", "upgrade", "head"], cwd=ROOT, env=env,
                          capture_output=True, text=True, timeout=180)
    assert proc.returncode == 0, proc.stdout[-2000:] + proc.stderr[-2000:]
    eng = create_engine(URL, future=True, pool_size=20, max_overflow=10)
    assert eng.dialect.name == "postgresql"
    yield eng
    eng.dispose()


@pytest.fixture
def pg(pg_engine, monkeypatch):
    from sqlalchemy import text
    from sqlalchemy.orm import sessionmaker
    import soar.durable_queue as dq
    from soc_dashboard import webhook_guard as wg

    for var in ("SOAR_WEBHOOK_TOKEN", "SOAR_WEBHOOK_SECRET", "SOAR_WEBHOOK_REQUIRE_AUTH", "SOC_ALLOW_REMOTE",
                "SOAR_ASYNC_INGESTION"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setattr(wg, "rate_limiter", wg.RateLimiter(10_000, 60))
    monkeypatch.setattr(dq, "engine", pg_engine)
    monkeypatch.setattr(dq, "SessionFactory", sessionmaker(bind=pg_engine, autoflush=False, expire_on_commit=False,
                                                           future=True))
    with pg_engine.begin() as c:
        c.execute(text("DELETE FROM soar_ingest_queue"))
    yield dq
    with pg_engine.begin() as c:
        c.execute(text("DELETE FROM soar_ingest_queue"))


def _client():
    from soc_dashboard.server import app
    return TestClient(app, raise_server_exceptions=False)


def test_native_alert_stored_as_jsonb_envelope(pg, pg_engine):
    from sqlalchemy import text

    alert = native_aws_alert()
    raw = json.dumps(alert).encode()
    r = _client().post(WEBHOOK, content=raw, headers={**ASYNC, "Content-Type": "application/json"})
    assert r.status_code == 202 and r.json()["durable"] is True and r.json()["queue_backend"] == "postgresql"
    with pg_engine.connect() as c:
        row = c.execute(text("SELECT payload, fingerprint, jsonb_typeof(payload->'raw') AS raw_type "
                             "FROM soar_ingest_queue WHERE ingress_id = :i"), {"i": r.json()["ingress_id"]}).one()
    assert row.raw_type == "object"
    assert row.payload["raw"] == alert
    assert row.payload["raw_body_sha256"] == hashlib.sha256(raw).hexdigest()
    assert row.payload["normalized"]["rule_id"] == "80202"
    assert row.fingerprint == pg.compute_payload_fingerprint(alert)


def test_concurrent_redelivery_creates_one_row(pg, pg_engine):
    from sqlalchemy import text

    alert = native_sshd_alert()
    codes, lock = [], threading.Lock()

    def post(n):
        r = _client().post(WEBHOOK, json=alert, headers={**ASYNC, "X-Correlation-ID": f"c{n}"})
        with lock:
            codes.append(r.status_code)

    ts = [threading.Thread(target=post, args=(n,)) for n in range(12)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert sorted(codes).count(202) == 1 and codes.count(200) == 11
    with pg_engine.connect() as c:
        assert c.execute(text("SELECT count(*) FROM soar_ingest_queue")).scalar() == 1


def test_worker_processes_envelope_on_postgresql(pg):
    from soar.worker import SoarEventWorker

    alert = native_sshd_alert()
    r = _client().post(WEBHOOK, json=alert, headers=ASYNC)
    worker = SoarEventWorker(worker_id="pg-raw-envelope", lease_seconds=30)
    assert worker.run_once() is True
    item = pg.durable_queue.get_item(r.json()["ingress_id"])
    assert item.status == "PROCESSED", item.error
    assert item.result_summary["event_id"] == alert["id"]
