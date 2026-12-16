"""
Mission 4N.40 — durable queue trên PostgreSQL THẬT (READ COMMITTED, FOR UPDATE SKIP LOCKED, UPDATE có điều kiện).

Opt-in, giống tests/test_mission4n38_audit_append_only_pg.py:
    SOAR_EPHEMERAL_PG_URL=postgresql+psycopg://ephemeral_owner@127.0.0.1:55432/<name>_ephemeral
Tên database PHẢI chứa "ephemeral". Test chạy `alembic upgrade head` (idempotent) rồi chỉ ghi vào soar_ingest_queue.
Không bao giờ trỏ vào soar_db.
"""

from __future__ import annotations

import os
import subprocess
import sys
import threading
import uuid
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
URL = os.getenv("SOAR_EPHEMERAL_PG_URL", "")

pytestmark = pytest.mark.skipif(
    not URL, reason="Set SOAR_EPHEMERAL_PG_URL to an *ephemeral* PostgreSQL database to run (NOT VERIFIED otherwise)."
)


def alembic(*args: str) -> None:
    env = {k: v for k, v in os.environ.items() if not k.startswith("POSTGRES_")}
    env.update({"IAM_DATABASE_URL": URL, "GOOGLE_API_KEY": "", "GEMINI_API_KEY": "", "NEO4J_URI": ""})
    env.pop("PYTEST_CURRENT_TEST", None)
    proc = subprocess.run([sys.executable, "-m", "alembic", *args], cwd=ROOT, env=env,
                          capture_output=True, text=True, timeout=180)
    assert proc.returncode == 0, proc.stdout[-2000:] + proc.stderr[-2000:]


@pytest.fixture(scope="module")
def pg_engine():
    from sqlalchemy import create_engine
    from sqlalchemy.engine import make_url

    if "ephemeral" not in (make_url(URL).database or ""):
        pytest.fail("Refusing to run: database name must contain 'ephemeral'.")
    alembic("upgrade", "head")
    eng = create_engine(URL, future=True, pool_size=20, max_overflow=10)
    assert eng.dialect.name == "postgresql"
    yield eng
    eng.dispose()


@pytest.fixture
def pgq(pg_engine, monkeypatch):
    """durable_queue trỏ vào PostgreSQL ephemeral (chỉ trong test này)."""
    from sqlalchemy import text
    from sqlalchemy.orm import sessionmaker
    import soar.durable_queue as dq

    factory = sessionmaker(bind=pg_engine, autoflush=False, expire_on_commit=False, future=True)
    monkeypatch.setattr(dq, "engine", pg_engine)
    monkeypatch.setattr(dq, "SessionFactory", factory)
    with pg_engine.begin() as c:
        c.execute(text("DELETE FROM soar_ingest_queue"))
    yield dq
    with pg_engine.begin() as c:
        c.execute(text("DELETE FROM soar_ingest_queue"))


def _alert(i=0):
    return {"id": f"pg40-{uuid.uuid4().hex[:10]}", "rule": {"id": "100201"}, "n": i}


def _expire(pg_engine, ingress_id):
    from sqlalchemy import text
    with pg_engine.begin() as c:
        c.execute(text("UPDATE soar_ingest_queue SET lease_expires_at = now() - interval '5 seconds' "
                       "WHERE ingress_id = :i"), {"i": ingress_id})


def test_concurrent_claims_are_exclusive(pgq):
    q = pgq.DurableEventQueue()
    ids = {q.enqueue(_alert(i))[0].ingress_id for i in range(60)}
    seen, lock = [], threading.Lock()

    def run(n):
        while True:
            c = q.claim_next(f"pg-w{n}", lease_seconds=60)
            if c is None:
                return
            with lock:
                seen.append((c.ingress_id, c.fencing_token))

    ts = [threading.Thread(target=run, args=(n,)) for n in range(10)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert len(seen) == 60 and {i for i, _ in seen} == ids


def test_stale_completion_races_reclaim_without_lost_update(pgq, pg_engine):
    """Worker A (lease hết hạn) hoàn tất ĐỒNG THỜI với worker B reclaim: đúng một bên thắng, không bao giờ cả hai."""
    q = pgq.DurableEventQueue()
    outcomes = {"A": 0, "B": 0}
    for rnd in range(40):
        item, _ = q.enqueue(_alert(rnd))
        a = q.claim_next("pg-A", lease_seconds=60)
        _expire(pg_engine, item.ingress_id)
        barrier = threading.Barrier(2)
        res = {}

        def worker_a():
            barrier.wait()
            res["a"] = q.mark_completed(item.ingress_id, {"by": "A"}, worker_id="pg-A", fencing_token=a.fencing_token)

        def worker_b():
            barrier.wait()
            res["b"] = q.claim_next("pg-B", lease_seconds=60)

        ta, tb = threading.Thread(target=worker_a), threading.Thread(target=worker_b)
        ta.start(); tb.start(); ta.join(); tb.join()
        b = res["b"]
        assert bool(res["a"]) != (b is not None), f"round {rnd}: A_ok={res['a']} B={b}"
        final = q.get_item(item.ingress_id)
        if res["a"]:
            outcomes["A"] += 1
            assert final.status == "PROCESSED" and final.result_summary == {"by": "A"}
        else:
            outcomes["B"] += 1
            assert final.status == "PROCESSING" and final.lease_worker_id == "pg-B"
            assert b.fencing_token == a.fencing_token + 1
            assert q.mark_completed(item.ingress_id, {"by": "B"}, worker_id="pg-B", fencing_token=b.fencing_token)
    assert sum(outcomes.values()) == 40


def test_process_sync_and_worker_race_runs_handler_once(pgq):
    q = pgq.DurableEventQueue()
    for rnd in range(20):
        item, _ = q.enqueue(_alert(rnd))
        runs, lock = [], threading.Lock()
        barrier = threading.Barrier(2)

        def handler(p):
            with lock:
                runs.append(1)
            return {"status": "PROCESSED"}

        def sync_path():
            barrier.wait()
            q.process_sync(item.ingress_id, handler, worker_id="pg-sync")

        def worker_path():
            barrier.wait()
            c = q.claim_next("pg-worker", lease_seconds=60)
            if c is not None:
                handler(c.payload)
                assert q.mark_completed(c.ingress_id, {}, worker_id="pg-worker", fencing_token=c.fencing_token)

        t1, t2 = threading.Thread(target=sync_path), threading.Thread(target=worker_path)
        t1.start(); t2.start(); t1.join(); t2.join()
        assert len(runs) == 1, f"round {rnd}: handler ran {len(runs)} times"
        assert q.get_item(item.ingress_id).status == "PROCESSED"


def test_concurrent_identical_enqueue_one_row(pgq, pg_engine):
    from sqlalchemy import text
    alert = _alert()
    out, lock = [], threading.Lock()
    barrier = threading.Barrier(16)

    def enq():
        barrier.wait()
        r = pgq.DurableEventQueue().enqueue(dict(alert))
        with lock:
            out.append(r)

    ts = [threading.Thread(target=enq) for _ in range(16)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    with pg_engine.connect() as c:
        assert c.execute(text("SELECT count(*) FROM soar_ingest_queue")).scalar() == 1
    assert sum(1 for _, dup in out if not dup) == 1 and len({i.ingress_id for i, _ in out}) == 1
    assert all(i.storage == "postgresql" for i, _ in out)
