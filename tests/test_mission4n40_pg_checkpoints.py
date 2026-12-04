"""
Mission 4N.40 — checkpoint pull trên PostgreSQL THẬT: migration upgrade/downgrade + lease đồng thời.

Opt-in: SOAR_EPHEMERAL_PG_URL=postgresql+psycopg://ephemeral_owner@127.0.0.1:55432/<name>_ephemeral
(tên DB phải chứa "ephemeral"; không bao giờ trỏ vào soar_db).
"""

from __future__ import annotations

import datetime as dt
import threading

import pytest
from sqlalchemy import inspect, text

from test_mission4n40_pg_queue_concurrency import URL, alembic  # noqa: F401  (dùng chung gate + helper)

pytestmark = pytest.mark.skipif(
    not URL, reason="Set SOAR_EPHEMERAL_PG_URL to an *ephemeral* PostgreSQL database to run (NOT VERIFIED otherwise)."
)


@pytest.fixture(scope="module")
def pg_engine():
    from sqlalchemy import create_engine
    from sqlalchemy.engine import make_url

    if "ephemeral" not in (make_url(URL).database or ""):
        pytest.fail("Refusing to run: database name must contain 'ephemeral'.")
    alembic("upgrade", "head")
    eng = create_engine(URL, future=True, pool_size=20, max_overflow=10)
    yield eng
    eng.dispose()


def test_migration_upgrade_downgrade_roundtrip(pg_engine):
    def tables():
        return set(inspect(pg_engine).get_table_names())

    assert "soar_ingest_checkpoints" in tables()
    uniques = inspect(pg_engine).get_unique_constraints("soar_ingest_checkpoints")
    assert any(u["column_names"] == ["source", "index_pattern"] for u in uniques)
    alembic("downgrade", "b8d4f6a0c2e3")
    pg_engine.dispose()
    assert "soar_ingest_checkpoints" not in tables()
    assert "soar_ingest_queue" in tables()  # bảng khác không bị ảnh hưởng
    alembic("upgrade", "head")
    pg_engine.dispose()
    assert "soar_ingest_checkpoints" in tables()
    with pg_engine.connect() as c:
        assert c.execute(text("SELECT version_num FROM alembic_version")).scalar() == "f6b2c8d4e0a1"  # code head (ADR-48 agent core)


@pytest.fixture
def cps(pg_engine, monkeypatch):
    from sqlalchemy.orm import sessionmaker
    import soar.wazuh_indexer.checkpoint as ck

    monkeypatch.setattr(ck, "SessionFactory", sessionmaker(bind=pg_engine, expire_on_commit=False, future=True))
    with pg_engine.begin() as c:
        c.execute(text("DELETE FROM soar_ingest_checkpoints"))
    yield ck.CheckpointStore()
    with pg_engine.begin() as c:
        c.execute(text("DELETE FROM soar_ingest_checkpoints"))


def test_concurrent_acquire_single_row_single_owner(cps, pg_engine):
    got, lock = [], threading.Lock()
    barrier = threading.Barrier(10)

    def run(n):
        barrier.wait()
        lease = cps.acquire("wazuh-indexer", "wazuh-alerts-*", f"puller-{n}", ttl_s=300)
        with lock:
            got.append(lease)

    ts = [threading.Thread(target=run, args=(n,)) for n in range(10)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    winners = [g for g in got if g is not None]
    assert len(winners) == 1
    with pg_engine.connect() as c:
        assert c.execute(text("SELECT count(*) FROM soar_ingest_checkpoints")).scalar() == 1


def test_stale_puller_cannot_write_after_takeover(cps, pg_engine):
    a = cps.acquire("src", "pat-*", "A", ttl_s=300)
    with pg_engine.begin() as c:  # mô phỏng puller A treo quá hạn lease
        c.execute(text("UPDATE soar_ingest_checkpoints SET lease_expires_at = now() - interval '1 second'"))
    b = cps.acquire("src", "pat-*", "B", ttl_s=300)
    assert b is not None and b.lease_token == a.lease_token + 1
    ts = dt.datetime(2026, 11, 27, 8, tzinfo=dt.timezone.utc)
    assert cps.advance(a, ts, [1, "x"], 5, 60) is False
    assert cps.advance(b, ts, [1, "x"], 5, 60) is True
    assert cps.advance(b, ts - dt.timedelta(minutes=5), [0, "y"], 0, 60) is True
    row = cps.get("src", "pat-*")
    assert row["events_ingested"] == 5 and row["last_event_ts"].startswith("2026-11-27T08:00:00")
    assert cps.release(a) is False and cps.release(b) is True
