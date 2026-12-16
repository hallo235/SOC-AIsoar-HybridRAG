"""
ADR-34: persisted AI usage (soar_ai_usage) + GET /api/v1/ai/usage, and the token-budget status fix (a successful call
must never count towards the circuit breaker, whatever the status casing). Hermetic database (tests/conftest.py);
the PostgreSQL migration test is opt-in via SOAR_EPHEMERAL_PG_URL. Fake Gemini clients only.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from starlette.testclient import TestClient

import soar.ai_usage_store as store
from iam_test_support import TEST_IAM_USERS
from soar.ai_analyst import AIAnalyst
from soar.ai_cache import AICache
from soar.iam.db import SessionFactory, engine
from soar.iam.models import Base
from soar.persistence.models import SoarAIUsage
from soar.token_budget import TokenBudgetManager
from soc_dashboard.server import app
from tests.test_gemini_model_migration import MODEL_OUT, _alert, _Client

ROOT = Path(__file__).resolve().parents[1]
VALID = {**MODEL_OUT, "observations": []}


@pytest.fixture(autouse=True)
def _table():
    Base.metadata.create_all(bind=engine)
    _wipe()
    yield
    _wipe()


def _wipe():
    with SessionFactory() as s:
        s.query(SoarAIUsage).delete()
        s.commit()


def _rows():
    with SessionFactory() as s:
        return s.query(SoarAIUsage).order_by(SoarAIUsage.created_at).all()


# ── circuit-breaker status regression ─────────────────────────────────────────
@pytest.mark.parametrize("status", ["SUCCESS", "success", "Success"])
def test_successful_calls_never_trip_the_breaker(status):
    m = TokenBudgetManager()
    m.persist_usage = False
    for i in range(m.config.consecutive_error_threshold + 3):
        m.record_usage(request_id=f"r{i}", provider="gemini", model="m", task_category="t", input_tokens=1,
                       output_tokens=1, status=status)
    assert not m.is_circuit_open
    m.check_request_budget(estimated_input_tokens=10)


def test_consecutive_failures_still_trip_the_breaker():
    m = TokenBudgetManager()
    m.persist_usage = False
    for i in range(m.config.consecutive_error_threshold):
        m.record_usage(request_id=f"r{i}", provider="gemini", model="m", task_category="t", input_tokens=0,
                       output_tokens=0, status="AI_DEGRADED")
    assert m.is_circuit_open


def test_in_memory_history_is_bounded():
    m = TokenBudgetManager()
    m.persist_usage, m.max_records_in_memory = False, 5
    for i in range(12):
        m.record_usage(request_id=f"r{i}", provider="gemini", model="m", task_category="t", input_tokens=1,
                       output_tokens=1, status="SUCCESS")
    assert len(m._usage_records) == 5


# ── persistence ───────────────────────────────────────────────────────────────
def test_model_call_and_cache_hit_are_persisted_without_content():
    m = TokenBudgetManager()
    a = AIAnalyst(client=_Client([json.dumps(VALID)]), enable_live=True, cache=AICache(), budget_manager=m)
    first = a.analyze(_alert())
    second = a.analyze(_alert())
    assert first.model_metadata["llm_succeeded"] is True
    assert second.model_metadata["analysis_mode"] == "cache_hit"
    rows = _rows()
    assert [r.cache_hit for r in rows] == [False, True]
    call, hit = rows
    assert call.status == "SUCCESS" and call.input_tokens == 10 and call.output_tokens == 5
    assert call.usage_source == "provider_metadata" and call.alert_id == "a1"
    assert hit.status == "CACHE_HIT" and hit.saved_tokens == 15 and hit.input_tokens == 0
    description = _alert().description
    for r in rows:
        assert description not in json.dumps({c.name: str(getattr(r, c.name)) for c in SoarAIUsage.__table__.c})


def test_failed_call_is_recorded_and_counts_towards_breaker():
    m = TokenBudgetManager()
    errs = [RuntimeError("503 UNAVAILABLE")] * 6
    a = AIAnalyst(client=_Client(errs), enable_live=True, cache=AICache(), budget_manager=m)
    res = a.analyze(_alert())
    assert res.status == "AI_DEGRADED"
    rows = _rows()
    assert len(rows) == 1 and rows[0].status == "AI_DEGRADED" and rows[0].input_tokens == 0
    assert m._consecutive_errors == 1


def test_persistence_failure_never_breaks_recording(monkeypatch):
    def _boom():
        raise RuntimeError("db down")
    monkeypatch.setattr(store, "SessionFactory", _boom)
    m = TokenBudgetManager()
    rec = m.record_usage(request_id="r", provider="gemini", model="m", task_category="t", input_tokens=1,
                         output_tokens=1, status="SUCCESS")
    assert rec.request_id == "r"
    assert store.usage_summary(7)["source"] == "unavailable"


def test_summary_aggregates_window_models_and_days():
    now = datetime(2026, 11, 28, 12, 0, tzinfo=timezone.utc)
    with SessionFactory() as s:
        for i, (model, inp, out, cost, lat, status, hit, age) in enumerate([
            ("gemini-a", 100, 20, 0.01, 800.0, "SUCCESS", False, 0),
            ("gemini-a", 50, 10, 0.005, 1200.0, "SUCCESS", False, 1),
            ("gemini-b", 0, 0, 0.0, 0.0, "AI_DEGRADED", False, 1),
            ("gemini-a", 0, 0, 0.0, 0.0, "CACHE_HIT", True, 0),
            ("gemini-a", 999, 999, 9.0, 1.0, "SUCCESS", False, 10),  # outside a 7-day window
        ]):
            s.add(SoarAIUsage(id=f"u{i}", created_at=now - timedelta(days=age, minutes=1), model=model,
                              provider="gemini", status=status, cache_hit=hit, input_tokens=inp, output_tokens=out,
                              saved_tokens=120 if hit else 0, estimated_cost_usd=cost, latency_ms=lat))
        s.commit()
    out = store.usage_summary(7, now=now)
    t = out["totals"]
    assert t["model_calls"] == 3 and t["failed_calls"] == 1 and t["cache_hits"] == 1
    assert t["input_tokens"] == 150 and t["output_tokens"] == 30 and t["saved_tokens"] == 120
    assert t["estimated_cost_usd"] == pytest.approx(0.015) and t["cache_hit_rate"] == 0.25
    assert t["avg_latency_ms"] == 1000.0
    assert len(out["daily"]) == 7 and out["daily"][-1]["date"] == "2026-11-28"
    assert out["by_model"][0]["model"] == "gemini-a" and out["by_model"][0]["input_tokens"] == 150
    assert "Google Cloud" in out["note"] and len(out["recent"]) == 4


# ── API ───────────────────────────────────────────────────────────────────────
@pytest.fixture(scope="module")
def strict_client(test_iam_accounts):
    old = os.environ.get("SOC_IAM_STRICT")
    os.environ["SOC_IAM_STRICT"] = "true"
    with TestClient(app, raise_server_exceptions=False) as client:
        yield client
    if old is None:
        os.environ.pop("SOC_IAM_STRICT", None)
    else:
        os.environ["SOC_IAM_STRICT"] = old


def _bearer(client, user="analyst1"):
    r = client.post("/api/v1/auth/login", json={"username": TEST_IAM_USERS[user]["username"],
                                                "password": TEST_IAM_USERS[user]["password"]})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['token']}"}


def test_usage_api_requires_auth_and_validates_window(strict_client):
    assert TestClient(app, raise_server_exceptions=False).get("/api/v1/ai/usage").status_code == 401
    h = _bearer(strict_client)
    for bad in ("0", "32", "abc", "-1"):
        r = strict_client.get("/api/v1/ai/usage", params={"days": bad}, headers=h)
        assert r.status_code == 400, r.text
    r = strict_client.get("/api/v1/ai/usage", params={"days": "3"}, headers=h)
    assert r.status_code == 200 and r.json()["window_days"] == 3 and len(r.json()["daily"]) == 3
    assert "no-store" in r.headers["cache-control"]


# ── PostgreSQL migration (opt-in) ─────────────────────────────────────────────
PG_URL = os.getenv("SOAR_EPHEMERAL_PG_URL", "")


@pytest.mark.skipif(not PG_URL, reason="Set SOAR_EPHEMERAL_PG_URL to an *ephemeral* PostgreSQL database (NOT VERIFIED)")
def test_migration_creates_table_and_store_round_trips_on_postgres(monkeypatch):
    from sqlalchemy import create_engine, inspect, text
    from sqlalchemy.engine import make_url
    from sqlalchemy.orm import sessionmaker
    if "ephemeral" not in (make_url(PG_URL).database or ""):
        pytest.fail("Refusing to run: database name must contain 'ephemeral'.")
    env = {k: v for k, v in os.environ.items() if not k.startswith("POSTGRES_")}
    env.update({"IAM_DATABASE_URL": PG_URL, "GOOGLE_API_KEY": "", "GEMINI_API_KEY": "", "NEO4J_URI": ""})
    env.pop("PYTEST_CURRENT_TEST", None)
    proc = subprocess.run([sys.executable, "-m", "alembic", "upgrade", "head"], cwd=ROOT, env=env,
                          capture_output=True, text=True, timeout=180)
    assert proc.returncode == 0, proc.stdout[-2000:] + proc.stderr[-2000:]
    eng = create_engine(PG_URL, future=True)
    try:
        insp = inspect(eng)
        assert "soar_ai_usage" in insp.get_table_names()
        assert {"ix_soar_ai_usage_created_at", "ix_soar_ai_usage_model_created"} <= {
            i["name"] for i in insp.get_indexes("soar_ai_usage")}
        monkeypatch.setattr(store, "SessionFactory", sessionmaker(bind=eng, expire_on_commit=False, future=True))
        monkeypatch.setattr(store, "engine", eng)
        with eng.begin() as c:
            c.execute(text("DELETE FROM soar_ai_usage"))
        m = TokenBudgetManager()
        m.record_usage(request_id="pg", provider="gemini", model="gemini-pg", task_category="t", input_tokens=7,
                       output_tokens=3, estimated_cost_usd=0.001, status="SUCCESS")
        assert store.persist_cache_hit(request_id=None, alert_id="a", model="gemini-pg", task_category="t",
                                       saved_tokens=10)
        out = store.usage_summary(1)
        assert out["source"] == "postgresql"
        assert out["totals"]["model_calls"] == 1 and out["totals"]["cache_hits"] == 1
        assert out["totals"]["input_tokens"] == 7
        with eng.begin() as c:
            with pytest.raises(Exception):
                with c.begin_nested():
                    c.execute(text("INSERT INTO soar_ai_usage (id, provider, model, status, input_tokens) "
                                   "VALUES ('neg', 'gemini', 'm', 'SUCCESS', -1)"))
            c.execute(text("DELETE FROM soar_ai_usage"))
    finally:
        eng.dispose()


# ── AI-05 review follow-ups (Marathon v3) ─────────────────────────────────────
def test_usage_summary_aggregates_in_sql_and_buckets_by_utc_day():
    now = datetime(2026, 11, 28, 1, 0, tzinfo=timezone.utc)
    with SessionFactory() as s:
        for i, (ts, status, lat) in enumerate([(now - timedelta(hours=2), "SUCCESS", 100.0),   # 27 Nov 23:00 UTC
                                               (now - timedelta(minutes=5), "SUCCESS", 300.0),  # 28 Nov
                                               (now - timedelta(minutes=4), "AI_DEGRADED", 9000.0)]):
            s.add(SoarAIUsage(id=f"u{i}", created_at=ts, provider="gemini", model="gm", status=status,
                              input_tokens=10, output_tokens=2, latency_ms=lat, retry_count=1))
        s.commit()
    out = store.usage_summary(2, now=now, include_recent=False)
    by_day = {d["date"]: d for d in out["daily"]}
    assert by_day["2026-11-27"]["model_calls"] == 1 and by_day["2026-11-28"]["model_calls"] == 2
    assert by_day["2026-11-28"]["failed_calls"] == 1
    t = out["totals"]
    assert t["model_calls"] == 3 and t["failed_calls"] == 1 and t["retries"] == 3 and t["input_tokens"] == 30
    assert t["avg_latency_ms"] == 200.0 and t["p95_latency_ms"] == 300.0  # failed call latency excluded
    assert out["recent"] == [] and out["recent_redacted"]


def test_usage_api_hides_per_call_rows_without_alert_read(strict_client, monkeypatch):
    from starlette.exceptions import HTTPException
    from soc_dashboard.routes import ai_routes
    real = ai_routes.require_permission

    def fake(request, code, *a, **k):
        if code == "alert.read":
            raise HTTPException(status_code=403, detail="denied")
        return real(request, code, *a, **k)

    monkeypatch.setattr(ai_routes, "require_permission", fake)
    store.persist_cache_hit(request_id=None, alert_id="secret-alert", model="gm", task_category="t", saved_tokens=1)
    r = strict_client.get("/api/v1/ai/usage", params={"days": "1"}, headers=_bearer(strict_client))
    assert r.status_code == 200 and r.json()["recent"] == [] and "secret-alert" not in r.text


def test_cache_invalidate_requires_system_configure(strict_client):
    """SEC-06: an empty invalidate body wipes the whole cache, so a SOC L1 analyst must not be able to call it."""
    r = strict_client.post("/api/ai/cache/invalidate", headers=_bearer(strict_client, "analyst1"), json={})
    assert r.status_code == 403, r.text
    r = strict_client.post("/api/ai/cache/invalidate", headers=_bearer(strict_client, "admin"), json={"alert_id": "x"})
    assert r.status_code == 200, r.text


@pytest.mark.skipif(not PG_URL, reason="Set SOAR_EPHEMERAL_PG_URL to an *ephemeral* PostgreSQL database (NOT VERIFIED)")
def test_postgres_day_bucket_is_utc_regardless_of_session_timezone(monkeypatch):
    from sqlalchemy import create_engine, text
    from sqlalchemy.engine import make_url
    from sqlalchemy.orm import sessionmaker
    if "ephemeral" not in (make_url(PG_URL).database or ""):
        pytest.fail("Refusing to run: database name must contain 'ephemeral'.")
    eng = create_engine(PG_URL, future=True, connect_args={"options": "-c timezone=Asia/Ho_Chi_Minh"})
    try:
        monkeypatch.setattr(store, "SessionFactory", sessionmaker(bind=eng, expire_on_commit=False, future=True))
        monkeypatch.setattr(store, "engine", eng)
        now = datetime(2026, 11, 28, 1, 0, tzinfo=timezone.utc)
        with eng.begin() as c:
            c.execute(text("DELETE FROM soar_ai_usage"))
            # 27 Nov 20:00 UTC == 28 Nov 03:00 in UTC+7: must be counted on 27 Nov
            c.execute(text("INSERT INTO soar_ai_usage (id, created_at, provider, model, status) "
                           "VALUES ('tz', :ts, 'gemini', 'gm', 'SUCCESS')"), {"ts": now - timedelta(hours=5)})
        out = store.usage_summary(2, now=now)
        assert {d["date"]: d["model_calls"] for d in out["daily"]} == {"2026-11-27": 1, "2026-11-28": 0}
        with eng.begin() as c:
            c.execute(text("DELETE FROM soar_ai_usage"))
    finally:
        eng.dispose()
