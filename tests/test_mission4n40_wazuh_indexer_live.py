"""
Mission 4N.40 — kiểm thử HẠ TẦNG THẬT với Wazuh Indexer của lab (Path A). KHÔNG chạy trong CI thường.

Chỉ chạy khi TẤT CẢ điều kiện đúng (ngược lại: SKIP với lý do BLOCKED — không bao giờ pass giả):
  SOAR_LIVE_TESTS=1, SOAR_LIVE_TEST_CONFIRM=TEST_ENVIRONMENT_ONLY            (gate chung của tests/conftest.py)
  SOAR_LIVE_WAZUH_INDEXER=1                                                   (gate riêng của file này)
  WAZUH_PULL_ENABLED=true + WAZUH_INDEXER_URL/USERNAME/PASSWORD(_FILE)/CA_CERT (tài khoản READ-ONLY)
  SOAR_EPHEMERAL_PG_URL=...ephemeral...   (chỉ cho test ghi vào queue; không bao giờ là soar_db production)
Phải chạy TỪ MÁY SOAR (Ubuntu, tag:soar) — máy dev Windows không đại diện cho đường mạng tag:soar → tag:wazuh:9200.
Test chỉ đọc Indexer; không tạo alert, không tấn công, không gọi Manager API / active response.
"""

from __future__ import annotations

import os

import pytest

from soar.wazuh_indexer.config import load_config

LIVE = (os.getenv("SOAR_LIVE_TESTS") == "1" and os.getenv("SOAR_LIVE_TEST_CONFIRM") == "TEST_ENVIRONMENT_ONLY"
        and os.getenv("SOAR_LIVE_WAZUH_INDEXER") == "1")
CFG = load_config()

pytestmark = [
    pytest.mark.skipif(not LIVE, reason="BLOCKED BY EXTERNAL INFRASTRUCTURE: live Wazuh Indexer test not enabled "
                                        "(SOAR_LIVE_TESTS / SOAR_LIVE_TEST_CONFIRM / SOAR_LIVE_WAZUH_INDEXER)"),
    pytest.mark.skipif(LIVE and not CFG.is_valid,
                       reason="BLOCKED BY EXTERNAL INFRASTRUCTURE: Indexer URL/CA/read-only credentials missing: "
                              + "; ".join(CFG.errors or ("WAZUH_PULL_ENABLED is not true",))),
]


def test_live_layered_health_reaches_read_permission():
    from soar.wazuh_indexer.health import run_health

    report = run_health(CFG, include_soar=False)
    failing = [c for c in report["checks"] if c["state"] != "HEALTHY"]
    assert report["integration_verified"] is True, failing


def test_live_pull_into_isolated_queue(monkeypatch):
    url = os.getenv("SOAR_EPHEMERAL_PG_URL", "")
    if "ephemeral" not in url:
        pytest.skip("BLOCKED: SOAR_EPHEMERAL_PG_URL (isolated PostgreSQL) required for the persistence step")
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    import soar.durable_queue as dq
    import soar.wazuh_indexer.checkpoint as ck
    from soar.wazuh_indexer.puller import IndexerPuller

    eng = create_engine(url, future=True)
    factory = sessionmaker(bind=eng, expire_on_commit=False, future=True)
    monkeypatch.setattr(dq, "engine", eng)
    monkeypatch.setattr(dq, "SessionFactory", factory)
    monkeypatch.setattr(ck, "SessionFactory", factory)
    q = dq.DurableEventQueue()
    first = IndexerPuller(CFG, queue=q, checkpoints=ck.CheckpointStore(), owner="live-test").run_once()
    assert first.status == "OK", first.to_dict()
    assert first.fetched > 0, "no real alert in the lookback window (generate an authorised test alert first)"
    second = IndexerPuller(CFG, queue=q, checkpoints=ck.CheckpointStore(), owner="live-test").run_once()
    assert second.status == "OK" and second.enqueued <= first.fetched  # trùng lặp bị loại
    eng.dispose()
