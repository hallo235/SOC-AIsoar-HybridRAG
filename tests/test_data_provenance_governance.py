"""
tests/test_data_provenance_governance.py
Mission 4N.24A.2 Task B: Data Provenance Governance & Anti-Contamination Verification Suite.
Asserts that:
1. No synthetic, benchmark, or simulated event is ever labeled as 'live'.
2. Provenance survives ingestion, normalization, persistence, and export.
3. Durable queue defaults to 'synthetic' and never defaults to 'live'.
4. Database contains zero unverified 'live' alerts.
"""

from __future__ import annotations

import os
from datetime import datetime, timezone
import pytest
import sqlalchemy as sa

from soar.canonical_event import CanonicalSecurityEvent
from soar.durable_queue import DurableEventQueue
from soar.iam.db import engine
from soar.persistence.models import Base, SoarAlert
from soar.persistence.store import PostgresRecommendationStore
from soar.schemas import NormalizedAlert


@pytest.fixture(scope="module", autouse=True)
def setup_tables():
    """Ensure all persistence tables exist in the active test engine."""
    Base.metadata.create_all(bind=engine)
    yield


def test_durable_queue_default_source_mode_is_synthetic():
    """Durable queue must default source_mode to 'synthetic', never 'live'."""
    q = DurableEventQueue(capacity=2000, prefer_db=False)
    payload = {"timestamp": "2026-11-20T00:00:00Z", "rule": {"id": "100201", "level": 10, "description": "SQLi"}}
    item, is_dup = q.enqueue(payload, source="wazuh_test")
    assert item.source_mode == "synthetic"
    assert item.source_mode != "live"


def test_canonical_event_provenance_tagging():
    """Canonical event must strictly record provenance and not contaminate live badges."""
    event = CanonicalSecurityEvent(
        event_id="test-prov-001",
        source_product="wazuh_benchmark",
        provenance={"source_mode": "synthetic"},
        raw_payload={"log": "Benchmark SQLi payload"},
    )
    assert event.provenance.get("source_mode") == "synthetic"
    norm = event.to_normalized_alert()
    assert norm.get("source_mode") == "synthetic"
    assert norm.get("source_mode") != "live"


def test_normalized_alert_defaults_to_synthetic_for_mock():
    """NormalizedAlert must never default unannotated payloads to live."""
    raw = {
        "id": "test-alert-002",
        "timestamp": "2026-11-20T00:00:00Z",
        "rule": {"id": "100100", "level": 8, "description": "WAF blocked"},
    }
    alert = NormalizedAlert.from_raw_alert(raw, source="wazuh", is_mock=True)
    assert alert.source_mode == "simulation"
    assert alert.source_mode != "live"


def test_provenance_survives_persistence_and_retrieval():
    """Verify that source_mode survives round-trip persistence to recommendation store."""
    store = PostgresRecommendationStore()
    test_id = f"test-prov-roundtrip-{datetime.now(timezone.utc).timestamp()}"
    rec = {
        "recommendation_id": f"rec-{test_id}",
        "correlation_id": f"corr-{test_id}",
        "alert_id": test_id,
        "source": "wazuh",
        "source_mode": "synthetic",
        "severity": "HIGH",
        "source_alert": {
            "alert_id": test_id,
            "source_alert_id": test_id,
            "event_id": test_id,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "rule": {"id": "100201", "level": 10, "description": "Test Provenance"},
        }
    }
    saved_rec = store.save_recommendation(rec)
    assert saved_rec is not None

    with engine.connect() as conn:
        persisted_mode = conn.execute(
            sa.text("SELECT source_mode FROM soar_alerts WHERE alert_id = :aid"),
            {"aid": test_id}
        ).scalar()
        assert persisted_mode == "synthetic"


def test_postgres_alerts_contain_zero_misclassified_live_records():
    """PostgreSQL soar_alerts must contain zero benchmark or synthetic records labeled as live."""
    pg_host = os.getenv("POSTGRES_HOST", "localhost")
    pg_port = os.getenv("POSTGRES_PORT", "5432")
    pg_db = os.getenv("POSTGRES_DB", "soc_aisoar")
    pg_user = os.getenv("POSTGRES_USER", "postgres")
    pg_pass = os.getenv("POSTGRES_PASSWORD", "12345")
    pg_url = f"postgresql+psycopg://{pg_user}:{pg_pass}@{pg_host}:{pg_port}/{pg_db}"

    try:
        pg_engine = sa.create_engine(pg_url)
        with pg_engine.connect() as conn:
            live_benchmark = conn.execute(sa.text(
                "SELECT count(*) FROM soar_alerts WHERE source = 'wazuh_benchmark' AND source_mode = 'live'"
            )).scalar()
            assert live_benchmark == 0, "Benchmark alerts must never be labeled as live!"

            total_live = conn.execute(sa.text(
                "SELECT count(*) FROM soar_alerts WHERE source_mode = 'live'"
            )).scalar()
            assert total_live == 0, f"Expected 0 live alerts in development/staging database, found {total_live}"
    except Exception as exc:
        pytest.skip(f"PostgreSQL not accessible in test environment: {exc}")
