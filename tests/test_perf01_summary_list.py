"""
PERF-01 (2026-11-29): the queue list (`view=summary`) no longer decodes the ~100 KB playbook document of every row.
Measured on 600 alerts (isolated SQLite): 500-row summary 683 ms → 176 ms, payload unchanged (1.24 MB).
The fast path must return exactly what the old path returned.
"""

from __future__ import annotations

import os
import uuid

import pytest
from starlette.testclient import TestClient

from iam_test_support import login_client
from soc_dashboard.server import app, service


def _alert(i: int) -> dict:
    return {"id": f"perf01-{uuid.uuid4().hex[:10]}", "timestamp": "2026-11-29T08:00:00Z",
            "rule": {"id": ["31103", "31101", "5712", "100201"][i % 4], "level": 10 + i % 3,
                     "description": ["SQL injection attempt", "Web path traversal attempt", "sshd brute force",
                                     "port scan"][i % 4]},
            "agent": {"name": f"web-0{i % 3}", "ip": "10.0.0.12"},
            "data": {"srcip": f"198.51.100.{i % 200 + 20}", "url": "/a?id=1' OR '1'='1"}}


def _summary(client):
    r = client.get("/api/v1/recommendations?view=summary&limit=500")
    assert r.status_code == 200
    return r.json()["recommendations"]


def test_summary_fast_path_equals_the_full_path(monkeypatch, test_iam_accounts):
    for i in range(8):
        service.orchestrator.process_raw_alert(_alert(i), source="wazuh", is_mock=True)
    with TestClient(app) as client:
        login_client(client, "soc_l1")
        fast = _summary(client)
        store = service.orchestrator.recommendation_store
        original = store.list_recommendations

        def without_summary(limit=100, status=None, severity=None, attack_type=None):  # old store signature
            return original(limit=limit, status=status, severity=severity, attack_type=attack_type)

        monkeypatch.setattr(store, "list_recommendations", without_summary)
        slow = _summary(client)
    assert len(fast) == len(slow) >= 8
    assert fast == slow, "PERF-01 must not change a single field of the list view"


def test_summary_rows_never_carry_the_heavy_documents():
    rows = service.orchestrator.recommendation_store.list_recommendations(limit=5, summary=True)
    assert rows
    for r in rows:
        for heavy in ("evidence", "knowledge_references", "hybrid_rag", "analysis", "audit_trail", "pipeline_stages"):
            assert heavy not in r
        assert set(r["recommended_playbook"]) == {"mitre_techniques"}


PG_URL = os.getenv("SOAR_EPHEMERAL_PG_URL", "")


@pytest.mark.skipif(not PG_URL, reason="Set SOAR_EPHEMERAL_PG_URL to an *ephemeral* PostgreSQL database (NOT VERIFIED)")
def test_postgres_summary_matches_full_rows(monkeypatch):
    from sqlalchemy import create_engine, text
    from sqlalchemy.engine import make_url
    from sqlalchemy.orm import sessionmaker

    import soar.persistence.store as pg_store
    if "ephemeral" not in (make_url(PG_URL).database or ""):
        pytest.fail("Refusing to run: database name must contain 'ephemeral'.")
    eng = create_engine(PG_URL, future=True)
    with eng.connect() as c:
        if "soar_recommendations" not in {r[0] for r in c.execute(text(
                "SELECT tablename FROM pg_tables WHERE schemaname = current_schema()"))}:
            pytest.skip("ephemeral database not migrated (run alembic upgrade head on it first)")
    monkeypatch.setattr(pg_store, "SessionFactory", sessionmaker(bind=eng, expire_on_commit=False, future=True))
    store = pg_store.PostgresRecommendationStore()
    for i, evidence in enumerate(([{"evidence_id": "E1"}], [])):
        aid = f"perf01pg-{uuid.uuid4().hex[:10]}"
        store.save_execution({
            "recommendation_id": f"rec-{aid}", "alert_id": aid, "correlation_id": f"corr-{aid}", "status": "NEW",
            "severity": "HIGH", "attack_type": "sql injection", "summary": "s", "source_mode": "synthetic",
            "evidence": evidence, "proposed_actions": [{"action": "BLOCK", "target": "203.0.113.9", "executed": False}],
            "recommended_playbook": {"mitre_techniques": ["T1190"], "rag_mode": "HYBRID", "ai_mode": "AI_DEGRADED",
                                     "audit_trail": {"big": "x" * 5000}},
            "analyst_review": {"case_file": {"case_id": f"CASE-{aid}", "status": "OPEN"}},
            "source_alert": {"src_ip": "203.0.113.9", "rule_id": "31103"}},
            workflow_events=[], audit_records=[], workflow_status="NEW")
    full = {r["recommendation_id"]: r for r in store.list_recommendations(limit=50)}
    rows = store.list_recommendations(limit=50, summary=True)
    assert rows
    for r in rows:
        f = full[r["recommendation_id"]]
        for k in ("status", "severity", "risk_score", "analyst_review", "source_alert", "proposed_actions",
                  "rag_mode", "ai_mode", "updated_at", "created_at", "summary"):
            assert r[k] == f[k], k
        assert r["recommended_playbook"]["mitre_techniques"] == (f["recommended_playbook"] or {}).get("mitre_techniques", [])
        assert r["enrichment_status"] == ("ENRICHED" if f["evidence"] else "NO_CONTEXT")
        assert "audit_trail" not in r
