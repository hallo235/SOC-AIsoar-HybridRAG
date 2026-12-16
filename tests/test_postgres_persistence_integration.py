from __future__ import annotations

import os
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from dotenv import load_dotenv
from sqlalchemy import create_engine, func, select, text
from sqlalchemy.orm import sessionmaker


def test_postgres_soar_persistence_in_isolated_schema(monkeypatch, tmp_path):
    if os.getenv("SOAR_POSTGRES_INTEGRATION_TESTS") != "1":
        pytest.skip("Set SOAR_POSTGRES_INTEGRATION_TESTS=1 to run against an isolated PostgreSQL schema.")

    root = Path(__file__).resolve().parents[1]
    load_dotenv(root / ".env", override=False)
    required = ("POSTGRES_HOST", "POSTGRES_PORT", "POSTGRES_DB", "POSTGRES_USER", "POSTGRES_PASSWORD")
    missing = [key for key in required if not os.getenv(key)]
    if missing:
        pytest.skip(f"PostgreSQL integration configuration missing: {', '.join(missing)}")

    from sqlalchemy import URL

    from soar.iam import db as iam_db
    from soar.iam.models import Base
    from soar.persistence.models import SoarSystemSetting
    from soar.persistence import store as store_module
    from soar.persistence.models import (
        SoarAlert,
        SoarApproval,
        SoarAuditLog,
        SoarCase,
        SoarCaseTask,
        SoarRecommendation,
        SoarWorkflowEvent,
        SoarWorkflowExecution,
    )

    db_url = URL.create(
        "postgresql+psycopg",
        username=os.environ["POSTGRES_USER"],
        password=os.environ["POSTGRES_PASSWORD"],
        host=os.environ["POSTGRES_HOST"],
        port=int(os.environ["POSTGRES_PORT"]),
        database=os.environ["POSTGRES_DB"],
    )
    schema = f"soar_test_{uuid.uuid4().hex[:12]}"
    admin_engine = create_engine(db_url, pool_pre_ping=True)
    test_engine = None
    try:
        with admin_engine.begin() as connection:
            connection.execute(text(f'CREATE SCHEMA "{schema}"'))

        test_engine = create_engine(
            db_url,
            connect_args={"options": f"-csearch_path={schema}"},
            pool_pre_ping=True,
        )
        Base.metadata.create_all(test_engine)
        test_factory = sessionmaker(
            bind=test_engine,
            autocommit=False,
            autoflush=False,
            expire_on_commit=False,
        )
        monkeypatch.setattr(iam_db, "engine", test_engine)
        monkeypatch.setattr(iam_db, "SessionFactory", test_factory)
        monkeypatch.setattr(store_module, "SessionFactory", test_factory)
        repository = store_module.PostgresRecommendationStore()

        now = datetime.now(timezone.utc).replace(microsecond=0)
        stamp = now.isoformat().replace("+00:00", "Z")
        recommendation = {
            "recommendation_id": "rec-pg-integration",
            "correlation_id": "trace-pg-integration",
            "alert_id": "alert-pg-integration",
            "fingerprint": "a" * 64,
            "source": "integration-test",
            "source_mode": "simulation",
            "domain": "web_waf",
            "attack_type": "integration_test",
            "severity": "HIGH",
            "confidence": 0.9,
            "risk_score": 85,
            "summary": "Isolated PostgreSQL persistence test",
            "evidence": [],
            "knowledge_references": [],
            "recommended_playbook": {},
            "proposed_actions": [{"action": "BLOCK", "executed": True}],
            "execution_mode": "recommendation_only",
            "status": "NEW",
            "analyst_review": {
                "approval": {
                    "approval_id": "appr-pg-integration",
                    "event_id": "alert-pg-integration",
                    "trace_id": "trace-pg-integration",
                    "action": "BLOCK",
                    "target": "203.0.113.8",
                    "reason": "integration test",
                    "risk_score": 85,
                    "status": "PENDING",
                    "created_at": stamp,
                    "expires_at": (now + timedelta(minutes=30)).isoformat().replace("+00:00", "Z"),
                    "executed": True,
                },
                "case_file": {
                    "case_id": "case-pg-integration",
                    "title": "Integration test",
                    "status": "OPEN",
                    "severity": "HIGH",
                    "tasks": [{"task_id": "TSK-01", "title": "Review", "status": "PENDING"}],
                },
            },
            "source_alert": {"event_id": "alert-pg-integration", "timestamp": stamp},
        }
        workflow_events = [
            {"phase": "RECEIVED", "status": "RECEIVED", "timestamp": stamp, "details": {}},
            {"phase": "RECOMMENDATION_CREATED", "status": "SUCCESS", "timestamp": stamp, "details": {}},
        ]
        audit_records = [
            {
                "audit_id": "audit-pg-integration",
                "trace_id": "trace-pg-integration",
                "event_id": "alert-pg-integration",
                "timestamp": stamp,
                "actor": "integration-test",
                "action": "create_recommendation",
                "result": "SUCCESS",
                "details": {},
            }
        ]

        saved = repository.save_execution(
            recommendation,
            workflow_events=workflow_events,
            audit_records=audit_records,
            workflow_status="PROCESSED",
        )
        repository.save_execution(
            recommendation,
            workflow_events=workflow_events,
            audit_records=audit_records,
            workflow_status="PROCESSED",
        )
        assert saved["proposed_actions"][0]["executed"] is False
        assert saved["analyst_review"]["approval"]["executed"] is False

        updated_review = dict(saved["analyst_review"])
        updated_review["approval"] = dict(
            updated_review["approval"],
            status="APPROVED",
            executed=True,
            decided_at=stamp,
        )
        updated = repository.update_review(
            "rec-pg-integration",
            status="IN_REVIEW",
            analyst_review=updated_review,
            reviewed_by="integration-test",
        )
        assert updated["status"] == "IN_REVIEW"
        assert updated["analyst_review"]["approval"]["executed"] is False
        assert repository.get_approval("appr-pg-integration")["status"] == "APPROVED"

        # Verify duplicate payload idempotency: same fingerprint, different generated IDs
        duplicate_rec = dict(recommendation)
        duplicate_rec["alert_id"] = "alert-pg-duplicate-id"
        duplicate_rec["recommendation_id"] = "rec-pg-duplicate-id"
        saved_dup = repository.save_execution(
            duplicate_rec,
            workflow_events=[],
            audit_records=[],
            workflow_status="IN_REVIEW",
        )
        assert saved_dup["recommendation_id"] == "rec-pg-integration"

        from soar.config_store import ConfigManager

        legacy_config_path = tmp_path / "legacy-config.json"
        manager = ConfigManager(filepath=legacy_config_path)
        assert manager.get_config().agent.advisory_only_mode is True
        assert not legacy_config_path.exists()
        manager.update_config({"agent": {"temperature": 0.2}})
        assert manager.get_config().agent.temperature == 0.2

        with test_factory() as session:
            counts = {
                "alerts": session.scalar(select(func.count()).select_from(SoarAlert)),
                "recommendations": session.scalar(select(func.count()).select_from(SoarRecommendation)),
                "executions": session.scalar(select(func.count()).select_from(SoarWorkflowExecution)),
                "workflow_events": session.scalar(select(func.count()).select_from(SoarWorkflowEvent)),
                "cases": session.scalar(select(func.count()).select_from(SoarCase)),
                "tasks": session.scalar(select(func.count()).select_from(SoarCaseTask)),
                "approvals": session.scalar(select(func.count()).select_from(SoarApproval)),
                "audit_logs": session.scalar(select(func.count()).select_from(SoarAuditLog)),
                "settings": session.scalar(select(func.count()).select_from(SoarSystemSetting)),
            }
            alert = session.get(SoarAlert, "alert-pg-integration")
            execution = session.get(SoarWorkflowExecution, "trace-pg-integration")
            assert alert.lifecycle_status == "IN_REVIEW"
            assert execution.status == "IN_REVIEW"
            assert execution.completed_at is None
        assert counts == {
            "alerts": 1,
            "recommendations": 1,
            "executions": 1,
            "workflow_events": 3,
            "cases": 1,
            "tasks": 1,
            "approvals": 1,
            "audit_logs": 2,
            "settings": 1,
        }
    finally:
        if test_engine is not None:
            test_engine.dispose()
        with admin_engine.begin() as connection:
            connection.execute(text(f'DROP SCHEMA IF EXISTS "{schema}" CASCADE'))
        admin_engine.dispose()
