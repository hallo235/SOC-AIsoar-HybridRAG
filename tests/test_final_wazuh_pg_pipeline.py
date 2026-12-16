"""
Final gate — Wazuh webhook → PostgreSQL queue → worker → recommendation/case on an ISOLATED PostgreSQL.

Closes the gaps left by test_raw_wazuh_webhook_pg.py (WAZUH_POSTGRESQL_VERIFICATION.md): PostgreSQL retry/recovery,
dead letter, recommendation/case persistence through the worker, transaction rollback on an injected failure, and no
duplicate rows after re-delivery or re-processing. Opt-in:

    SOAR_EPHEMERAL_PG_URL=postgresql+psycopg://ephemeral_owner@127.0.0.1:55432/<name>_ephemeral

Gemini, Neo4j and the network stay off (conftest guards). Writes only the ephemeral database.
"""
from __future__ import annotations

import pytest
from sqlalchemy import text

from tests.test_raw_wazuh_webhook_ingestion import native_sshd_alert
from tests.test_raw_wazuh_webhook_pg import ASYNC, URL, WEBHOOK, _client, pg, pg_engine  # noqa: F401 (fixtures)

pytestmark = pytest.mark.skipif(
    not URL, reason="Set SOAR_EPHEMERAL_PG_URL to an *ephemeral* PostgreSQL database to run (NOT VERIFIED otherwise)."
)

TABLES = ("soar_recommendations", "soar_workflow_executions", "soar_cases", "soar_alerts")


@pytest.fixture
def pg_store(pg, pg_engine, monkeypatch):
    """Worker + orchestrator writing recommendations to the ephemeral PostgreSQL (not the hermetic SQLite store)."""
    from sqlalchemy.orm import sessionmaker
    import soar.persistence.store as pstore
    from soar.orchestrator import SOAROrchestrator
    from soar.worker import SoarEventWorker

    monkeypatch.setattr(pstore, "SessionFactory", sessionmaker(bind=pg_engine, autoflush=False,
                                                                expire_on_commit=False, future=True))
    store = pstore.PostgresRecommendationStore()

    def worker(name="pg-final"):
        return SoarEventWorker(worker_id=name, lease_seconds=30,
                               orchestrator=SOAROrchestrator(recommendation_store=store,
                                                             live_enrichment_enabled=False))
    yield store, worker


def _count(engine, table, alert_id=None):
    with engine.connect() as c:
        if alert_id is None:
            return c.execute(text(f"SELECT count(*) FROM {table}")).scalar()
        return c.execute(text(f"SELECT count(*) FROM {table} WHERE alert_id = :a"), {"a": alert_id}).scalar()


def _make_due(engine, ingress_id):
    """Test-time acceleration of the retry backoff (the queue's own UPDATE set available_at in the future)."""
    with engine.begin() as c:
        c.execute(text("UPDATE soar_ingest_queue SET available_at = now() - interval '1 second' "
                       "WHERE ingress_id = :i"), {"i": ingress_id})


def _queue_row(engine, ingress_id):
    with engine.connect() as c:
        return c.execute(text("SELECT status, attempts, max_attempts, last_error FROM soar_ingest_queue "
                              "WHERE ingress_id = :i"), {"i": ingress_id}).one()


def test_worker_persists_recommendation_and_case_on_postgresql(pg, pg_engine, pg_store):
    store, worker = pg_store
    alert = native_sshd_alert()
    r = _client().post(WEBHOOK, json=alert, headers=ASYNC)
    assert r.status_code == 202 and r.json()["queue_backend"] == "postgresql"
    assert worker().run_once() is True
    assert _queue_row(pg_engine, r.json()["ingress_id"]).status == "PROCESSED"
    rec = store.get_by_alert_id(alert["id"])
    assert rec is not None and rec["alert_id"] == alert["id"]
    assert (rec.get("analysis") or {}).get("mode") in ("deterministic_offline", "none")  # never labelled gemini
    approval = (rec.get("analyst_review") or {}).get("approval") or {}
    assert approval.get("executed") in (False, None)
    assert _count(pg_engine, "soar_recommendations", alert["id"]) == 1
    assert _count(pg_engine, "soar_workflow_executions", alert["id"]) == 1


def test_failure_is_retried_then_recovers_without_partial_rows(pg, pg_engine, pg_store, monkeypatch):
    store, worker = pg_store
    alert = native_sshd_alert()
    iid = _client().post(WEBHOOK, json=alert, headers=ASYNC).json()["ingress_id"]
    w = worker()
    real = w.orchestrator.process_raw_alert
    calls = {"n": 0}

    def flaky(*a, **k):
        calls["n"] += 1
        if calls["n"] == 1:
            raise RuntimeError("injected transient failure")
        return real(*a, **k)

    monkeypatch.setattr(w.orchestrator, "process_raw_alert", flaky)
    assert w.run_once() is True
    row = _queue_row(pg_engine, iid)
    assert row.status == "FAILED" and row.attempts == 1 and "injected transient failure" in row.last_error
    assert _count(pg_engine, "soar_recommendations", alert["id"]) == 0
    _make_due(pg_engine, iid)
    assert w.run_once() is True
    row = _queue_row(pg_engine, iid)
    assert row.status == "PROCESSED" and row.attempts == 2
    assert _count(pg_engine, "soar_recommendations", alert["id"]) == 1


def test_permanent_failure_ends_in_dead_letter(pg, pg_engine, pg_store, monkeypatch):
    _, worker = pg_store
    alert = native_sshd_alert()
    iid = _client().post(WEBHOOK, json=alert, headers=ASYNC).json()["ingress_id"]
    w = worker()
    monkeypatch.setattr(w.orchestrator, "process_raw_alert",
                        lambda *a, **k: (_ for _ in ()).throw(ValueError("unprocessable payload")))
    max_attempts = _queue_row(pg_engine, iid).max_attempts
    for _ in range(max_attempts):
        _make_due(pg_engine, iid)
        w.run_once()
    row = _queue_row(pg_engine, iid)
    assert row.status == "DEAD_LETTER" and row.attempts == max_attempts
    _make_due(pg_engine, iid)
    assert w.run_once() is False  # a dead letter is not claimed again
    assert _count(pg_engine, "soar_recommendations", alert["id"]) == 0


def test_injected_db_failure_rolls_back_the_whole_execution(pg, pg_engine, pg_store, monkeypatch):
    import soar.persistence.store as pstore
    store, worker = pg_store
    alert = native_sshd_alert()
    iid = _client().post(WEBHOOK, json=alert, headers=ASYNC).json()["ingress_id"]

    def boom(self, session, record, alert_id, trace_id):
        raise RuntimeError("injected failure inside the save transaction")

    monkeypatch.setattr(pstore.PostgresRecommendationStore, "_save_audit_record", boom)
    w = worker()
    w.run_once()
    for table in ("soar_recommendations", "soar_workflow_executions", "soar_cases"):
        assert _count(pg_engine, table, alert["id"]) == 0, table
    monkeypatch.undo()
    # re-patch the fixtures' engine bindings undone by monkeypatch.undo()
    import soar.durable_queue as dq
    from sqlalchemy.orm import sessionmaker
    monkeypatch.setattr(dq, "engine", pg_engine)
    monkeypatch.setattr(dq, "SessionFactory", sessionmaker(bind=pg_engine, autoflush=False, expire_on_commit=False,
                                                           future=True))
    monkeypatch.setattr(pstore, "SessionFactory", sessionmaker(bind=pg_engine, autoflush=False,
                                                                expire_on_commit=False, future=True))
    row = _queue_row(pg_engine, iid)
    assert row.status in ("FAILED", "PROCESSED")
    if row.status == "FAILED":
        _make_due(pg_engine, iid)
        assert w.run_once() is True
    assert _queue_row(pg_engine, iid).status == "PROCESSED"
    assert _count(pg_engine, "soar_recommendations", alert["id"]) == 1


def test_redelivery_and_reprocessing_create_no_duplicates(pg, pg_engine, pg_store):
    store, worker = pg_store
    alert = native_sshd_alert()
    first = _client().post(WEBHOOK, json=alert, headers=ASYNC)
    assert worker("pg-a").run_once() is True
    again = _client().post(WEBHOOK, json=alert, headers=ASYNC)  # Wazuh re-delivers after a restart
    assert first.status_code == 202 and again.status_code == 200
    assert worker("pg-b").run_once() is False  # nothing new to claim
    before = {t: _count(pg_engine, t, alert["id"]) for t in ("soar_recommendations", "soar_workflow_executions")}
    with pg_engine.connect() as c:
        audits_before = c.execute(text("SELECT count(*) FROM soar_audit_logs WHERE alert_id = :a"),
                                  {"a": alert["id"]}).scalar()
    # a fresh worker process re-runs the same event (e.g. lease expired after the write): idempotent store
    worker("pg-c").orchestrator.process_raw_alert(alert, source="wazuh", is_mock=True)
    after = {t: _count(pg_engine, t, alert["id"]) for t in before}
    with pg_engine.connect() as c:
        audits_after = c.execute(text("SELECT count(*) FROM soar_audit_logs WHERE alert_id = :a"),
                                 {"a": alert["id"]}).scalar()
    assert before == after == {"soar_recommendations": 1, "soar_workflow_executions": 1}
    assert audits_after == audits_before


def test_host_is_not_taken_from_log_file_location(pg, pg_engine, pg_store):
    store, worker = pg_store
    alert = native_sshd_alert()
    alert["location"] = "/var/log/auth.log"
    _client().post(WEBHOOK, json=alert, headers=ASYNC)
    assert worker().run_once() is True
    rec = store.get_by_alert_id(alert["id"])
    source = rec.get("source_alert") or {}
    assert source, "the normalised alert must be persisted"
    for key in ("host", "hostname", "agent"):
        assert "auth.log" not in str(source.get(key) or ""), key


def _l2_report(alert_id, mid="m-1"):
    return {"report_id": f"l2r-{alert_id}-{mid}", "alert_id": alert_id, "handoff_id": None,
            "conclusion": "CONFIRMED_INCIDENT", "note": "PG persistence check", "author": {"user_id": "u-l2",
            "username": "soc2"}, "facts": [], "hypotheses": [], "gaps": [], "timeline": [], "risk": {},
            "entities": {}, "not_observed": [], "evidence": [], "recommendations": [], "l1_handoff": None,
            "source": {"message_id": mid}, "executed": False}


def test_l2_report_is_atomic_idempotent_and_audited_on_postgresql(pg, pg_engine, pg_store, monkeypatch):
    import soar.persistence.store as pstore
    from sqlalchemy.orm import sessionmaker
    store, worker = pg_store
    alert = native_sshd_alert()
    _client().post(WEBHOOK, json=alert, headers=ASYNC)
    assert worker().run_once() is True
    rec = store.get_by_alert_id(alert["id"])
    uid, uname = "u-g3-pg-l2", "g3_pg_l2"
    with pg_engine.begin() as c:  # a real IAM identity: soar_audit_logs.actor_user_id has an FK to iam_users
        c.execute(text("INSERT INTO iam_users (id, username, email, password_hash, display_name, status, "
                       "must_change_password, failed_login_attempts, created_at, updated_at) VALUES (:i, :u, :e, 'x', "
                       ":u, 'ACTIVE', false, 0, now(), now()) ON CONFLICT DO NOTHING"),
                  {"i": uid, "u": uname, "e": f"{uname}@example.invalid"})
    report = {**_l2_report(alert["id"]), "author": {"user_id": uid, "username": uname}}
    import soar.iam.db as iam_db
    monkeypatch.setattr(iam_db, "SessionFactory", sessionmaker(bind=pg_engine, expire_on_commit=False, future=True))
    # injected failure inside the transaction → nothing persisted (report, case row, audit)
    monkeypatch.setattr(pstore, "_ensure_l2_report_audit",
                        lambda *a, **k: (_ for _ in ()).throw(RuntimeError("injected audit failure")))
    with pytest.raises(RuntimeError):
        store.record_l2_investigation(rec["recommendation_id"], alert_id=alert["id"], report=report)
    assert "investigations" not in ((store.get_by_alert_id(alert["id"])["analyst_review"] or {}).get("case_file") or {})
    monkeypatch.undo()
    monkeypatch.setattr(pstore, "SessionFactory", sessionmaker(bind=pg_engine, autoflush=False,
                                                                expire_on_commit=False, future=True))
    first = store.record_l2_investigation(rec["recommendation_id"], alert_id=alert["id"], report=report)
    again = store.record_l2_investigation(rec["recommendation_id"], alert_id=alert["id"], report=dict(report))
    assert first["created"] is True and again["created"] is False
    case_file = store.get_by_alert_id(alert["id"])["analyst_review"]["case_file"]
    assert [r["report_id"] for r in case_file["investigations"]] == [f"l2r-{alert['id']}-m-1"]
    with pg_engine.connect() as c:
        assert c.execute(text("SELECT count(*) FROM soar_cases WHERE alert_id = :a"), {"a": alert["id"]}).scalar() == 1
        assert c.execute(text("SELECT count(*) FROM iam_audit_logs WHERE action = 'record_l2_investigation_report' "
                              "AND resource_id = :r"), {"r": rec["recommendation_id"]}).scalar() == 1
    from soar.recommendation.store import InvestigationReportConflict
    with pytest.raises(InvestigationReportConflict):
        store.record_l2_investigation(rec["recommendation_id"], alert_id=alert["id"],
                                      report={**report, "conclusion": "FALSE_POSITIVE"})


def test_handoff_events_update_case_row_idempotently_on_postgresql(pg, pg_engine, pg_store):
    store, worker = pg_store
    alert = native_sshd_alert()
    _client().post(WEBHOOK, json=alert, headers=ASYNC)
    assert worker().run_once() is True
    rid = store.get_by_alert_id(alert["id"])["recommendation_id"]
    base = {"handoff_id": "agh-pg-1", "alert_id": alert["id"], "created_by": "soc1", "decided_by": "soc2",
            "to_profile": "soc_l2"}
    assert store.record_handoff_event(rid, alert_id=alert["id"], event={**base, "status": "OPEN"})["changed"] is True
    assert store.record_handoff_event(rid, alert_id=alert["id"], event={**base, "status": "ACCEPTED"})["changed"] is True
    again = store.record_handoff_event(rid, alert_id=alert["id"], event={**base, "status": "ACCEPTED"})
    assert again["changed"] is False
    cf = store.get_by_alert_id(alert["id"])["analyst_review"]["case_file"]
    assert cf["status"] == "IN_PROGRESS" and cf["owner"] == "soc2" and len(cf["handoff_events"]) == 2
    with pg_engine.connect() as c:
        row = c.execute(text("SELECT status, owner_label FROM soar_cases WHERE alert_id = :a"), {"a": alert["id"]}).one()
    assert row.status == "IN_PROGRESS" and row.owner_label == "soc2"
