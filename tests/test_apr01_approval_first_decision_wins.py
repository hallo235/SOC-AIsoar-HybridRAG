"""
APR-01: an approval decision persisted in the database is final (first decision wins), across API processes.

Each API process keeps its own in-memory ApprovalStore. Two approvers in two processes can both read PENDING before
either commits; previously the second write replaced the first decision (and its decided_by), and any stale review
payload could move APPROVED back to PENDING. The race is reproduced deterministically by giving the second request a
stale (pre-decision) snapshot, exactly what a second process holds in the window between its read and its write.
Hermetic database; no real infrastructure.
"""

from __future__ import annotations

import pytest

from soar.approval_store import ApprovalAlreadyDecidedError
from soc_dashboard.server import service
from tests.test_mission4n32_four_eyes_e2e import _auth, _create_pending_approval, _persisted_approval, _token
from tests.test_mission4n32_four_eyes_e2e import client  # noqa: F401  (module fixture)


def test_second_process_decision_is_rejected_with_409(client, monkeypatch):  # noqa: F811
    approval, rec = _create_pending_approval()
    approval_id = approval["approval_id"]
    stale_snapshot = service._find_recommendation_for_approval(approval_id)  # what process B read: PENDING

    mgr = _token(client, "manager")
    r1 = client.post(f"/api/v1/approvals/{approval_id}/decision", headers=_auth(mgr),
                     json={"decision": "APPROVED", "note": "first"})
    assert r1.status_code == 200, r1.text
    first = _persisted_approval(rec["recommendation_id"])
    assert first["status"] == "APPROVED"

    # process B: in-memory record still PENDING and its read happened before process A committed
    store = service.orchestrator.approval_store
    store.approvals[approval_id].status = "PENDING"
    real_find = service._find_recommendation_for_approval
    reads = []

    def find(_id):  # the first read is stale (raced), later reads see the committed decision
        reads.append(_id)
        return stale_snapshot if len(reads) == 1 else real_find(_id)

    monkeypatch.setattr(service, "_find_recommendation_for_approval", find)
    senior = _token(client, "analyst2")
    r2 = client.post(f"/api/v1/approvals/{approval_id}/decision", headers=_auth(senior),
                     json={"decision": "REJECTED", "note": "second"})
    assert r2.status_code == 409, r2.text
    monkeypatch.undo()

    after = _persisted_approval(rec["recommendation_id"])
    assert after["status"] == "APPROVED" and after.get("approver_user_id") == first.get("approver_user_id")
    row = service.orchestrator.recommendation_store.get_approval(approval_id)
    assert str(row["status"]).upper() == "APPROVED"
    # this process was resynchronised from the database
    assert store.approvals[approval_id].status == "APPROVED"
    assert after.get("executed") is False


def test_stale_payload_cannot_reopen_a_decided_approval(client):  # noqa: F811
    approval, rec = _create_pending_approval()
    approval_id = approval["approval_id"]
    stale_review = dict(rec.get("analyst_review") or {})  # approval still PENDING in this copy
    mgr = _token(client, "manager")
    assert client.post(f"/api/v1/approvals/{approval_id}/decision", headers=_auth(mgr),
                       json={"decision": "APPROVED"}).status_code == 200
    # e.g. a case-note update built from an old copy of the review
    service.orchestrator.recommendation_store.update_review(rec["recommendation_id"], status="IN_REVIEW",
                                                             analyst_review=stale_review)
    row = service.orchestrator.recommendation_store.get_approval(approval_id)
    assert str(row["status"]).upper() == "APPROVED"


def test_same_decision_replayed_by_the_same_approver_is_idempotent(client):  # noqa: F811
    approval, rec = _create_pending_approval()
    approval_id = approval["approval_id"]
    mgr = _token(client, "manager")
    assert client.post(f"/api/v1/approvals/{approval_id}/decision", headers=_auth(mgr),
                       json={"decision": "APPROVED"}).status_code == 200
    current = service.orchestrator.recommendation_store.get_recommendation(rec["recommendation_id"])
    # re-saving the same decided review (task/case updates do this) must not raise
    service.orchestrator.recommendation_store.update_review(rec["recommendation_id"], status="IN_REVIEW",
                                                             analyst_review=current["analyst_review"])


def test_conflicting_direct_write_raises():  # noqa: F811
    approval, rec = _create_pending_approval()
    review = dict(rec.get("analyst_review") or {})
    store = service.orchestrator.recommendation_store
    review["approval"] = {**review["approval"], "status": "APPROVED", "approver_user_id": None}
    store.update_review(rec["recommendation_id"], status="IN_REVIEW", analyst_review=review)
    review["approval"] = {**review["approval"], "status": "REJECTED"}
    with pytest.raises(ApprovalAlreadyDecidedError):
        store.update_review(rec["recommendation_id"], status="IN_REVIEW", analyst_review=review)


# ── PostgreSQL store (opt-in, isolated *_ephemeral database) ─────────────────
import os  # noqa: E402
import threading  # noqa: E402
import uuid  # noqa: E402

PG_URL = os.getenv("SOAR_EPHEMERAL_PG_URL", "")


@pytest.mark.skipif(not PG_URL, reason="Set SOAR_EPHEMERAL_PG_URL to an *ephemeral* PostgreSQL database (NOT VERIFIED)")
def test_postgres_concurrent_decisions_first_wins(monkeypatch):
    from sqlalchemy import create_engine, text
    from sqlalchemy.engine import make_url
    from sqlalchemy.orm import sessionmaker

    import soar.persistence.store as pg_store
    if "ephemeral" not in (make_url(PG_URL).database or ""):
        pytest.fail("Refusing to run: database name must contain 'ephemeral'.")
    eng = create_engine(PG_URL, future=True, pool_size=5)
    try:
        with eng.connect() as c:
            if "soar_approvals" not in {r[0] for r in c.execute(text(
                    "SELECT tablename FROM pg_tables WHERE schemaname = current_schema()"))}:
                pytest.skip("ephemeral database not migrated (run alembic upgrade head on it first)")
        monkeypatch.setattr(pg_store, "SessionFactory", sessionmaker(bind=eng, expire_on_commit=False, future=True))
        store = pg_store.PostgresRecommendationStore()
        aid = f"apr01-{uuid.uuid4().hex[:10]}"
        appr = {"approval_id": f"appr-{aid}", "status": "PENDING", "action": "BLOCK", "target": "203.0.113.9",
                "risk_score": 80, "executed": False}
        store.save_execution({
            "recommendation_id": f"rec-{aid}", "alert_id": aid, "correlation_id": f"corr-{aid}",
            "status": "PENDING_APPROVAL", "severity": "HIGH", "attack_type": "sql_injection", "summary": "s",
            "source_mode": "synthetic",
            "analyst_review": {"approval": appr, "case_file": {"case_id": f"CASE-{aid}", "status": "OPEN"}}},
            workflow_events=[], audit_records=[], workflow_status="PENDING_APPROVAL")
        store.update_review(
            f"rec-{aid}", status="IN_REVIEW",
            analyst_review={"approval": appr, "case_file": {"case_id": f"CASE-{aid}", "status": "OPEN"}},
        )
        assert store.get_recommendation(f"rec-{aid}")["analyst_review"]["case_file"]["status"] == "IN_PROGRESS"
        barrier = threading.Barrier(2)
        outcome = {}

        def decide(decision):
            review = {"approval": {**appr, "status": decision}, "case_file": {"case_id": f"CASE-{aid}"}}
            barrier.wait()
            try:
                store.update_review(f"rec-{aid}", status="IN_REVIEW", analyst_review=review)
                outcome[decision] = "ok"
            except ApprovalAlreadyDecidedError:
                outcome[decision] = "conflict"
            except Exception as exc:  # surfaced in the assertion message
                outcome[decision] = f"{type(exc).__name__}: {str(exc)[:300]}"

        threads = [threading.Thread(target=decide, args=(d,)) for d in ("APPROVED", "REJECTED")]
        for t in threads:
            t.start()
        for t in threads:
            t.join(30)
        assert sorted(outcome.values()) == ["conflict", "ok"], outcome
        winner = next(d for d, o in outcome.items() if o == "ok")
        with eng.connect() as c:
            status = c.execute(text("SELECT status FROM soar_approvals WHERE approval_id = :i"),
                               {"i": f"appr-{aid}"}).scalar()
        assert status == winner
        # stale PENDING payload does not reopen it
        store.update_review(f"rec-{aid}", status="IN_REVIEW",
                            analyst_review={"approval": appr, "case_file": {"case_id": f"CASE-{aid}"}})
        with eng.connect() as c:
            assert c.execute(text("SELECT status FROM soar_approvals WHERE approval_id = :i"),
                             {"i": f"appr-{aid}"}).scalar() == winner

        stale_case_review = store.get_recommendation(f"rec-{aid}")["analyst_review"]
        store.update_status(f"rec-{aid}", "IN_REVIEW", case_note="persisted PostgreSQL case note")
        store.update_review(f"rec-{aid}", status="IN_REVIEW", analyst_review=stale_case_review)
        saved_review = store.get_recommendation(f"rec-{aid}")["analyst_review"]
        assert [note["text"] for note in saved_review["case_file"]["notes"]] == [
            "persisted PostgreSQL case note",
        ]
    finally:
        eng.dispose()
