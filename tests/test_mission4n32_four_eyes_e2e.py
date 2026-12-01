"""
tests/test_mission4n32_four_eyes_e2e.py
Mission 4N.32 — Four-Eyes kiểm chứng END-TO-END trên luồng thật (không tự gán requested_by bằng tay).

Lỗ hổng được khóa bởi các test này (đã xác nhận trên HEAD af33651 + working tree trước 4N.32):
  F-01  orchestrator tạo approval không có requested_by; PostgresRecommendationStore gán cứng requested_by=None
        -> mọi kiểm tra self-approval bị bỏ qua (gate không bao giờ chặn được ai trong luồng thật).
  F-02  ApprovalStore chỉ nằm trong RAM; sau restart server khôi phục approval bằng cách quét 100 recommendation
        gần nhất và mất requested_by.
  F-03  record_approval ghi quyết định bằng SQL SQLite thô qua _get_connection() -> AttributeError khi chạy
        PostgreSQL (store không có hàm đó) -> HTTP 500, quyết định chỉ nằm trong RAM.
  F-04  reviewed_by/author lấy từ body trước danh tính đã xác thực -> giả mạo người thao tác trong audit.
"""

from __future__ import annotations

import os
import uuid

import pytest
from starlette.testclient import TestClient

from iam_test_support import TEST_IAM_USERS
from soar.approval_store import SYSTEM_REQUESTER, ApprovalRecord, ApprovalStore, is_self_approval
from soc_dashboard.server import app, service


@pytest.fixture(scope="module")
def client(test_iam_accounts):
    old = os.environ.get("SOC_IAM_STRICT")
    os.environ["SOC_IAM_STRICT"] = "true"
    with TestClient(app, raise_server_exceptions=False) as c:
        yield c
    if old is None:
        os.environ.pop("SOC_IAM_STRICT", None)
    else:
        os.environ["SOC_IAM_STRICT"] = old


def _token(client: TestClient, key: str) -> str:
    client.cookies.clear()
    cred = TEST_IAM_USERS[key]
    resp = client.post("/api/v1/auth/login", json={"username": cred["username"], "password": cred["password"]})
    assert resp.status_code == 200, resp.text
    return resp.json()["token"]


def _auth(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


def _pipeline_alert() -> dict:
    """Alert path-traversal mức cao -> rule engine sinh BLOCK + approval (cùng mẫu với test_soar_orchestrator_end_to_end)."""
    uid = uuid.uuid4().hex[:10]
    return {
        "id": f"m4n32-fe-{uid}",
        "timestamp": "2026-11-22T08:00:00Z",
        "rule": {"id": "31101", "level": 11, "description": "Web path traversal attempt"},
        "agent": {"name": "web-01", "ip": "10.0.0.12"},
        "data": {"srcip": f"198.51.100.{int(uid[:2], 16) % 200 + 20}", "url": "/admin/../../../etc/passwd", "method": "GET"},
    }


def _create_pending_approval() -> tuple:
    result = service.orchestrator.process_raw_alert(_pipeline_alert(), source="wazuh", is_mock=True)
    assert result.approval_request is not None, f"pipeline không tạo approval: status={result.status}"
    approval = result.approval_request
    rec = service.orchestrator.recommendation_store.get_by_alert_id(approval["event_id"])
    assert rec is not None, "recommendation phải được lưu bền vững"
    return approval, rec


def _persisted_approval(rec_id: str) -> dict:
    rec = service.orchestrator.recommendation_store.get_recommendation(rec_id)
    return (rec.get("analyst_review") or {}).get("approval") or {}


# ── F-01: requested_by có giá trị trên luồng thật ──────────────────────────────

def test_pipeline_approval_records_system_requester():
    approval, rec = _create_pending_approval()
    assert approval["requested_by"] == SYSTEM_REQUESTER
    assert approval["executed"] is False
    assert _persisted_approval(rec["recommendation_id"]).get("requested_by") == SYSTEM_REQUESTER


# ── F-01 + F-02: escalate -> restart -> tự phê duyệt bị chặn; người khác phê duyệt được ──

def test_escalator_cannot_self_approve_even_after_restart(client):
    approval, rec = _create_pending_approval()
    approval_id, rec_id = approval["approval_id"], rec["recommendation_id"]

    l2 = _token(client, "soc_l2")
    resp = client.patch(f"/api/v1/recommendations/{rec_id}/status", headers=_auth(l2),
                        json={"status": "ESCALATED", "decision_note": "Cần chặn IP"})
    assert resp.status_code == 200, resp.text

    stored = _persisted_approval(rec_id)
    assert stored["requested_by"] == "soc_l2", "người escalate phải được ghi là requested_by trong bản lưu bền vững"
    assert stored.get("requested_by_user_id"), "user id của người escalate phải được lưu"
    assert stored["status"] == "PENDING"

    # Mô phỏng restart server: bộ nhớ approval bị xóa sạch.
    service.orchestrator.approval_store.approvals.clear()

    # Tự phê duyệt — kể cả khi giả mạo trường approver trong body — phải bị 403.
    resp = client.post(f"/api/v1/approvals/{approval_id}/decision", headers=_auth(l2),
                       json={"decision": "APPROVED", "approver": "manager"})
    assert resp.status_code == 403, resp.text
    assert "four-eyes" in resp.text.lower() or "dual control" in resp.text.lower()
    assert _persisted_approval(rec_id)["status"] == "PENDING", "yêu cầu bị chặn không được đổi trạng thái"

    # Một người khác có quyền response.approve phê duyệt được.
    mgr = _token(client, "manager")
    resp = client.post(f"/api/v1/approvals/{approval_id}/decision", headers=_auth(mgr),
                       json={"decision": "APPROVED", "note": "Đã xác minh độc lập"})
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["approval"]["approver"] == "manager"
    assert body["approval"]["executed"] is False

    # F-03: quyết định được ghi bền vững qua API chung của store.
    stored = _persisted_approval(rec_id)
    assert stored["status"] == "APPROVED"
    assert stored["approver"] == "manager"
    assert stored["requested_by"] == "soc_l2"
    assert stored["executed"] is False

    # Sau restart lần nữa, quyết định lặp lại bị từ chối (trạng thái kết thúc không bị "mở lại").
    service.orchestrator.approval_store.approvals.clear()
    resp = client.post(f"/api/v1/approvals/{approval_id}/decision", headers=_auth(mgr),
                       json={"decision": "REJECTED"})
    assert resp.status_code == 400
    assert "already in state" in resp.text.lower()


def test_first_escalator_is_not_overwritten_by_later_escalation(client):
    approval, rec = _create_pending_approval()
    rec_id = rec["recommendation_id"]
    l2 = _token(client, "soc_l2")
    assert client.patch(f"/api/v1/recommendations/{rec_id}/status", headers=_auth(l2),
                        json={"status": "ESCALATED", "decision_note": "Escalation reason for L2 (ADR-57)"}).status_code == 200
    mgr = _token(client, "manager")
    assert client.patch(f"/api/v1/recommendations/{rec_id}/status", headers=_auth(mgr),
                        json={"status": "ESCALATED", "decision_note": "Escalation reason for L2 (ADR-57)"}).status_code == 200
    assert _persisted_approval(rec_id)["requested_by"] == "soc_l2"


# ── F-04: danh tính trong audit lấy từ phiên, không từ body ─────────────────────

def test_reviewed_by_cannot_be_spoofed_via_body(client):
    _, rec = _create_pending_approval()
    rec_id = rec["recommendation_id"]
    l2 = _token(client, "soc_l2")
    resp = client.patch(f"/api/v1/recommendations/{rec_id}/status", headers=_auth(l2),
                        json={"status": "IN_REVIEW", "reviewed_by": "manager", "analyst": "admin"})
    assert resp.status_code == 200, resp.text
    assert resp.json()["analyst_review"]["reviewed_by"] == "soc_l2"


def test_case_note_author_cannot_be_spoofed_via_body(client):
    _, rec = _create_pending_approval()
    rec_id = rec["recommendation_id"]
    l2 = _token(client, "soc_l2")
    resp = client.post(f"/api/v1/recommendations/{rec_id}/case-note", headers=_auth(l2),
                       json={"note": "Ghi chú điều tra", "author": "manager"})
    assert resp.status_code == 200, resp.text
    notes = resp.json()["analyst_review"]["case_file"]["notes"]
    assert notes[-1]["author"] == "soc_l2"


# ── Lớp store: so khớp theo user id, hydrate không mở lại trạng thái kết thúc ───

def test_store_blocks_self_approval_by_user_id_only():
    store = ApprovalStore()
    rec = store.create_request("ev-1", "tr-1", "BLOCK", "203.0.113.9", "t", requested_by="alice")
    store.set_requester(rec.approval_id, "alice", "usr-123")
    with pytest.raises(ValueError, match="Four-Eyes"):
        store.record_decision(rec.approval_id, "APPROVED", approver="alice-renamed", approver_user_id="usr-123")
    decided = store.record_decision(rec.approval_id, "APPROVED", approver="bob", approver_user_id="usr-456")
    assert decided.status == "APPROVED" and decided.executed is False


def test_hydrate_never_reopens_terminal_state():
    store = ApprovalStore()
    store.hydrate({"approval_id": "appr-x", "event_id": "ev", "status": "PENDING", "requested_by": "alice"})
    store.hydrate({"approval_id": "appr-x", "event_id": "ev", "status": "APPROVED", "approver": "bob"})
    store.hydrate({"approval_id": "appr-x", "event_id": "ev", "status": "PENDING"})
    assert store.get("appr-x").status == "APPROVED"
    with pytest.raises(ValueError, match="already in state"):
        store.record_decision("appr-x", "APPROVED", approver="carol")


def test_system_requester_does_not_block_human_approver():
    rec = ApprovalRecord("a", "e", "t", "BLOCK", "x", "r", 50, requested_by=SYSTEM_REQUESTER)
    assert not is_self_approval(rec, ("soc_l2", "usr-1"))


# ── F-01 trên đường PostgreSQL store (chạy trên engine SQLite của phiên test) ───

def test_postgres_store_persists_requester_and_decider_ids():
    from soar.iam.db import get_iam_db
    from soar.iam.models import User
    from soar.persistence.models import SoarApproval
    from soar.persistence.store import PostgresRecommendationStore, SessionFactory

    store = PostgresRecommendationStore()
    uid = uuid.uuid4().hex[:10]
    alert_id = f"m4n32-pg-{uid}"
    approval_id = f"appr-pg-{uid}"
    # save_execution là đường ghi của orchestrator thật (tạo cả workflow execution mà audit log tham chiếu FK).
    store.save_execution({
        "recommendation_id": f"rec-{alert_id}",
        "alert_id": alert_id,
        "correlation_id": f"corr-{uid}",
        "fingerprint": f"fp-{uid}",
        "status": "RECOMMENDED",
        "severity": "HIGH",
        "summary": "four-eyes pg path",
        "analyst_review": {"approval": {"approval_id": approval_id, "action": "BLOCK", "target": "203.0.113.5",
                                        "status": "PENDING", "requested_by": SYSTEM_REQUESTER, "executed": False}},
    }, workflow_events=[], audit_records=[], workflow_status="PENDING_APPROVAL")
    with get_iam_db() as db:
        requester = db.query(User).filter(User.username == "soc_l2").first()
        decider = db.query(User).filter(User.username == "manager").first()
        requester_id, decider_id = requester.id, decider.id

    rec = store.get_by_alert_id(alert_id)
    review = dict(rec["analyst_review"])
    review["approval"] = {**review["approval"], "requested_by": "soc_l2", "requested_by_user_id": requester_id}
    # Người escalate cập nhật hồ sơ: KHÔNG được ghi thành decided_by.
    store.update_review(rec["recommendation_id"], status="ESCALATED", analyst_review=review,
                        reviewed_by="soc_l2", actor_user_id=requester_id, audit_action="request_approval_escalation")
    with SessionFactory() as s:
        row = s.get(SoarApproval, approval_id)
        assert row.requested_by == requester_id
        assert row.decided_by is None

    review["approval"] = {**review["approval"], "status": "APPROVED", "approver": "manager", "approver_user_id": decider_id}
    store.update_review(rec["recommendation_id"], status="IN_REVIEW", analyst_review=review,
                        reviewed_by="manager", actor_user_id=decider_id)
    with SessionFactory() as s:
        row = s.get(SoarApproval, approval_id)
        assert row.requested_by == requester_id
        assert row.decided_by == decider_id
        assert row.executed is False
    persisted = store.get_approval(approval_id)
    assert persisted["requested_by_user_id"] == requester_id


def test_database_check_constraint_rejects_self_decision():
    """Lớp phòng thủ cuối: kể cả khi bỏ qua mọi lớp Python, CSDL từ chối requested_by == decided_by."""
    from sqlalchemy.exc import IntegrityError
    from soar.iam.db import get_iam_db
    from soar.iam.models import User
    from soar.persistence.models import SoarApproval
    from soar.persistence.store import PostgresRecommendationStore, SessionFactory

    store = PostgresRecommendationStore()
    uid = uuid.uuid4().hex[:10]
    alert_id = f"m4n32-ck-{uid}"
    store.save_execution({
        "recommendation_id": f"rec-{alert_id}", "alert_id": alert_id, "correlation_id": f"corr-{uid}",
        "fingerprint": f"fp-ck-{uid}", "status": "RECOMMENDED", "severity": "HIGH", "summary": "ck",
        "analyst_review": {"approval": {"approval_id": f"appr-ck-{uid}", "action": "BLOCK", "target": "x",
                                        "status": "PENDING", "executed": False}},
    }, workflow_events=[], audit_records=[], workflow_status="PENDING_APPROVAL")
    with get_iam_db() as db:
        same_user = db.query(User).filter(User.username == "soc_l2").first().id
    with pytest.raises(IntegrityError):
        with SessionFactory.begin() as s:
            row = s.get(SoarApproval, f"appr-ck-{uid}")
            row.requested_by = same_user
            row.decided_by = same_user
