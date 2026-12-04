"""APR-02: a stored PENDING approval past expires_at is EXPIRED for every reader (list, KPI, WF-01 case guard).
Found on the Ubuntu staging host 2026-11-30: approvals that expired on 11-24/11-28 were listed as PENDING and counted
in "220 pending", and an escalated case whose approval expired could never be closed (WF-01 still saw PENDING)."""

from __future__ import annotations

import os
import uuid
from datetime import datetime, timedelta, timezone

import pytest
from starlette.testclient import TestClient

from iam_test_support import TEST_IAM_USERS
from soar.approval_store import effective_approval_status
from soc_dashboard.server import app, service

NOW = datetime(2026, 11, 30, 14, 0, tzinfo=timezone.utc)


@pytest.mark.parametrize("approval,expected", [
    ({"status": "PENDING", "expires_at": "2026-11-24T16:34:54Z"}, "EXPIRED"),
    ({"status": "PENDING", "expires_at": "2026-11-24T16:34:54+00:00"}, "EXPIRED"),
    ({"status": "PENDING", "expires_at": "2026-11-24T16:34:54"}, "EXPIRED"),       # naive = UTC
    ({"status": "PENDING", "expires_at": "2026-12-01T00:00:00Z"}, "PENDING"),
    ({"status": "PENDING"}, "PENDING"),                                           # no expiry stored
    ({"status": "PENDING", "expires_at": "garbage"}, "PENDING"),
    ({"status": "APPROVED", "expires_at": "2026-11-24T16:34:54Z"}, "APPROVED"),  # decisions are never rewritten
    ({"status": "rejected"}, "REJECTED"),
])
def test_effective_status(approval, expected):
    assert effective_approval_status(approval, now=NOW) == expected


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


def _auth(client, key):
    client.cookies.clear()
    cred = TEST_IAM_USERS[key]
    r = client.post("/api/v1/auth/login", json={"username": cred["username"], "password": cred["password"]})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['token']}"}


def _pending_case():
    uid = uuid.uuid4().hex[:10]
    alert = {"id": f"apr02-{uid}", "timestamp": "2026-11-29T08:00:00Z",
             "rule": {"id": "31101", "level": 11, "description": "Web path traversal attempt"},
             "agent": {"name": "web-01", "ip": "10.0.0.12"},
             "data": {"srcip": f"198.51.100.{int(uid[:2], 16) % 200 + 20}", "url": "/a/../../etc/passwd", "method": "GET"}}
    res = service.orchestrator.process_raw_alert(alert, source="wazuh", is_mock=True)
    assert res.approval_request is not None
    rec = service.orchestrator.recommendation_store.get_by_alert_id(res.approval_request["event_id"])
    return res.approval_request["approval_id"], rec["recommendation_id"]


def _expire(approval_id, rec_id):
    """Backdate the approval in both places a reader looks (in-memory store and the persisted review)."""
    past = "2026-11-24T16:34:54Z"
    mem = service.orchestrator.approval_store.approvals.get(approval_id)
    if mem is not None:
        mem.expires_at = past
    store = service.orchestrator.recommendation_store
    rec = store.get_recommendation(rec_id)
    review = dict(rec.get("analyst_review") or {})
    review["approval"] = {**(review.get("approval") or {}), "expires_at": past}
    store.update_review(rec_id, status=rec.get("status"), analyst_review=review, reviewed_by="test",
                        actor_user_id=None, audit_action="test_backdate_expiry")


def _ids(client, headers, status):
    items = client.get(f"/api/v1/approvals?status={status}&limit=1000", headers=headers).json()["approvals"]
    return {a["approval_id"] for a in items}


def test_expired_approval_is_listed_expired_and_not_counted_pending(client):
    approval_id, rec_id = _pending_case()
    l2 = _auth(client, "soc_l2")
    assert approval_id in _ids(client, l2, "PENDING")
    before = client.get("/api/v1/overview/metrics", headers=l2).json()
    _expire(approval_id, rec_id)
    assert approval_id not in _ids(client, l2, "PENDING")
    assert approval_id in _ids(client, l2, "EXPIRED")
    after = client.get("/api/v1/overview/metrics", headers=l2).json()
    assert after["pending_approvals"] == before["pending_approvals"] - 1


def test_escalated_case_with_expired_approval_can_be_closed(client):
    approval_id, rec_id = _pending_case()
    l1 = _auth(client, "soc_l1")
    assert client.patch(f"/api/v1/recommendations/{rec_id}/status", headers=l1,
                        json={"status": "ESCALATED", "decision_note": "Escalation reason for L2 (ADR-57)"}).status_code == 200
    # ADR-57: an escalated case belongs to L2 — L1 may not close it (403); L2 is locked only while PENDING (409)
    assert client.patch(f"/api/v1/recommendations/{rec_id}/status", headers=l1,
                        json={"status": "DISMISSED"}).status_code == 403
    l2 = _auth(client, "soc_l2")
    assert client.patch(f"/api/v1/recommendations/{rec_id}/status", headers=l2,
                        json={"status": "DISMISSED"}).status_code == 409, "still PENDING: locked (WF-01)"
    _expire(approval_id, rec_id)
    r = client.patch(f"/api/v1/recommendations/{rec_id}/status", headers=l2, json={"status": "DISMISSED"})
    assert r.status_code == 200, "an approval nobody can decide any more must not lock the case: " + r.text
