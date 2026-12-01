"""WF-01 (ADR-44): an escalated case with a PENDING approval cannot be closed by a status change; pipeline-only
statuses cannot be forged through the analyst API. Enforced in the backend, not the console."""

from __future__ import annotations

import os
import uuid

import pytest
from starlette.testclient import TestClient

from iam_test_support import TEST_IAM_USERS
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


def _auth(client: TestClient, key: str) -> dict:
    client.cookies.clear()
    cred = TEST_IAM_USERS[key]
    resp = client.post("/api/v1/auth/login", json={"username": cred["username"], "password": cred["password"]})
    assert resp.status_code == 200, resp.text
    return {"Authorization": f"Bearer {resp.json()['token']}"}


def _pending_case():
    uid = uuid.uuid4().hex[:10]
    alert = {
        "id": f"wf01-{uid}", "timestamp": "2026-11-29T08:00:00Z",
        "rule": {"id": "31101", "level": 11, "description": "Web path traversal attempt"},
        "agent": {"name": "web-01", "ip": "10.0.0.12"},
        "data": {"srcip": f"198.51.100.{int(uid[:2], 16) % 200 + 20}", "url": "/a/../../etc/passwd", "method": "GET"},
    }
    result = service.orchestrator.process_raw_alert(alert, source="wazuh", is_mock=True)
    assert result.approval_request is not None
    rec = service.orchestrator.recommendation_store.get_by_alert_id(result.approval_request["event_id"])
    return result.approval_request["approval_id"], rec["recommendation_id"]


def _status(rec_id: str) -> str:
    return service.orchestrator.recommendation_store.get_recommendation(rec_id)["status"]


def test_escalated_pending_case_cannot_be_closed_until_decided(client):
    approval_id, rec_id = _pending_case()
    l1 = _auth(client, "soc_l1")
    r = client.patch(f"/api/v1/recommendations/{rec_id}/status", headers=l1, json={"status": "ESCALATED", "decision_note": "Escalation reason for L2 (ADR-57)"})
    assert r.status_code == 200, r.text

    for status in ("RESOLVED", "DISMISSED", "ACKNOWLEDGED"):
        r = client.patch(f"/api/v1/recommendations/{rec_id}/status", headers=l1, json={"status": status})
        assert r.status_code == 403, (status, r.text)  # ADR-57: an escalated case is L2's (was 409 via WF-01)
    assert _status(rec_id) == "ESCALATED"

    l2 = _auth(client, "soc_l2")
    r = client.patch(f"/api/v1/recommendations/{rec_id}/status", headers=l2, json={"status": "RESOLVED"})
    assert r.status_code == 409, "the approver too must decide the approval first"

    r = client.post(f"/api/v1/approvals/{approval_id}/decision", headers=l2, json={"decision": "REJECTED", "note": "FP"})
    assert r.status_code == 200, r.text
    r = client.patch(f"/api/v1/recommendations/{rec_id}/status", headers=l2, json={"status": "DISMISSED"})
    assert r.status_code == 200, r.text
    assert _status(rec_id) == "DISMISSED"


def test_unescalated_case_can_still_be_closed_by_l1(client):
    _, rec_id = _pending_case()
    l1 = _auth(client, "soc_l1")
    r = client.patch(f"/api/v1/recommendations/{rec_id}/status", headers=l1, json={"status": "DISMISSED"})
    assert r.status_code == 200, r.text


@pytest.mark.parametrize("forged", ["ANALYZING", "FAILED", "RECOMMENDED", "received"])
def test_pipeline_only_statuses_refused(client, forged):
    _, rec_id = _pending_case()
    before = _status(rec_id)
    r = client.patch(f"/api/v1/recommendations/{rec_id}/status", headers=_auth(client, "soc_l1"), json={"status": forged})
    assert r.status_code == 400, r.text
    assert _status(rec_id) == before


def test_case_task_status_vocabulary_and_unknown_task(client):
    _, rec_id = _pending_case()
    l1 = _auth(client, "soc_l1")
    client.patch(f"/api/v1/recommendations/{rec_id}/status", headers=l1, json={"status": "ACKNOWLEDGED"})
    rec = service.orchestrator.recommendation_store.get_recommendation(rec_id)
    tasks = ((rec.get("analyst_review") or {}).get("case_file") or {}).get("tasks") or []
    url = f"/api/v1/recommendations/{rec_id}/case-task"
    r = client.post(url, headers=l1, json={"task_id": "TSK-01", "status": "<img src=x onerror=alert(1)>"})
    assert r.status_code == 400, r.text
    r = client.post(url, headers=l1, json={"task_id": "TSK-DOES-NOT-EXIST", "status": "COMPLETED"})
    assert r.status_code == 404, r.text
    if tasks:
        r = client.post(url, headers=l1, json={"task_id": tasks[0]["task_id"], "status": "completed"})
        assert r.status_code == 200, r.text
