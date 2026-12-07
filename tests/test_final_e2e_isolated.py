"""
Final isolated end-to-end scenario (Gate 6). Hermetic: SQLite queue/stores, test IAM accounts, no network, no Gemini
(deterministic analysis, labelled as such), MockWazuhApi in DRY_RUN. It proves the CONTROL FLOW, not live integration.

 1 Wazuh alert → 2 HMAC webhook → 3 durable queue → 4 worker → 5 normalisation/correlation → 6 Hybrid RAG →
 7 analysis with explicit mode → 8 grounding guard state → 9 L1 receives → 10 L1 review → 11 handoff →
 12 L2 continues → 13 L2 report → 14 L2 escalates the response → 15 Four-Eyes approval → 16 dry-run adapter → 17 audit.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import uuid

import pytest

from tests.test_agent_core import _auth, client, service  # noqa: F401 (fixture)

SECRET = "e2e-webhook-secret-" + "z" * 24


@pytest.fixture(autouse=True)
def _env(monkeypatch):
    monkeypatch.setenv("SOAR_AGENT_LLM_ENABLED", "false")
    monkeypatch.setenv("SOAR_WEBHOOK_SECRET", SECRET)
    monkeypatch.delenv("SOAR_EDR_LIVE_RESPONSE_ENABLED", raising=False)
    monkeypatch.delenv("WAZUH_API_ENABLED", raising=False)


def _alert(src):
    return {"id": f"e2e-{uuid.uuid4().hex[:10]}", "timestamp": "2026-12-01T09:00:00Z",
            "rule": {"id": "5712", "level": 12, "description": "sshd: brute force trying to get access to the system",
                     "groups": ["syslog", "sshd", "authentication_failures"],
                     "mitre": {"id": ["T1110"], "tactic": ["Credential Access"]}},
            "agent": {"id": "002", "name": "web01", "ip": "192.0.2.10"},
            "location": "/var/log/auth.log", "data": {"srcip": src, "srcuser": "root"}}


def test_full_isolated_workflow(client):
    from soar.durable_queue import durable_queue
    from soar.edr import EndpointInventory, MockWazuhApi, ResponseGateway, ResponseState
    from soar.iam.db import SessionFactory
    from soar.iam.models import IAMAuditLog
    from soar.worker import SoarEventWorker

    src = "198.51.100.150"
    alert = _alert(src)
    # 1–3: signed live envelope → durable queue
    raw = json.dumps({"source": "wazuh", "source_mode": "live", "alert": alert}).encode()
    sig = hmac.new(SECRET.encode(), raw, hashlib.sha256).hexdigest()
    r = client.post("/api/webhook/wazuh", content=raw,
                    headers={"X-SOC-Delivery": "async", "X-SOC-Signature": f"sha256={sig}",
                             "Content-Type": "application/json"})
    assert r.status_code == 202, r.text
    item = durable_queue.get_item(r.json()["ingress_id"])
    assert item.source_mode == "live" and item.payload["raw_body_sha256"] == hashlib.sha256(raw).hexdigest()
    assert item.payload["normalized"]["host"] != "/var/log/auth.log"
    # 4: worker
    assert SoarEventWorker(worker_id="e2e-worker", lease_seconds=30).run_once() is True
    assert durable_queue.get_item(r.json()["ingress_id"]).status == "PROCESSED"
    # 5–8: persisted recommendation with explicit analysis mode, RAG status and approval proposal
    rec = service.orchestrator.recommendation_store.get_by_alert_id(alert["id"])
    assert rec is not None and rec["source_mode"] == "live"
    analysis = rec.get("analysis") or {}
    assert analysis.get("mode") in ("deterministic_offline", "ai_degraded")  # never presented as Gemini here
    assert (rec.get("hybrid_rag") or {}).get("status")
    approval = (rec.get("analyst_review") or {}).get("approval") or {}
    assert approval.get("status") == "PENDING" and approval.get("executed") is False
    assert approval.get("target") == src  # target from rule/playbook/alert, not from a model

    # 9–10: L1
    h1 = _auth(client, "soc_l1")
    l1 = client.post("/api/v1/agent/chat", headers=h1,
                     json={"message": "Triage và chuẩn bị gói chuyển L2", "context": {"alert_id": alert["id"]}}).json()
    assert l1["ai"]["status"] in ("OK", "AI_DEGRADED") and l1["executed"] is False
    rv = client.post("/api/v1/agent/triage-review", headers=h1,
                     json={"session_id": l1["session_id"], "message_id": l1["message_id"], "decision": "ACCEPTED",
                           "note": "Brute force xác nhận từ log"})
    assert rv.status_code == 201, rv.text
    # 11: handoff (server-built)
    ho = client.post("/api/v1/agent/handoffs", headers=h1,
                     json={"session_id": l1["session_id"], "message_id": l1["message_id"], "note": "nhờ L2 điều tra"})
    assert ho.status_code == 201, ho.text
    handoff = ho.json()
    # 12: L2 accepts and continues from the handoff
    h2 = _auth(client, "soc_l2")
    assert client.post(f"/api/v1/agent/handoffs/{handoff['id']}/decision", headers=h2,
                       json={"decision": "ACCEPTED", "note": "nhận điều tra tiếp"}).status_code == 200
    l2 = client.post("/api/v1/agent/chat", headers=h2,
                     json={"message": "Điều tra tiếp", "context": {"handoff_id": handoff["id"]}}).json()
    assert l2["task"]["alert_id"] == alert["id"] and l2["analysis"]["l1_handoff"]["handoff_id"] == handoff["id"]
    # 13: L2 report
    rep = client.post("/api/v1/agent/investigation-reports", headers=h2,
                      json={"session_id": l2["session_id"], "message_id": l2["message_id"],
                            "handoff_id": handoff["id"], "conclusion": "CONFIRMED_INCIDENT",
                            "note": "Brute force từ một nguồn, cần chặn qua Four-Eyes."})
    assert rep.status_code == 201, rep.text
    # 14: L2 escalates the response proposal (becomes the human requester)
    rec_id = rec["recommendation_id"]
    esc = client.patch(f"/api/v1/recommendations/{rec_id}/status", headers=h2,
                       json={"status": "ESCALATED", "decision_note": "Đề xuất chặn IP nguồn"})
    assert esc.status_code == 200, esc.text
    # 15: Four-Eyes — the requester cannot approve; another authorised person can
    self_ok = client.post(f"/api/v1/approvals/{approval['approval_id']}/decision", headers=h2,
                          json={"decision": "APPROVED", "note": "tự duyệt"})
    assert self_ok.status_code == 403
    mgr = _auth(client, "manager")
    dec = client.post(f"/api/v1/approvals/{approval['approval_id']}/decision", headers=mgr,
                      json={"decision": "APPROVED", "note": "Đã xác minh độc lập báo cáo L2"})
    assert dec.status_code == 200, dec.text
    stored = (service.orchestrator.recommendation_store.get_recommendation(rec_id)["analyst_review"]["approval"])
    assert stored["status"] == "APPROVED" and stored["executed"] is False
    assert "response_execution" not in service.orchestrator.recommendation_store.get_recommendation(rec_id)[
        "analyst_review"]  # live response is off: nothing was sent
    # 16: dry-run adapter validates target/action from the approved record
    inv = EndpointInventory()
    agent = {"id": "002", "name": "web01", "ip": "192.0.2.10", "status": "active",
             "os": {"name": "Ubuntu", "platform": "ubuntu"}}
    inv.upsert_from_wazuh(agent)
    api = MockWazuhApi([agent])
    gw = ResponseGateway(inv, api, live_enabled=False)
    req = gw.request(capability="block_ip", endpoint_id="wazuh-agent-002", params={"ip": stored["target"]},
                     requester=stored["requested_by"], requester_id=stored.get("requested_by_user_id"),
                     requester_permissions=["edr:respond:network"], reason="Four-Eyes approved block (E2E)",
                     ticket_ref="INC-9001")
    gw.approve(req.request_id, approver=stored["approver"], approver_id=stored.get("approver_user_id"),
               approver_permissions=["edr:respond:approve"], reason="approved in SOAR (E2E)")
    gw.execute(req.request_id, executor=stored["approver"], executor_permissions=["edr:respond:execute"])
    assert req.state == ResponseState.DRY_RUN_NOT_EXECUTED.value and req.executed is False and api.calls == []
    assert req.execution_result["would_run"]["command"] == "firewall-drop"
    assert req.execution_result["alert_data"] == {"srcip": src} and gw.verify_audit_chain()
    # 17: audit trail of the human steps
    with SessionFactory() as s:
        actions = {a.action for a in s.query(IAMAuditLog).filter(IAMAuditLog.resource_id.in_(
            [rec_id, handoff["id"]])).all()}
    assert {"record_l1_triage_review", "AGENT_HANDOFF_CREATE", "AGENT_HANDOFF_DECIDE",
            "record_l2_investigation_report"} <= actions, actions
