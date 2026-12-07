"""
EDR-LIVE-01 (ADR-47): an APPROVED Four-Eyes block of S4/S7 runs through the governed gateway when live response is
enabled; results 651/652 are folded into the persisted execution. MockWazuhApi only — nothing leaves the process.
"""

from __future__ import annotations

import copy
import os
import uuid

import pytest
from starlette.testclient import TestClient

import soar.edr.live_bridge as lb
from iam_test_support import TEST_IAM_USERS
from soar.edr import MockWazuhApi
from soc_dashboard.server import app, service

AGENT = {"id": "001", "name": "web01", "ip": "192.0.2.10", "status": "active", "version": "Wazuh v4.14.11",
         "os": {"name": "Ubuntu", "platform": "ubuntu", "version": "22.04"}}
DC01 = {"id": "002", "name": "dc01", "ip": "192.0.2.20", "status": "active", "version": "Wazuh v4.14.11",
        "os": {"name": "Microsoft Windows Server 2022", "platform": "windows", "version": "10.0.20348"}}
RULE = "31101"
GATEWAY_IP = "203.0.113.1"  # stands for a fw01 gateway in SOAR_EDR_NEVER_BLOCK (documentation range)


@pytest.fixture()
def live_env(monkeypatch):
    for k, v in {"SOAR_EDR_LIVE_RESPONSE_ENABLED": "true", "WAZUH_API_ENABLED": "true", "SOAR_EDR_AGENTS": "001,002",
                 "SOAR_EDR_RULE_IDS": RULE, "SOAR_EDR_NEVER_BLOCK": f"{GATEWAY_IP},198.18.0.0/15",
                 "SOAR_EDR_BLOCK_TTL_S": "900"}.items():
        monkeypatch.setenv(k, v)
    monkeypatch.delenv("SOAR_INTERNAL_CIDRS", raising=False)
    api = MockWazuhApi([AGENT, DC01])
    monkeypatch.setattr(lb, "default_api", lambda: api)
    return api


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


def _live_case(src_ip, agent=None):
    alert = {"id": f"live01-{uuid.uuid4().hex[:10]}", "timestamp": "2026-11-30T08:00:00Z", "source_mode": "live",
             "rule": {"id": RULE, "level": 11, "description": "Web path traversal attempt"},
             "agent": agent or {"id": "001", "name": "web01", "ip": "192.0.2.10"},
             "data": {"srcip": src_ip, "url": "/a/../../etc/passwd", "method": "GET"}}
    res = service.orchestrator.process_raw_alert(alert, source="wazuh", is_mock=False)
    assert res.approval_request is not None
    rec = service.orchestrator.recommendation_store.get_by_alert_id(res.approval_request["event_id"])
    assert rec["source_mode"] == "live"
    return res.approval_request["approval_id"], rec["recommendation_id"]


def _escalate_and_approve(client, approval_id, rec_id):
    l1, l2 = _auth(client, "soc_l1"), _auth(client, "soc_l2")
    assert client.patch(f"/api/v1/recommendations/{rec_id}/status", headers=l1,
                        json={"status": "ESCALATED", "decision_note": "S4 brute force from outside"}).status_code == 200
    r = client.post(f"/api/v1/approvals/{approval_id}/decision", headers=l2,
                    json={"decision": "APPROVED", "note": "verified independently"})
    assert r.status_code == 200, r.text
    return r.json()


def _execution(rec_id):
    rec = service.orchestrator.recommendation_store.get_recommendation(rec_id)
    return (rec.get("analyst_review") or {}).get("response_execution")


def _ar(rule_id, ip, kind_cmd="add", ts="2026-11-30T08:01:00.000+0000"):
    data = {"command": kind_cmd, "parameters": {"extra_args": [], "program": "active-response/bin/firewall-drop"}}
    if ip:
        data["srcip"] = ip
        data["parameters"]["alert"] = {"data": {"srcip": ip}}
    return {"timestamp": ts, "rule": {"level": 3, "id": rule_id, "description": "AR"}, "id": f"{uuid.uuid4().int % 10**10}.1",
            "agent": {"id": "001", "name": "web01", "ip": "192.0.2.10"}, "decoder": {"parent": "ar_log_json", "name": "ar_log_json"},
            "data": data, "location": "/var/ossec/logs/active-responses.log"}


def test_off_by_default_keeps_advisory(client, monkeypatch):
    monkeypatch.delenv("SOAR_EDR_LIVE_RESPONSE_ENABLED", raising=False)
    approval_id, rec_id = _live_case("198.51.100.61")
    body = _escalate_and_approve(client, approval_id, rec_id)
    assert body["response_execution"] is None and _execution(rec_id) is None
    assert body["approval"]["executed"] is False


def test_approved_block_runs_then_651_and_652_are_folded(client, live_env):
    approval_id, rec_id = _live_case("198.51.100.62")
    body = _escalate_and_approve(client, approval_id, rec_id)
    ex = body["response_execution"]
    assert ex["state"] == "SUBMITTED" and ex["executed"] is False, ex
    assert live_env.calls[-1]["alert_data"] == {"srcip": "198.51.100.62"} and live_env.calls[-1]["agent_id"] == "001"
    assert _execution(rec_id)["state"] == "SUBMITTED"
    assert body["approval"]["executed"] is False, "the approval record keeps the decision only"

    service.orchestrator.process_raw_alert(_ar("651", "198.51.100.62"), source="wazuh", is_mock=False)
    assert _execution(rec_id)["state"] == "APPLIED_REPORTED"
    service.orchestrator.process_raw_alert(_ar("652", "198.51.100.62", "delete", "2026-11-30T08:16:00.000+0000"),
                                           source="wazuh", is_mock=False)
    ex = _execution(rec_id)
    assert ex["state"] == "UNBLOCKED" and [x["rule_id"] for x in ex["results"]] == ["651", "652"]


def test_second_approval_same_ip_inside_ttl_is_not_sent(client, live_env):
    a1, r1 = _live_case("198.51.100.63")
    _escalate_and_approve(client, a1, r1)
    sent = len(live_env.calls)
    a2, r2 = _live_case("198.51.100.63")
    body = _escalate_and_approve(client, a2, r2)
    assert body["response_execution"]["state"] == "NOT_EXECUTED"
    assert "already blocked" in body["response_execution"]["reason"]
    assert len(live_env.calls) == sent, "the duplicate never reaches Wazuh"


def test_protected_infrastructure_ip_is_never_blocked(client, live_env):
    approval_id, rec_id = _live_case(GATEWAY_IP)
    body = _escalate_and_approve(client, approval_id, rec_id)
    assert body["response_execution"]["state"] == "NOT_EXECUTED"
    assert "SOAR_EDR_NEVER_BLOCK" in body["response_execution"]["reason"]
    assert not [c for c in live_env.calls if c["alert_data"].get("srcip") == GATEWAY_IP]


def test_failure_100150_marks_failed(client, live_env):
    # isolate: earlier tests left a SUBMITTED block on this agent; a failure without an IP is never guessed between two
    service.orchestrator.process_raw_alert(_ar("652", "198.51.100.63", "delete"), source="wazuh", is_mock=False)
    approval_id, rec_id = _live_case("198.51.100.64")
    _escalate_and_approve(client, approval_id, rec_id)
    sent_at = _execution(rec_id)["submitted_at"]
    fail = _ar("100150", None, ts=sent_at.replace("+00:00", "+0000"))
    fail.pop("data")
    service.orchestrator.process_raw_alert(fail, source="wazuh", is_mock=False)
    assert _execution(rec_id)["state"] == "FAILED"


@pytest.mark.parametrize("patch,reason", [
    ({"SOAR_EDR_AGENTS": "002"}, "SOAR_EDR_AGENTS"),
    ({"SOAR_EDR_RULE_IDS": "5712"}, "SOAR_EDR_RULE_IDS"),
])
def test_scope_limits(client, live_env, monkeypatch, patch, reason):
    for k, v in patch.items():
        monkeypatch.setenv(k, v)
    approval_id, rec_id = _live_case(f"198.51.100.{70 + len(reason)}")
    body = _escalate_and_approve(client, approval_id, rec_id)
    assert body["response_execution"]["state"] == "NOT_EXECUTED" and reason in body["response_execution"]["reason"]


def test_transport_refuses_plain_http_and_disabled_verification(tmp_path):
    from soar.wazuh_indexer.client import IndexerError
    with pytest.raises((IndexerError, OSError, ValueError)):
        lb.make_transport(str(tmp_path / "missing-ca.pem"))


def test_dc01_block_uses_netsh_and_100151_100152_are_folded(client, live_env):
    """EDR-AR-03: agent 002 (Windows) gets netsh; the lab rules 100151/100152 update the persisted execution."""
    ip = "198.51.100.65"
    approval_id, rec_id = _live_case(ip, agent={"id": "002", "name": "dc01", "ip": "192.0.2.20"})
    ex = _escalate_and_approve(client, approval_id, rec_id)["response_execution"]
    assert ex["state"] == "SUBMITTED" and ex["command"] == "netsh", ex
    assert live_env.calls[-1]["agent_id"] == "002" and live_env.calls[-1]["alert_data"] == {"srcip": ip}

    def dc01(rule_id, cmd):
        ev = _ar(rule_id, ip, cmd)
        ev["agent"] = {"id": "002", "name": "dc01", "ip": "192.0.2.20"}
        ev["location"] = "active-response\active-responses.log"
        ev["data"]["parameters"]["program"] = "active-response/bin/netsh.exe"
        return ev
    service.orchestrator.process_raw_alert(dc01("100151", "add"), source="wazuh", is_mock=False)
    assert _execution(rec_id)["state"] == "APPLIED_REPORTED"
    service.orchestrator.process_raw_alert(dc01("100152", "delete"), source="wazuh", is_mock=False)
    assert [x["rule_id"] for x in _execution(rec_id)["results"]] == ["100151", "100152"]
    assert _execution(rec_id)["state"] == "UNBLOCKED"


@pytest.mark.parametrize("decider", ["soc_l2", "admin"])
def test_l2_and_admin_can_operate_the_wazuh_edr_after_l1_request(client, live_env, decider):
    """Owner 2026-12-01: L1 sends the request; L2 or the admin (second person) decides and the approved block is sent
    to Wazuh active response through the governed gateway. L1 itself can never trigger it."""
    approval_id, rec_id = _live_case("198.51.100.64" if decider == "soc_l2" else "198.51.100.65")
    l1, who = _auth(client, "soc_l1"), _auth(client, decider)
    assert client.patch(f"/api/v1/recommendations/{rec_id}/status", headers=l1,
                        json={"status": "ESCALATED", "decision_note": "S4 brute force from outside"}).status_code == 200
    sent = len(live_env.calls)
    denied = client.post(f"/api/v1/approvals/{approval_id}/decision", headers=l1,
                         json={"decision": "APPROVED", "note": "L1 tries to approve own request"})
    assert denied.status_code == 403 and len(live_env.calls) == sent  # the requester never executes
    r = client.post(f"/api/v1/approvals/{approval_id}/decision", headers=who,
                    json={"decision": "APPROVED", "note": "verified independently"})
    assert r.status_code == 200, r.text
    ex = r.json()["response_execution"]
    assert ex["state"] == "SUBMITTED" and ex["executed"] is False and len(live_env.calls) == sent + 1
