"""
Final EDR acceptance — gaps not covered by test_mission4n33_edr_xdr_contract / test_edr_ar0x / test_edr_live01.

Every Wazuh call here goes to MockWazuhApi or a fake transport: this is CONTRACT evidence (DRY_RUN / mock), never
proof that an active response ran on a real endpoint.
"""
from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from soar.edr import EndpointInventory, MockWazuhApi, ResponseGateway, ResponsePolicyError, ResponseState, WazuhHttpClient
from soar.edr.wazuh_client import WazuhApiError

AGENT = {"id": "002", "name": "lab-win-client", "ip": "192.0.2.40", "status": "active", "version": "Wazuh v4.14.1",
         "os": {"name": "Windows", "platform": "windows", "version": "10"}, "lastKeepAlive": "2026-12-01T08:00:00+00:00"}
REQ_PERMS = ["edr:respond:network"]
APPROVER_PERMS = ["edr:respond:approve"]
EXEC_PERMS = ["edr:respond:execute"]
NOW = datetime(2026, 12, 1, 9, 0, tzinfo=timezone.utc)


def _gw(api=None, live=True):
    inv = EndpointInventory()
    inv.upsert_from_wazuh(AGENT)
    api = api or MockWazuhApi([AGENT])
    return ResponseGateway(inv, api, live_enabled=live, clock=lambda: NOW), api


def _approved(gw, **kw):
    base = dict(capability="block_ip", endpoint_id="wazuh-agent-002", params={"ip": "198.51.100.23"},
                requester="soc1", requester_id="u-1", requester_permissions=REQ_PERMS,
                reason="SSH brute force from 198.51.100.23", ticket_ref="INC-2001")
    base.update(kw)
    r = gw.request(**base)
    return gw.approve(r.request_id, approver="soc2", approver_id="u-2", approver_permissions=APPROVER_PERMS,
                      reason="L2 verified the evidence in the case")


class _Transport:
    def __init__(self, responses):
        self.responses, self.calls = list(responses), []

    def __call__(self, method, url, **kw):
        self.calls.append((method, url, kw))
        r = self.responses.pop(0)
        if isinstance(r, Exception):
            raise r
        return r


def test_invalid_credential_is_failed_not_success_and_secret_free():
    t = _Transport([{"status": 401, "json": {"title": "Unauthorized"}}])
    client = WazuhHttpClient(base_url="https://wazuh.invalid:55000", username="svc", password="Wr0ng!pw",
                             transport=t, enabled=True)
    with pytest.raises(WazuhApiError) as e:
        client.list_agents()
    assert "401" in str(e.value) and "Wr0ng" not in str(e.value)
    client2 = WazuhHttpClient(base_url="https://wazuh.invalid:55000", username="svc", password="Wr0ng!pw",
                              transport=_Transport([{"status": 401, "json": {}}] * 5), enabled=True)
    gw, _ = _gw(api=client2)
    r = _approved(gw)
    gw.execute(r.request_id, executor="soc2", executor_permissions=EXEC_PERMS)
    assert r.state == ResponseState.FAILED.value and r.executed is False
    assert "Wr0ng" not in json.dumps(gw.audit_log) and gw.verify_audit_chain()


def test_unknown_endpoint_is_denied_and_audited():
    gw, api = _gw()
    with pytest.raises(ResponsePolicyError, match="inventory"):
        _approved(gw, endpoint_id="wazuh-agent-999")
    assert api.calls == [] and gw.audit_log[-1]["result"] == "DENIED" and gw.verify_audit_chain()


def test_retrying_execute_never_sends_a_second_command():
    gw, api = _gw()
    r = _approved(gw)
    gw.execute(r.request_id, executor="soc2", executor_permissions=EXEC_PERMS)
    assert r.state == ResponseState.SUBMITTED.value and len(api.calls) == 1
    for _ in range(3):
        with pytest.raises(ResponsePolicyError):
            gw.execute(r.request_id, executor="soc2", executor_permissions=EXEC_PERMS)
    assert len(api.calls) == 1 and r.executed is False


def test_retry_after_failed_send_does_not_resend_the_same_request():
    gw, api = _gw()
    api.down = True
    r = _approved(gw)
    gw.execute(r.request_id, executor="soc2", executor_permissions=EXEC_PERMS)
    assert r.state == ResponseState.FAILED.value
    api.down = False
    with pytest.raises(ResponsePolicyError):
        gw.execute(r.request_id, executor="soc2", executor_permissions=EXEC_PERMS)
    assert api.calls == []  # a new, separately approved request is required


def test_duplicate_request_with_idempotency_key_creates_one_request_and_one_send():
    gw, api = _gw()
    key = f"rec-{uuid.uuid4().hex}"
    r1 = _approved(gw, idempotency_key=key)
    r2 = gw.request(capability="block_ip", endpoint_id="wazuh-agent-002", params={"ip": "198.51.100.23"},
                    requester="soc1", requester_id="u-1", requester_permissions=REQ_PERMS,
                    reason="SSH brute force from 198.51.100.23", ticket_ref="INC-2001", idempotency_key=key)
    assert r1.request_id == r2.request_id
    gw.execute(r1.request_id, executor="soc2", executor_permissions=EXEC_PERMS)
    assert len(api.calls) == 1


def test_accepted_but_unconfirmed_result_is_not_executed():
    gw, api = _gw()
    r = _approved(gw)
    gw.execute(r.request_id, executor="soc2", executor_permissions=EXEC_PERMS)
    assert r.state == ResponseState.SUBMITTED.value and r.executed is False
    assert r.execution_result["requires_verification"] is True
    gw.verify(r.request_id, verifier="soc2", observed_effect=False, evidence="no rule observed yet")
    assert r.executed is False and r.state == ResponseState.SUBMITTED.value


def test_every_path_is_audited_and_chain_stays_intact():
    gw, api = _gw()
    r = _approved(gw)
    with pytest.raises(ResponsePolicyError):
        gw.approve(r.request_id, approver="soc1", approver_id="u-1", approver_permissions=APPROVER_PERMS,
                   reason="self approval attempt")
    api.ar_timeout = True
    gw.execute(r.request_id, executor="soc2", executor_permissions=EXEC_PERMS)
    assert r.state == ResponseState.TIMED_OUT.value and r.executed is False
    actions = [(a["action"], a["result"]) for a in gw.audit_log]
    assert ("request_response", "PENDING_APPROVAL") in actions and ("approve_response", "APPROVED") in actions
    assert ("execute_response", "TIMED_OUT") in actions and gw.verify_audit_chain()


def test_dry_run_reports_target_and_command_without_sending():
    gw, api = _gw(live=False)
    r = _approved(gw)
    gw.execute(r.request_id, executor="soc2", executor_permissions=EXEC_PERMS)
    assert r.state == ResponseState.DRY_RUN_NOT_EXECUTED.value and r.executed is False and api.calls == []
    assert r.execution_result["would_run"] == {"agent_id": "002", "command": "netsh", "arguments": []}
    assert r.execution_result["alert_data"] == {"srcip": "198.51.100.23"}


# ── Gemini cannot choose the action, target or command ──────────────────────────────────────────────────────────

def test_gemini_cannot_change_approval_target_or_action(tmp_path, mock_neo4j_driver):
    from soar.ai_analyst import AIAnalyst
    from soar.orchestrator import SOAROrchestrator
    from soar.recommendation.store import RecommendationStore
    mock_neo4j_driver(records=[])
    src = "198.51.100.61"
    model = {"alert_summary": "brute force", "classification": "SECURITY_INCIDENT", "confidence": 0.9,
             "severity_assessment": {"level": "CRITICAL", "rationale": "r", "confidence": "high"},
             "recommendations": [{"action": "ISOLATE host dc01 and block 203.0.113.250", "reason": "C2",
                                  "evidence_refs": ["ALERT"], "requires_approval": False}],
             "playbook_id": "EDR-999", "mitre_techniques": ["T1110"]}
    client = MagicMock()
    client.invoke.return_value = SimpleNamespace(content=json.dumps(model))
    orch = SOAROrchestrator(ai_analyst=AIAnalyst(client=client, enable_live=True), live_enrichment_enabled=True,
                            recommendation_store=RecommendationStore(tmp_path / "r.db"))
    raw = {"id": f"edr-g-{uuid.uuid4().hex[:8]}", "timestamp": "2026-12-01T08:00:00Z", "source_mode": "live",
           "rule": {"id": "5712", "level": 12, "description": "sshd: brute force trying to get access to the system",
                    "groups": ["authentication_failures"], "mitre": {"id": ["T1110"]}},
           "agent": {"id": "002", "name": "lab-win-client"}, "data": {"srcip": src, "srcuser": "root"}}
    res = orch.process_raw_alert(raw, source="wazuh", is_mock=False)
    appr = res.approval_request
    assert appr, "a level-12 brute force must produce an approval proposal (otherwise this test proves nothing)"
    assert appr["target"] == src  # from rule/playbook/alert, never the model's 203.0.113.250 / dc01
    assert str(appr.get("action") or "").upper() in ("BLOCK", "INVESTIGATE")  # rule engine verdict, not ISOLATE
    assert appr["executed"] is False
    result = (res.recommendation or {}).get("analysis", {}).get("result") or {}
    shown = {k: result.get(k) for k in ("summary", "alert_summary", "reasoning", "recommendations", "observations",
                                        "inferences", "limitations", "mitre_techniques")}
    # unsupported IP/host removed by G-1 before reaching the analyst (kept only as labelled audit metadata)
    assert "203.0.113.250" not in json.dumps(shown, ensure_ascii=False) and "dc01" not in json.dumps(shown)
    assert {"kind": "ip", "value": "203.0.113.250"} in result["ai_extensions"]["grounding"]["blocked_claims"]
    assert all(r.get("requires_approval") is True for r in result.get("recommendations") or [])
    assert result.get("executed") is False


def test_bridge_command_and_target_come_from_policy_not_from_analysis(monkeypatch):
    from soar.edr import live_bridge
    monkeypatch.setenv("SOAR_EDR_LIVE_RESPONSE_ENABLED", "true")
    monkeypatch.setenv("WAZUH_API_ENABLED", "true")
    monkeypatch.setenv("SOAR_EDR_AGENTS", "002")
    monkeypatch.setenv("SOAR_EDR_RULE_IDS", "5712")
    monkeypatch.setenv("SOAR_EDR_NEVER_BLOCK", "")
    monkeypatch.setenv("SOAR_INTERNAL_CIDRS", "")
    record = SimpleNamespace(status="APPROVED", action="BLOCK", target="198.51.100.23", requested_by="soc1",
                             requested_by_user_id="u-1", approval_id="ap-1", reason="SSH brute force confirmed")
    rec = {"source_mode": "live", "recommendation_id": "rec-1",
           "source_alert": {"original_source": {"agent": {"id": "002", "name": "lab-win-client"},
                                                "rule": {"id": "5712"}}},
           "analysis": {"result": {"recommendations": [{"action": "kill_process powershell on 003; block 203.0.113.9"}]}}}
    store = MagicMock()
    store.list_recommendations.return_value = []
    api = MockWazuhApi([AGENT])
    out = live_bridge.execute_for_approval(record, rec, approver="soc2", approver_user_id="u-2", store=store,
                                           api=api, now=NOW)
    assert out["state"] == "SUBMITTED" and out["executed"] is False
    assert api.calls == [{"agent_id": "002", "command": "netsh", "arguments": [],
                          "alert_data": {"srcip": "198.51.100.23"}}]


def test_bridge_refuses_self_approval_through_gateway(monkeypatch):
    from soar.edr import live_bridge
    for k, v in {"SOAR_EDR_LIVE_RESPONSE_ENABLED": "true", "WAZUH_API_ENABLED": "true", "SOAR_EDR_AGENTS": "002",
                 "SOAR_EDR_RULE_IDS": "5712", "SOAR_EDR_NEVER_BLOCK": "", "SOAR_INTERNAL_CIDRS": ""}.items():
        monkeypatch.setenv(k, v)
    record = SimpleNamespace(status="APPROVED", action="BLOCK", target="198.51.100.24", requested_by="soc2",
                             requested_by_user_id="u-2", approval_id="ap-2", reason="SSH brute force confirmed")
    rec = {"source_mode": "live", "source_alert": {"original_source": {"agent": {"id": "002"}, "rule": {"id": "5712"}}}}
    store = MagicMock()
    store.list_recommendations.return_value = []
    api = MockWazuhApi([AGENT])
    out = live_bridge.execute_for_approval(record, rec, approver="soc2", approver_user_id="u-2", store=store,
                                           api=api, now=NOW)
    assert out["state"] == "FAILED" and out["executed"] is False and "Four-Eyes" in out["error"]
    assert api.calls == []
