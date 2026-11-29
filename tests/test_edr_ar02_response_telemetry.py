"""
EDR-AR-02 (ADR-45): Wazuh active-response results (651 / 652 / 100150) from the lab's real webhook bodies (2026-11-29,
Wazuh 4.14.11; agent IP replaced by a documentation address — the repository is public) are recorded as response
telemetry, folded into the block request they answer, and never triaged as new alerts.
"""

from __future__ import annotations

import copy
import hashlib
import hmac
import json
import time
from datetime import datetime, timedelta, timezone

import pytest
from starlette.testclient import TestClient

from soar.edr import EndpointInventory, MockWazuhApi, ResponseGateway, ResponseState
from soar.edr.ar_telemetry import BLOCK_FAILED, BLOCK_REPORTED, UNBLOCKED, classify_ar_event

AGENT_IP = "192.0.2.10"   # TEST-NET-1 placeholder for the lab agent address
IP = "198.51.100.3"       # the address the lab blocked in its test

BLOCKED_651 = {"timestamp": "2026-11-29T16:18:50.189+0000",
               "rule": {"level": 3, "description": "Host Blocked by firewall-drop Active Response", "id": "651", "firedtimes": 1},
               "agent": {"id": "001", "name": "web01", "ip": AGENT_IP}, "manager": {"name": "wazuh01"},
               "id": "1795969130.109970", "full_log": "...", "decoder": {"parent": "ar_log_json", "name": "ar_log_json"},
               "data": {"srcip": IP, "command": "add", "parameters": {"extra_args": [], "alert": {"data": {"srcip": IP}},
                                                                      "program": "active-response/bin/firewall-drop"}},
               "location": "/var/ossec/logs/active-responses.log"}
UNBLOCKED_652 = {**copy.deepcopy(BLOCKED_651), "timestamp": "2026-11-29T16:34:10.472+0000", "id": "1795970050.211969",
                 "rule": {"level": 3, "description": "Host Unblocked by firewall-drop Active Response", "id": "652", "firedtimes": 1}}
UNBLOCKED_652["data"]["command"] = "delete"
FAILED_100150 = {"timestamp": "2026-11-29T16:35:04.487+0000",
                 "rule": {"level": 3, "description": "firewall-drop failed: cannot read srcip", "id": "100150", "firedtimes": 1,
                          "groups": ["soc_lab", "web", "active_response", "ar_failed"]},
                 "agent": {"id": "001", "name": "web01", "ip": AGENT_IP}, "manager": {"name": "wazuh01"},
                 "id": "1795970104.225024",
                 "full_log": "2026/11/29 16:35:03 active-response/bin/firewall-drop: Cannot read 'srcip' from data or invalid IP format",
                 "decoder": {"parent": "ar_log_json", "name": "ar_log_json"}, "location": "/var/ossec/logs/active-responses.log"}
FAILED_651_NO_IP = {**copy.deepcopy(BLOCKED_651), "id": "1795970104.225000", "timestamp": "2026-11-29T16:35:04.480+0000",
                    "data": {"command": "add", "parameters": {"extra_args": [], "program": "active-response/bin/firewall-drop"}}}


# ── classification ───────────────────────────────────────────────────────────────────────────────

def test_classification_of_the_three_real_bodies():
    b, u, f = classify_ar_event(BLOCKED_651), classify_ar_event(UNBLOCKED_652), classify_ar_event(FAILED_100150)
    assert (b.kind, b.ip, b.agent_id, b.command) == (BLOCK_REPORTED, IP, "001", "add")
    assert (u.kind, u.ip) == (UNBLOCKED, IP)
    assert (f.kind, f.ip, f.agent_id) == (BLOCK_FAILED, None, "001")
    assert b.timestamp == "2026-11-29T16:18:50.189000+00:00"


def test_651_without_srcip_is_a_failure_signal():
    ev = classify_ar_event(FAILED_651_NO_IP)
    assert ev.kind == BLOCK_FAILED and ev.ip is None


def test_security_alerts_and_foreign_decoders_are_not_response_telemetry():
    assert classify_ar_event({"rule": {"id": "31101", "level": 11}, "data": {"srcip": IP}}) is None
    spoof = {**copy.deepcopy(BLOCKED_651), "decoder": {"name": "web-accesslog"}}
    assert classify_ar_event(spoof) is None, "651/652 must come from the ar_log_json decoder"


# ── gateway correlation ──────────────────────────────────────────────────────────────────────────

AGENT = {"id": "001", "name": "web01", "ip": AGENT_IP, "status": "active", "version": "Wazuh v4.14.11",
         "os": {"name": "Ubuntu", "platform": "ubuntu", "version": "22.04"}}


class Clock:
    def __init__(self, at: str) -> None:
        self.now = datetime.fromisoformat(at)

    def __call__(self) -> datetime:
        return self.now


def _gateway(at="2026-11-29T16:18:49+00:00"):
    inv = EndpointInventory()
    inv.upsert_from_wazuh(AGENT)
    clock = Clock(at)
    return ResponseGateway(inv, MockWazuhApi([AGENT]), live_enabled=True, clock=clock), clock


def _submit(gw, ip=IP):
    r = gw.request(capability="block_ip", endpoint_id="wazuh-agent-001", params={"ip": ip}, requester="l1",
                   requester_id="u-1", requester_permissions=["edr:respond:network"], reason=f"DVWA brute force from {ip}",
                   ticket_ref="INC-3001")
    gw.approve(r.request_id, approver="l2", approver_id="u-2", approver_permissions=["edr:respond:approve"],
               reason="verified in the case evidence")
    gw.execute(r.request_id, executor="l2", executor_permissions=["edr:respond:execute"])
    assert r.state == ResponseState.SUBMITTED.value
    return r


def test_651_marks_reported_then_652_unblocks_and_a_new_block_is_allowed():
    gw, clock = _gateway()
    r = _submit(gw)
    assert gw.apply_ar_event(classify_ar_event(BLOCKED_651)) == [r]
    assert r.state == ResponseState.APPLIED_REPORTED.value and r.executed is True
    assert r.verification["independent"] is False, "agent's own report, not an independent observation"
    clock.now += timedelta(seconds=920)
    assert gw.apply_ar_event(classify_ar_event(UNBLOCKED_652)) == [r]
    assert r.state == ResponseState.UNBLOCKED.value
    again = _submit(gw)  # dedup ignores an unblocked request
    assert again.state == ResponseState.SUBMITTED.value


def test_failure_marks_the_single_submitted_block_failed_and_retry_is_allowed():
    gw, _ = _gateway("2026-11-29T16:35:03+00:00")
    r = _submit(gw)
    assert gw.apply_ar_event(classify_ar_event(FAILED_100150)) == [r]
    assert r.state == ResponseState.FAILED.value and r.executed is False
    assert r.execution_result["outcome"] == "AGENT_REPORTED_FAILURE"
    retry = _submit(gw)  # lab: a failed call leaves no pending state, an immediate retry is safe
    assert retry.state == ResponseState.SUBMITTED.value


def test_failure_with_two_candidates_is_not_guessed():
    gw, _ = _gateway("2026-11-29T16:35:03+00:00")
    a, b = _submit(gw, IP), _submit(gw, "203.0.113.7")
    assert gw.apply_ar_event(classify_ar_event(FAILED_100150)) == []
    assert a.state == b.state == ResponseState.SUBMITTED.value
    assert "ambiguous_failure" in a.execution_result and "ambiguous_failure" in b.execution_result


def test_result_without_a_soar_request_changes_nothing():
    gw, _ = _gateway()
    assert gw.apply_ar_event(classify_ar_event(BLOCKED_651)) == []
    assert gw.audit_log == []


# ── pipeline + webhook ───────────────────────────────────────────────────────────────────────────

def test_orchestrator_records_telemetry_without_triage_or_recommendation():
    from soc_dashboard.server import service
    res = service.orchestrator.process_raw_alert(copy.deepcopy(BLOCKED_651), source="wazuh", is_mock=True)
    assert res.status == "RESPONSE_TELEMETRY"
    assert res.recommendation is None and res.ai_analysis is None and res.approval_request is None
    assert res.rule_decision["kind"] == BLOCK_REPORTED
    assert service.orchestrator.recommendation_store.get_by_alert_id(BLOCKED_651["id"]) is None


SECRET = "ar02-test-secret-not-real"


def test_webhook_accepts_real_body_as_response_telemetry(monkeypatch):
    monkeypatch.setenv("SOAR_WEBHOOK_SECRET", SECRET)
    monkeypatch.delenv("SOAR_WEBHOOK_TOKEN", raising=False)
    monkeypatch.delenv("SOAR_WEBHOOK_HMAC_V2_REQUIRED", raising=False)
    monkeypatch.delenv("SOAR_ASYNC_INGESTION", raising=False)
    from soc_dashboard.server import app, service
    body = json.dumps({"source": "wazuh", "source_mode": "live",
                       "alert": {**copy.deepcopy(FAILED_100150), "id": f"ar02-{time.time_ns()}"}}).encode()
    sig = hmac.new(SECRET.encode(), body, hashlib.sha256).hexdigest()
    r = TestClient(app).post("/api/webhook/wazuh", content=body, headers={
        "Content-Type": "application/json", "X-SOC-Signature": sig, "X-SOC-Timestamp": str(time.time())})
    assert r.status_code == 202, r.text
    payload = r.json()
    assert payload.get("kind") == "response_telemetry" or payload.get("durable") is True
