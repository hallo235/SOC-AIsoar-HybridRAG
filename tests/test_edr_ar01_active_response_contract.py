"""
EDR-AR-01 — active-response contract from the lab's evidence on Wazuh 4.14.11 (2026-11-29):
  * the script reads the target from alert.data.srcip; "arguments" are ignored (IP there ⇒ sent, nothing blocked);
  * API error:0 only means "sent to the agent" and rule 651 fires even when the script failed ⇒ SUBMITTED, never success;
  * Wazuh RBAC cannot restrict by command name and "!<script>" bypasses configuration/timeout ⇒ SOAR-side allowlist;
  * repeated block of the same IP duplicates the firewall rule ⇒ SOAR-side dedup inside the block TTL;
  * no delete command in the API ⇒ unblock only through the active-response timeout.
Uses MockWazuhApi / an injected transport: NOT a live Wazuh integration.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from soar.edr import EndpointInventory, MockWazuhApi, ResponseGateway, ResponsePolicyError, ResponseState, WazuhHttpClient

pytestmark = pytest.mark.security

AGENT = {"id": "001", "name": "web01", "ip": "10.0.0.5", "status": "active", "version": "Wazuh v4.14.11",
         "os": {"name": "Ubuntu", "platform": "ubuntu", "version": "22.04"}}
REQ = ["edr:respond:network"]
APPROVE = ["edr:respond:approve"]
EXEC = ["edr:respond:execute"]
TEST_IP = "198.51.100.1"  # TEST-NET-2, documentation range


class Clock:
    def __init__(self) -> None:
        self.now = datetime(2026, 11, 29, 15, 0, tzinfo=timezone.utc)

    def __call__(self) -> datetime:
        return self.now


@pytest.fixture
def gw_env():
    clock = Clock()
    inv = EndpointInventory()
    inv.upsert_from_wazuh(AGENT)
    api = MockWazuhApi([AGENT])
    gw = ResponseGateway(inv, api, live_enabled=True, clock=clock)
    return api, gw, clock


def _approved_block(gw, ip=TEST_IP):
    ep = next(iter(gw.inventory.endpoints.values())) if hasattr(gw.inventory, "endpoints") else None
    endpoint_id = ep.endpoint_id if ep else "wazuh-agent-001"
    r = gw.request(capability="block_ip", endpoint_id=endpoint_id, params={"ip": ip}, requester="l1.analyst",
                   requester_id="u-1", requester_permissions=REQ, reason=f"SMB brute force from {ip}", ticket_ref="INC-2001")
    return gw.approve(r.request_id, approver="l2.senior", approver_id="u-2", approver_permissions=APPROVE,
                      reason="verified in the case evidence")


def test_block_sends_ip_in_alert_data_srcip_and_ends_submitted_not_executed(gw_env):
    api, gw, _ = gw_env
    r = _approved_block(gw)
    gw.execute(r.request_id, executor="l2", executor_permissions=EXEC)
    call = api.calls[0]
    assert call["command"] in ("firewall-drop", "netsh")
    assert call["arguments"] == [] and call["alert_data"] == {"srcip": TEST_IP}
    assert r.state == ResponseState.SUBMITTED.value and r.executed is False
    assert r.execution_result["outcome"] == "SUBMITTED_UNVERIFIED" and r.execution_result["requires_verification"] is True
    gw.verify(r.request_id, verifier="l2", observed_effect=True, evidence="iptables -S shows DROP for the IP")
    assert r.state == ResponseState.VERIFIED.value and r.executed is True


def test_repeated_block_inside_ttl_is_refused_and_allowed_after(gw_env):
    api, gw, clock = gw_env
    first = _approved_block(gw)
    gw.execute(first.request_id, executor="l2", executor_permissions=EXEC)
    again = _approved_block(gw)
    with pytest.raises(ResponsePolicyError, match="already blocked"):
        gw.execute(again.request_id, executor="l2", executor_permissions=EXEC)
    assert len(api.calls) == 1, "the duplicate must never reach Wazuh"
    clock.now += timedelta(seconds=gw.block_ttl_s + 1)
    later = _approved_block(gw)
    gw.execute(later.request_id, executor="l2", executor_permissions=EXEC)
    assert len(api.calls) == 2 and later.state == ResponseState.SUBMITTED.value


def test_other_ip_is_not_deduplicated(gw_env):
    api, gw, _ = gw_env
    gw.execute(_approved_block(gw).request_id, executor="l2", executor_permissions=EXEC)
    other = _approved_block(gw, ip="203.0.113.9")
    gw.execute(other.request_id, executor="l2", executor_permissions=EXEC)
    assert len(api.calls) == 2


def test_unblock_cannot_be_requested_through_wazuh_api(gw_env):
    _, gw, _ = gw_env
    r = _approved_block(gw)
    gw.execute(r.request_id, executor="l2", executor_permissions=EXEC)
    with pytest.raises(ResponsePolicyError, match="timeout"):
        gw.request_rollback(r.request_id, requester="l2.senior", requester_id="u-2", requester_permissions=REQ,
                            reason="false positive, unblock", ticket_ref="INC-2001")


# ── HTTP client (injected transport, no network) ─────────────────────────────────────────────

def _client(responses):
    sent = []

    def transport(method, url, **kw):
        sent.append({"method": method, "url": url, **kw})
        if url.endswith("/security/user/authenticate"):
            return {"status": 200, "json": {"data": {"token": "jwt-test"}}}
        return responses.pop(0)

    c = WazuhHttpClient(base_url="https://wazuh.invalid:55000", username="soar_response", password="not-a-real-secret",
                        transport=transport, enabled=True)
    return c, sent


def test_http_body_matches_lab_verified_format():
    c, sent = _client([{"status": 200, "json": {"error": 0, "data": {"affected_items": ["001"], "failed_items": []}}}])
    res = c.run_active_response("001", "firewall-drop", [], timeout_s=5, alert_data={"srcip": TEST_IP})
    put = sent[-1]
    assert put["method"] == "PUT" and put["url"].endswith("/active-response?agents_list=001")
    assert put["json"] == {"command": "firewall-drop", "arguments": [], "alert": {"data": {"srcip": TEST_IP}}}
    assert put["verify"] is True, "TLS verification is never disabled"
    assert res["affected"] == ["001"]


@pytest.mark.parametrize("command", ["!firewall-drop", "!custom-script", "restart-wazuh", "firewall-drop0", ""])
def test_commands_outside_allowlist_are_refused_before_sending(command):
    c, sent = _client([])
    with pytest.raises(ValueError):
        c.run_active_response("001", command, [], timeout_s=5, alert_data={"srcip": TEST_IP})
    assert not [s for s in sent if s["method"] == "PUT"], "nothing may reach Wazuh"


def test_allowlist_env_cannot_reenable_bang_commands(monkeypatch):
    monkeypatch.setenv("SOAR_EDR_AR_ALLOWED_COMMANDS", "firewall-drop,!firewall-drop")
    c, _ = _client([])
    with pytest.raises(ValueError):
        c.run_active_response("001", "!firewall-drop", [], timeout_s=5, alert_data={"srcip": TEST_IP})


def test_wazuh_error_1652_is_failed_not_submitted(gw_env):
    """Lab: error:1 / 1652 'command not defined' when the <active-response> block is missing ⇒ FAILED."""
    api, gw, _ = gw_env
    api.ar_partial_fail_agents = {"001"}
    r = _approved_block(gw)
    gw.execute(r.request_id, executor="l2", executor_permissions=EXEC)
    assert r.state == ResponseState.FAILED.value and r.executed is False


@pytest.mark.parametrize("os_info,expected", [
    ({"platform": "ubuntu", "name": "Ubuntu"}, "linux"),
    ({"platform": "centos"}, "linux"),
    ({"platform": "", "uname": "Linux |web01 |5.15.0"}, "linux"),
    ({"platform": "windows", "name": "Microsoft Windows Server 2022"}, "windows"),
    ({"platform": "darwin"}, "darwin"),
    ({}, None),
])
def test_wazuh_os_platform_normalized_to_family(os_info, expected):
    """Wazuh reports the distribution (web01 = ubuntu); the response catalog is keyed by family."""
    from soar.edr.inventory import normalize_os_platform
    assert normalize_os_platform(os_info) == expected


@pytest.mark.parametrize("agent_id", ["", " ", "001,002", "all", "001&agents_list=", None])
def test_agents_list_is_always_one_explicit_agent(agent_id):
    """Lab (2026-11-30): PUT /active-response WITHOUT agents_list means every agent. SOAR always sends exactly one
    numeric agent id and refuses anything else before a request leaves the process."""
    c, sent = _client([])
    with pytest.raises((ValueError, TypeError)):
        c.run_active_response(agent_id, "firewall-drop", [], timeout_s=5, alert_data={"srcip": TEST_IP})
    assert not [s for s in sent if s["method"] == "PUT"]


def test_matches_the_lab_real_curl_samples_2026_11_30():
    """Lab curl samples (soar_response, Wazuh 4.14.11, 2026-11-30 14:03Z): SOAR sends byte-for-byte the same JSON body
    and parses the real response; the repeated call (also error:0) is refused by SOAR before it is sent."""
    real_response = {"data": {"affected_items": ["001"], "total_affected_items": 1, "total_failed_items": 0,
                              "failed_items": []}, "message": "AR command was sent to all agents", "error": 0}
    c, sent = _client([{"status": 200, "json": real_response}])
    res = c.run_active_response("001", "firewall-drop", [], timeout_s=5, alert_data={"srcip": "198.51.100.4"})
    put = sent[-1]
    assert put["url"].endswith("/active-response?agents_list=001")
    assert put["json"] == {"command": "firewall-drop", "arguments": [], "alert": {"data": {"srcip": "198.51.100.4"}}}
    assert put["headers"]["Authorization"] == "Bearer jwt-test" and put["verify"] is True
    assert res == {"affected": ["001"], "failed": [], "is_mock": False}
