"""
EDR-AR-03 (lab commit 98d7245, 2026-12-01): dc01 (agent 002, Windows, netsh) reports its active-response results with the
lab rules 100151 (block, as 651) and 100152 (unblock, as 652); 100150 is shared by both agents and lost its "web" group.
Bodies follow the lab's live measurements; addresses are documentation ranges (the repository is public).
"""

from __future__ import annotations

import copy
import uuid

from soar.edr import EndpointInventory, MockWazuhApi, ResponseGateway, ResponseState
from soar.edr.ar_telemetry import BLOCK_FAILED, BLOCK_REPORTED, UNBLOCKED, classify_ar_event

IP = "198.51.100.250"
DC01 = {"id": "002", "name": "dc01", "ip": "192.0.2.20", "status": "active", "version": "Wazuh v4.14.11",
        "os": {"name": "Microsoft Windows Server 2022", "platform": "windows", "version": "10.0.20348"}}
NETSH = "active-response/bin/netsh.exe"


def _dc01(rule_id, ip, command="add", ts="2026-11-30T17:00:51.000+0000", description="AR netsh"):
    data = {"command": command, "parameters": {"extra_args": [], "program": NETSH}}
    if ip:
        data["srcip"] = ip
        data["parameters"]["alert"] = {"data": {"srcip": ip}}
    return {"timestamp": ts, "id": f"{uuid.uuid4().int % 10**10}.1",
            "rule": {"level": 3, "id": rule_id, "description": description, "groups": ["soc_lab", "active_response"]},
            "agent": {"id": "002", "name": "dc01", "ip": DC01["ip"]}, "manager": {"name": "wazuh01"},
            "decoder": {"parent": "ar_log_json", "name": "ar_log_json"}, "data": data,
            "location": "active-response\\active-responses.log"}


# 3e of the lab update: 100150 after generalisation (new description, no "web" group), measured on web01
FAILED_100150_SHARED = {
    "timestamp": "2026-11-30T17:52:19.804+0000", "id": "1796061139.9925112",
    "rule": {"level": 3, "description": "Active Response thất bại — không đọc được srcip (không chặn IP nào)",
             "id": "100150", "firedtimes": 2, "mail": False, "groups": ["soc_lab", "active_response", "ar_failed"]},
    "agent": {"id": "001", "name": "web01", "ip": "192.0.2.10"}, "manager": {"name": "wazuh01"},
    "full_log": "2026/11/30 17:52:19 active-response/bin/firewall-drop: Cannot read 'srcip' from data or invalid IP format",
    "decoder": {"parent": "ar_log_json", "name": "ar_log_json"}, "location": "/var/ossec/logs/active-responses.log"}


def test_dc01_rules_classify_like_651_652():
    b, u = classify_ar_event(_dc01("100151", IP)), classify_ar_event(_dc01("100152", IP, "delete"))
    assert (b.kind, b.ip, b.agent_id, b.program) == (BLOCK_REPORTED, IP, "002", NETSH)
    assert (u.kind, u.ip, u.agent_id) == (UNBLOCKED, IP, "002")
    assert b.timestamp == "2026-11-30T17:00:51+00:00", "alert.timestamp (UTC) is used, never the local AR log time"


def test_100151_without_srcip_is_the_failure_companion():
    ev = classify_ar_event(_dc01("100151", None))
    assert ev.kind == BLOCK_FAILED and ev.ip is None and ev.agent_id == "002"


def test_100150_shared_body_without_web_group_still_classifies_for_both_agents():
    f = classify_ar_event(FAILED_100150_SHARED)
    assert (f.kind, f.ip, f.agent_id) == (BLOCK_FAILED, None, "001")
    dc = copy.deepcopy(FAILED_100150_SHARED)
    dc["agent"] = {"id": "002", "name": "dc01"}
    dc["full_log"] = "2026/12/01 00:11:24 active-response/bin/netsh.exe: Cannot read 'srcip' from data"
    assert classify_ar_event(dc).agent_id == "002"


def test_generic_657_and_restart_wazuh_are_not_response_results():
    assert classify_ar_event(_dc01("657", IP)) is None, "657 (any AR script, e.g. restart-wazuh.exe) is not a block result"


def test_gateway_sends_netsh_to_dc01_and_folds_100151_then_100152():
    inv = EndpointInventory()
    inv.upsert_from_wazuh(DC01)
    api = MockWazuhApi([DC01])
    gw = ResponseGateway(inv, api, live_enabled=True)
    r = gw.request(capability="block_ip", endpoint_id="wazuh-agent-002", params={"ip": IP}, requester="l1",
                   requester_id="u-1", requester_permissions=["edr:respond:network"], reason="S7 AD brute force",
                   ticket_ref="INC-7001")
    gw.approve(r.request_id, approver="l2", approver_id="u-2", approver_permissions=["edr:respond:approve"],
               reason="verified in the case evidence")
    gw.execute(r.request_id, executor="l2", executor_permissions=["edr:respond:execute"])
    assert r.state == ResponseState.SUBMITTED.value
    call = api.calls[-1]
    assert (call["agent_id"], call["command"], call["alert_data"]) == ("002", "netsh", {"srcip": IP})
    sent = r.execution_result["submitted_at"]
    assert gw.apply_ar_event(classify_ar_event(_dc01("100151", IP, ts=sent))) == [r]
    assert r.state == ResponseState.APPLIED_REPORTED.value
    assert gw.apply_ar_event(classify_ar_event(_dc01("100152", IP, "delete", ts=sent))) == [r]
    assert r.state == ResponseState.UNBLOCKED.value
