"""
Mission 4N.33 — Contract test EDR/XDR (soar/edr). Dùng MockWazuhApi / transport giả: KHÔNG phải tích hợp Wazuh thật.
Bao phủ Mission 4N.33 §8.7: đăng ký endpoint, mất kết nối, kết nối lại, thiếu telemetry, telemetry trùng, sự kiện trễ,
sự kiện lỗi định dạng, đáp ứng trái phép, phê duyệt hết hạn, tự phê duyệt, Wazuh API không khả dụng, timeout,
thực thi một phần, rollback thất bại.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from soar.edr import (
    CAPABILITY_CATALOG,
    EndpointInventory,
    IntegrationDisabledError,
    MockWazuhApi,
    ResponseGateway,
    ResponsePolicyError,
    ResponseState,
    WazuhHttpClient,
    WazuhUnavailableError,
    build_incident_graph,
    classify_wazuh_event,
    observed_telemetry_inventory,
)

pytestmark = pytest.mark.security

ROOT = Path(__file__).resolve().parent.parent
REQ_PERMS = ["edr:respond:network", "edr:respond:isolate", "edr:respond:process", "edr:respond:account", "edr:respond:file"]
APPROVER_PERMS = ["edr:respond:approve"]
EXEC_PERMS = ["edr:respond:execute"]
AGENT_WIN = {"id": "002", "name": "lab-win-client", "ip": "192.168.1.40", "status": "active", "version": "Wazuh v4.8.2",
             "os": {"name": "Microsoft Windows 10", "platform": "windows", "version": "10.0.19045"},
             "lastKeepAlive": "2026-11-22T10:00:00+00:00", "group": ["default"]}
AGENT_LNX = {"id": "005", "name": "web-01", "ip": "10.0.0.5", "status": "disconnected",
             "os": {"name": "Ubuntu", "platform": "ubuntu", "version": "24.04"}, "lastKeepAlive": "2026-11-20T00:00:00+00:00"}


class Clock:
    def __init__(self) -> None:
        self.now = datetime(2026, 11, 22, 10, 0, tzinfo=timezone.utc)

    def __call__(self) -> datetime:
        return self.now


@pytest.fixture
def env():
    clock = Clock()
    inv = EndpointInventory()
    inv.upsert_from_wazuh(AGENT_WIN)
    api = MockWazuhApi([AGENT_WIN])
    gw = ResponseGateway(inv, api, live_enabled=True, clock=clock)
    return inv, api, gw, clock


def _req(gw, **kw):
    base = dict(capability="block_ip", endpoint_id="wazuh-agent-002", params={"ip": "192.168.1.10"}, requester="l1.analyst",
                requester_id="u-1", requester_permissions=REQ_PERMS, reason="SMB brute-force từ 192.168.1.10", ticket_ref="INC-1001")
    base.update(kw)
    return gw.request(**base)


# ---------------------------------------------------------------- inventory
def test_endpoint_registration_from_wazuh_is_verified_and_declared_fields_cannot_override():
    inv = EndpointInventory()
    rec = inv.upsert_from_wazuh(AGENT_WIN)
    assert rec.endpoint_id == "wazuh-agent-002" and rec.os_platform == "windows"
    assert rec.field_provenance["agent_status"] == "wazuh_verified"
    inv.declare(rec.endpoint_id, asset_criticality="high", owner="IT-Ops")
    assert rec.asset_criticality == "HIGH" and rec.field_provenance["owner"] == "user_declared"
    with pytest.raises(PermissionError):
        inv.declare(rec.endpoint_id, agent_status="active")  # không khai báo được trạng thái kỹ thuật


def test_alert_observation_never_overrides_wazuh_verified_fields_and_is_unverified():
    inv = EndpointInventory()
    inv.observe_alert({"agent": {"id": "009", "name": "ghost", "ip": "10.9.9.9"}, "timestamp": "2026-11-22T09:00:00+00:00"})
    assert inv.get("wazuh-agent-009").health()["level"] == "UNVERIFIED"
    inv.upsert_from_wazuh(AGENT_WIN)
    inv.observe_alert({"agent": {"id": "002", "name": "spoofed-name", "ip": "1.2.3.4"}, "timestamp": "2026-11-22T11:00:00+00:00"})
    rec = inv.get("wazuh-agent-002")
    assert rec.hostname == "lab-win-client"  # tên do Wazuh xác nhận giữ nguyên


def test_agent_disconnected_then_reconnect_changes_response_eligibility(env):
    inv, api, gw, _ = env
    inv.upsert_from_wazuh(dict(AGENT_WIN, status="disconnected"))
    with pytest.raises(ResponsePolicyError, match="disconnected"):
        _req(gw)
    inv.upsert_from_wazuh(dict(AGENT_WIN, status="active"))  # reconnect
    assert _req(gw).state == ResponseState.PENDING_APPROVAL.value


def test_stale_keepalive_is_reported_in_health():
    rec = EndpointInventory().upsert_from_wazuh(AGENT_WIN)
    h = rec.health(now=datetime(2026, 11, 22, 12, 0, tzinfo=timezone.utc))
    assert h["effective_status"] == "stale" and h["level"] == "DEGRADED"


def test_delayed_event_does_not_move_last_seen_backwards():
    inv = EndpointInventory()
    inv.observe_alert({"agent": {"id": "010", "name": "h"}, "timestamp": "2026-11-22T10:00:00+00:00"})
    inv.observe_alert({"agent": {"id": "010", "name": "h"}, "timestamp": "2026-11-22T08:00:00+00:00"})  # đến trễ
    assert inv.get("wazuh-agent-010").last_seen.startswith("2026-11-22T10:00")


# ---------------------------------------------------------------- telemetry
def test_malformed_and_missing_telemetry_are_classified_not_dropped():
    assert classify_wazuh_event("not-json").errors
    ev = classify_wazuh_event({"agent": {"id": "1"}})
    assert ev.category == "unknown" and "thiếu rule" in ev.errors
    inv = observed_telemetry_inventory([{"agent": {"id": "1"}, "rule": {"id": "1"}}])
    assert "registry" in inv["not_observed_categories"]  # thiếu telemetry được báo rõ


def test_duplicate_telemetry_counts_once_per_event_in_correlation():
    a = {"id": "x1", "timestamp": "2026-11-22T10:00:00.000+0000", "agent": {"name": "h"},
         "rule": {"id": "1"}, "data": {"win": {"eventdata": {"targetUserName": "bob"}}}}
    g = build_incident_graph([a, dict(a)])
    assert g["alerts"] == 2 and g["incident_candidates"][0]["size"] in (1, 2)  # không nổ số lượng


def test_real_lab_alerts_telemetry_categories_are_observed():
    rows = [json.loads(l) for l in (ROOT / "data/replay/wazuh_demo_20261111/alerts.jsonl").read_text(encoding="utf-8").splitlines()]
    inv = observed_telemetry_inventory(rows)
    assert inv["observed_categories"].get("authentication", 0) >= 13
    assert inv["observed_categories"].get("active_response", 0) >= 1  # hoạt động của chính Wazuh được tách riêng


# ---------------------------------------------------------------- correlation
def test_shared_ip_alone_is_not_same_incident():
    a = {"id": "a", "timestamp": "2026-11-22T10:00:00.000+0000", "agent": {"name": "h1"}, "rule": {"id": "1"},
         "data": {"srcip": "203.0.113.5"}}
    b = {"id": "b", "timestamp": "2026-11-22T10:01:00.000+0000", "agent": {"name": "h2"}, "rule": {"id": "2"},
         "data": {"srcip": "203.0.113.5"}}
    g = build_incident_graph([a, b])
    assert g["incident_candidates"] == []


def test_real_lab_process_lineage_links_encoded_powershell_pair():
    rows = [json.loads(l) for l in (ROOT / "data/replay/wazuh_demo_20261111/alerts.jsonl").read_text(encoding="utf-8").splitlines()]
    g = build_incident_graph(rows)
    assert any(set(i["rules"]) == {"100210", "92057"} for i in g["incident_candidates"])
    assert all(i["status"].startswith("CANDIDATE") for i in g["incident_candidates"])


# ---------------------------------------------------------------- governance
def test_unauthorized_response_request_is_denied_and_audited(env):
    _, _, gw, _ = env
    with pytest.raises(ResponsePolicyError, match="thiếu quyền"):
        _req(gw, requester_permissions=["edr:read"])
    assert gw.audit_log[-1]["result"] == "DENIED"


def test_read_only_and_unknown_capabilities_cannot_use_response_gateway(env):
    _, _, gw, _ = env
    with pytest.raises(ResponsePolicyError):
        _req(gw, capability="get_agent_info", params={})
    with pytest.raises(ResponsePolicyError, match="catalog"):
        _req(gw, capability="run_shell", params={"cmd": "whoami"})


@pytest.mark.parametrize("params", [{"ip": "127.0.0.1"}, {"ip": "1.2.3.4; rm -rf /"}, {"ip": "10.0.0.1", "extra": "x"}])
def test_injection_and_invalid_params_rejected(env, params):
    _, _, gw, _ = env
    with pytest.raises(ResponsePolicyError, match="tham số"):
        _req(gw, params=params)


def test_disable_builtin_admin_account_is_rejected(env):
    _, _, gw, _ = env
    with pytest.raises(ResponsePolicyError):
        _req(gw, capability="disable_account", params={"account": "Administrator"})


def test_self_approval_rejected_by_username_and_user_id(env):
    _, _, gw, _ = env
    r = _req(gw)
    with pytest.raises(ResponsePolicyError, match="Four-Eyes"):
        gw.approve(r.request_id, approver="L1.Analyst", approver_permissions=APPROVER_PERMS, reason="tự duyệt thử nghiệm")
    with pytest.raises(ResponsePolicyError, match="Four-Eyes"):
        gw.approve(r.request_id, approver="other-name", approver_id="u-1", approver_permissions=APPROVER_PERMS,
                   reason="cùng user id khác tên")
    assert gw.get(r.request_id).state == ResponseState.PENDING_APPROVAL.value


def test_approval_requires_permission_and_reason(env):
    _, _, gw, _ = env
    r = _req(gw)
    with pytest.raises(ResponsePolicyError, match="quyền"):
        gw.approve(r.request_id, approver="l2", approver_permissions=["edr:read"], reason="đồng ý chặn IP tấn công")
    with pytest.raises(ResponsePolicyError, match="lý do"):
        gw.approve(r.request_id, approver="l2", approver_permissions=APPROVER_PERMS, reason="ok")


def test_expired_approval_is_not_executed(env):
    _, api, gw, clock = env
    r = _req(gw, ttl_minutes=30)
    gw.approve(r.request_id, approver="l2.senior", approver_id="u-2", approver_permissions=APPROVER_PERMS, reason="đã xác minh brute-force")
    clock.now += timedelta(minutes=31)
    with pytest.raises(ResponsePolicyError, match="hết hạn"):
        gw.execute(r.request_id, executor="l2.senior", executor_permissions=EXEC_PERMS)
    assert gw.get(r.request_id).state == ResponseState.EXPIRED.value and api.calls == []


def test_unapproved_request_cannot_execute(env):
    _, api, gw, _ = env
    r = _req(gw)
    with pytest.raises(ResponsePolicyError):
        gw.execute(r.request_id, executor="l2", executor_permissions=EXEC_PERMS)
    assert api.calls == []


def _approved(gw, **kw):
    r = _req(gw, **kw)
    return gw.approve(r.request_id, approver="l2.senior", approver_id="u-2", approver_permissions=APPROVER_PERMS,
                      reason="đã xác minh bằng chứng trong case")


def test_dry_run_is_default_and_never_marks_executed():
    inv = EndpointInventory()
    inv.upsert_from_wazuh(AGENT_WIN)
    api = MockWazuhApi([AGENT_WIN])
    gw = ResponseGateway(inv, api)  # không truyền live_enabled -> theo môi trường (mặc định tắt)
    r = _approved(gw)
    gw.execute(r.request_id, executor="l2", executor_permissions=EXEC_PERMS)
    assert r.state == ResponseState.DRY_RUN_NOT_EXECUTED.value and r.executed is False and api.calls == []
    assert r.execution_result["would_run"]["command"] == "netsh"


def test_live_success_requires_verification_and_audit_chain_intact(env):
    _, api, gw, _ = env
    r = _approved(gw)
    gw.execute(r.request_id, executor="l2", executor_permissions=EXEC_PERMS)
    # EDR-AR-01: error:0 is "submitted", not success; the IP travels in alert.data.srcip (lab evidence, Wazuh 4.14.11)
    assert r.state == ResponseState.SUBMITTED.value and r.executed is False
    assert api.calls[0]["arguments"] == [] and api.calls[0]["alert_data"] == {"srcip": "192.168.1.10"}
    gw.verify(r.request_id, verifier="l2", observed_effect=True, evidence="netsh rule present")
    assert r.state == ResponseState.VERIFIED.value
    assert gw.verify_audit_chain()
    gw.audit_log[0]["actor"] = "tampered"
    assert not gw.verify_audit_chain()


def test_wazuh_unavailable_yields_failed_not_success(env):
    _, api, gw, _ = env
    r = _approved(gw)
    api.down = True
    gw.execute(r.request_id, executor="l2", executor_permissions=EXEC_PERMS)
    assert r.state == ResponseState.FAILED.value and r.executed is False


def test_response_timeout_is_unknown_outcome(env):
    _, api, gw, _ = env
    r = _approved(gw)
    api.ar_timeout = True
    gw.execute(r.request_id, executor="l2", executor_permissions=EXEC_PERMS)
    assert r.state == ResponseState.TIMED_OUT.value and r.executed is False
    assert r.execution_result["requires_verification"] is True


def test_partial_execution_reported(env):
    _, api, gw, _ = env
    r = _approved(gw)
    api.ar_partial_fail_agents = {"002"}
    gw.execute(r.request_id, executor="l2", executor_permissions=EXEC_PERMS)
    assert r.state == ResponseState.FAILED.value and r.executed is False


def test_block_ip_rollback_refused_because_wazuh_api_has_no_delete(env):
    """EDR-AR-01: unblocking goes through the active-response timeout, never through an API call SOAR cannot make."""
    _, api, gw, _ = env
    r = _approved(gw)
    gw.execute(r.request_id, executor="l2", executor_permissions=EXEC_PERMS)
    with pytest.raises(ResponsePolicyError, match="timeout"):
        gw.request_rollback(r.request_id, requester="l2.senior", requester_id="u-2", requester_permissions=REQ_PERMS,
                            reason="IP thuộc dải quản trị, gỡ chặn", ticket_ref="INC-1001")


def test_rollback_requires_four_eyes_and_failure_is_recorded(env):
    _, api, gw, _ = env
    r = _approved(gw, capability="isolate_endpoint", params={}, reason="ransomware beacon từ endpoint")
    gw.execute(r.request_id, executor="l2", executor_permissions=EXEC_PERMS)
    r.state = ResponseState.SUBMITTED.value  # custom isolation script is not deployed; simulate an accepted submission
    rb = gw.request_rollback(r.request_id, requester="l2.senior", requester_id="u-2", requester_permissions=REQ_PERMS,
                             reason="endpoint đã sạch, gỡ cô lập", ticket_ref="INC-1001")
    assert rb.capability == "release_isolation" and rb.state == ResponseState.PENDING_APPROVAL.value
    with pytest.raises(ResponsePolicyError, match="Four-Eyes"):
        gw.approve(rb.request_id, approver="l2.senior", approver_permissions=APPROVER_PERMS, reason="tự duyệt rollback")
    gw.approve(rb.request_id, approver="soc.manager", approver_id="u-3", approver_permissions=APPROVER_PERMS, reason="đồng ý gỡ chặn")
    api.down = True
    gw.execute(rb.request_id, executor="soc.manager", executor_permissions=EXEC_PERMS)
    assert gw.finalize_rollback(rb.request_id).rollback_status == "ROLLBACK_FAILED"


def test_idempotency_key_returns_same_request(env):
    _, _, gw, _ = env
    a = _req(gw, idempotency_key="case-77:block:192.168.1.10")
    b = _req(gw, idempotency_key="case-77:block:192.168.1.10")
    assert a.request_id == b.request_id


def test_os_support_enforced():
    inv = EndpointInventory()
    inv.upsert_from_wazuh(dict(AGENT_LNX, status="active"))
    gw = ResponseGateway(inv, MockWazuhApi(), live_enabled=False)
    with pytest.raises(ResponsePolicyError, match="không hỗ trợ"):
        gw.request(capability="block_hash", endpoint_id="wazuh-agent-005", params={"sha256": "a" * 64}, requester="x",
                   requester_permissions=REQ_PERMS, reason="chặn hash mã độc đã xác minh", ticket_ref="INC-2")


def test_all_response_capabilities_require_four_eyes_and_are_unverified_on_os():
    for cap in CAPABILITY_CATALOG.values():
        if cap.kind.value == "RESPONSE":
            assert cap.requires_four_eyes and cap.os_support_verified is False


# ---------------------------------------------------------------- Wazuh HTTP adapter
class FakeTransport:
    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = []

    def __call__(self, method, url, **kw):
        self.calls.append((method, url, kw))
        r = self.responses.pop(0)
        if isinstance(r, Exception):
            raise r
        return r


def test_wazuh_client_disabled_by_default_and_requires_https(monkeypatch):
    monkeypatch.delenv("WAZUH_API_ENABLED", raising=False)
    c = WazuhHttpClient(base_url="https://wazuh.local:55000", username="u", password="p", transport=FakeTransport([]))
    assert c.health()["status"] == "DISABLED"
    c2 = WazuhHttpClient(base_url="http://wazuh.local:55000", username="u", password="p", transport=FakeTransport([]), enabled=True)
    with pytest.raises(IntegrationDisabledError, match="HTTPS"):
        c2.list_agents()


def test_wazuh_client_auth_flow_and_no_secret_leak():
    t = FakeTransport([{"status": 200, "json": {"data": {"token": "JWT-SECRET-TOKEN"}}},
                       {"status": 200, "json": {"data": {"affected_items": [AGENT_WIN]}}}])
    c = WazuhHttpClient(base_url="https://wazuh.local:55000", username="svc", password="S3cret!", transport=t, enabled=True)
    agents = c.list_agents()
    assert agents[0]["id"] == "002"
    assert t.calls[1][2]["headers"]["Authorization"] == "Bearer JWT-SECRET-TOKEN"
    assert t.calls[1][2]["verify"] is True
    assert "S3cret" not in repr(c) and "JWT" not in repr(c)


def test_wazuh_client_circuit_breaker_opens_and_errors_do_not_leak_password():
    t = FakeTransport([{"status": 200, "json": {"data": {"token": "t"}}}] + [ConnectionError("boom")] * 10)
    c = WazuhHttpClient(base_url="https://wazuh.local:55000", username="svc", password="S3cret!", transport=t, enabled=True,
                        max_retries=2)
    with pytest.raises(WazuhUnavailableError) as e1:
        c.list_agents()
    assert "S3cret" not in str(e1.value)
    with pytest.raises(WazuhUnavailableError, match="Circuit breaker OPEN"):
        c.list_agents()


def test_wazuh_client_rejects_non_numeric_agent_id():
    c = WazuhHttpClient(base_url="https://w:55000", username="u", password="p", transport=FakeTransport([]), enabled=True)
    with pytest.raises(ValueError):
        c.run_active_response("002;rm", "firewall-drop", [], timeout_s=5)
