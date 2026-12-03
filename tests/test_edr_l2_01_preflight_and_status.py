"""
EDR-L2-01 (owner 2026-12-03): the L2 decider sees, before approving, exactly what approving THIS case does (computed by
the server with the execution's own rules) and has an EDR status view (switches, scope, recent executions, read-only
Manager API check). L1 gets neither. MockWazuhApi only — nothing leaves the process.
"""

from __future__ import annotations

from pathlib import Path

import pytest

import soar.edr.live_bridge as lb
from soar.edr import MockWazuhApi
from tests.test_edr_live01_bridge import (AGENT, DC01, GATEWAY_IP, _auth, _escalate_and_approve, _live_case,  # noqa: F401
                                          client, live_env)

WEB = Path(__file__).resolve().parents[1] / "soc_dashboard" / "web"
MY_IPS = ("198.51.100.81", "198.51.100.84")


@pytest.fixture(autouse=True)
def _release_blocks():
    """Blocks submitted here are ended (Wazuh 652) afterwards, so no SUBMITTED row of agent 001 leaks into the
    EDR-LIVE-01 tests, whose 100150 matching needs exactly one pending block."""
    yield
    from soar.edr.ar_telemetry import UNBLOCKED, ArEvent
    from soc_dashboard.server import service
    for ip in MY_IPS:
        lb.fold_ar_event_persisted(service.orchestrator.recommendation_store, ArEvent(
            kind=UNBLOCKED, rule_id="652", agent_id="001", agent_name="web01", ip=ip, command="delete",
            program="active-response/bin/firewall-drop", timestamp=None, alert_id=None))


def _escalate(client, rec_id):
    l1 = _auth(client, "soc_l1")
    r = client.patch(f"/api/v1/recommendations/{rec_id}/status", headers=l1,
                     json={"status": "ESCALATED", "decision_note": "S4 attack from outside, please decide"})
    assert r.status_code == 200, r.text


def _detail(client, rec_id, who="soc_l2"):
    r = client.get(f"/api/v1/recommendations/{rec_id}", headers=_auth(client, who))
    assert r.status_code == 200, r.text
    return r.json()


def test_preflight_says_a_real_block_will_be_sent_and_matches_the_execution(client, live_env):
    approval_id, rec_id = _live_case("198.51.100.81")
    _escalate(client, rec_id)
    pf = _detail(client, rec_id)["edr_preflight"]
    assert pf["would_execute"] is True and pf["live"] is True and pf["eligible"] is True
    assert pf["ip"] == "198.51.100.81" and pf["agent_id"] == "001" and pf["agent_name"] == "web01"
    assert pf["ttl_s"] == 900 and pf["executed"] is False
    assert live_env.calls == [], "the preflight never calls Wazuh"
    l2 = _auth(client, "soc_l2")
    r = client.post(f"/api/v1/approvals/{approval_id}/decision", headers=l2, json={"decision": "APPROVED", "note": "ok go"})
    assert r.json()["response_execution"]["state"] == "SUBMITTED", "preflight said execute; execution agreed"
    # after it ran, the same IP on the same agent is in force: a second case would NOT send again
    _, rec2 = _live_case("198.51.100.81")
    _escalate(client, rec2)
    pf2 = _detail(client, rec2)["edr_preflight"]
    assert pf2["would_execute"] is False and pf2["reason"].startswith("already blocked on this agent by")


def test_preflight_explains_why_nothing_will_be_sent(client, live_env, monkeypatch):
    _, rec_id = _live_case("198.51.100.82")
    pf = _detail(client, rec_id)["edr_preflight"]  # not escalated yet: requester is the orchestrator
    assert pf["would_execute"] is False and pf["reason"].startswith("no human requester")
    _escalate(client, rec_id)
    monkeypatch.setenv("SOAR_EDR_AGENTS", "002")
    pf = _detail(client, rec_id)["edr_preflight"]
    assert pf["would_execute"] is False and "not in SOAR_EDR_AGENTS" in pf["reason"]
    monkeypatch.setenv("SOAR_EDR_AGENTS", "001,002")
    monkeypatch.setenv("SOAR_EDR_LIVE_RESPONSE_ENABLED", "false")
    pf = _detail(client, rec_id)["edr_preflight"]
    assert pf["would_execute"] is False and pf["eligible"] is True and pf["reason"].startswith("EDR live response is OFF")


def test_protected_target_is_reported_without_listing_the_infrastructure(client, live_env):
    _, rec_id = _live_case(GATEWAY_IP)
    _escalate(client, rec_id)
    pf = _detail(client, rec_id)["edr_preflight"]
    assert pf["would_execute"] is False and "SOAR_EDR_NEVER_BLOCK" in pf["reason"]
    assert "198.18.0.0" not in str(pf)


def test_l1_does_not_get_the_preflight(client, live_env):
    _, rec_id = _live_case("198.51.100.83")
    assert "edr_preflight" not in _detail(client, rec_id, who="soc_l1")


def test_edr_status_for_l2_only_with_read_only_probe(client, live_env):
    approval_id, rec_id = _live_case("198.51.100.84")
    _escalate_and_approve(client, approval_id, rec_id)
    assert client.get("/api/v1/edr/status", headers=_auth(client, "soc_l1")).status_code == 403
    l2 = _auth(client, "soc_l2")
    d = client.get("/api/v1/edr/status", headers=l2).json()
    assert d["live"] is True and d["agents_in_scope"] == ["001", "002"] and d["protected_networks"] == 2
    assert GATEWAY_IP not in str(d) and "198.18.0.0" not in str(d), "never-block ranges are counted, not listed"
    ex = next(x for x in d["executions"] if x["recommendation_id"] == rec_id)
    assert ex["state"] == "SUBMITTED" and ex["in_force"] is True and ex["ip"] == "198.51.100.84"
    assert "probe" not in d
    calls_before = len(live_env.calls)
    p = client.get("/api/v1/edr/status?probe=1", headers=l2).json()["probe"]
    assert p["status"] == "OK" and {a["name"] for a in p["agents"]} == {"web01", "dc01"} and p["missing"] == []
    assert len(live_env.calls) == calls_before, "the probe sends no active response"


def test_probe_failure_is_reported_without_details(monkeypatch):
    class Down:
        def health(self):
            return {"status": "DOWN", "detail": "https://<manager-host>:55000 unreachable"}
    monkeypatch.setenv("WAZUH_API_ENABLED", "true")
    out = lb.status_summary(type("S", (), {"list_recommendations": lambda self, **k: []})(), probe=True, api=Down())
    assert out["probe"] == {"status": "DOWN"}
    monkeypatch.setenv("WAZUH_API_ENABLED", "false")
    out = lb.status_summary(type("S", (), {"list_recommendations": lambda self, **k: []})(), probe=True, api=Down())
    assert out["probe"] == {"status": "DISABLED"}


def test_console_shows_preflight_confirms_real_block_and_offers_status():
    js = (WEB / "soc1.js").read_text(encoding="utf-8")
    assert "edrPreflightHtml(rec.edr_preflight)" in js and "window.toggleEdrStatus" in js
    assert "pf && pf.would_execute && !confirm(" in js, "a real block is confirmed with its target"
    assert "/api/v1/edr/status" in js and "data-edr-probe" in js


# ── VM 2026-12-03 (Wazuh 4.14.11): GET /agents with the former `select=` list returned HTTP 400 ───────────────────
def test_list_agents_sends_no_field_selection_and_errors_carry_wazuh_reason():
    from soar.edr.wazuh_client import WazuhApiError, WazuhHttpClient
    seen = []

    def transport(method, url, headers=None, json=None, timeout=None, verify=True, auth=None):
        seen.append((method, url))
        if url.endswith("/security/user/authenticate"):
            return {"status": 200, "json": {"data": {"token": "t"}}}
        if "select=" in url:  # what the real 4.14.11 manager did
            return {"status": 400, "json": {"title": "Bad Request", "detail": "Invalid field found {'os'}"}}
        if "/agents?" in url and "agents_list" not in url:
            return {"status": 200, "json": {"data": {"affected_items": [AGENT, DC01]}}}
        return {"status": 400, "json": {"title": "Bad Request", "detail": "unexpected path"}}

    api = WazuhHttpClient(base_url="https://manager.example.test:55000", username="u", password="p",
                          transport=transport, enabled=True)
    assert [a["name"] for a in api.list_agents(limit=100)] == ["web01", "dc01"]
    assert all("select=" not in u for _, u in seen)
    with pytest.raises(WazuhApiError, match=r"400: Bad Request unexpected path"):
        api._call("GET", "/nope")
