"""
BLOCK-FIRST-01 (owner 2026-12-07, during the live S4 run): "tất cả mức độ high trở lên đều được chặn hết kể cả khuyến
nghị của ai là giám sát hay điều tra đều có thể chặn trước rồi điều tra sau".

With SOAR_BLOCK_MIN_SEVERITY=HIGH a HIGH/CRITICAL alert with a blockable source IP gets a BLOCK proposal of that IP,
even when the contract/AI said MONITOR or INVESTIGATE (seen live: Hydra rule 31151 HIGH proposed only INVESTIGATE), and
the EDR gateway accepts its rule although it is outside SOAR_EDR_RULE_IDS. Unchanged: the proposal waits for a human
requester and a different approver; protected IPs, MEDIUM alerts and the default (variable unset) never qualify.
Hermetic; addresses are RFC 5737.
"""
from __future__ import annotations

import uuid

import pytest

from soar.edr import live_bridge as lb
from soc_dashboard.server import service

ATTACKER = "198.51.100.66"
GATEWAY = "203.0.113.1"


@pytest.fixture()
def edr_env(monkeypatch):
    for k, v in {"SOAR_EDR_AGENTS": "001,002", "SOAR_EDR_RULE_IDS": "100120", "SOAR_EDR_NEVER_BLOCK": GATEWAY}.items():
        monkeypatch.setenv(k, v)
    monkeypatch.delenv("SOAR_INTERNAL_CIDRS", raising=False)
    monkeypatch.delenv("SOAR_BLOCK_MIN_SEVERITY", raising=False)
    import soar.hybrid_rag as hr
    monkeypatch.setattr(hr, "load_chroma_chunks", lambda *a, **k: [])
    return monkeypatch


def _hydra_31151(ip=ATTACKER, level=10):
    a = {"id": f"bf01-{uuid.uuid4().hex[:10]}", "timestamp": "2026-12-07T14:06:29Z", "source_mode": "live",
         "rule": {"id": "31151", "level": level, "description": "Multiple web server 400 error codes from same source ip.",
                  "groups": ["web", "accesslog", "web_scan", "recon"]},
         "agent": {"id": "001", "name": "web01"},
         "data": {"srcip": ip, "url": "/login.php", "id": "403", "user_agent": "Mozilla/5.0 (Hydra)"}}
    res = service.orchestrator.process_raw_alert(a, source="wazuh", is_mock=False)
    rec = service.orchestrator.recommendation_store.get_by_alert_id(a["id"])
    return res, rec


def test_off_by_default_keeps_the_contract_action(edr_env):
    res, rec = _hydra_31151()
    assert rec["severity"] in ("HIGH", "CRITICAL")
    assert (res.approval_request or {}).get("action") != "BLOCK"


def test_high_alert_proposes_block_of_the_source_first(edr_env):
    edr_env.setenv("SOAR_BLOCK_MIN_SEVERITY", "HIGH")
    res, rec = _hydra_31151()
    apr = res.approval_request
    assert apr["action"] == "BLOCK" and apr["target"] == ATTACKER
    assert "Chặn trước, điều tra sau" in apr["reason"]
    assert apr.get("executed") is False and apr["status"] == "PENDING"


def test_gateway_accepts_the_rule_only_through_the_policy_and_still_needs_a_human_requester(edr_env):
    edr_env.setenv("SOAR_BLOCK_MIN_SEVERITY", "HIGH")
    res, rec = _hydra_31151()
    apr = {**(res.approval_request or {}), "status": "APPROVED"}
    ok, why, _ = lb.eligibility(apr, rec)  # system-created proposal: no human requester yet
    assert not ok and "human requester" in why
    ok, why, ctx = lb.eligibility({**apr, "requested_by": "soc_l1"}, rec)
    assert ok, why
    assert ctx["rule_id"] == "31151" and ctx["ip"] == ATTACKER
    edr_env.delenv("SOAR_BLOCK_MIN_SEVERITY")
    ok, why, _ = lb.eligibility({**apr, "requested_by": "soc_l1"}, rec)
    assert not ok and "SOAR_EDR_RULE_IDS" in why


def test_protected_ip_and_medium_alerts_never_qualify(edr_env):
    edr_env.setenv("SOAR_BLOCK_MIN_SEVERITY", "HIGH")
    res, _ = _hydra_31151(ip=GATEWAY)
    assert (res.approval_request or {}).get("action") != "BLOCK"
    assert not lb.block_first_applies("MEDIUM", ATTACKER)
    assert lb.block_first_applies("CRITICAL", ATTACKER)
    edr_env.setenv("SOAR_INTERNAL_CIDRS", "198.51.100.0/24")
    assert not lb.block_first_applies("HIGH", ATTACKER)


@pytest.mark.parametrize("value", ["", "medium", "nonsense"])
def test_only_high_or_critical_turn_the_policy_on(edr_env, value):
    edr_env.setenv("SOAR_BLOCK_MIN_SEVERITY", value)
    assert lb.block_first_min_severity() is None and not lb.block_first_applies("CRITICAL", ATTACKER)


def test_critical_floor_leaves_high_alerts_unchanged(edr_env):
    edr_env.setenv("SOAR_BLOCK_MIN_SEVERITY", "CRITICAL")
    assert not lb.block_first_applies("HIGH", ATTACKER) and lb.block_first_applies("CRITICAL", ATTACKER)
