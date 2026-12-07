"""
TRACE-01 — deep investigation trace of the SOC L2 agent (tool investigation.trace, analytics task "trace").

Hermetic: alerts go through the real pipeline (service.orchestrator.process_raw_alert, source_mode live) into the
isolated test stores; SOAR_AGENT_LLM_ENABLED=false; ChromaDB is monkeypatched; Neo4j is never contacted. Only
documentation address ranges (RFC 5737) are used; every test uses its own date, hosts and users.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

import pytest

from soar.agents import PROFILES, AgentRuntime, Identity
from soar.agents import tools as agent_tools
from soar.agents.tools import Ports, run_tool
from soc_dashboard.server import service

L1, L2 = PROFILES["soc_l1"], PROFILES["soc_l2"]
RECON = {"id": ["T1595"], "tactic": ["Reconnaissance"]}
INITIAL = {"id": ["T1190"], "tactic": ["Initial Access"]}
EXEC = {"id": ["T1059"], "tactic": ["Execution"]}
CRED = {"id": ["T1110"], "tactic": ["Credential Access"]}


def _u(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex[:8]}"


def _ts(base: str, minutes: int) -> str:
    dt = datetime.fromisoformat(base.replace("Z", "+00:00")) + timedelta(minutes=minutes)
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _ingest(*, src, host, ts, user=None, mitre=CRED, rule_id="5712", level=10, desc="sshd: brute force"):
    data = {"srcip": src} if src else {}
    if user:
        data["dstuser"] = user
    rule = {"id": rule_id, "level": level, "description": desc, "mitre": mitre}
    a = {"id": _u("trace"), "timestamp": ts, "source_mode": "live", "rule": rule,
         "agent": {"id": "001", "name": host, "ip": "192.0.2.10"}, "data": data}
    service.orchestrator.process_raw_alert(a, source="wazuh", is_mock=False)
    return a["id"]


def _perms(*roles):
    from soar.iam.permission_catalog import DEFAULT_ROLES_DEFINITIONS
    out = set()
    for r in roles:
        out |= set(DEFAULT_ROLES_DEFINITIONS[r]["permissions"])
    return out


def _ports():
    from soc_dashboard.server import console_live_only
    return Ports(recommendation_store=service.orchestrator.recommendation_store, live_only=console_live_only())


def _trace(alert_id, **kw):
    r = run_tool(L2, "investigation.trace", {"alert_id": alert_id, **kw}, _perms("SENIOR_SOC_ANALYST"), _ports(), ref="T1")
    assert r.status == "SUCCESS", r.error
    return r.output


@pytest.fixture(autouse=True)
def _hermetic(monkeypatch):
    monkeypatch.setenv("SOAR_AGENT_LLM_ENABLED", "false")
    import soar.hybrid_rag as hr
    monkeypatch.setattr(hr, "load_chroma_chunks", lambda *a, **k: [])


def _campaign(base):
    """IP → web host (recon, initial access) → user seen on web → same user on a second host (execution)."""
    src, web, app, user = "198.51.100.71", _u("tr-web"), _u("tr-app"), _u("tr-user")
    a1 = _ingest(src=src, host=web, ts=_ts(base, 0), mitre=RECON, rule_id="100206", desc="WAF scanner")
    a2 = _ingest(src=src, host=web, ts=_ts(base, 5), mitre=INITIAL, rule_id="100201", desc="WAF SQL injection", user=user)
    a3 = _ingest(src=None, host=app, ts=_ts(base, 30), mitre=EXEC, rule_id="92052", desc="suspicious shell", user=user)
    return {"src": src, "web": web, "app": app, "user": user, "ids": (a1, a2, a3)}


def test_trace_pivots_through_user_to_second_host_with_ordered_chain():
    c = _campaign("2026-11-21T03:00:00Z")
    out = _trace(c["ids"][0])
    traced = {t["alert_id"]: t for t in out["timeline"]}
    assert set(c["ids"]) <= set(traced)
    assert traced[c["ids"][0]]["hop"] == 0 and traced[c["ids"][1]]["hop"] == 1
    # the app host has no shared IP/host with the seed: reached only through the user found at hop 1
    assert traced[c["ids"][2]]["hop"] == 2 and traced[c["ids"][2]]["via"] == {"type": "user", "value": c["user"]}
    assert [s["tactic"] for s in out["kill_chain"]] == ["Reconnaissance", "Initial Access", "Execution"]
    assert out["chain_in_attack_order"] is True
    assert out["earliest"]["alert_id"] == c["ids"][0] and out["span_seconds"] == 30 * 60
    assert {h["host"] for h in out["hosts"]} == {c["web"], c["app"]}
    assert any(q["entity"] == {"type": "host", "value": c["app"]} for q in out["follow_up_queries"])


def test_hop_limit_one_stops_before_the_second_host():
    c = _campaign("2026-11-21T06:00:00Z")
    out = _trace(c["ids"][0], hops=1)
    assert c["ids"][2] not in {t["alert_id"] for t in out["timeline"]}
    assert out["max_hop_reached"] == 1


def test_time_window_excludes_far_alerts():
    base, src, host = "2026-11-21T09:00:00Z", "198.51.100.72", _u("tr-win")
    seed = _ingest(src=src, host=host, ts=_ts(base, 0))
    far = _ingest(src=src, host=host, ts=_ts(base, 60 * 24 * 5))  # 5 days later
    out = _trace(seed, window_hours=24)
    assert far not in {t["alert_id"] for t in out["timeline"]}


def test_hub_entity_is_recorded_not_pivoted(monkeypatch):
    monkeypatch.setattr(agent_tools, "TRACE_HUB_LIMIT", 2)
    base, src, hub = "2026-11-21T12:00:00Z", "198.51.100.73", _u("tr-hub")
    seed = _ingest(src=src, host=hub, ts=_ts(base, 0))
    others = [_ingest(src=f"198.51.100.{80 + i}", host=hub, ts=_ts(base, 2 + i)) for i in range(3)]
    out = _trace(seed)
    hub_ent = next(e for e in out["entities"] if e["type"] == "host" and e["value"] == hub)
    assert hub_ent["hub"] is True and hub_ent["alerts"] == 4
    # the other sources only share the busy host: none of them is pulled into the trace (alerts of other test
    # modules may still link through the seed IP, so the total count is not asserted)
    assert not set(others) & {t["alert_id"] for t in out["timeline"]}
    assert any("phổ biến" in lim for lim in out["limitations"])


def test_single_shared_entity_is_a_weak_link():
    base, src = "2026-11-21T15:00:00Z", "198.51.100.74"
    seed = _ingest(src=src, host=_u("tr-a"), ts=_ts(base, 0))
    other = _ingest(src=src, host=_u("tr-b"), ts=_ts(base, 3))
    out = _trace(seed)
    link = next(t for t in out["timeline"] if t["alert_id"] == other)
    assert link["link_strength"] == "weak" and out["weak_links"] >= 1


def test_trace_tool_is_l2_only_and_needs_investigation_permission():
    aid = _ingest(src="198.51.100.75", host=_u("tr-l1"), ts="2026-11-21T18:00:00Z")
    r = run_tool(L1, "investigation.trace", {"alert_id": aid}, _perms("SOC_ANALYST_L1"), _ports())
    assert r.status == "DENIED"
    r = run_tool(L2, "investigation.trace", {"alert_id": aid}, {"alert.view"}, _ports())
    assert r.status == "DENIED" and "investigation.execute" in r.error
    r = run_tool(L2, "investigation.trace", {"alert_id": "bad id with spaces"}, _perms("SENIOR_SOC_ANALYST"), _ports())
    assert r.status == "ERROR"


def test_l2_agent_trace_answer_is_grounded_and_advisory():
    c = _campaign("2026-11-22T03:00:00Z")
    ident = Identity(user_id="u-trace", username="trace-l2", roles=["SENIOR_SOC_ANALYST"],
                     permissions=_perms("SENIOR_SOC_ANALYST"))
    out = AgentRuntime(_ports()).handle(ident, "Truy vết sâu alert này: kẻ tấn công đã đi tới đâu?",
                                        context={"alert_id": c["ids"][0]})
    assert out["task"]["id"] == "trace"
    a = out["analysis"]
    assert a["trace"]["alerts_traced"] >= 3 and a["hunting"]
    facts = " ".join(f["text"] for f in a["findings"] if f["kind"] == "FACT")
    assert c["app"] in facts and "Reconnaissance → Initial Access → Execution" in facts
    hyps = " ".join(f["text"] for f in a["findings"] if f["kind"] == "HYPOTHESIS")
    assert "chuỗi tấn công đa giai đoạn" in hyps
    # no lateral movement was detected: it is listed as not observed, never asserted as a fact
    assert any(x.startswith("Lateral movement") for x in a["not_observed"])
    assert "lateral" not in facts.lower()
    assert all(r["executed"] is False for r in a["recommendations"])
    assert any(t["tool"] == "investigation.trace" and t["status"] == "SUCCESS" for t in out["tool_calls"])


def test_investigate_reports_scope_the_one_hop_incident_misses():
    """TRACE-02: 'điều tra' also reads the trace. The second host acts 3 h later (a slow attacker): beyond the 30-min
    incident correlation window, reached by the trace through the user, and reported as scope."""
    base, src, web, app, user = "2026-11-24T03:00:00Z", "198.51.100.77", _u("tr-web"), _u("tr-app"), _u("tr-user")
    seed = _ingest(src=src, host=web, ts=_ts(base, 0), mitre=RECON, rule_id="100206", desc="WAF scanner")
    _ingest(src=src, host=web, ts=_ts(base, 5), mitre=INITIAL, rule_id="100201", desc="WAF SQL injection", user=user)
    _ingest(src=None, host=app, ts=_ts(base, 180), mitre=EXEC, rule_id="92052", desc="suspicious shell", user=user)
    c = {"app": app, "ids": (seed,)}
    ident = Identity(user_id="u-trace2", username="trace2-l2", roles=["SENIOR_SOC_ANALYST"],
                     permissions=_perms("SENIOR_SOC_ANALYST"))
    out = AgentRuntime(_ports()).handle(ident, "Điều tra sự cố của alert này", context={"alert_id": c["ids"][0]})
    assert out["task"]["id"] == "investigate"
    a = out["analysis"]
    assert any(t["tool"] == "investigation.trace" for t in out["tool_calls"])
    facts = [f["text"] for f in a["findings"] if f["kind"] == "FACT"]
    assert any(c["app"] in t and "ngoài sự cố" in t for t in facts)
    assert a["trace"]["alerts_traced"] >= 3


def test_investigate_of_isolated_alert_adds_no_trace_noise():
    aid = _ingest(src="198.51.100.76", host=_u("tr-solo"), ts="2026-11-24T09:00:00Z", user=_u("tr-solo-user"))
    ident = Identity(user_id="u-trace3", username="trace3-l2", roles=["SENIOR_SOC_ANALYST"],
                     permissions=_perms("SENIOR_SOC_ANALYST"))
    out = AgentRuntime(_ports()).handle(ident, "Điều tra sự cố của alert này", context={"alert_id": aid})
    assert "trace" not in out["analysis"]
    assert not any("Truy vết nhiều bước" in f["text"] for f in out["analysis"]["findings"])
