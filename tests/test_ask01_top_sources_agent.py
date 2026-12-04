"""ASK-01: 'Which IP attacks the most?' can be asked to the L1, L2 and admin agents (read-only, live data)."""
from __future__ import annotations

import pytest

from tests.test_agent_core import _ident, _ingest, _runtime  # noqa: F401


@pytest.fixture(autouse=True)
def _no_llm(monkeypatch):
    monkeypatch.setenv("SOAR_AGENT_LLM_ENABLED", "false")


@pytest.mark.parametrize("role", ["SOC_ANALYST_L1", "SENIOR_SOC_ANALYST", "SUPER_ADMIN"])
def test_top_attacking_ip_is_answered_for_l1_l2_and_admin(role, tmp_path):
    from soar.agents import AgentRuntime
    from soar.agents.tools import Ports
    from soar.orchestrator import SOAROrchestrator
    from soar.recommendation.store import RecommendationStore
    from tests.test_agent_core import _alert
    store = RecommendationStore(tmp_path / "r.db")  # isolated: the shared test DB holds other tests' IPs
    orch = SOAROrchestrator(recommendation_store=store, live_enrichment_enabled=False)
    hot = "198.51.100.231"
    for i in range(4):
        orch.process_raw_alert(_alert(src=hot, ts=f"2026-12-01T09:0{i}:00Z", level=10), source="wazuh", is_mock=False)
    orch.process_raw_alert(_alert(src="198.51.100.232", level=10), source="wazuh", is_mock=False)
    rt = AgentRuntime(Ports(recommendation_store=store, live_only=False))
    out = rt.handle(_ident(role), "IP nào tấn công nhiều nhất 30 ngày qua?")
    assert out["task"]["id"] == "top_sources", out["task"]
    call = next(c for c in out["tool_calls"] if c["tool"] == "alert.top_sources")
    assert call["status"] == "SUCCESS" and call["arguments"]["days"] == 30
    top = out["analysis"]["metrics"]["top_sources"]
    assert top[0]["src_ip"] == hot and top[0]["alerts"] == 4 and top[1]["alerts"] == 1
    facts = [f["text"] for f in out["analysis"]["findings"] if f["kind"] == "FACT"]
    assert any(hot in t for t in facts) and out["executed"] is False
    assert all(r.get("executed") is False for r in out["analysis"]["recommendations"])


def test_question_variants_route_to_top_sources():
    from soar.agents.profiles import PROFILES
    from soar.agents.runtime import plan_request
    for q in ("Top IP tấn công hôm nay", "ip nào tấn công nhiều nhất", "nguồn tấn công nhiều nhất tuần này"):
        for pid in ("soc_l1", "soc_l2", "admin"):
            assert plan_request(PROFILES[pid], q, None).task == "top_sources", (pid, q)


def test_admin_without_alert_permission_gets_a_gap_not_data():
    out = _runtime().handle(_ident("SOAR_ADMINISTRATOR"), "IP nào tấn công nhiều nhất?")
    call = next(c for c in out["tool_calls"] if c["tool"] == "alert.top_sources")
    if call["status"] == "DENIED":
        assert any(f["kind"] == "GAP" for f in out["analysis"]["findings"])
