"""
Static contract checks for the SOC console (soc_dashboard/web/soc1.html): UI-01 (simulator durability is stated, not
the false "durable PostgreSQL queue" text), UI-02 (approval errors name the real approver roles and survive a null
response), UI-03 (WebSocket resumes from a cursor with backoff instead of since=0), ADR-34 (AI Usage view wired to
/api/v1/ai/usage) and no placeholder SHA-256 shown as a manifest hash. The JavaScript itself is syntax-checked with
`node --check` when node is available.
"""

from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

import pytest
from starlette.testclient import TestClient

ROOT = Path(__file__).resolve().parents[1]
HTML = (ROOT / "soc_dashboard/web/soc1.html").read_text(encoding="utf-8")
SCRIPT = re.findall(r"<script(?![^>]*\bsrc=)[^>]*>(.*?)</script>", HTML, re.S)[0]


def test_ui01_simulator_text_and_badge():
    assert "into the durable PostgreSQL queue" not in HTML
    assert 'id="sim-result-badge"' in HTML and "NON-DURABLE" in SCRIPT


def test_ui01_simulate_response_declares_non_durable(monkeypatch):
    from soc_dashboard import server
    monkeypatch.setattr(server.service.orchestrator, "process_raw_alert",
                        lambda *a, **k: type("R", (), {"alert": {}, "ai_analysis": {}, "recommendation": None,
                                                       "to_dict": lambda self: {}})())
    r = TestClient(server.app, raise_server_exceptions=False).post("/api/v1/alerts/simulate", json={"scenario": "sqli"})
    if r.status_code in (401, 403):
        pytest.skip("simulate requires an authenticated role in this configuration")
    body = r.json()
    assert r.status_code == 200 and body["durable"] is False and body["provenance"] == "simulation"


def test_ui02_approval_messages():
    assert "TIER2_SENIOR_ANALYST / SUPER_ADMIN" not in SCRIPT  # SUPER_ADMIN has no approval.approve
    assert "SENIOR_SOC_ANALYST and SOC_MANAGER" in SCRIPT
    block = SCRIPT[SCRIPT.index("window.triggerApprovalDecision"):SCRIPT.index("async function loadApprovals")]
    assert block.index("if (!res)") < block.index("res.status === 403")


def test_ui03_websocket_cursor_and_backoff():
    assert "since=0" not in SCRIPT
    assert "since=${appState.wsCursor}" in SCRIPT
    assert "ev.event_id <= appState.wsCursor" in SCRIPT and "Math.pow(2, appState.wsRetry)" in SCRIPT
    assert "history-sync-required" in SCRIPT


def test_no_placeholder_manifest_hash():
    assert "b3c2431a" not in HTML


def test_ai_usage_view_wired():
    assert 'id="view-ai-usage"' in HTML and 'data-view="ai-usage"' in HTML
    assert "viewId === 'ai-usage') loadAiUsage()" in SCRIPT
    assert "/api/v1/ai/usage?days=" in SCRIPT


@pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
def test_console_script_parses(tmp_path):
    js = tmp_path / "soc1.js"
    js.write_text(SCRIPT, encoding="utf-8")
    proc = subprocess.run(["node", "--check", str(js)], capture_output=True, text=True, timeout=60)
    assert proc.returncode == 0, proc.stderr[-1000:]


def test_incidents_view_wired_and_escaped():
    """COR-01: the view is reachable from the sidebar and both analyst workspaces, calls the API and escapes every
    server value it renders (incident data contains attacker-controlled strings)."""
    assert 'id="view-incidents"' in HTML and 'data-view="incidents"' in HTML
    assert SCRIPT.count('{ id: "incidents", label: "Incidents & Attack Chains"') == 2
    assert "viewId === 'incidents') loadIncidents()" in SCRIPT
    assert "/api/v1/incidents?" in SCRIPT
    block = SCRIPT[SCRIPT.index("function renderIncidentDetail"):SCRIPT.index("function fmtInt(n)")]
    for field in ("l.value", "t.description", "st.tactic", "f.detail", "inc.incident_id"):
        assert f"${{esc({field})}}" in block, field
    assert "Math.random" not in block  # no client-side fabrication


def test_stream_badge_is_not_a_provenance_label():
    """The WebSocket pill must not say LIVE (reserved for authenticated live data provenance)."""
    assert "wsl.textContent = 'LIVE'" not in SCRIPT and "wsl.textContent = 'REALTIME'" in SCRIPT


def test_wazuh_badge_is_evidence_based_not_static():
    """UI-06: the header badge said 'NOT CONNECTED (SIMULATED)' forever; it must come from /api/v1/integrations/health."""
    assert "WAZUH: NOT CONNECTED (SIMULATED)" not in HTML
    assert "async function refreshWazuhBadge" in SCRIPT and "setInterval(refreshWazuhBadge" in SCRIPT
    block = SCRIPT[SCRIPT.index("async function refreshWazuhBadge"):SCRIPT.index("setInterval(refreshWazuhBadge")]
    assert "/api/v1/integrations/health" in block and "RECEIVING" in block


def test_l1_kpis_come_from_server_metrics_and_rerender_after_load():
    """UI-07: the L1 KPI cards were only rendered before data arrived (always 0) and 'Open Cases' counted every alert."""
    block = SCRIPT[SCRIPT.index("function renderMyDashboard"):SCRIPT.index("/* THEME TOGGLE */")]
    assert "appState.metrics" in block and "sc.NEW" in block and "m.pending_approvals" in block
    assert "renderCasesView();\r\n      renderMyDashboard();" in SCRIPT or "renderCasesView();\n      renderMyDashboard();" in SCRIPT
    assert 'id="l1-kpi-escalations"' in HTML


def test_queue_shows_full_ids_and_honest_window():
    assert "recommendation_id.substring(0, 16)" not in SCRIPT
    assert "limit=500" in SCRIPT and "most recent of" in SCRIPT


def test_command_palette_wired_and_escaped():
    """UI-08: Ctrl+K / '/' palette; alert fields are attacker-controlled, so every rendered value goes through esc()."""
    assert 'id="cmdk"' in HTML and 'role="listbox"' in HTML
    block = SCRIPT[SCRIPT.index("const cmdk = {"):SCRIPT.index("/* UI-06")]
    assert "e.key.toLowerCase() === 'k'" in block and "ArrowDown" in block and "Escape" in block
    hl = block[block.index("function cmdkHighlight"):block.index("function cmdkPages")]
    assert hl.count("esc(") == 4 and "innerHTML" not in hl
    assert "selectAndInvestigate(it.rec.recommendation_id)" in block


def test_command_palette_markup_precedes_the_script():
    """Found in a real browser: markup placed after the inline script made $('cmdk') null, so Ctrl+K did nothing."""
    assert HTML.index('id="cmdk"') < HTML.index("const cmdk = {")
