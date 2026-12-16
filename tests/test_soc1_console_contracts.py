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
from console_source import console_css, console_markup, console_script, console_source  # MAINT-01 split

HTML = console_source()
MARKUP = console_markup()
SCRIPT = console_script()


def test_ui01_simulator_text_and_badge():
    assert "into the durable PostgreSQL queue" not in HTML
    assert 'id="sim-result-badge"' in HTML and "NON-DURABLE" in SCRIPT


def test_ui01_simulate_response_declares_non_durable(monkeypatch):
    from soc_dashboard import server
    monkeypatch.setattr(server.service.orchestrator, "process_raw_alert",
                        lambda *a, **k: type("R", (), {"alert": {}, "ai_analysis": {}, "recommendation": None,
                                                       "to_dict": lambda self: {}})())
    from iam_test_support import login_client
    client = TestClient(server.app, raise_server_exceptions=False)
    login_client(client, "admin")  # simulate needs telemetry.replay (RBAC-LP-01)
    r = client.post("/api/v1/alerts/simulate", json={"scenario": "sqli"})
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
    assert MARKUP.index('id="cmdk"') < MARKUP.index('<script src="/soc1.js"></script>')
    assert "<script>" not in MARKUP, "console logic lives in soc1.js (MAINT-01)"


def _v3_css() -> str:
    css = console_css()
    return css[css.index("/* === soc-design-v3 === */"):]


def test_design_v3_tokens_and_rules():
    """UI v3: brief palette, four separate colour families, no fabricated values, simulation visibly different,
    typed reasons for decisions, no execute control anywhere."""
    css = _v3_css()
    assert '<style id="soc-design-v2">' not in HTML
    for tok in ("--bg-app:#111827", "--bg-sidebar:#0B1220", "--bg-panel:#1E293B", "--bg-card:#263449",
                "--sev-critical-solid:#EF4444", "--sev-high-solid:#F97316", "--sev-medium-solid:#EAB308",
                "--sev-low-solid:#38BDF8", "--health-ok:#10B981", "--accent-purple:#A855F7"):
        assert tok in css, tok
    # Low severity must not share the Healthy colour; workflow tokens are not severity tokens.
    assert "--sev-low-solid:#38BDF8" in css and "--health-ok:#10B981" in css
    for wf in ("--wf-new", "--wf-ack", "--wf-review", "--wf-escalated", "--wf-resolved", "--wf-pending", "--wf-rejected"):
        assert wf + ":" in css, wf
    assert "r.risk_score || 50" not in SCRIPT
    assert "chip-sim" in SCRIPT and "isLive(r)" in SCRIPT
    assert "Audited decision by analyst via Enterprise SOC Console" not in SCRIPT
    assert "askDecisionReason" in SCRIPT and 'id="decision-dialog"' in HTML
    assert not re.search(r">\s*(Execute|Block now|Isolate now)\s*<", HTML, re.I)


def test_v3_removes_fabricated_values():
    """The investigation showed a hard-coded all-green PIPELINE strip, pre-ticked SOP tasks, a default host
    'ecommerce-prod', a default attack 'SQL Injection' and approval 'PENDING' when no proposal existed."""
    assert "RECOMMENDATION_CREATED &check;" not in SCRIPT
    assert "Triage alert headers and source IP" not in SCRIPT
    assert "'ecommerce-prod'" not in SCRIPT
    assert "rec.attack_type || 'SQL Injection'" not in SCRIPT
    assert "rec.approval ? rec.approval.status : 'PENDING'" not in SCRIPT
    assert "noData(" in SCRIPT and "Not available" in SCRIPT


def test_v3_l1_actions_and_ai_degraded():
    assert "window.escalateRec" in SCRIPT and "status: 'ESCALATED'" in SCRIPT
    assert "Approve Action (Senior Analyst)" not in HTML
    # Real ai_mode values from soar/orchestrator.py must map to the AI DEGRADED badge.
    assert "rule_based|degraded|offline|deterministic|failed" in SCRIPT and ">AI DEGRADED<" in SCRIPT
    assert "ADVISORY ONLY — executed: false" in HTML


def test_v3_dashboard_widgets_and_states():
    for wid in ("l1-timeline", "l1-sevdist", "l1-attacktypes", "l1-latency", "l1-aihealth", "l1-recent",
                "l1-bursts", "l1-attackers", "l1-next", "l1-kpi-crithigh", "queue-error", "l1-error"):
        assert f'id="{wid}"' in HTML, wid
    assert "appState.loadError" in SCRIPT and "q-skel" in SCRIPT and 'body[data-ws="closed"] .ws-banner' in HTML
    assert "document.body.dataset.ws = 'closed'" in SCRIPT


def test_queue_bursts_and_escaping():
    block = SCRIPT[SCRIPT.index("function buildBursts"):SCRIPT.index("(function wireQueue()")]
    assert "gapMs = 120000" in block and "minSize = 3" in block
    for tpl in ("${esc(r.host", "${esc(shortAttack(r.attack_type))}", "${esc(r.source_ip"):
        assert tpl in block, tpl


def test_approver_column_never_shows_the_requester():
    """Four-Eyes display bug: the APPROVER column fell back to requested_by (showed system:orchestrator as approver)."""
    assert "a.approver || a.requested_by" not in SCRIPT
    assert "a.approver || (st === 'EXPIRED'" in SCRIPT  # APR-03: no decider shown as pending/expired, never the requester


def _luminance(hex6: str) -> float:
    c = [int(hex6[i:i + 2], 16) / 255 for i in (1, 3, 5)]
    c = [x / 12.92 if x <= 0.03928 else ((x + 0.055) / 1.055) ** 2.4 for x in c]
    return 0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2]


def test_design_v3_text_tokens_meet_wcag_aa_in_both_themes():
    """Text tokens >= 4.5:1 on every resting content surface; sidebar text on the sidebar (dark in both themes).
    Solid brief colours (--*-solid, --accent-*) are fills for bars/dots and are not used as body text."""
    css = _v3_css()
    content_fg = ["--text-primary", "--text-secondary", "--text-tertiary", "--text-main", "--text-muted", "--text-faint",
                  "--blue-accent", "--purple-intel", "--ai", "--mitre", "--live", "--sim",
                  "--sev-critical", "--sev-high", "--sev-medium", "--sev-low",
                  "--wf-new", "--wf-ack", "--wf-review", "--wf-escalated", "--wf-resolved", "--wf-dismissed",
                  "--wf-pending", "--wf-rejected", "--status-ok", "--status-warn", "--status-err", "--status-neutral"]
    content_bg = ["--bg-app", "--bg-header", "--bg-panel", "--bg-card", "--bg-card-hover", "--bg-base", "--bg-surface",
                  "--bg-elevated", "--bg-active"]
    base = None
    for selector in (":root", '[data-theme="light"]'):
        i = css.index(selector)
        tokens = dict(re.findall(r"(--[\w-]+)\s*:\s*(#[0-9a-fA-F]{6})", css[css.index("{", i):css.index("}", i)]))
        if base is None:
            base = tokens
        tokens = {**base, **tokens}
        for fg in content_fg:
            for bg in content_bg:
                hi, lo = sorted((_luminance(tokens[fg]), _luminance(tokens[bg])), reverse=True)
                assert (hi + 0.05) / (lo + 0.05) >= 4.5, (selector, fg, tokens[fg], bg, tokens[bg])
        for fg in ("--nav-text", "--nav-group", "--nav-active"):
            hi, lo = sorted((_luminance(tokens[fg]), _luminance(tokens["--nav-bg"])), reverse=True)
            assert (hi + 0.05) / (lo + 0.05) >= 4.5, (selector, fg)


def test_realtime_events_do_not_download_the_whole_list():
    """OPT-01/02: ingest events (new-alert + analysis-completed, published together) fetch only the newest page;
    status changes are applied from the event payload; only resyncs reload all 500 summaries."""
    assert "ev.type === 'new-alert' || ev.type === 'analysis-completed'" in SCRIPT
    assert "applyRecUpdate(ev)" in SCRIPT and "function applyRecUpdate" in SCRIPT
    assert "limit=50" in SCRIPT and "WS_MODE_RANK" in SCRIPT
    block = SCRIPT[SCRIPT.index("function applyRecUpdate"):SCRIPT.index("function applyRecUpdate") + 400]
    assert "loadAllData" not in block and "apiFetch" not in block


def test_wf01_console_mirrors_workflow_guard():
    """WF-01: status pills locked while an escalated approval is pending; backend `detail` shown on 400/409;
    a failed task update is reported and re-synced instead of being silent."""
    from console_source import console_script
    src = console_script()
    assert "awaitingDecision" in src and "system:orchestrator" in src
    assert "async function apiErrorDetail(res)" in src
    toggle = src[src.index("window.toggleTaskState"):src.index("/* ADD NOTE */")]
    assert "if (!res.ok) throw new Error(await apiErrorDetail(res))" in toggle
    change = src[src.index("window.changeRecStatus"):src.index("async function apiErrorDetail")]
    assert "apiErrorDetail(res)" in change and "res.status);" not in change


def test_wf02_status_row_offers_next_steps_not_setters():
    """WF-02: the header showed every status as a filter-looking pill that set it in one click (also back to NEW);
    now the current status plus the valid next steps, and closing needs a reason (>= 10 characters)."""
    from console_source import console_script
    src = console_script()
    assert "$('inv-status-pills').innerHTML = wfBarHtml(" in src
    assert "['NEW', 'ACKNOWLEDGED', 'IN_REVIEW', 'RESOLVED', 'DISMISSED'].map" not in src
    nxt = src[src.index("const WF_NEXT"):src.index("function wfBarHtml")]
    assert "'NEW'" not in nxt.split("=", 1)[1].replace("NEW: [", ""), "no step leads back to NEW"
    change = src[src.index("window.changeRecStatus"):src.index("async function apiErrorDetail")]
    assert "window.prompt(" in change and "reason.trim().length < 10" in change


def test_notif01_bell_is_a_working_control():
    """NOTIF-01: the bell was a static <span> whose count never changed; it is a button fed by the realtime merge."""
    from console_source import console_markup, console_script
    html, js = console_markup(), console_script()
    assert '<button type="button" class="notif-pill" id="notif-pill"' in html and 'id="notif-panel"' in html
    assert "aria-expanded" in html and 'role="dialog"' in html
    assert "pushNotifs(added)" in js, "new alerts from the realtime stream must reach the bell"
    for fn in ("window.toggleNotifPanel", "window.openNotif", "window.clearNotifs", "window.openQueueFromNotif"):
        assert fn in js
    assert "e.key === 'Escape'" in js


def test_ui05_sign_out_never_pushed_off_screen():
    """UI-05: above 1600 px the clock and name pill appeared and Sign out left the viewport (staging, full screen)."""
    from console_source import console_css
    css = console_css()
    assert "#user-profile-badge { flex-shrink: 0 !important; }" in css
    assert ".topbar-status { min-width: 0; flex: 0 1 auto; overflow: hidden; }" in css
    assert "#role-workspace-select:disabled" in css and "appearance: none" in css


def test_f069_agent_button_never_pushes_sign_out_off_screen():
    """F-069 (UI-05 regression, recurred 2026-12-01 when ASK-01 lowered the threshold to 1100 px): the agent label is
    hidden below 1800 px, and TOPBAR-FIT measures Sign out after load / resize / agent mount and compacts the bar."""
    from pathlib import Path
    from console_source import console_css
    css = console_css()
    assert "@media (max-width: 1800px) { .agent-toggle span { display: none; }" in css
    assert "max-width: 1100px) { .agent-toggle span" not in css
    assert "body.topbar-compact .agent-toggle span { display: none; }" in css
    web = Path(__file__).resolve().parents[1] / "soc_dashboard" / "web"
    js = (web / "soc1.js").read_text(encoding="utf-8")
    agent = (web / "soc1-agent.js").read_text(encoding="utf-8")
    assert "function fitTopbar()" in js and "#user-profile-badge a.btn-top" in js and "addEventListener('resize'" in js
    assert agent.count("window.socFitTopbar") >= 2  # after mount and when the button becomes visible


def test_i18n01_display_layer_is_served_and_never_rewrites_evidence():
    """I18N-01: Vietnamese is a display layer; source/API values stay English; IPs, IDs, code and JSON untouched."""
    from pathlib import Path
    from console_source import console_markup
    root = Path(__file__).resolve().parents[1]
    js = (root / "soc_dashboard" / "web" / "soc1-i18n.js").read_text(encoding="utf-8")
    assert '<script src="/soc1-i18n.js"></script>' in console_markup()
    assert '"soc1-i18n.js"' in (root / "soc_dashboard" / "server.py").read_text(encoding="utf-8")
    skip = js[js.index("var SKIP"):js.index("function translateNode")]
    for sel in ("code", "pre", "textarea", ".ip", ".mono", "[data-no-i18n]"):
        assert sel in skip
    assert "localStorage.getItem('soc_lang')" in js and "btn-lang" in js


def test_time01_exact_local_time_and_day_headings():
    """TIME-01: exact HH:MM:SS instead of "16m ago"; one heading row per local day in the queue."""
    from console_source import console_script
    js = console_script()
    rel = js[js.index("function relTime(ms)"):js.index("function agoText(ms)")]
    assert "clockOf(ms)" in rel and "ago" not in rel
    assert "tr class=\"q-day\"" in js and "dayLabel(ms)" in js


def test_new01_backlog_and_no_model_name():
    """NEW-01: NEW from an earlier day is BACKLOG (filter + chip + KPI); the AI card no longer shows the model name;
    LIVE-01: the console hides the simulator and source filter when the server reports live_only."""
    from console_source import console_markup, console_script
    js, html = console_script(), console_markup()
    assert "function effStatus(r)" in js and "'BACKLOG'" in js
    assert "effStatus(r) !== appState.statusFilter) return false;  // NEW-01" in js  # QCOUNT-01: shared queueMatches
    assert 'data-st-filter="BACKLOG"' in html and 'id="l1-kpi-backlog"' in html
    assert "md.model" not in js, "model name must not be rendered"
    assert "applyLiveOnly(!!m.live_only)" in js


def test_layout01_shell_never_recentred_by_legacy_styles():
    """LAYOUT-01: the legacy /styles.css centres .soc-layout with max-width + margin auto (the shell jumped on every
    menu click); soc1.css (loaded after it) pins the shell full width."""
    from console_source import console_css, console_markup
    html = console_markup()
    assert html.index('href="/styles.css"') < html.index('href="/soc1.css"')
    assert ".soc-layout { width: 100%; max-width: none !important; margin: 0 !important; align-self: stretch; }" in console_css()


def test_edr_ui01_execution_is_shown():
    """EDR-UI-01: the persisted response_execution is rendered in the analyst actions card and after a decision."""
    from console_source import console_script
    js = console_script()
    assert "function edrExecHtml(rec)" in js and "${edrExecHtml(rec)}" in js
    assert "okBody.response_execution" in js
    for st in ("SUBMITTED", "APPLIED_REPORTED", "FAILED", "UNBLOCKED", "NOT_EXECUTED"):
        assert st in js
