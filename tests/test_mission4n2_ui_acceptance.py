"""
tests/test_mission4n2_ui_acceptance.py
MISSION 4N.2: TASK D — Automated UI Acceptance Test Suite (DOM & SSR Structural Validation).

Verifies:
  1. All 12 Functional Views exist with exact DOM IDs in soc1.html.
  2. Investigation Master-Detail subpanels (Observables Hub, SOP Checklist, Epistemic Framework).
  3. Interactive SVG OSG canvas and zoom controls.
  4. Response safety badges and Senior Analyst approval constraints.
  5. Responsive CSS media queries in styles.css.
  6. Loading, empty, and error placeholders across tables.
"""

from pathlib import Path
import pytest

WEB_DIR = Path(r"soc_dashboard/web").resolve()
SOC1_HTML = WEB_DIR / "soc1.html"
STYLES_CSS = WEB_DIR / "styles.css"
AGENT_JS = WEB_DIR / "soc1-agent.js"
AGENT_JS = WEB_DIR / "soc1-agent.js"


@pytest.fixture(scope="module")
def html_content():
    assert SOC1_HTML.exists(), "soc1.html missing!"
    from console_source import console_source  # MAINT-01: markup + css + js
    return console_source()


@pytest.fixture(scope="module")
def css_content():
    assert STYLES_CSS.exists(), "styles.css missing!"
    return STYLES_CSS.read_text(encoding="utf-8")


def test_12_functional_views_in_dom(html_content):
    expected_views = [
        "view-soc-overview",
        "view-alert-queue",
        "view-alert-investigation",
        "view-case-management",
        "view-hybrid-rag-intel",
        "view-skg-browser",
        "view-osg-graph",
        "view-ai-analyst",
        "view-response-approval",
        "view-audit-activity",
        "view-integration-health",
        "view-system-admin",
    ]
    for vid in expected_views:
        assert f'id="{vid}"' in html_content, f"View container id='{vid}' missing from DOM!"


def test_investigation_workspace_subpanels(html_content):
    assert "Observables &amp; Indicators of Compromise" in html_content
    assert "Hybrid RAG Retrieved Knowledge &amp; Provenance" in html_content
    assert "SOP Investigation Tasks Checklist" in html_content
    assert "Epistemological Evidence Framework &amp; AI Reasoning" in html_content
    assert "Advisory Response Containment Proposal" in html_content


def test_svg_osg_canvas_and_controls(html_content):
    assert 'id="osg-svg-canvas"' in html_content
    assert 'id="osg-node-info"' in html_content
    assert "zoomOsg" in html_content
    assert "resetOsgZoom" in html_content


def test_response_safety_badges(html_content):
    assert "ADVISORY (executed: false)" in html_content
    # UI v3 (2026-11-28): the L1 investigation offers Acknowledge / Add note / Escalate / Request approval only;
    # Approve/Reject live in the L2 Response Approvals view (Four-Eyes enforced by the backend).
    assert "Approve Action (Senior Analyst)" not in html_content
    assert "Request approval" in html_content and "escalateRec" in html_content
    assert "ADVISORY ONLY — executed: false" in html_content
    assert "executed: false" in html_content


def test_responsive_css_media_queries(css_content):
    assert "@media (max-width: 1100px)" in css_content
    assert "@media (max-width: 740px)" in css_content
    assert "@media (prefers-reduced-motion: reduce)" in css_content


def test_loading_and_error_states(html_content):
    assert "Loading alert queue..." in html_content
    assert "Loading approvals..." in html_content
    assert "Loading audit logs..." in html_content
    assert "Loading users..." in html_content
    assert 'console.error("Error loading' in html_content


def test_agent_history_keeps_the_persisted_alert_context_and_handoff():
    source = AGENT_JS.read_text(encoding="utf-8")
    assert "st.sessionAlertId = s.alert_id || null;" in source
    assert "if (st.sessionAlertId) context.alert_id = st.sessionAlertId;" in source
    assert "Cuộc trò chuyện gắn với alert" in source
    assert "st.sessionAlertId = null;" in source
    assert "evidence: r.evidence || {}, handoff_draft: r.handoff_draft || null" in source
    assert "if (hb) hb.onclick = () => sendHandoff(out, hb);" in source


def test_agent_history_keeps_the_persisted_alert_context():
    source = AGENT_JS.read_text(encoding="utf-8")
    assert "st.sessionAlertId = s.alert_id || null;" in source
    assert "if (st.sessionAlertId) context.alert_id = st.sessionAlertId;" in source
    assert "Cuộc trò chuyện gắn với alert" in source
    assert "st.sessionAlertId = null;" in source
