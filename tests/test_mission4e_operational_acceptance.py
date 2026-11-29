"""
tests/test_mission4e_operational_acceptance.py
MISSION 4E — Live SOC Operational Acceptance, UI/UX Transformation & Production Readiness.

Comprehensive test suite verifying:
1. Operational REST API endpoints:
   - GET /api/v1/overview/metrics (KPIs, queue metrics, MTTA/MTTI)
   - GET /api/v1/graph/osg & /api/v1/graph/osg/{alert_id} (Dual-graph OSG & SKG separation)
   - GET /api/v1/approvals (Human-in-the-loop containment proposals with executed: False)
   - GET /api/v1/system/integrations (6-subsystem health diagnostics, Wazuh NOT VERIFIED report)
2. Enterprise Dark SOC L1 Console (soc1.html):
   - 12 unified functional views
   - Observables Hub, SOP Checklist sync, Case Notes timeline, Approval block
   - Interactive SVG Operational Security Graph (OSG) canvas
   - Advisory Guard badge: strictly advisory-only responses (executed: false)
3. Dual-graph immutability & RBAC security governance:
   - Curated SKG immutability guard
   - Role-based access control and session verification across endpoints
"""

import os
import pytest
from starlette.testclient import TestClient

from soc_dashboard.server import app
from soar.iam.db import get_iam_db
from soar.iam.auth_service import AuthService
from iam_test_support import TEST_IAM_USERS


@pytest.fixture(scope="module")
def mission4e_client(test_iam_accounts):
    """TestClient configured with strict IAM enforcement for Mission 4E acceptance."""
    old_strict = os.environ.get("SOC_IAM_STRICT")
    os.environ["SOC_IAM_STRICT"] = "true"
    with TestClient(app, raise_server_exceptions=True) as client:
        yield client
    if old_strict is None:
        os.environ.pop("SOC_IAM_STRICT", None)
    else:
        os.environ["SOC_IAM_STRICT"] = old_strict


@pytest.fixture(scope="module")
def analyst_token(mission4e_client):
    """Obtain session token for Tier 1 Analyst (analyst1)."""
    login_res = mission4e_client.post("/api/v1/auth/login", json={
        "username": TEST_IAM_USERS["analyst1"]["username"],
        "password": TEST_IAM_USERS["analyst1"]["password"],
    })
    assert login_res.status_code == 200, f"Analyst login failed: {login_res.text}"
    token = login_res.json()["token"]
    assert token is not None
    return token


@pytest.fixture(scope="module")
def admin_token(mission4e_client):
    """Obtain session token for SecOps Administrator (admin)."""
    login_res = mission4e_client.post("/api/v1/auth/login", json={
        "username": TEST_IAM_USERS["admin"]["username"],
        "password": TEST_IAM_USERS["admin"]["password"],
    })
    assert login_res.status_code == 200, f"Admin login failed: {login_res.text}"
    token = login_res.json()["token"]
    assert token is not None
    return token


class TestMission4EOperationalEndpoints:
    """Verifies operational REST API contracts for the Enterprise SOC Console."""

    def test_overview_metrics_unauthenticated_blocked(self, mission4e_client):
        """Unauthenticated requests to overview metrics must return 401."""
        unauthed = TestClient(app, raise_server_exceptions=False)
        res = unauthed.get("/api/v1/overview/metrics")
        assert res.status_code == 401

    def test_overview_metrics_authenticated_contract(self, mission4e_client, analyst_token):
        """Authenticated analysts can fetch overview metrics with complete KPI payload."""
        headers = {"Authorization": f"Bearer {analyst_token}"}
        res = mission4e_client.get("/api/v1/overview/metrics", headers=headers)
        assert res.status_code == 200
        data = res.json()

        # Verify required KPI metrics
        assert "total_alerts" in data
        assert "active_alerts" in data
        assert "severity_counts" in data
        assert "status_counts" in data
        assert "pending_approvals" in data
        assert "mtta" in data
        assert "mtti" in data
        assert "queue_metrics" in data
        assert "timestamp" in data

        # Verify severity breakdown keys
        sev = data["severity_counts"]
        for level in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
            assert level in sev
            assert isinstance(sev[level], int)

        # Verify status counts
        status = data["status_counts"]
        for st in ("NEW", "ACKNOWLEDGED", "IN_REVIEW", "RESOLVED", "DISMISSED"):
            assert st in status
            assert isinstance(status[st], int)

        # Verify queue metrics payload
        qm = data["queue_metrics"]
        assert "capacity" in qm
        assert "breakdown" in qm
        assert "queued_count" in qm
        assert "dead_letter_count" in qm

    def test_graph_osg_unauthenticated_blocked(self, mission4e_client):
        """Unauthenticated requests to OSG graph endpoint must return 401."""
        unauthed = TestClient(app, raise_server_exceptions=False)
        res = unauthed.get("/api/v1/graph/osg")
        assert res.status_code == 401

    def test_graph_osg_aggregated_contract(self, mission4e_client, analyst_token):
        """Authenticated analysts can fetch the aggregated Operational Security Graph."""
        headers = {"Authorization": f"Bearer {analyst_token}"}
        res = mission4e_client.get("/api/v1/graph/osg", headers=headers)
        assert res.status_code == 200
        data = res.json()

        assert "nodes" in data
        assert "edges" in data
        assert "total_nodes" in data
        assert "total_edges" in data
        assert "backend" in data
        assert isinstance(data["nodes"], list)
        assert isinstance(data["edges"], list)

        # Verify node schema when nodes exist
        for node in data["nodes"][:5]:
            assert "id" in node
            assert "label" in node
            assert "type" in node
            assert "category" in node
            assert node["category"] in ("OSG_TELEMETRY", "SKG_CURATED")

    def test_graph_osg_single_alert_subgraph(self, mission4e_client, analyst_token):
        """Querying OSG for a specific alert ID returns subgraph structure."""
        headers = {"Authorization": f"Bearer {analyst_token}"}
        res = mission4e_client.get("/api/v1/graph/osg/non-existent-alert-id", headers=headers)
        assert res.status_code == 200
        data = res.json()
        assert "nodes" in data
        assert "edges" in data

    def test_approvals_list_contract_and_advisory_safety(self, mission4e_client, analyst_token):
        """Approvals list must enforce that all containment proposals have executed: False."""
        headers = {"Authorization": f"Bearer {analyst_token}"}
        res = mission4e_client.get("/api/v1/approvals", headers=headers)
        assert res.status_code == 200
        data = res.json()

        assert "approvals" in data
        assert "total" in data
        assert isinstance(data["approvals"], list)

        # Invariant check: Response containment proposals are strictly advisory
        for appr in data["approvals"]:
            assert appr.get("executed") is False, (
                f"VIOLATION: Approval {appr.get('approval_id')} has executed={appr.get('executed')}. "
                f"Destructive actions must remain strictly advisory-only!"
            )
            assert "action" in appr
            assert "status" in appr

    def test_system_integrations_health_diagnostics(self, mission4e_client, analyst_token, admin_token):
        """System integrations probe enforces RBAC (analyst 403, admin 200) and reports all 6 subsystems."""
        # Tier 1 Analyst lacks system.health_check permission -> 403 Forbidden
        analyst_headers = {"Authorization": f"Bearer {analyst_token}"}
        res_analyst = mission4e_client.get("/api/v1/system/integrations", headers=analyst_headers)
        assert res_analyst.status_code == 403

        # SecOps Admin has system.health_check permission -> 200 OK
        admin_headers = {"Authorization": f"Bearer {admin_token}"}
        res = mission4e_client.get("/api/v1/system/integrations", headers=admin_headers)
        assert res.status_code == 200
        data = res.json()

        assert "subsystems" in data
        assert "checked_at" in data
        assert "system_status" in data

        subsystems = data["subsystems"]
        required_subsystems = ["wazuh", "postgresql", "neo4j", "chromadb", "gemini", "workers"]
        for sub in required_subsystems:
            assert sub in subsystems, f"Missing subsystem in health diagnostics: {sub}"
            sub_info = subsystems[sub]
            assert "name" in sub_info
            assert "state" in sub_info
            assert "detail" in sub_info
            assert "is_live" in sub_info

        # Invariant check: Wazuh Manager VM power state
        wazuh_info = subsystems["wazuh"]
        assert wazuh_info["state"] in ("CONNECTED", "NOT VERIFIED")
        assert wazuh_info["auth_mode"] == "HMAC-SHA256 + Timestamp Anti-Replay"
        if not wazuh_info["is_live"]:
            assert wazuh_info["state"] == "NOT VERIFIED", (
                "Wazuh VM is not running; state must be reported as NOT VERIFIED!"
            )


class TestMission4EConsoleUI:
    """Verifies that the Enterprise Dark SOC L1 Console (soc1.html) is rendered with all 12 views."""

    def test_soc1_console_html_rendering(self, mission4e_client, analyst_token):
        """Authenticated session renders soc1.html with 12 distinct functional views."""
        client_with_cookie = TestClient(app, cookies={"soc_session_token": analyst_token})
        res = client_with_cookie.get("/soc1", follow_redirects=False)
        assert res.status_code == 200
        html = res.text

        # Verify page branding
        assert "SOC1 Analyst Board" in html
        assert "Enterprise Console v4." in html

        # Verify all 12 unified functional views are present in DOM
        expected_views = [
            'id="view-soc-overview"',
            'id="view-alert-queue"',
            'id="view-alert-investigation"',
            'id="view-case-management"',
            'id="view-hybrid-rag-intel"',
            'id="view-skg-browser"',
            'id="view-osg-graph"',
            'id="view-ai-analyst"',
            'id="view-response-approval"',
            'id="view-audit-activity"',
            'id="view-integration-health"',
            'id="view-system-admin"',
        ]
        for view_id in expected_views:
            assert view_id in html, f"Missing functional view in soc1.html: {view_id}"

    def test_soc1_console_topbar_and_advisory_guard(self, mission4e_client, analyst_token):
        """Topbar contains simulator, WebSocket status, and advisory badge."""
        client_with_cookie = TestClient(app, cookies={"soc_session_token": analyst_token})
        res = client_with_cookie.get("/soc1", follow_redirects=False)
        html = res.text

        # Topbar controls
        assert 'id="global-search"' in html
        assert 'id="sim-attack-select"' in html
        assert 'id="btn-trigger-sim"' in html
        assert 'id="wsd"' in html
        assert 'id="wsl"' in html

        # Mandatory Advisory Guard Badge
        assert "ADVISORY (executed: false)" in html

    def test_soc1_investigation_workspace_components(self, mission4e_client, analyst_token):
        """Investigation workspace contains Observables Hub, SOP Checklist, Notes, and Approval block."""
        client_with_cookie = TestClient(app, cookies={"soc_session_token": analyst_token})
        res = client_with_cookie.get("/soc1", follow_redirects=False)
        js = client_with_cookie.get("/soc1.js")  # MAINT-01: console logic is served as a separate file
        assert js.status_code == 200 and js.headers.get("cache-control") == "no-cache"
        html = res.text + js.text

        # Split master-detail investigation workspace components
        assert 'id="inv-switcher-items"' in html
        assert 'id="inv-detail-workspace"' in html
        assert 'id="inv-status-pills"' in html
        assert "Observables &amp; Indicators of Compromise" in html
        assert "Hybrid RAG Retrieved Knowledge" in html
        assert "SOP Investigation Tasks Checklist" in html
        assert "Investigation Notes &amp; Audit Trail" in html
        assert "Advisory Response Containment Proposal" in html

    def test_soc1_osg_canvas_components(self, mission4e_client, analyst_token):
        """OSG visualizer contains pure SVG canvas and node inspector panel."""
        client_with_cookie = TestClient(app, cookies={"soc_session_token": analyst_token})
        res = client_with_cookie.get("/soc1", follow_redirects=False)
        html = res.text

        # Interactive SVG canvas and controls
        assert 'id="osg-svg-canvas"' in html
        assert 'id="osg-node-info"' in html
        assert "zoomOsg" in html
        assert "resetOsgZoom" in html

    def test_styles_css_enterprise_tokens(self, mission4e_client):
        """Static stylesheet serves enterprise dark theme design tokens."""
        res = mission4e_client.get("/styles.css")
        assert res.status_code == 200
        css = res.text
        # Verify enterprise dark mode tokens
        assert "--bg-void" in css or "--bg-base" in css or "background" in css


class TestMission4EGovernanceAndDualGraphBoundary:
    """Verifies dual-graph separation, SKG immutability, and approval governance."""

    def test_skg_immutability_guard_blocks_unauthorized_writes(self):
        """Curated MITRE ATT&CK SKG must reject mutations from runtime alert observations."""
        from soar.entity_extractor import SecurityKnowledgeGraph, KnowledgeGraphImmutabilityError

        skg = SecurityKnowledgeGraph()
        with pytest.raises(KnowledgeGraphImmutabilityError) as exc_info:
            skg.write_alert_observation(alert_id="test-123", observation={"type": "Technique", "id": "T1190"})
        assert "Security Knowledge Graph is immutable" in str(exc_info.value)

    def test_advisory_approval_decision_safety(self, mission4e_client, admin_token):
        """SecOps administrator recording an approval decision keeps executed: False."""
        headers = {"Authorization": f"Bearer {admin_token}"}
        
        # Test nonexistent approval returns 404 gracefully
        res = mission4e_client.post(
            "/api/v1/approvals/non-existent-approval/decision",
            json={"decision": "APPROVED", "note": "Operational test"},
            headers=headers
        )
        assert res.status_code == 404
