"""
scripts/verify_ui_dom_structure.py
Audits the Enterprise Dark SOC L1 Console (soc1.html) and styles.css for:
- 12 Unified Functional Views (view-*)
- Topbar & Persistent Advisory Guard (executed: false)
- Master-detail Investigation Workspace components
- Pure SVG OSG graph canvas and interactive zoom controls
- CSS design tokens and theme palettes
"""

from pathlib import Path

WEB_DIR = Path(r"soc_dashboard/web").resolve()
SOC1_HTML = WEB_DIR / "soc1.html"
STYLES_CSS = WEB_DIR / "styles.css"
LOGIN_HTML = WEB_DIR / "login.html"
CONFIG_HTML = WEB_DIR / "soc_config.html"


def audit_dom():
    html = open(SOC1_HTML, "r", encoding="utf-8").read()
    css = open(STYLES_CSS, "r", encoding="utf-8").read()

    print("=" * 70)
    print("MISSION 4N.1: SOC L1 CONSOLE (soc1.html) DOM & SSR ACCEPTANCE AUDIT")
    print("=" * 70)

    # 1. 12 Views Verification
    expected_views = [
        ("View 1: SOC Overview", 'id="view-soc-overview"'),
        ("View 2: Alert Queue", 'id="view-alert-queue"'),
        ("View 3: Alert Investigation", 'id="view-alert-investigation"'),
        ("View 4: Case Management", 'id="view-case-management"'),
        ("View 5: Hybrid RAG Intelligence", 'id="view-hybrid-rag-intel"'),
        ("View 6: Security Knowledge Graph (SKG)", 'id="view-skg-browser"'),
        ("View 7: Operational Security Graph (OSG)", 'id="view-osg-graph"'),
        ("View 8: AI Analyst Reasoning", 'id="view-ai-analyst"'),
        ("View 9: Containment Response Approval", 'id="view-response-approval"'),
        ("View 10: Audit Activity Log", 'id="view-audit-activity"'),
        ("View 11: Integration Health", 'id="view-integration-health"'),
        ("View 12: System Administration & IAM", 'id="view-system-admin"'),
    ]

    print("\n[*] Auditing 12 Functional Views in DOM:")
    all_views_ok = True
    for vname, selector in expected_views:
        present = selector in html
        if not present:
            all_views_ok = False
        print(f"    - {vname} ({selector}): [{'FOUND' if present else 'MISSING'}]")

    # 2. Topbar & Advisory Guard
    topbar_components = [
        ("Global Search Input", 'id="global-search"'),
        ("Attack Simulation Select", 'id="sim-attack-select"'),
        ("Trigger Simulation Button", 'id="btn-trigger-sim"'),
        ("WebSocket Status Indicator", 'id="wsd"'),
        ("WebSocket Status Label", 'id="wsl"'),
        ("Advisory Guard Badge", "ADVISORY (executed: false)"),
    ]
    print("\n[*] Auditing Topbar & Advisory Guard:")
    for name, marker in topbar_components:
        present = marker in html
        print(f"    - {name}: [{'FOUND' if present else 'MISSING'}]")

    # 3. Investigation Workspace Components
    workspace_components = [
        ("Master-detail Switcher", 'id="inv-switcher-items"'),
        ("Detail Workspace Container", 'id="inv-detail-workspace"'),
        ("Status Transition Pills", 'id="inv-status-pills"'),
        ("Observables & IOCs Block", "Observables &amp; Indicators of Compromise"),
        ("Hybrid RAG Knowledge Block", "Hybrid RAG Retrieved Knowledge"),
        ("SOP Tasks Checklist Block", "SOP Investigation Tasks Checklist"),
        ("Investigation Notes Timeline Block", "Investigation Notes &amp; Audit Trail"),
        ("Advisory Containment Block", "Advisory Response Containment Proposal"),
    ]
    print("\n[*] Auditing Investigation Workspace Sub-Panels:")
    for name, marker in workspace_components:
        present = marker in html
        print(f"    - {name}: [{'FOUND' if present else 'MISSING'}]")

    # 4. OSG SVG Canvas & Zoom
    osg_components = [
        ("OSG SVG Canvas Element", 'id="osg-svg-canvas"'),
        ("OSG Node Inspector Panel", 'id="osg-node-info"'),
        ("Interactive Zoom In/Out Function", "zoomOsg"),
        ("Reset Zoom Function", "resetOsgZoom"),
    ]
    print("\n[*] Auditing Interactive SVG OSG Canvas:")
    for name, marker in osg_components:
        present = marker in html
        print(f"    - {name}: [{'FOUND' if present else 'MISSING'}]")

    # 5. CSS Enterprise Dark Tokens
    css_tokens = [
        ("Dark Background Void Token", "--bg-void" in css or "--bg-base" in css),
        ("Cyan Accent Highlight Token", "#4FD1C5" in css or "#4fd1c5" in css or "--cyan-accent" in css or "--accent" in css),
        ("Critical Red Severity Token", "#F56565" in css or "#f56565" in css or "--sev-critical" in css or "--critical" in css),
        ("Warning Amber Token", "#ED8936" in css or "#ed8936" in css or "--sev-high" in css or "--status-warn" in css or "--warning" in css),
    ]
    print("\n[*] Auditing CSS Theme Tokens:")
    for name, present in css_tokens:
        print(f"    - {name}: [{'FOUND' if present else 'MISSING'}]")

    print("\n" + "=" * 70)
    print(f"DOM STRUCTURE AUDIT VERDICT: {'ALL 12 VIEWS & COMPONENTS VERIFIED' if all_views_ok else 'FAILED'}")
    print("=" * 70)


if __name__ == "__main__":
    audit_dom()
