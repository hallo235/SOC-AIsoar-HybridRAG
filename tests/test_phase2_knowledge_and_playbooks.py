"""
tests/test_phase2_knowledge_and_playbooks.py
Kiểm thử toàn diện cho Phase 2 & Phase 3:
1. Neo4j Knowledge Retriever (Parameterized queries, attack type detection, fallback an toàn).
2. Modular Web/WAF Playbooks (SQLi, LFI, CMDi, XSS, BruteForce, Webshell) với 4-step DAG.
3. Đồng bộ hóa quyết định phê duyệt (Approval decision) sang RecommendationStore.
4. Endpoint Simulation đa kịch bản Web/WAF (/api/v1/alerts/simulate).
"""

from unittest.mock import MagicMock, patch
import pytest
from starlette.testclient import TestClient
from iam_test_support import login_client

from soar.schemas import NormalizedAlert
from soar.knowledge_retriever import Neo4jKnowledgeRetriever, knowledge_retriever, WAF_ATTACK_MITRE_MAPPING
from soar.playbook_engine import (
    SQLInjectionPlaybook,
    PathTraversalPlaybook,
    CommandInjectionPlaybook,
    XSSAttackPlaybook,
    WebBruteForcePlaybook,
    WebshellExecutionPlaybook,
    GenericIncidentPlaybook,
    PlaybookEngine,
    playbook_engine,
)
from soar.rule_engine import RuleEngine
from soar.orchestrator import SOAROrchestrator
from soar.recommendation.store import RecommendationStore
from soc_dashboard.server import app, service


def create_sample_alert(
    description: str = "Web security event",
    url: str = "/api/login?user=admin' UNION SELECT 1--",
    process: str = "nginx",
    ip: str = "198.51.100.88",
    rule_id: str = "31103",
    rule_level: str = "12",
) -> NormalizedAlert:
    return NormalizedAlert(
        alert_id="test-alert-001",
        event_id="test-event-001",
        trace_id="test-trace-001",
        correlation_id="test-corr-001",
        timestamp="2026-10-12T10:00:00Z",
        source="wazuh",
        source_type="wazuh",
        source_alert_id="w-001",
        original_source={},
        rule_id=rule_id,
        rule_level=rule_level,
        severity="HIGH",
        description=description,
        agent="web-agent",
        host="ecommerce-srv-01",
        user="admin",
        ip=ip,
        process=process,
        status="NORMALIZED",
        raw_event={"full_log": f"{ip} - GET {url}"},
        url_path=url,
    )


# ==========================================
# 1. TESTS FOR KNOWLEDGE RETRIEVER
# ==========================================

def test_knowledge_retriever_detects_all_attack_types():
    retriever = Neo4jKnowledgeRetriever()

    # SQL Injection
    a_sqli = create_sample_alert(description="SQL Injection via parameter", url="/search?id=1 UNION SELECT")
    assert retriever.detect_attack_type(a_sqli) == "sqli"

    # LFI / Path Traversal
    a_lfi = create_sample_alert(description="Path traversal", url="/view?file=../../etc/passwd")
    assert retriever.detect_attack_type(a_lfi) == "lfi"

    # Command Injection
    a_cmdi = create_sample_alert(description="OS Command injection", url="/tools/ping?ip=127.0.0.1;cat /etc/passwd")
    assert retriever.detect_attack_type(a_cmdi) == "command_injection"

    # XSS
    a_xss = create_sample_alert(description="Cross site scripting", url="/comment?q=<script>alert(1)</script>")
    assert retriever.detect_attack_type(a_xss) == "xss"

    # Brute force
    a_brute = create_sample_alert(description="multiple failed logins brute force", url="/login")
    assert retriever.detect_attack_type(a_brute) == "brute_force"

    # Webshell
    a_shell = create_sample_alert(description="Webshell command execution", process="powershell.exe", url="/uploads/shell.php")
    assert retriever.detect_attack_type(a_shell) == "webshell"


def test_knowledge_retriever_graceful_fallback_when_neo4j_fails():
    retriever = Neo4jKnowledgeRetriever()
    alert = create_sample_alert(description="SQL Injection", url="/api/login?user=admin' UNION SELECT 1--")

    # Mock _query_live_neo4j throwing an exception
    with patch.object(retriever, "_query_live_neo4j", side_effect=ConnectionError("Aura timeout")):
        result = retriever.retrieve_for_alert(alert)

    assert result.status == "FALLBACK"
    assert result.source == "local_kb_fallback"
    assert result.is_live_graph is False
    assert len(result.evidence) >= 1
    assert result.matched_techniques[0]["id"] == "T1190"
    assert "Initial Access" in result.tactics
    assert "sqlmap" in result.tools


# ==========================================
# 2. TESTS FOR MODULAR PLAYBOOKS (4-STEP DAG & ADVISORY)
# ==========================================

def test_sql_injection_playbook_dag_and_advisory():
    pb = SQLInjectionPlaybook()
    alert = create_sample_alert(description="SQL Injection attempt", url="/api/login?user=' UNION SELECT 1")
    assert pb.matches(alert) is True

    result = pb.execute(alert)
    assert result.playbook_id == "PB-WEB-SQLI"
    assert result.recommended_action == "BLOCK"
    assert result.status == "PENDING_APPROVAL"
    assert "T1190" in result.mitre_techniques
    # Check 4 DAG steps
    assert len(result.steps) == 4
    assert result.steps[0].step_id == "STEP-1"
    assert result.steps[1].step_id == "STEP-2"
    assert result.steps[2].step_id == "STEP-3"
    assert result.steps[3].step_id == "STEP-4"
    # Check advisory safety guard
    assert result.action_dispatch.get("executed") is False
    assert result.action_dispatch.get("status") == "RECOMMENDED_ONLY"


def test_path_traversal_playbook_dag_and_advisory():
    pb = PathTraversalPlaybook()
    alert = create_sample_alert(description="Path traversal", url="/download?file=../../etc/passwd")
    assert pb.matches(alert) is True

    result = pb.execute(alert)
    assert result.playbook_id == "PB-WEB-LFI"
    assert result.recommended_action == "BLOCK"
    assert result.risk_score >= 85
    assert "T1083" in result.mitre_techniques
    assert len(result.steps) == 4
    assert result.action_dispatch.get("executed") is False


def test_command_injection_playbook_dag_and_advisory():
    pb = CommandInjectionPlaybook()
    alert = create_sample_alert(description="Command injection", url="/ping?target=127.0.0.1; cat /etc/passwd")
    assert pb.matches(alert) is True

    result = pb.execute(alert)
    assert result.playbook_id == "PB-WEB-CMDI"
    assert result.recommended_action == "BLOCK"
    assert result.risk_score == 95
    assert "T1059" in result.mitre_techniques
    assert len(result.steps) == 4
    assert result.action_dispatch.get("executed") is False


def test_xss_playbook_dag_and_advisory():
    pb = XSSAttackPlaybook()
    alert = create_sample_alert(description="XSS attack", url="/search?q=<script>alert('xss')</script>")
    assert pb.matches(alert) is True

    result = pb.execute(alert)
    assert result.playbook_id == "PB-WEB-XSS"
    assert result.recommended_action == "MONITOR"
    assert result.status == "SUCCESS"
    assert len(result.steps) == 4
    assert result.action_dispatch.get("executed") is False


def test_webshell_playbook_dag_and_kill_recommendation():
    pb = WebshellExecutionPlaybook()
    alert = create_sample_alert(
        description="Webshell spawned powershell",
        process="powershell.exe",
        url="/uploads/shell.php?cmd=powershell.exe",
    )
    assert pb.matches(alert) is True

    result = pb.execute(alert)
    assert result.playbook_id == "PB-HOST-002"
    assert result.recommended_action == "KILL"
    assert result.target == "powershell.exe"
    assert result.risk_score == 95
    assert "T1505.003" in result.mitre_techniques
    assert len(result.steps) == 4
    assert result.action_dispatch.get("executed") is False


def test_playbook_engine_selects_specialized_playbooks():
    engine = PlaybookEngine()

    a_sqli = create_sample_alert(url="/login?user=admin UNION SELECT 1")
    assert isinstance(engine.select_playbook(a_sqli), SQLInjectionPlaybook)

    a_lfi = create_sample_alert(url="/admin/../../../etc/passwd")
    assert isinstance(engine.select_playbook(a_lfi), PathTraversalPlaybook)

    a_cmdi = create_sample_alert(url="/tools/ping?target=127.0.0.1;cat /etc/passwd")
    assert isinstance(engine.select_playbook(a_cmdi), CommandInjectionPlaybook)

    a_xss = create_sample_alert(url="/search?q=<script>alert('xss')</script>")
    assert isinstance(engine.select_playbook(a_xss), XSSAttackPlaybook)

    a_shell = create_sample_alert(process="powershell.exe", url="/uploads/shell.php")
    assert isinstance(engine.select_playbook(a_shell), WebshellExecutionPlaybook)

    a_gen = create_sample_alert(description="Generic normal log", url="/index.html")
    assert isinstance(engine.select_playbook(a_gen), (GenericIncidentPlaybook, type(engine.playbooks[-2])))


# ==========================================
# 3. TESTS FOR RULE ENGINE ENHANCEMENTS
# ==========================================

def test_rule_engine_detects_all_web_attack_signatures():
    engine = RuleEngine()

    dec_sqli = engine.evaluate(create_sample_alert(url="/search?id=1 UNION SELECT password FROM users"))
    assert dec_sqli.verdict == "BLOCK"
    assert any("SQL_INJECTION" in m for m in dec_sqli.matched_patterns)

    dec_cmdi = engine.evaluate(create_sample_alert(url="/ping?target=127.0.0.1;cat /etc/passwd"))
    assert dec_cmdi.verdict == "BLOCK"
    assert any("COMMAND_INJECTION" in m for m in dec_cmdi.matched_patterns)

    dec_xss = engine.evaluate(create_sample_alert(url="/view?q=<script>alert(1)</script>"))
    assert any("XSS_SIGNATURE" in m for m in dec_xss.matched_patterns)


# ==========================================
# 4. TESTS FOR API INTEGRATION (APPROVAL SYNC & SIMULATOR)
# ==========================================

@pytest.fixture
def client():
    # Use in-memory SQLite store for clean test isolation
    orig_store = service.orchestrator.recommendation_store
    test_store = RecommendationStore(db_path=":memory:")
    service.orchestrator.recommendation_store = test_store
    c = TestClient(app)
    login_client(c, "admin")  # simulation needs telemetry.replay (RBAC-LP-01): administration, not analysts
    yield c
    service.orchestrator.recommendation_store = orig_store


def test_api_recommendations_flattens_source_alert_fields(client):
    # Ingest a simulated SQLi alert
    res = client.post("/api/v1/alerts/simulate", json={"scenario": "sqli"})
    assert res.status_code == 200
    data = res.json()
    assert data["status"] == "SIMULATED"
    rec_id = data["recommendation"]["recommendation_id"]

    # Query recommendations endpoint
    list_res = client.get("/api/v1/recommendations")
    assert list_res.status_code == 200
    recs = list_res.json()["recommendations"]
    assert len(recs) >= 1

    matched = next((r for r in recs if r["recommendation_id"] == rec_id), None)
    assert matched is not None
    assert matched["source_ip"] == "198.51.100.88"
    assert matched["rule_id"] == "31103"
    assert matched["rule_level"] == 12
    assert matched["recommended_action"] == "BLOCK"
    assert matched["requires_approval"] is True
    assert matched["approval"] is not None
    assert matched["approval"]["status"] == "PENDING"


def test_api_approval_decision_does_not_execute_or_resolve_incident(client):
    # 1. Ingest simulated alert that requires approval
    sim_res = client.post("/api/v1/alerts/simulate", json={"scenario": "sqli"})
    rec_data = sim_res.json()["recommendation"]
    rec_id = rec_data["recommendation_id"]
    approval_id = sim_res.json()["orchestration"]["approval_request"]["approval_id"]

    # 2. SOC1 Analyst approves the action
    appr_res = client.post(f"/api/v1/approvals/{approval_id}/decision", json={
        "decision": "APPROVED",
        "approver": "soc1_senior_analyst",
        "note": "Xác nhận tấn công SQL Injection thực tế, phê duyệt chặn IP.",
    })
    assert appr_res.status_code == 200
    assert appr_res.json()["status"] == "SUCCESS"
    assert appr_res.json()["approval"]["status"] == "APPROVED"
    assert appr_res.json()["approval"]["executed"] is False

    # Approval is recorded, but no response action is executed and the case remains open.
    rec_res = client.get(f"/api/v1/recommendations/{rec_id}")
    assert rec_res.status_code == 200
    updated_rec = rec_res.json()
    assert updated_rec["status"] == "IN_REVIEW"
    assert updated_rec["analyst_review"]["reviewed_by"] == "admin"  # F-04: authenticated identity, not the body value
    assert updated_rec["analyst_review"]["approval"]["executed"] is False
    assert updated_rec["analyst_review"]["case_file"]["status"] == "IN_PROGRESS"
    assert all(
        task["status"] != "COMPLETED"
        for task in updated_rec["analyst_review"]["case_file"]["tasks"]
        if task["task_id"] in {"TSK-05", "TSK-06"}
    )


def test_api_simulate_supports_all_web_scenarios(client):
    for scenario in ["sqli", "lfi", "xss", "command_injection", "brute_force", "webshell"]:
        res = client.post("/api/v1/alerts/simulate", json={"scenario": scenario})
        assert res.status_code == 200
        d = res.json()
        assert d["status"] == "SIMULATED"
        assert d["scenario"] == scenario
        assert d["recommendation"]["execution_mode"] == "recommendation_only"
        assert d["recommendation"]["proposed_actions"][0]["executed"] is False
