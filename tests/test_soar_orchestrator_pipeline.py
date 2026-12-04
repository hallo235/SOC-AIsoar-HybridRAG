import pytest
from unittest.mock import Mock, patch

from soar.schemas import NormalizedAlert
from soar.rule_engine import RuleEngine
from soar.case_management import SOC1CaseManager
from soar.approval_store import ApprovalStore
from soar.orchestrator import SOAROrchestrator
from soar.recommendation import RecommendationStore


def make_alert(desc="Test Alert", url=None, ip="203.0.113.50", proc="nginx", level="10"):
    raw = {
        "id": "alert-test-1",
        "timestamp": "2026-10-11T12:00:00Z",
        "rule": {"id": "1001", "level": level, "description": desc},
        "agent": {"name": "web-srv", "ip": "10.0.0.1"},
        "data": {"srcip": ip, "process": proc, "url": url},
    }
    return NormalizedAlert.from_raw_alert(raw, source="wazuh")


def test_rule_engine_detects_path_traversal_and_blocks_external_ip():
    engine = RuleEngine()
    # 203.0.113.50 is public external IP
    alert = make_alert(desc="Access attempt", url="/../../../etc/passwd", ip="203.0.113.50", level="10")
    decision = engine.evaluate(alert)

    assert decision.verdict == "BLOCK"
    assert decision.severity in ("CRITICAL", "HIGH")
    assert decision.confidence == "HIGH"
    assert decision.requires_approval is True
    assert decision.target == "203.0.113.50"
    assert any("PATH_TRAVERSAL" in m for m in decision.matched_patterns)


def test_rule_engine_detects_webshell_and_recommends_kill():
    engine = RuleEngine()
    alert = make_alert(desc="Suspicious process", proc="cmd.exe", ip="10.0.0.5", level="12")
    decision = engine.evaluate(alert)

    assert decision.verdict == "KILL"
    assert decision.severity == "CRITICAL"
    assert decision.requires_approval is True
    assert decision.target == "cmd.exe"


def test_rule_engine_does_not_block_internal_rfc1918_ip():
    engine = RuleEngine()
    # Internal RFC 1918 IP 192.168.1.100 trying SQL injection
    alert = make_alert(desc="SQL injection attempt", url="/login?id=1' or 1=1--", ip="192.168.1.100", level="10")
    decision = engine.evaluate(alert)

    # Internal threats are escalated for SOC1 investigation, not blocked.
    assert decision.verdict == "INVESTIGATE"
    assert decision.requires_approval is True


def test_rule_engine_low_severity_alert_monitors():
    engine = RuleEngine()
    alert = make_alert(desc="Normal 404 not found", url="/favicon.ico", ip="203.0.113.50", level="3")
    decision = engine.evaluate(alert)

    assert decision.verdict == "MONITOR"
    assert decision.severity == "LOW"
    assert decision.requires_approval is False


def test_soc1_case_manager_creates_deterministic_ids():
    manager = SOC1CaseManager(is_mock=True)
    alert = make_alert(desc="Path Traversal", ip="203.0.113.50")
    res = manager.create_case(alert, {"title": "Test Case", "severity": 3, "tags": ["test"]})

    assert res.status == "INTERNALIZED_IN_SOC1"
    assert res.case_id == f"CASE-{alert.event_id}"
    assert res.title == "Test Case"
    assert res.is_mock is True
    assert len(res.observables) >= 1
    assert len(res.tasks) == 6


def test_approval_store_lifecycle():
    store = ApprovalStore()
    req = store.create_request(event_id="evt-1", trace_id="tr-1", action="BLOCK", target="203.0.113.50", reason="LFI attack", risk_score=85)

    assert req.status == "PENDING"
    assert req.executed is False

    # Pending list includes this
    assert len(store.list_pending()) == 1

    # Approve
    decided = store.record_decision(req.approval_id, decision="APPROVED", approver="analyst-1", note="Confirmed malicious")
    assert decided.status == "APPROVED"
    assert decided.executed is False
    assert decided.approver == "analyst-1"

    # Pending list now 0
    assert len(store.list_pending()) == 0


def test_soar_orchestrator_end_to_end():
    orchestrator = SOAROrchestrator(recommendation_store=RecommendationStore(":memory:"))
    raw = {
        "id": "wazuh-web-attack-001",
        "timestamp": "2026-10-11T12:00:00Z",
        "rule": {"id": "31101", "level": 11, "description": "Web path traversal attempt"},
        "agent": {"name": "web-01", "ip": "10.0.0.12"},
        "data": {
            "srcip": "198.51.100.99",
            "url": "/admin/../../../etc/passwd",
            "method": "GET",
        },
    }

    with patch("soar.context_engine.query_graph_rag") as mock_graph:
        mock_graph.return_value = (
            "graph context",
            "MATCH ...",
            ["{'ip': '198.51.100.99', 'evidence_id': 'ev-1'}"],
        )
        result = orchestrator.process_raw_alert(raw, source="wazuh", is_mock=True)

    assert result.status == "PENDING_APPROVAL"
    assert result.rule_decision["verdict"] == "BLOCK"
    assert result.approval_request is not None
    assert result.approval_request["action"] == "BLOCK"
    assert result.approval_request["target"] == "198.51.100.99"
    assert result.thehive_result is not None
    assert result.thehive_result["status"] == "INTERNALIZED_IN_SOC1"
    assert len(result.pipeline_stages) >= 5
    # SKIPPED: stage AI bị tắt ở chế độ offline (trước đây bị báo nhầm là PARTIAL).
    assert all(s["status"] in ("COMPLETED", "NO_CONTEXT", "PENDING_APPROVAL", "PARTIAL", "SKIPPED") for s in result.pipeline_stages)


def test_mock_orchestration_never_calls_live_services_even_when_opted_in():
    ai_analyst = Mock()
    context_engine = Mock()
    orchestrator = SOAROrchestrator(
        ai_analyst=ai_analyst,
        context_engine=context_engine,
        recommendation_store=RecommendationStore(":memory:"),
        live_enrichment_enabled=True,
    )
    raw = {
        "id": "offline-mock-01",
        "timestamp": "2026-10-11T12:00:00Z",
        "rule": {"id": "31103", "level": 12, "description": "SQL Injection attempt"},
        "agent": {"name": "web-srv", "ip": "10.0.0.1"},
        "data": {"srcip": "203.0.113.51", "url": "/login?id=1%27"},
    }

    with patch(
        "soar.knowledge_retriever.knowledge_retriever._query_live_neo4j",
        side_effect=AssertionError("mock processing must not call Neo4j"),
    ) as live_graph_query:
        result = orchestrator.process_raw_alert(raw, source="wazuh", is_mock=True)

    context_engine.enrich.assert_not_called()
    ai_analyst.analyze.assert_not_called()
    live_graph_query.assert_not_called()
    assert result.ai_analysis is None
    assert result.recommendation["evidence"][0]["source"] == "local_kb_fallback"
