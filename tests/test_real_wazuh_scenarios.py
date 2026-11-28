"""
tests/test_real_wazuh_scenarios.py
Kiểm thử 12 kịch bản thực tế của hệ thống AI-SOAR theo Mục 7.3 của Master Prompt:
1. WAF SQL Injection
2. WAF XSS
3. WAF Path Traversal
4. WAF HTTP Flood
5. Windows suspicious process
6. Windows suspicious network connection
7. Wazuh brute-force
8. Duplicate alert idempotency
9. Missing alert fields
10. Graph RAG no-context handling (không bịa bằng chứng)
11. Gemini timeout / fallback handling
12. Playbook fallback handling
"""

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict
from unittest.mock import MagicMock

import pytest
from starlette.testclient import TestClient

from soar.ai_analyst import AIAnalyst
from soar.analyst_schemas import AnalystResult
from soar.orchestrator import SOAROrchestrator
from soar.playbook_engine import PlaybookEngine, playbook_engine
from soar.recommendation.store import RecommendationStore
from soc_dashboard.server import app


class _NoGraphContextEngine:
    """Stub ContextEngine: không gọi graph_rag (trước đây gọi Gemini + Neo4j cloud + mở chroma_db thật)."""

    def enrich(self, alert):
        from soar.context_engine import ContextResult
        return ContextResult(status="NO_CONTEXT", trace_id=alert.trace_id, correlation_id=alert.correlation_id,
                             limitations=["mock: no graph context in offline tests"])


@pytest.fixture
def isolated_orchestrator(tmp_path: Path, mock_neo4j_driver) -> SOAROrchestrator:
    """
    Kịch bản "live path" với dịch vụ giả (mock test):
    - live_enrichment_enabled=True để đi qua nhánh AI_REASONING như production;
    - ContextEngine stub, AIAnalyst không có LLM client (phân tích deterministic);
    - Neo4j driver giả báo ServiceUnavailable -> Hybrid RAG phải DEGRADED, không crash.
    """
    from neo4j.exceptions import ServiceUnavailable
    mock_neo4j_driver(error=ServiceUnavailable("mock: Neo4j unavailable"))
    store = RecommendationStore(db_path=tmp_path / "test_scenarios_rec.db")
    return SOAROrchestrator(
        recommendation_store=store,
        live_enrichment_enabled=True,
        context_engine=_NoGraphContextEngine(),
        ai_analyst=AIAnalyst(enable_live=False),
    )


@pytest.fixture
def client() -> TestClient:
    return TestClient(app)


# 1. WAF SQL Injection
def test_scenario_01_waf_sql_injection(isolated_orchestrator: SOAROrchestrator):
    raw_alert = {
        "id": "ALT-WAF-SQLI-001",
        "timestamp": "2026-10-16T08:30:00Z",
        "rule": {
            "id": "100201",
            "level": 12,
            "description": "OWASP CRS SQL Injection detected in parameter id",
            "groups": ["web", "waf", "sqli"],
        },
        "agent": {"id": "002", "name": "dmz-waf", "ip": "10.0.1.5"},
        "data": {
            "srcip": "198.51.100.42",
            "dstip": "10.0.1.10",
            "dstport": "443",
            "http_method": "POST",
            "url": "/login.php?id=1' UNION SELECT 1,username,password FROM users--",
            "status_code": "403",
        },
    }
    res = isolated_orchestrator.orchestrate(raw_alert, source="wazuh", source_mode="simulation")
    assert res.status in ("SUCCESS", "PENDING_APPROVAL")
    assert res.ai_analysis is not None
    assert "sql" in res.ai_analysis.get("attack_type", "").lower()
    assert res.ai_analysis.get("playbook_id") == "WAF-001"
    assert res.recommendation is not None
    assert res.recommendation.get("severity") in ("CRITICAL", "HIGH", "MEDIUM")

    # Safety check: no containment executed automatically
    for action in res.recommendation.get("proposed_actions", []):
        assert action.get("executed") is False

    # Check case management
    assert res.case_result is not None
    case_id = res.case_result.case_id if hasattr(res.case_result, "case_id") else res.case_result.get("case_id", "")
    tasks = res.case_result.tasks if hasattr(res.case_result, "tasks") else res.case_result.get("tasks", [])
    assert case_id.startswith("CASE-")
    assert len(tasks) >= 6


# 2. WAF Cross-Site Scripting (XSS)
def test_scenario_02_waf_xss(isolated_orchestrator: SOAROrchestrator):
    raw_alert = {
        "id": "ALT-WAF-XSS-001",
        "timestamp": "2026-10-16T08:35:00Z",
        "rule": {
            "id": "100202",
            "level": 8,
            "description": "OWASP CRS XSS filter trigger detected",
            "groups": ["web", "waf", "xss"],
        },
        "agent": {"id": "002", "name": "dmz-waf", "ip": "10.0.1.5"},
        "data": {
            "srcip": "203.0.113.88",
            "dstip": "10.0.1.10",
            "dstport": "443",
            "http_method": "GET",
            "url": "/search?q=<script>alert('xss_poc')</script>",
            "status_code": "200",
        },
    }
    res = isolated_orchestrator.orchestrate(raw_alert, source="wazuh", source_mode="simulation")
    assert res.status in ("SUCCESS", "PENDING_APPROVAL")
    assert "xss" in res.ai_analysis.get("attack_type", "").lower()
    assert res.ai_analysis.get("playbook_id") == "WAF-002"
    assert res.case_result is not None


# 3. WAF Path Traversal / LFI
def test_scenario_03_waf_path_traversal(isolated_orchestrator: SOAROrchestrator):
    raw_alert = {
        "id": "ALT-WAF-LFI-001",
        "timestamp": "2026-10-16T08:40:00Z",
        "rule": {
            "id": "100204",
            "level": 11,
            "description": "OWASP CRS Path Traversal / Directory Traversal attempt",
            "groups": ["web", "waf", "path_traversal"],
        },
        "agent": {"id": "002", "name": "dmz-waf", "ip": "10.0.1.5"},
        "data": {
            "srcip": "192.0.2.15",
            "dstip": "10.0.1.10",
            "dstport": "443",
            "http_method": "GET",
            "url": "/download?file=../../../../etc/passwd",
            "status_code": "403",
        },
    }
    res = isolated_orchestrator.orchestrate(raw_alert, source="wazuh", source_mode="simulation")
    assert res.status in ("SUCCESS", "PENDING_APPROVAL")
    assert any(term in res.ai_analysis.get("attack_type", "").lower() for term in ["traversal", "inclusion", "lfi"])
    assert res.ai_analysis.get("playbook_id") in ("WAF-004", "WAF-006")


# 4. WAF HTTP Flood / DoS
def test_scenario_04_waf_http_flood(isolated_orchestrator: SOAROrchestrator):
    raw_alert = {
        "id": "ALT-WAF-FLOOD-001",
        "timestamp": "2026-10-16T08:45:00Z",
        "rule": {
            "id": "100205",
            "level": 10,
            "description": "High rate of HTTP GET requests - potential HTTP Flood",
            "groups": ["web", "waf", "dos", "flood"],
        },
        "agent": {"id": "002", "name": "dmz-waf", "ip": "10.0.1.5"},
        "data": {
            "srcip": "198.51.100.99",
            "dstip": "10.0.1.10",
            "dstport": "80",
            "http_method": "GET",
            "url": "/api/catalog/search",
            "status_code": "503",
        },
    }
    res = isolated_orchestrator.orchestrate(raw_alert, source="wazuh", source_mode="simulation")
    assert res.status in ("SUCCESS", "PENDING_APPROVAL")
    assert res.ai_analysis.get("playbook_id") in ("WAF-005", "PB-WEB-DOS", "PB-WEB-FLOOD", "PB-GENERIC-TRIAGE")


# 5. Windows Suspicious Process
def test_scenario_05_windows_suspicious_process(isolated_orchestrator: SOAROrchestrator):
    raw_alert = {
        "id": "ALT-WIN-PROC-001",
        "timestamp": "2026-10-16T09:00:00Z",
        "rule": {
            "id": "60105",
            "level": 12,
            "description": "Suspicious PowerShell execution with encoded command",
            "groups": ["windows", "sysmon", "execution"],
        },
        "agent": {"id": "010", "name": "win-dc-01", "ip": "10.0.2.10"},
        "data": {
            "win": {
                "eventdata": {
                    "image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                    "commandLine": "powershell.exe -NoP -NonI -W Hidden -Enc SQBFAFgA...",
                    "processId": "4812",
                    "parentImage": "C:\\Windows\\System32\\cmd.exe",
                }
            }
        },
    }
    res = isolated_orchestrator.orchestrate(raw_alert, source="windows", source_mode="simulation")
    assert res.status in ("SUCCESS", "PENDING_APPROVAL")
    assert res.ai_analysis is not None
    assert res.case_result is not None


# 6. Windows Suspicious Network Connection
def test_scenario_06_windows_suspicious_network_connection(isolated_orchestrator: SOAROrchestrator):
    raw_alert = {
        "id": "ALT-WIN-NET-001",
        "timestamp": "2026-10-16T09:05:00Z",
        "rule": {
            "id": "5156",
            "level": 10,
            "description": "Outbound connection to dangerous remote port 4444",
            "groups": ["windows", "wfp", "network"],
        },
        "agent": {"id": "010", "name": "win-dc-01", "ip": "10.0.2.10"},
        "data": {
            "srcip": "10.0.2.10",
            "dstip": "198.51.100.77",
            "dstport": "4444",
            "protocol": "TCP",
            "direction": "Outbound",
            "process_name": "svchost_fake.exe",
        },
    }
    res = isolated_orchestrator.orchestrate(raw_alert, source="windows", source_mode="simulation")
    assert res.status in ("SUCCESS", "PENDING_APPROVAL")
    assert res.ai_analysis.get("severity") in ("CRITICAL", "HIGH", "MEDIUM")


# 7. Wazuh Brute-force Attack
def test_scenario_07_wazuh_bruteforce(isolated_orchestrator: SOAROrchestrator):
    raw_alert = {
        "id": "ALT-WAF-AUTH-001",
        "timestamp": "2026-10-16T09:10:00Z",
        "rule": {
            "id": "30101",
            "level": 10,
            "description": "Multiple web authentication failures from same IP",
            "groups": ["web", "authentication_failed", "attack"],
        },
        "agent": {"id": "002", "name": "dmz-waf", "ip": "10.0.1.5"},
        "data": {
            "srcip": "198.51.100.220",
            "dstip": "10.0.1.10",
            "dstport": "443",
            "http_method": "POST",
            "url": "/login",
            "status_code": "401",
        },
    }
    res = isolated_orchestrator.orchestrate(raw_alert, source="wazuh", source_mode="simulation")
    assert res.status in ("SUCCESS", "PENDING_APPROVAL")
    assert res.ai_analysis.get("playbook_id") in ("WAF-009", "PB-AUTH-BRUTEFORCE", "PB-GENERIC-TRIAGE")


# 8. Duplicate Alert Idempotency
def test_scenario_08_duplicate_alert_idempotency(client: TestClient):
    alert_payload = {
        "alert": {
            "id": "test-idempotency-001",
            "timestamp": "2026-10-16T09:15:00Z",
            "rule": {
                "id": "31103",
                "level": 12,
                "description": "SQL Injection attempt - idempotency test",
            },
            "agent": {"id": "001", "name": "web-waf"},
            "data": {
                "srcip": "198.51.100.155",
                "dstip": "10.0.1.10",
                "url": "/test?id=1'--",
            },
        }
    }
    # First submission
    resp1 = client.post("/api/webhook/wazuh", json=alert_payload)
    assert resp1.status_code in (200, 202)

    # Second submission of identical alert
    resp2 = client.post("/api/webhook/wazuh", json=alert_payload)
    assert resp2.status_code in (200, 202)
    data2 = resp2.json()
    assert data2.get("status") in ("DUPLICATE", "ACCEPTED")


# 9. Missing Alert Fields (Fault Tolerance)
def test_scenario_09_missing_alert_fields(isolated_orchestrator: SOAROrchestrator):
    # Minimal alert with almost everything missing
    minimal_alert = {
        "rule": {"id": "99999"}
    }
    res = isolated_orchestrator.orchestrate(minimal_alert, source="wazuh", source_mode="simulation")
    # Must not raise unhandled exception or crash; safely returns status and errors list
    assert res.status in ("SUCCESS", "ERROR")
    assert isinstance(res.errors, list)


# 10. Graph RAG No-Context Handling (No Hallucination)
def test_scenario_10_graph_rag_no_context_handling():
    analyst = AIAnalyst()
    alert_dict = {
        "alert_id": "ALT-NO-CONTEXT-001",
        "timestamp": "2026-10-16T09:20:00Z",
        "rule_id": "31199",
        "rule_level": 7,
        "description": "Generic HTTP notice",
        "src_ip": "1.2.3.4",
        "dst_ip": "5.6.7.8",
        "source": "wazuh",
    }
    empty_context = {
        "graph_connections": [],
        "mitre_matches": [],
        "related_events": [],
    }

    result = analyst.analyze(alert_dict, context=empty_context)
    assert isinstance(result, AnalystResult)
    # The analyst must acknowledge lack of graph context or state low confidence, not invent nodes
    assert result.confidence <= 0.85
    assert result.alert_id == "ALT-NO-CONTEXT-001"


# 11. Gemini Timeout / Fallback Handling
def test_scenario_11_gemini_fallback_handling():
    analyst = AIAnalyst()
    # Mock Gemini client raising an exception on invoke
    mock_client = MagicMock()
    mock_client.invoke.side_effect = RuntimeError("Gemini API connection timeout")
    analyst.client = mock_client

    alert_dict = {
        "alert_id": "ALT-FALLBACK-001",
        "timestamp": "2026-10-16T09:25:00Z",
        "rule_id": "100201",
        "rule_level": 12,
        "description": "SQL Injection attempt",
        "src_ip": "198.51.100.12",
        "dst_ip": "10.0.1.10",
        "url": "/login'--",
        "attack_type": "sql_injection",
    }
    res = analyst.analyze(alert_dict, context={})

    # Fallback must still return complete AnalystResult with safe error/partial state
    assert isinstance(res, AnalystResult)
    assert res.alert_id == "ALT-FALLBACK-001"
    # Mission 4N.33: lỗi kết nối Gemini -> AI_DEGRADED (không được báo SUCCESS)
    assert res.status in ("ERROR", "PARTIAL", "AI_DEGRADED")
    assert res.model_metadata.get("llm_succeeded") is False
    assert res.classification is not None
    assert res.severity is not None


# 12. Playbook Fallback Handling
def test_scenario_12_playbook_fallback_handling():
    engine = PlaybookEngine()
    # Alert with completely unmapped rule and unknown attack
    unknown_alert = {
        "id": "ALT-UNKNOWN-001",
        "alert_id": "ALT-UNKNOWN-001",
        "rule_id": "999999",
        "attack_type": "completely_novel_zero_day",
        "description": "Unknown anomaly pattern detected",
        "severity": "MEDIUM",
        "src_ip": "198.51.100.99",
    }
    result = engine.run(
        alert=unknown_alert,
        context=None,
    )
    # Must fall back gracefully to a triage playbook without raising exception
    assert result is not None
    assert result.status in ("COMPLETED", "SUCCESS", "PENDING_APPROVAL", "RECOMMENDED_ONLY")
    assert result.recommended_action is not None
    assert result.action_dispatch.get("executed") is False
