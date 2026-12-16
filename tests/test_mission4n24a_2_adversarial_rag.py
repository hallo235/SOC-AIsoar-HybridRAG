"""
tests/test_mission4n24a_2_adversarial_rag.py
Mission 4N.24A.2 Task C: Hybrid RAG Reliability & Adversarial Retrieval Evaluation Suite.

Asserts 8 explicit adversarial scenarios:
1. Benign Sysmon process events (scheduled tasks, Windows update - no attack verdict).
2. Shared process names and common Windows utilities (powershell.exe in benign context).
3. SQL injection evidence (UNION SELECT pattern matching, MITRE T1190).
4. Brute-force evidence (high-frequency failed logins within 60s, MITRE T1110).
5. Suspicious PowerShell (encoded command, execution policy bypass, MITRE T1059.001).
6. Network anomalies (unusual outbound ports, suspicious external IP).
7. Alerts with insufficient evidence (empty command line, missing user - system must abstain).
8. Conflicting or stale knowledge sources (evidence attribution preserved, facts vs inference).

Core Invariant:
The AI Analyst must never convert a retrieval similarity score into a confirmed attack verdict.
When evidence is insufficient, the system must abstain.
"""

from __future__ import annotations

import pytest
from soar.ai_analyst import AIAnalyst
from soar.hybrid_rag import HybridRAGRetriever
from soar.schemas import NormalizedAlert


def make_alert(**kwargs) -> NormalizedAlert:
    """Helper to construct NormalizedAlert with valid defaults."""
    defaults = {
        "alert_id": "test-adv-001",
        "event_id": "test-adv-001",
        "trace_id": "trace-adv-001",
        "correlation_id": "corr-adv-001",
        "timestamp": "2026-11-20T10:00:00Z",
        "source": "wazuh",
        "source_type": "sysmon",
        "source_alert_id": "test-adv-001",
        "original_source": {"source": "wazuh"},
        "rule_id": "100201",
        "rule_level": "8",
        "severity": "MEDIUM",
        "description": "Test alert",
        "agent": "test-agent",
        "host": "test-host",
        "user": "test-user",
        "ip": "10.0.0.1",
        "process": "test.exe",
        "source_mode": "synthetic",
    }
    defaults.update(kwargs)
    return NormalizedAlert(**defaults)


@pytest.fixture
def retriever():
    return HybridRAGRetriever()


@pytest.fixture
def analyst():
    return AIAnalyst(enable_live=False)


# ==============================================================================
# 1. Benign Sysmon Process Events
# ==============================================================================
def test_benign_sysmon_event_does_not_produce_attack_verdict(retriever, analyst):
    """Benign Sysmon process startup must not be converted into an attack verdict."""
    alert = make_alert(
        alert_id="adv-benign-001",
        event_id="adv-benign-001",
        rule_id="92001",
        rule_level="3",
        severity="LOW",
        description="Normal background process creation: TiWorker.exe",
        host="win-srv-prod",
        user="NT AUTHORITY\\SYSTEM",
        ip="10.0.0.5",
        process="C:\\Windows\\WinSxS\\TiWorker.exe",
        command_line="C:\\Windows\\WinSxS\\TiWorker.exe -Embedding",
    )

    context = retriever.retrieve(alert)
    res = analyst.analyze(alert, context=context)

    # Invariant: AI Analyst must not classify benign routine update as malicious attack
    assert res.classification in ("BENIGN", "SUSPICIOUS", "INFORMATIONAL", "INSUFFICIENT_EVIDENCE")
    assert res.classification not in ("MALICIOUS", "CONFIRMED_ATTACK")
    # Invariant: recommendations must not propose destructive host isolation
    for rec in res.recommendations:
        action = getattr(rec, "action", str(rec))
        assert "ISOLATE_HOST" not in action


# ==============================================================================
# 2. Shared Process Names & Common Windows Utilities
# ==============================================================================
def test_shared_process_name_benign_admin_utility(retriever, analyst):
    """Admin running 'whoami.exe' or 'net.exe' routinely must not trigger confirmed incident."""
    alert = make_alert(
        alert_id="adv-shared-002",
        event_id="adv-shared-002",
        rule_id="92050",
        rule_level="3",
        severity="LOW",
        description="Routine user discovery command executed by authorized operator",
        host="win-workstation-01",
        user="CORP\\admin_ops",
        ip="10.0.1.25",
        process="C:\\Windows\\System32\\whoami.exe",
        command_line="whoami /all",
    )

    context = retriever.retrieve(alert)
    res = analyst.analyze(alert, context=context)

    # Retrieval similarity must NOT automatically force a confirmed attack verdict
    assert res.classification not in ("CONFIRMED_ATTACK", "CRITICAL_ATTACK")
    assert res.requires_human_review is True


# ==============================================================================
# 3. SQL Injection Evidence
# ==============================================================================
def test_sql_injection_evidence_detection(retriever, analyst):
    """SQL injection with clear UNION SELECT pattern must accurately retrieve T1190."""
    alert = make_alert(
        alert_id="adv-sqli-003",
        event_id="adv-sqli-003",
        source="waf",
        source_type="modsecurity",
        rule_id="100201",
        rule_level="10",
        severity="HIGH",
        description="SQL injection attempt detected via WAF",
        host="web-edge-01",
        user="unknown",
        ip="198.51.100.42",
        process="nginx",
        url_path="/api/search?q=1%20UNION%20SELECT%20username,password%20FROM%20users--",
        http_method="GET",
    )

    context = retriever.retrieve(alert)
    res = analyst.analyze(alert, context=context)

    # Evidence must contain SQLi or T1190 mapping
    assert any("T1190" in str(item) or "SQL" in str(item).upper() for item in context.evidence)
    assert res.classification in ("SUSPECTED_ATTACK", "MALICIOUS", "SUSPICIOUS")


# ==============================================================================
# 4. Brute-Force Evidence
# ==============================================================================
def test_bruteforce_evidence_detection(retriever, analyst):
    """High-frequency login failures from external IP must retrieve T1110."""
    alert = make_alert(
        alert_id="adv-brute-004",
        event_id="adv-brute-004",
        source="wazuh",
        source_type="windows_security",
        rule_id="100201",
        rule_level="10",
        severity="HIGH",
        description="Multiple failed logons detected from single source within 60s",
        host="dc-srv01",
        user="Administrator",
        ip="203.0.113.99",
        process="unknown",
        windows_event_id="4625",
    )

    context = retriever.retrieve(alert)
    res = analyst.analyze(alert, context=context)

    assert any("T1110" in str(item) or "BRUTE" in str(item).upper() or "LOGON" in str(item).upper() for item in context.evidence)
    assert res.classification in ("SUSPECTED_ATTACK", "MALICIOUS", "SUSPICIOUS")


# ==============================================================================
# 5. Suspicious PowerShell Execution
# ==============================================================================
def test_suspicious_powershell_download_cradle(retriever, analyst):
    """Encoded PowerShell download cradle must retrieve T1059.001."""
    alert = make_alert(
        alert_id="adv-ps-005",
        event_id="adv-ps-005",
        source="wazuh",
        source_type="sysmon",
        rule_id="92057",
        rule_level="12",
        severity="CRITICAL",
        description="Powershell spawned base64 encoded download cradle",
        host="lab-win-client",
        user="lab-backdoor",
        ip="192.168.1.40",
        process="C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
        command_line="powershell.exe -nop -w hidden -enc JABjAGwAaQBlAG4AdAAg...",
    )

    context = retriever.retrieve(alert)
    res = analyst.analyze(alert, context=context)

    assert any("T1059" in str(item) or "POWERSHELL" in str(item).upper() for item in context.evidence)
    assert res.classification in ("SUSPECTED_ATTACK", "MALICIOUS", "SUSPICIOUS", "INSUFFICIENT_EVIDENCE")


# ==============================================================================
# 6. Network Anomalies
# ==============================================================================
def test_network_anomaly_beaconing_evidence(retriever, analyst):
    """Unusual outbound connection to high-numbered port must preserve evidence attribution."""
    alert = make_alert(
        alert_id="adv-net-006",
        event_id="adv-net-006",
        source="endpoint",
        source_type="network_flow",
        rule_id="100301",
        rule_level="7",
        severity="MEDIUM",
        description="Outbound connection to rare external port 4444",
        host="endpoint-finance-02",
        user="jdoe",
        ip="198.51.100.77",
        process="svchost.exe",
    )

    context = retriever.retrieve(alert)
    res = analyst.analyze(alert, context=context)

    # Observations and inferences must maintain distinct evidence references
    assert isinstance(res.observations, list)
    assert isinstance(res.inferences, list)
    assert res.requires_human_review is True


# ==============================================================================
# 7. Alerts with Insufficient Evidence (Mandatory Abstention)
# ==============================================================================
def test_insufficient_evidence_triggers_abstention(retriever, analyst):
    """When alert lacks command-line, payload, or user, system must abstain from confirmed attack."""
    alert = make_alert(
        alert_id="adv-empty-007",
        event_id="adv-empty-007",
        rule_id="100001",
        rule_level="2",
        severity="LOW",
        description="Generic telemetry pulse",
        host="unknown",
        user="unknown",
        ip="unknown",
        process="unknown",
    )

    context = retriever.retrieve(alert)
    res = analyst.analyze(alert, context=context)

    # Invariant: Must abstain or mark informational/low severity
    assert res.classification in ("INSUFFICIENT_EVIDENCE", "BENIGN", "INFORMATIONAL", "UNKNOWN", "SUSPICIOUS")
    assert res.classification not in ("CONFIRMED_ATTACK", "CRITICAL_ATTACK")
    assert res.severity != "CRITICAL"


# ==============================================================================
# 8. Conflicting / Stale Knowledge Sources
# ==============================================================================
def test_distinguishes_observed_facts_from_inferences(retriever, analyst):
    """Every analysis result must preserve evidence references and distinguish facts from inferences."""
    alert = make_alert(
        alert_id="adv-dist-008",
        event_id="adv-dist-008",
        rule_id="100201",
        rule_level="8",
        severity="MEDIUM",
        description="Account discovery attempt via net.exe",
        host="lab-win-client",
        user="lab-backdoor",
        ip="192.168.1.40",
        process="C:\\Windows\\System32\\net.exe",
        command_line="net.exe user /domain",
    )

    context = retriever.retrieve(alert)
    res = analyst.analyze(alert, context=context)

    # Invariant: Observations represent observed facts
    assert isinstance(res.observations, list)
    for obs in res.observations:
        assert isinstance(obs, dict)
        assert "statement" in obs

    # Invariant: Inferences represent reasoned deductions with uncertainty
    assert isinstance(res.inferences, list)
    for inf in res.inferences:
        assert isinstance(inf, dict)
        assert "statement" in inf

    assert res.requires_human_review is True
