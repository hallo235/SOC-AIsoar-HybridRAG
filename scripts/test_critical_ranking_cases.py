"""
scripts/test_critical_ranking_cases.py
Mission 4N.26: Critical RAG Ranking Edge Case Verification Suite.

Tests 8 specific ranking scenarios:
1. MITRE entity relevant, playbook irrelevant
2. Playbook relevant, MITRE entity irrelevant
3. Raw telemetry is the strongest evidence
4. Two knowledge sources contradict each other
5. No knowledge entity matches
6. Exact IOC more informative than semantic similarity
7. Benign alert shares process name with malicious scenario
8. Retrieval returns highly similar but incorrect attack scenario
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List

import sys
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from soar.hybrid_rag import (
    hybrid_rag_retriever,
    fuse_evidence,
    classify_alert,
    EvidenceItem,
    RetrieverReport,
)
from soar.schemas import NormalizedAlert


def run_critical_ranking_cases() -> Dict[str, Any]:
    results = {}

    # Case 1: MITRE entity relevant, playbook irrelevant
    alert1 = {
        "alert_id": "CRIT-001",
        "description": "Suspicious PowerShell base64 execution",
        "process": "powershell.exe",
        "command_line": "powershell.exe -enc SQBFAFgA",
        "rule_id": "100210",
        "rule_level": "12",
        "severity": "HIGH",
        "raw_event": {
            "rule": {
                "id": "100210",
                "groups": ["powershell", "execution"],
                "mitre": {"id": ["T1059.001"]},
            }
        }
    }
    res1 = hybrid_rag_retriever.retrieve(alert1)
    top1 = res1.evidence[0] if res1.evidence else None
    results["case_1_mitre_relevant_pb_irrelevant"] = {
        "passed": "T1059.001" in (top1.entities.get("mitre", []) if top1 else []),
        "top_origin": top1.origin if top1 else None,
        "top_mitre": top1.entities.get("mitre", []) if top1 else [],
        "top_playbook": top1.entities.get("waf_playbook", []) if top1 else [],
    }

    # Case 2: Playbook relevant, MITRE entity irrelevant
    alert2 = {
        "alert_id": "CRIT-002",
        "description": "SQL Injection attack detected by ModSecurity CRS",
        "rule_id": "942100",
        "rule_level": "10",
        "severity": "HIGH",
        "raw_event": {
            "rule": {"id": "942100", "groups": ["web", "appsec", "sqli"]},
            "data": {
                "modsec_id": "942100",
                "url": "/search.php?q=1%27%20OR%201=1--",
                "status": "403",
            }
        }
    }
    res2 = hybrid_rag_retriever.retrieve(alert2)
    top2 = res2.evidence[0] if res2.evidence else None
    results["case_2_playbook_relevant_mitre_irrelevant"] = {
        "passed": any("WAF-001" in e.entities.get("waf_playbook", []) for e in res2.evidence[:3]),
        "playbooks_found": [e.entities.get("waf_playbook") for e in res2.evidence if e.entities.get("waf_playbook")],
    }

    # Case 3: Raw telemetry is the strongest evidence
    alert3 = {
        "alert_id": "CRIT-003",
        "description": "Custom proprietary backdoor executed with explicit argument --evil-drop",
        "process": "C:\\temp\\evil.exe",
        "command_line": "evil.exe --evil-drop",
        "rule_id": "999999",
        "rule_level": "15",
        "severity": "CRITICAL",
    }
    res3 = hybrid_rag_retriever.retrieve(alert3)
    # The log evidence should rank high and not be suppressed
    log_items = [e for e in res3.evidence if e.origin == "alert_log"]
    results["case_3_raw_telemetry_strongest"] = {
        "passed": len(log_items) > 0 and log_items[0].relevance >= 1.0,
        "log_evidence_count": len(log_items),
        "log_evidence_relevance": log_items[0].relevance if log_items else 0.0,
    }

    # Case 4: Two sources contradict each other
    alert4 = {
        "alert_id": "CRIT-004",
        "description": "Log indicates SQL Injection but external query matches Brute Force",
        "rule_id": "100101",
        "severity": "HIGH",
        "raw_event": {
            "rule": {"id": "100101", "groups": ["sqli"]},
            "data": {"modsec_id": "942100"}
        }
    }
    cls4 = classify_alert(alert4)
    # Construct contradictory items manually to test conflict detection
    item_sqli = EvidenceItem(
        evidence_id="ev-sqli-01",
        title="SQL Injection Playbook",
        origin="vector_lexical",
        knowledge_class="curated_knowledge",
        relevance=0.9,
        content="Playbook for SQL injection defense",
        entities={"waf_playbook": ["WAF-001"]},
    )
    item_brute = EvidenceItem(
        evidence_id="ev-brute-01",
        title="Brute Force Playbook",
        origin="vector_lexical",
        knowledge_class="curated_knowledge",
        relevance=0.85,
        content="Playbook for Authentication Brute Force",
        entities={"waf_playbook": ["WAF-009"]},
    )
    rep = RetrieverReport(name="test_conflict", status="OK", duration_ms=1.0, hits=2)
    res4 = fuse_evidence(cls4, [(rep, [item_sqli, item_brute])])
    results["case_4_contradictory_sources"] = {
        "passed": len(res4.conflicts) > 0 or any("WAF-009" in c for c in res4.conflicts),
        "conflicts": res4.conflicts,
    }

    # Case 5: No knowledge entity matches
    alert5 = {
        "alert_id": "CRIT-005",
        "description": "Completely unknown proprietary protocol event on port 49152",
        "rule_id": "888888",
        "severity": "LOW",
    }
    res5 = hybrid_rag_retriever.retrieve(alert5)
    results["case_5_no_knowledge_entity_match"] = {
        "passed": all(e.final_score <= 0.8 for e in res5.evidence if e.origin != "alert_log"),
        "supported_mitre": res5.supported_mitre_ids,
        "max_score_external": max((e.final_score for e in res5.evidence if e.origin != "alert_log"), default=0.0),
    }

    # Case 6: Exact IOC more informative than semantic similarity
    alert6 = {
        "alert_id": "CRIT-006",
        "description": "Outbound connection to known malware C2 IP 198.51.100.99",
        "ip": "198.51.100.99",
        "rule_id": "100220",
        "severity": "CRITICAL",
    }
    res6 = hybrid_rag_retriever.retrieve(alert6)
    log_iocs = [e for e in res6.evidence if "198.51.100.99" in e.content]
    results["case_6_exact_ioc_informative"] = {
        "passed": len(log_iocs) > 0,
        "ioc_found_in_evidence": len(log_iocs) > 0,
    }

    # Case 7: Benign alert shares process name with malicious scenario (powershell.exe)
    alert7 = {
        "alert_id": "CRIT-007",
        "description": "Legitimate admin script inventory execution via powershell.exe",
        "process": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
        "command_line": "powershell.exe -NoProfile -File C:\\ITOps\\Get-Asset.ps1",
        "rule_id": "100403",
        "rule_level": "3",
        "severity": "LOW",
    }
    res7 = hybrid_rag_retriever.retrieve(alert7)
    # Must NOT attribute high-confidence attack techniques to this benign powershell
    unsupported_attack = [e for e in res7.evidence if e.origin in ("static_mapping", "graph_live") and e.relevance > 0.8]
    results["case_7_benign_shares_process_name"] = {
        "passed": len(unsupported_attack) == 0,
        "unsupported_attack_count": len(unsupported_attack),
    }

    # Case 8: Retrieval returns highly similar but incorrect attack scenario
    alert8 = {
        "alert_id": "CRIT-008",
        "description": "XSS stored attack in comment field",
        "rule_id": "100102",
        "severity": "HIGH",
        "raw_event": {
            "rule": {"id": "100102", "groups": ["xss"]},
            "data": {"modsec_id": "941100"}
        }
    }
    res8 = hybrid_rag_retriever.retrieve(alert8)
    # Playbook should be WAF-002 (XSS), not WAF-001 (SQLi)
    top_pbs = [e.entities.get("waf_playbook") for e in res8.evidence if e.entities.get("waf_playbook")]
    results["case_8_similar_but_incorrect_scenario"] = {
        "passed": any("WAF-002" in (pb or []) for pb in top_pbs) and not any("WAF-001" in (pb or []) for pb in top_pbs[:1]),
        "playbooks": top_pbs[:3],
    }

    print("\n=== CRITICAL RANKING CASES RESULTS ===")
    for k, v in results.items():
        status = "PASS" if v.get("passed") else "FAIL"
        print(f"  [{status}] {k}: {v}")

    output_path = Path("data/evaluation/critical_ranking_results.json")
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2)

    return results


if __name__ == "__main__":
    run_critical_ranking_cases()
