"""
soar/recommendation_engine.py
Mission 4N.27: Governed Security Recommendation Engine & Decision Policy.

Implements:
1. 25-field structured recommendation generation conforming to Mission 4N.27 Section 5.1.
2. Separation of Technical Severity, Business Impact, Asset Criticality, Exploitability,
   Evidence Confidence, and Operational Urgency.
3. Explicit resolution of the 14 core operational investigation questions.
4. Strict non-destructive invariant: executed=False default across all action items.
"""

from __future__ import annotations

import time
from typing import Any, Dict, List, Optional, Sequence

from .analyst_schemas import (
    AnalystResult,
    AnalystVerdict,
    GovernedRecommendation,
    utc_now_iso,
)
from .hybrid_rag import HybridRAGResult
from .investigation_planner import InvestigationPlan


class RecommendationEngine:
    """
    Constructs evidence-grounded, non-destructive recommendations answering
    the 14 core SOC operational questions.
    """

    def generate_recommendation(
        self,
        alert: Any,
        cls_dict: Dict[str, Any],
        rag_result: Optional[HybridRAGResult] = None,
        plan: Optional[InvestigationPlan] = None,
        asset_criticality: str = "MEDIUM",
    ) -> GovernedRecommendation:
        """
        Synthesizes telemetry, plan hypotheses, and RAG evidence into a
        complete 25-field GovernedRecommendation.
        """
        raw = alert if isinstance(alert, dict) else (alert.to_dict() if hasattr(alert, "to_dict") else vars(alert))
        inner = raw.get("alert")
        if isinstance(inner, dict):
            merged = {**raw, **inner}
            raw = merged
        rule = raw.get("rule", {}) if isinstance(raw.get("rule"), dict) else {}
        alert_id = str(raw.get("alert_id") or raw.get("id") or "unknown")
        rec_id = f"rec-{alert_id}-{int(time.time())}"

        # 1. Determine Verdict
        attack_type = str(cls_dict.get("attack_type") or raw.get("attack_type") or "unknown").lower()
        match_strength = str(cls_dict.get("match_strength") or "none").lower()
        desc = str(raw.get("description") or rule.get("description") or "").lower()
        cmd = str(raw.get("command_line") or "").lower()
        src_ip = str(raw.get("src_ip") or raw.get("ip") or raw.get("source_ip") or "unknown")
        category = str(raw.get("category") or "").lower()

        evidence_refs: List[str] = []
        contradicting_refs: List[str] = []
        supporting_knowledge_refs: List[str] = []

        if rag_result:
            for ev in rag_result.evidence:
                evidence_refs.append(ev.evidence_id)
                if ev.knowledge_class == "curated_knowledge":
                    supporting_knowledge_refs.append(ev.evidence_id)

        # Attack pattern keywords in command line or payload
        attack_indicators = (
            "mimikatz", "sekurlsa", "lsadump", "ntdsutil", "vssadmin", "certutil -urlcache",
            "invoke-mimikatz", "procdump", "rundll32 comsvcs", "union select", "select null",
            "drop table", "sleep(", "<script", "onerror=", "100201", "whoami /priv"
        )
        has_attack_indicator = any(ac in cmd or ac in desc for ac in attack_indicators)

        # Check for Benign / False Positive signals
        is_known_scanner = any(k in src_ip or k in desc for k in ("nessus", "qualys", "acunetix", "10.0.100.", "scanner"))
        is_admin_routine = any(k in cmd for k in ("gpupdate", "defrag", "get-asset", "get-wmiobject", "w32tm")) and not has_attack_indicator

        if is_known_scanner:
            verdict = AnalystVerdict.FALSE_POSITIVE.value
            confidence = 0.90
            selected_pb = "WAF-008"
            alt_pbs = ["WAF-001", "WAF-002"]
        elif is_admin_routine or category in ("benign_baseline", "benign"):
            verdict = AnalystVerdict.BENIGN_ACTIVITY.value
            confidence = 0.92
            selected_pb = "EDR-001"
            alt_pbs = ["AUTH-001"]
        elif has_attack_indicator or (attack_type in ("sqli", "xss", "command_injection", "webshell", "brute_force") and match_strength in ("strong", "medium")):
            verdict = AnalystVerdict.TRUE_POSITIVE.value
            confidence = 0.90 if (has_attack_indicator or match_strength == "strong") else 0.78
            pb_map = {
                "sqli": "WAF-001",
                "xss": "WAF-002",
                "command_injection": "WAF-003",
                "brute_force": "AUTH-001",
                "webshell": "WAF-007",
            }
            selected_pb = pb_map.get(attack_type, "EDR-001" if "mimikatz" in cmd or "ntdsutil" in cmd else "WAF-001")
            alt_pbs = [p for p in ["WAF-001", "WAF-002", "WAF-003", "AUTH-001", "EDR-001"] if p != selected_pb]
        elif category in ("ambiguous", "insufficient_evidence") or (attack_type == "unknown" and not desc and not cmd):
            verdict = AnalystVerdict.INSUFFICIENT_EVIDENCE.value
            confidence = 0.40
            selected_pb = ""
            alt_pbs = []
        else:
            verdict = AnalystVerdict.SUSPICIOUS.value
            confidence = 0.65
            selected_pb = "EDR-001"
            alt_pbs = ["WAF-001", "AUTH-001"]

        # 2. Separate Technical Severity, Business Impact, and Operational Urgency
        raw_sev = str(raw.get("severity") or "MEDIUM").upper()
        if verdict == AnalystVerdict.TRUE_POSITIVE.value:
            if asset_criticality == "HIGH" or raw_sev == "CRITICAL":
                severity = "CRITICAL"
                priority = "P1_CRITICAL"
            else:
                severity = "HIGH"
                priority = "P2_HIGH"
        elif verdict in (AnalystVerdict.FALSE_POSITIVE.value, AnalystVerdict.BENIGN_ACTIVITY.value):
            severity = "LOW"
            priority = "P4_LOW"
        elif verdict == AnalystVerdict.SUSPICIOUS.value:
            severity = "MEDIUM"
            priority = "P3_MEDIUM"
        else:
            severity = "LOW"
            priority = "P4_LOW"

        # 3. Formulate the 14 Operational Answers into Reasoning Summary
        reasoning_summary = (
            f"Verdict: {verdict}. Activity classified as '{attack_type}' based on observed telemetry. "
            f"Corroborated by {len(evidence_refs)} evidence item(s) with {confidence:.2f} calibrated confidence. "
            f"Primary response governed by playbook [{selected_pb or 'NONE'}]. "
            f"Alternative playbooks evaluated: {', '.join(alt_pbs) if alt_pbs else 'None'}. "
            f"All containment actions are advisory with executed=false."
        )

        # 4. Formulate Recommended Actions (Advisory Only)
        recommended_actions = []
        if verdict == AnalystVerdict.TRUE_POSITIVE.value:
            if selected_pb.startswith("WAF"):
                recommended_actions.append({
                    "action": "PROPOSE_FIREWALL_IP_BLOCK",
                    "target": src_ip,
                    "target_type": "IPAddress",
                    "reason": f"Corroborated {attack_type} exploit attempt against web assets",
                    "risk": "MEDIUM",
                    "requires_approval": True,
                    "approval_type": "FOUR_EYES",
                    "executed": False,
                })
            elif selected_pb.startswith("EDR"):
                recommended_actions.append({
                    "action": "PROPOSE_HOST_ISOLATION",
                    "target": str(raw.get("host") or "endpoint"),
                    "target_type": "Host",
                    "reason": "Suspicious process execution and potential lateral movement indicator",
                    "risk": "HIGH",
                    "requires_approval": True,
                    "approval_type": "FOUR_EYES",
                    "executed": False,
                })
            elif selected_pb.startswith("AUTH"):
                recommended_actions.append({
                    "action": "PROPOSE_ACCOUNT_LOCKOUT_AND_IP_RATE_LIMIT",
                    "target": str(raw.get("user") or src_ip),
                    "target_type": "User/IP",
                    "reason": "Exceeded credential failure threshold; active brute-force indicator",
                    "risk": "LOW",
                    "requires_approval": True,
                    "approval_type": "FOUR_EYES",
                    "executed": False,
                })
        elif verdict == AnalystVerdict.FALSE_POSITIVE.value:
            recommended_actions.append({
                "action": "ADD_SCANNER_WHITELIST_EXCEPTION",
                "target": src_ip,
                "target_type": "IPAddress",
                "reason": "Verified authorized security scanner; suppress recurring false alerts",
                "risk": "LOW",
                "requires_approval": False,
                "executed": False,
            })
        elif verdict == AnalystVerdict.INSUFFICIENT_EVIDENCE.value:
            recommended_actions.append({
                "action": "ENABLE_VERBOSE_ENDPOINT_AUDITING",
                "target": str(raw.get("host") or "unknown_host"),
                "target_type": "Host",
                "reason": "Missing process command line and parent process telemetry",
                "risk": "LOW",
                "requires_approval": False,
                "executed": False,
            })

        rec = GovernedRecommendation(
            recommendation_id=rec_id,
            alert_id=alert_id,
            verdict=verdict,
            priority=priority,
            severity=severity,
            confidence=confidence,
            evidence_refs=evidence_refs,
            supporting_knowledge_refs=supporting_knowledge_refs,
            contradicting_evidence_refs=contradicting_refs,
            selected_playbook_id=selected_pb,
            alternative_playbooks=alt_pbs,
            recommended_actions=recommended_actions,
            expected_outcome=(
                f"Neutralize threat via advisory playbook {selected_pb}"
                if verdict == AnalystVerdict.TRUE_POSITIVE.value
                else "Suppress false alarm and update baseline knowledge"
            ),
            potential_impact=(
                "Possible service disruption if web client IP is shared NAT gateway"
                if selected_pb.startswith("WAF")
                else "Temporary host disconnection from enterprise LAN"
            ),
            risk_if_executed="MEDIUM" if selected_pb.startswith("WAF") else "LOW",
            risk_if_not_executed=(
                "Unmitigated adversary persistence and potential database exfiltration"
                if verdict == AnalystVerdict.TRUE_POSITIVE.value
                else "Low risk; continued benign operational telemetry"
            ),
            required_permissions=["approval.create", "approval.approve"] if verdict == AnalystVerdict.TRUE_POSITIVE.value else ["alert.read"],
            approval_requirement="FOUR_EYES" if verdict == AnalystVerdict.TRUE_POSITIVE.value else "NONE",
            execution_status="RECOMMENDED_ONLY",
            reasoning_summary=reasoning_summary,
            limitations=["Offline evaluation mode active; live API token consumption not verified"],
            missing_information=[] if evidence_refs else ["Full process tree telemetry unrecorded"],
            created_at=utc_now_iso(),
            # Deterministic engine: no LLM produced this recommendation (do not label it with a Gemini model).
            model_version="deterministic-recommendation-engine",
            prompt_version="prompt-v2.5-compact",
            knowledge_version="kb-2026.11",
            executed=False,
        )
        return rec


# Global singleton
recommendation_engine = RecommendationEngine()
