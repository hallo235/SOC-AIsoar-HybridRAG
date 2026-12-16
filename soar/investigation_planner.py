"""
soar/investigation_planner.py
Mission 4N.25: AI Analyst Investigation Engine & Bounded Planner.

Implements:
1. Alert Understanding (normalized factual extraction, distinguishing missing/null values).
2. Investigation Planning (bounded question generation, tool selection, budget controls).
3. Hypothesis Management (competing hypotheses, status tracking, evidence corroboration).
"""

from __future__ import annotations

import enum
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence


class HypothesisStatus(str, enum.Enum):
    OPEN = "OPEN"
    SUPPORTED = "SUPPORTED"
    CONTRADICTED = "CONTRADICTED"
    INCONCLUSIVE = "INCONCLUSIVE"


class EvidenceCategory(str, enum.Enum):
    """
    7 Canonical Evidence Provenance & Epistemological Categories according to Mission 4N.27.
    """
    OBSERVED_FACT = "OBSERVED_FACT"
    AUTHORITATIVE_KNOWLEDGE = "AUTHORITATIVE_KNOWLEDGE"
    CORRELATION = "CORRELATION"
    INFERENCE = "INFERENCE"
    HYPOTHESIS = "HYPOTHESIS"
    CONTRADICTING_EVIDENCE = "CONTRADICTING_EVIDENCE"
    UNKNOWN = "UNKNOWN"


@dataclass
class InvestigationHypothesis:
    """Represents a working security hypothesis during alert investigation."""
    hypothesis_id: str
    description: str
    supporting_evidence_ids: List[str] = field(default_factory=list)
    contradicting_evidence_ids: List[str] = field(default_factory=list)
    missing_evidence: List[str] = field(default_factory=list)
    status: HypothesisStatus = HypothesisStatus.OPEN
    confidence_rationale: str = ""
    next_verification_step: str = ""
    verdict_transition_condition: str = ""
    hypothesis_type: str = "H1_TRUE_POSITIVE"
    confidence: float = 0.5

    @property
    def title(self) -> str:
        return self.description

    @property
    def supporting_evidence(self) -> List[str]:
        return self.supporting_evidence_ids

    def to_dict(self) -> Dict[str, Any]:
        return {
            "hypothesis_id": self.hypothesis_id,
            "description": self.description,
            "hypothesis_type": self.hypothesis_type,
            "supporting_evidence_ids": list(self.supporting_evidence_ids),
            "contradicting_evidence_ids": list(self.contradicting_evidence_ids),
            "missing_evidence": list(self.missing_evidence),
            "status": self.status.value if isinstance(self.status, HypothesisStatus) else str(self.status),
            "confidence": round(float(self.confidence), 4),
            "confidence_rationale": self.confidence_rationale,
            "next_verification_step": self.next_verification_step,
            "verdict_transition_condition": self.verdict_transition_condition,
        }


@dataclass
class InvestigationLimits:
    """Configurable boundaries enforced server-side for every investigation."""
    max_investigation_steps: int = 5
    max_tool_calls: int = 5
    max_retrieval_results: int = 10
    max_context_tokens: int = 2048
    max_gemini_calls: int = 3
    max_retries: int = 2
    timeout_seconds: float = 30.0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "max_investigation_steps": self.max_investigation_steps,
            "max_tool_calls": self.max_tool_calls,
            "max_retrieval_results": self.max_retrieval_results,
            "max_context_tokens": self.max_context_tokens,
            "max_gemini_calls": self.max_gemini_calls,
            "max_retries": self.max_retries,
            "timeout_seconds": self.timeout_seconds,
        }


@dataclass
class InvestigationPlan:
    """Bounded, traceable investigation execution plan."""
    investigation_id: str
    alert_id: str
    known_facts: List[Dict[str, Any]] = field(default_factory=list)
    unknown_questions: List[str] = field(default_factory=list)
    hypotheses: List[InvestigationHypothesis] = field(default_factory=list)
    selected_tools: List[str] = field(default_factory=list)
    step_count: int = 0
    tool_call_count: int = 0
    gemini_call_count: int = 0
    limits: InvestigationLimits = field(default_factory=InvestigationLimits)
    is_complete: bool = False
    completion_reason: str = ""
    created_at: float = field(default_factory=time.time)

    def record_step(self) -> None:
        self.step_count += 1
        if self.step_count >= self.limits.max_investigation_steps:
            self.is_complete = True
            self.completion_reason = "Max investigation steps reached"

    def record_tool_call(self, tool_name: str) -> None:
        self.tool_call_count += 1
        if self.tool_call_count >= self.limits.max_tool_calls:
            self.is_complete = True
            self.completion_reason = "Max tool calls limit reached"

    def record_gemini_call(self) -> None:
        self.gemini_call_count += 1
        if self.gemini_call_count >= self.limits.max_gemini_calls:
            self.is_complete = True
            self.completion_reason = "Max Gemini calls limit reached"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "investigation_id": self.investigation_id,
            "alert_id": self.alert_id,
            "known_facts": self.known_facts,
            "unknown_questions": self.unknown_questions,
            "hypotheses": [h.to_dict() for h in self.hypotheses],
            "selected_tools": self.selected_tools,
            "step_count": self.step_count,
            "tool_call_count": self.tool_call_count,
            "gemini_call_count": self.gemini_call_count,
            "limits": self.limits.to_dict(),
            "is_complete": self.is_complete,
            "completion_reason": self.completion_reason,
        }


class InvestigationPlanner:
    """
    Constructs and governs bounded investigation plans for SOC Analyst L1/L2.
    Ensures competitive hypothesis management and server-side budget limits.
    """

    def __init__(self, default_limits: Optional[InvestigationLimits] = None) -> None:
        self.default_limits = default_limits or InvestigationLimits()

    def understand_alert(self, alert: Any) -> Dict[str, Any]:
        """
        Extracts verified factual telemetry from raw/normalized alert.
        Distinguishes missing/unknown fields without fabricating telemetry.
        """
        raw = alert if isinstance(alert, dict) else (alert.to_dict() if hasattr(alert, "to_dict") else vars(alert))
        rule = raw.get("rule", {}) if isinstance(raw.get("rule"), dict) else {}

        facts = {
            "alert_id": str(raw.get("alert_id") or raw.get("id") or "UNKNOWN"),
            "source": str(raw.get("source") or "UNKNOWN"),
            "timestamp": str(raw.get("timestamp") or "UNKNOWN"),
            "host": str(raw.get("host") or raw.get("agent") or "UNKNOWN"),
            "source_ip": str(raw.get("ip") or raw.get("src_ip") or raw.get("source_ip") or "UNKNOWN"),
            "destination_ip": str(raw.get("destination_ip") or raw.get("dst_ip") or "UNKNOWN"),
            "source_port": raw.get("source_port") or raw.get("src_port") or "UNKNOWN",
            "destination_port": raw.get("destination_port") or raw.get("dst_port") or "UNKNOWN",
            "process": str(raw.get("process") or "UNKNOWN"),
            "parent_process": str(raw.get("parent_process") or "UNKNOWN"),
            "user": str(raw.get("user") or "UNKNOWN"),
            "command_line": str(raw.get("command_line") or "UNKNOWN"),
            "event_category": str(raw.get("source_type") or raw.get("event_category") or "SECURITY_ALERT"),
            "rule_id": str(raw.get("rule_id") or rule.get("id") or "UNKNOWN"),
            "rule_level": str(raw.get("rule_level") or rule.get("level") or "UNKNOWN"),
            "severity": str(raw.get("severity") or "UNKNOWN").upper(),
            "description": str(raw.get("description") or rule.get("description") or "No description"),
            "url_path": raw.get("url_path"),
            "http_method": raw.get("http_method"),
        }
        return facts

    def create_plan(
        self,
        alert: Any,
        context: Optional[Any] = None,
        limits: Optional[InvestigationLimits] = None,
    ) -> InvestigationPlan:
        """
        Generates a bounded investigation plan with competing hypotheses.
        """
        facts = self.understand_alert(alert)
        active_limits = limits or self.default_limits
        alert_id = facts["alert_id"]
        inv_id = f"inv-{alert_id}"

        # 1. Structure Known Facts
        known_facts: List[Dict[str, Any]] = []
        for k, v in facts.items():
            if v not in ("UNKNOWN", None, ""):
                known_facts.append({
                    "field": k,
                    "value": v,
                    "statement": f"{k}: {v}",
                    "category": EvidenceCategory.OBSERVED_FACT.value,
                    "evidence_refs": [alert_id] if alert_id != "UNKNOWN" else [],
                })

        # 2. Formulate Unknowns / Investigation Questions
        unknown_questions: List[str] = []
        if facts["command_line"] in ("UNKNOWN", None, ""):
            unknown_questions.append("Command-line arguments are missing; was script execution involved?")
        if facts["user"] in ("UNKNOWN", None, ""):
            unknown_questions.append("User identity is not specified in telemetry; which account initiated the event?")
        if facts["destination_ip"] in ("UNKNOWN", None, ""):
            unknown_questions.append("Destination network target is unrecorded; was external network traffic observed?")
        if facts["parent_process"] in ("UNKNOWN", None, ""):
            unknown_questions.append("Parent process hierarchy is unknown; what spawned the process?")

        # 3. Formulate Competing Hypotheses
        hypotheses: List[InvestigationHypothesis] = []
        desc_lower = str(facts["description"]).lower()
        cmd_lower = str(facts["command_line"]).lower()
        url_lower = str(facts.get("url_path") or "").lower()

        is_sqli = "sql" in desc_lower or "union select" in url_lower or "100201" in facts["rule_id"]
        is_brute = "failed logon" in desc_lower or "brute" in desc_lower or "4625" in str(facts.get("windows_event_id") or "")
        is_ps = "powershell" in desc_lower or "download cradle" in desc_lower or "-enc" in cmd_lower or "base64" in desc_lower

        if is_sqli:
            hypotheses.append(InvestigationHypothesis(
                hypothesis_id="H1-MALICIOUS-SQLI",
                description="True Positive: Web application targeted by SQL injection exploit attempt",
                hypothesis_type="H1_TRUE_POSITIVE",
                status=HypothesisStatus.OPEN,
                next_verification_step="Verify HTTP payload, database response status, and ModSecurity rule trigger",
                verdict_transition_condition="Transition to TRUE_POSITIVE if SQL syntax manipulation is corroborated and unapproved by security team",
            ))
            hypotheses.append(InvestigationHypothesis(
                hypothesis_id="H2-BENIGN-SCANNER",
                description="False Positive: Automated security scanner probe or benign parameter formatting",
                hypothesis_type="H2_FALSE_POSITIVE",
                status=HypothesisStatus.OPEN,
                next_verification_step="Check source IP reputation and internal authorization ticket for vulnerability scan",
                verdict_transition_condition="Transition to FALSE_POSITIVE if authorized scanner ticket or benign input validation error is verified",
            ))
        elif is_brute:
            hypotheses.append(InvestigationHypothesis(
                hypothesis_id="H1-MALICIOUS-BRUTEFORCE",
                description="True Positive: Adversary performing credential brute-force or password spraying",
                hypothesis_type="H1_TRUE_POSITIVE",
                status=HypothesisStatus.OPEN,
                next_verification_step="Check logon failure frequency, target account scope, and source geolocation",
                verdict_transition_condition="Transition to TRUE_POSITIVE if logon failure volume exceeds baseline and targets unauthorized accounts",
            ))
            hypotheses.append(InvestigationHypothesis(
                hypothesis_id="H2-BENIGN-MISCONFIG",
                description="False Positive: Expired service account password or administrative script misconfiguration",
                hypothesis_type="H2_FALSE_POSITIVE",
                status=HypothesisStatus.OPEN,
                next_verification_step="Inspect whether target account is a service principal with recently changed credentials",
                verdict_transition_condition="Transition to FALSE_POSITIVE / BENIGN_ACTIVITY if service account password synchronization failure is verified",
            ))
        elif is_ps:
            hypotheses.append(InvestigationHypothesis(
                hypothesis_id="H1-MALICIOUS-EXECUTION",
                description="True Positive: Adversary utilizing obfuscated PowerShell for download cradle or execution",
                hypothesis_type="H1_TRUE_POSITIVE",
                status=HypothesisStatus.OPEN,
                next_verification_step="Decode base64 command line, inspect network connection, and check parent process",
                verdict_transition_condition="Transition to TRUE_POSITIVE if obfuscated cradle or unauthorized remote script fetch is verified",
            ))
            hypotheses.append(InvestigationHypothesis(
                hypothesis_id="H2-BENIGN-ADMIN-TASK",
                description="False Positive: Legitimate system administration or deployment script executed via PowerShell",
                hypothesis_type="H2_FALSE_POSITIVE",
                status=HypothesisStatus.OPEN,
                next_verification_step="Correlate with active configuration management, SCCM, or known administrator account",
                verdict_transition_condition="Transition to BENIGN_ACTIVITY if script matches IT maintenance baseline or deployment ticket",
            ))
        else:
            hypotheses.append(InvestigationHypothesis(
                hypothesis_id="H1-SECURITY-ANOMALY",
                description=f"True Positive: Potential unauthorized activity matching rule {facts['rule_id']}",
                hypothesis_type="H1_TRUE_POSITIVE",
                status=HypothesisStatus.OPEN,
                next_verification_step="Correlate with MITRE ATT&CK techniques and surrounding host events",
                verdict_transition_condition="Transition to TRUE_POSITIVE if corroborated by attack techniques and unauthorized process behavior",
            ))
            hypotheses.append(InvestigationHypothesis(
                hypothesis_id="H2-BENIGN-BASELINE",
                description="False Positive: Expected operating system background process or benign false positive",
                hypothesis_type="H2_FALSE_POSITIVE",
                status=HypothesisStatus.OPEN,
                next_verification_step="Compare against host baseline and standard administrative utilities",
                verdict_transition_condition="Transition to FALSE_POSITIVE if process behavior matches standard OS or administrative baseline",
            ))

        # 4. Select Permitted Read-Only Tools
        selected_tools = [
            "read_mitre_graph_readonly",
            "search_knowledge_chroma",
            "search_sigma_bm25",
            "get_case_evidence",
            "get_alert_context",
        ]

        plan = InvestigationPlan(
            investigation_id=inv_id,
            alert_id=alert_id,
            known_facts=known_facts,
            unknown_questions=unknown_questions,
            hypotheses=hypotheses,
            selected_tools=selected_tools,
            limits=active_limits,
        )
        return plan

    def evaluate_hypotheses_with_evidence(
        self,
        plan: InvestigationPlan,
        evidence_items: Sequence[Any],
    ) -> None:
        """
        Evaluates and updates hypothesis statuses based on acquired evidence.
        Distinguishes supporting facts from contradicting evidence and updates confidence.
        """
        attack_terms = (
            "t1190", "t1110", "t1059", "t1003", "t1046", "t1078", "t1027", "attack",
            "sqli", "injection", "brute", "mimikatz", "dumping", "credential", "sigma",
            "webshell", "malware", "beacon", "exfiltration", "exploit", "c2", "ransomware"
        )
        benign_terms = (
            "normal", "benign", "false positive", "update", "service", "routine",
            "backup", "maintenance", "authorized scanner", "healthcheck", "gpupdate"
        )

        for hyp in plan.hypotheses:
            is_malicious_hyp = "malicious" in hyp.hypothesis_id.lower() or "anomaly" in hyp.hypothesis_id.lower()
            is_benign_hyp = "benign" in hyp.hypothesis_id.lower() or "false_positive" in hyp.hypothesis_type.lower()

            for ev in evidence_items:
                ev_id = getattr(ev, "evidence_id", None) or (ev.get("evidence_id") if isinstance(ev, dict) else None)
                content = str(getattr(ev, "content", None) or (ev.get("content") if isinstance(ev, dict) else "")).lower()
                title = str(getattr(ev, "title", None) or (ev.get("title") if isinstance(ev, dict) else "")).lower()
                combined = f"{title} {content}"

                has_attack_signal = any(term in combined for term in attack_terms)
                has_benign_signal = any(term in combined for term in benign_terms)

                if is_malicious_hyp:
                    if has_attack_signal and ev_id and ev_id not in hyp.supporting_evidence_ids:
                        hyp.supporting_evidence_ids.append(ev_id)
                    if has_benign_signal and ev_id and ev_id not in hyp.contradicting_evidence_ids:
                        hyp.contradicting_evidence_ids.append(ev_id)
                elif is_benign_hyp:
                    if has_benign_signal and ev_id and ev_id not in hyp.supporting_evidence_ids:
                        hyp.supporting_evidence_ids.append(ev_id)
                    if has_attack_signal and ev_id and ev_id not in hyp.contradicting_evidence_ids:
                        hyp.contradicting_evidence_ids.append(ev_id)

            # Update Status and Calibrated Confidence based on evidence
            if hyp.supporting_evidence_ids and not hyp.contradicting_evidence_ids:
                hyp.status = HypothesisStatus.SUPPORTED
                hyp.confidence = min(0.95, 0.60 + 0.08 * len(hyp.supporting_evidence_ids))
                hyp.confidence_rationale = f"Corroborated by {len(hyp.supporting_evidence_ids)} grounded evidence item(s) with zero contradiction"
            elif hyp.contradicting_evidence_ids and not hyp.supporting_evidence_ids:
                hyp.status = HypothesisStatus.CONTRADICTED
                hyp.confidence = max(0.05, 0.40 - 0.10 * len(hyp.contradicting_evidence_ids))
                hyp.confidence_rationale = f"Contradicted by {len(hyp.contradicting_evidence_ids)} evidence item(s)"
            elif hyp.supporting_evidence_ids and hyp.contradicting_evidence_ids:
                hyp.status = HypothesisStatus.INCONCLUSIVE
                hyp.confidence = 0.50
                hyp.confidence_rationale = f"Conflicting evidence observed: {len(hyp.supporting_evidence_ids)} supporting vs {len(hyp.contradicting_evidence_ids)} contradicting"
            else:
                hyp.status = HypothesisStatus.OPEN
                hyp.confidence = 0.50
                hyp.confidence_rationale = "Insufficient specific evidence to confirm or refute hypothesis"


# Global planner singleton
investigation_planner = InvestigationPlanner()
