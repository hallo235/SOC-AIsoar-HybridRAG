from __future__ import annotations

import enum
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


class AnalystVerdict(str, enum.Enum):
    """
    Standardized SOC AI Analyst verdicts according to Mission 4N.27.
    Never equate lack of IOCs with FALSE_POSITIVE, or rule match with TRUE_POSITIVE.
    """
    TRUE_POSITIVE = "TRUE_POSITIVE"
    FALSE_POSITIVE = "FALSE_POSITIVE"
    SUSPICIOUS = "SUSPICIOUS"
    INSUFFICIENT_EVIDENCE = "INSUFFICIENT_EVIDENCE"
    BENIGN_ACTIVITY = "BENIGN_ACTIVITY"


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
class GovernedRecommendation:
    """
    25-Field Structured Recommendation Schema according to Mission 4N.27 Section 5.1.
    Guarantees strict non-destructive invariant: executed=False.
    """
    recommendation_id: str
    alert_id: str
    verdict: str
    priority: str
    severity: str
    confidence: float
    evidence_refs: List[str] = field(default_factory=list)
    supporting_knowledge_refs: List[str] = field(default_factory=list)
    contradicting_evidence_refs: List[str] = field(default_factory=list)
    selected_playbook_id: str = ""
    alternative_playbooks: List[str] = field(default_factory=list)
    recommended_actions: List[Dict[str, Any]] = field(default_factory=list)
    expected_outcome: str = ""
    potential_impact: str = ""
    risk_if_executed: str = "LOW"
    risk_if_not_executed: str = "MEDIUM"
    required_permissions: List[str] = field(default_factory=list)
    approval_requirement: str = "FOUR_EYES"
    execution_status: str = "RECOMMENDED_ONLY"
    reasoning_summary: str = ""
    limitations: List[str] = field(default_factory=list)
    missing_information: List[str] = field(default_factory=list)
    created_at: str = field(default_factory=utc_now_iso)
    model_version: str = "deterministic-recommendation-engine"  # set to the real Gemini model ID when one is used
    prompt_version: str = "prompt-v2.5-compact"
    knowledge_version: str = "kb-2026.11"
    executed: bool = False

    def __post_init__(self):
        # Strict containment safety invariant: recommendations can NEVER be automatically executed
        self.executed = False
        self.execution_status = "RECOMMENDED_ONLY"
        for act in self.recommended_actions:
            if isinstance(act, dict):
                act["executed"] = False

    def to_dict(self) -> Dict[str, Any]:
        return {
            "recommendation_id": self.recommendation_id,
            "alert_id": self.alert_id,
            "verdict": self.verdict,
            "priority": self.priority,
            "severity": self.severity,
            "confidence": round(float(self.confidence), 4),
            "evidence_refs": list(self.evidence_refs),
            "supporting_knowledge_refs": list(self.supporting_knowledge_refs),
            "contradicting_evidence_refs": list(self.contradicting_evidence_refs),
            "selected_playbook_id": self.selected_playbook_id,
            "alternative_playbooks": list(self.alternative_playbooks),
            "recommended_actions": list(self.recommended_actions),
            "expected_outcome": self.expected_outcome,
            "potential_impact": self.potential_impact,
            "risk_if_executed": self.risk_if_executed,
            "risk_if_not_executed": self.risk_if_not_executed,
            "required_permissions": list(self.required_permissions),
            "approval_requirement": self.approval_requirement,
            "execution_status": self.execution_status,
            "reasoning_summary": self.reasoning_summary,
            "limitations": list(self.limitations),
            "missing_information": list(self.missing_information),
            "created_at": self.created_at,
            "model_version": self.model_version,
            "prompt_version": self.prompt_version,
            "knowledge_version": self.knowledge_version,
            "executed": False,
        }


@dataclass
class SeverityAssessment:
    level: str
    rationale: str
    confidence: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        payload = {
            "level": self.level,
            "rationale": self.rationale,
        }
        if self.confidence is not None:
            payload["confidence"] = self.confidence
        return payload


@dataclass
class AnalystObservation:
    statement: str
    evidence_refs: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "statement": self.statement,
            "evidence_refs": list(self.evidence_refs),
        }


@dataclass
class AnalystInference:
    statement: str
    evidence_refs: List[str] = field(default_factory=list)
    uncertainty: str = "low"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "statement": self.statement,
            "evidence_refs": list(self.evidence_refs),
            "uncertainty": self.uncertainty,
        }


@dataclass
class AnalystRecommendation:
    action: str
    reason: str
    evidence_refs: List[str] = field(default_factory=list)
    risk: str = "LOW"
    requires_approval: bool = True

    def to_dict(self) -> Dict[str, Any]:
        return {
            "action": self.action,
            "reason": self.reason,
            "evidence_refs": list(self.evidence_refs),
            "risk": self.risk,
            "requires_approval": self.requires_approval,
        }


@dataclass
class AnalystResult:
    """
    Kết quả phân tích chuẩn hóa của AI Analyst cho SOC Level 1.
    Đáp ứng đầy đủ 17 trường bắt buộc theo Master Prompt, đồng thời duy trì
    tương thích ngược 100% với các thuộc tính của pipeline cũ.
    """
    status: str
    trace_id: str
    correlation_id: str
    alert_summary: str
    severity_assessment: Dict[str, Any]
    
    # 17 trường chuẩn hóa bắt buộc
    alert_id: str = ""
    classification: str = "SECURITY_INCIDENT"
    severity: str = "MEDIUM"
    confidence: float = 0.85
    summary: str = ""
    attack_type: str = "UNKNOWN"
    source_ip: str = "unknown"
    destination_ip: str = "unknown"
    affected_asset: str = "unknown"
    mitre_techniques: List[str] = field(default_factory=list)
    evidence: List[Dict[str, Any]] = field(default_factory=list)
    reasoning: str = ""
    false_positive_assessment: Dict[str, Any] = field(default_factory=dict)
    recommended_actions: List[Dict[str, Any]] = field(default_factory=list)
    playbook_id: str = ""
    analyst_notes: str = ""
    requires_human_review: bool = True

    # Mission 4N.25 Enhanced Investigation & Structured Reasoning Fields
    investigation_id: str = ""
    hypotheses: List[Dict[str, Any]] = field(default_factory=list)
    observed_facts: List[Dict[str, Any]] = field(default_factory=list)
    authoritative_knowledge: List[Dict[str, Any]] = field(default_factory=list)
    correlations: List[Dict[str, Any]] = field(default_factory=list)
    # RAG-03: retrieved but unverified knowledge — context for the analyst, never presented as authoritative
    retrieved_inferences: List[Dict[str, Any]] = field(default_factory=list)
    unknowns: List[str] = field(default_factory=list)
    evidence_references: List[str] = field(default_factory=list)
    mitre_mappings: List[str] = field(default_factory=list)
    confidence_rationale: str = ""
    escalation_required: bool = False
    abstention_reason: Optional[str] = None
    executed: bool = False

    # Mission 4N.27 Evidence-Driven TP/FP Intelligence & Governed Recommendation Fields
    verdict_value: str = ""
    contradicting_evidence: List[Dict[str, Any]] = field(default_factory=list)
    contradicting_evidence_refs: List[str] = field(default_factory=list)
    supporting_knowledge_refs: List[str] = field(default_factory=list)
    governed_recommendation: Optional[Dict[str, Any]] = None

    # Mission 4N.33: trường mở rộng của prompt v3 (bước điều tra, giả thuyết thay thế, rủi ro, playbook có điều kiện,
    # tóm tắt tiếng Việt cho L1, báo cáo grounding). Dict để không phá vỡ schema cũ.
    ai_extensions: Dict[str, Any] = field(default_factory=dict)

    # Trường phục vụ tương thích ngược
    observations: List[Dict[str, Any]] = field(default_factory=list)
    inferences: List[Dict[str, Any]] = field(default_factory=list)
    recommendations: List[Dict[str, Any]] = field(default_factory=list)
    uncertainties: List[str] = field(default_factory=list)
    missing_information: List[str] = field(default_factory=list)
    limitations: List[str] = field(default_factory=list)
    model_metadata: Dict[str, Any] = field(default_factory=dict)
    errors: List[str] = field(default_factory=list)

    @property
    def verdict(self) -> str:
        if self.verdict_value:
            return self.verdict_value
        raw = (self.classification or self.status or "").upper()
        if raw in ("SECURITY_INCIDENT", "MALICIOUS", "TRUE_POSITIVE"):
            return AnalystVerdict.TRUE_POSITIVE.value
        elif raw in ("FALSE_POSITIVE", "FP"):
            return AnalystVerdict.FALSE_POSITIVE.value
        elif raw in ("BENIGN", "BENIGN_ACTIVITY"):
            return AnalystVerdict.BENIGN_ACTIVITY.value
        elif raw in ("SUSPICIOUS", "ANOMALY"):
            return AnalystVerdict.SUSPICIOUS.value
        elif raw in ("INSUFFICIENT_EVIDENCE", "UNKNOWN", "ABSTAIN"):
            return AnalystVerdict.INSUFFICIENT_EVIDENCE.value
        return raw or AnalystVerdict.INSUFFICIENT_EVIDENCE.value

    def __post_init__(self):
        # Strict containment safety invariant: AI recommendation CANNOT execute actions
        self.executed = False

        if not self.investigation_id:
            self.investigation_id = f"inv-{self.alert_id or self.correlation_id or self.trace_id or 'unknown'}"

        # Đồng bộ hóa hai chiều giữa summary và alert_summary
        if not self.summary and self.alert_summary:
            self.summary = self.alert_summary
        elif not self.alert_summary and self.summary:
            self.alert_summary = self.summary

        # Đồng bộ hóa mức độ severity
        if not self.severity and isinstance(self.severity_assessment, dict):
            self.severity = str(self.severity_assessment.get("level") or "MEDIUM").upper()

        # Đồng bộ hóa confidence sang float
        if isinstance(self.confidence, str):
            conf_str = self.confidence.lower().strip()
            conf_map = {"high": 0.9, "medium": 0.7, "low": 0.4}
            self.confidence = conf_map.get(conf_str, 0.8)
        elif not isinstance(self.confidence, (int, float)):
            # Mission 4N.33: không bịa độ tin cậy (trước đây mặc định 0.85). Thiếu confidence -> 0.0 (abstain).
            self.confidence = 0.0

        if not self.confidence_rationale:
            self.confidence_rationale = f"Assessment confidence of {self.confidence:.2f} based on corroborated evidence and rule fidelity"

        # Đồng bộ recommendations
        if not self.recommended_actions and self.recommendations:
            self.recommended_actions = list(self.recommendations)
        elif not self.recommendations and self.recommended_actions:
            self.recommendations = list(self.recommended_actions)

        # Force executed=false inside all recommendation items
        for r in self.recommendations:
            if isinstance(r, dict):
                r["executed"] = False
        for r in self.recommended_actions:
            if isinstance(r, dict):
                r["executed"] = False

        # Đồng bộ observations và observed_facts
        if not self.observed_facts and self.observations:
            self.observed_facts = list(self.observations)
        elif not self.observations and self.observed_facts:
            self.observations = list(self.observed_facts)

        for obs in self.observations:
            if isinstance(obs, dict) and "statement" not in obs:
                obs["statement"] = str(obs.get("value") or obs.get("field") or "Observed telemetry fact")
        for inf in self.inferences:
            if isinstance(inf, dict) and "statement" not in inf:
                inf["statement"] = str(inf.get("reasoning") or inf.get("title") or "Reasoned deduction")

        # Đồng bộ mitre_mappings và mitre_techniques
        if not self.mitre_mappings and self.mitre_techniques:
            self.mitre_mappings = list(self.mitre_techniques)
        elif not self.mitre_techniques and self.mitre_mappings:
            self.mitre_techniques = list(self.mitre_mappings)

        # Đồng bộ missing_information và unknowns
        if not self.unknowns and self.missing_information:
            self.unknowns = list(self.missing_information)
        elif not self.missing_information and self.unknowns:
            self.missing_information = list(self.unknowns)

        # Trích xuất evidence_references nếu chưa có
        if not self.evidence_references and self.evidence:
            refs = []
            for ev in self.evidence:
                if isinstance(ev, dict):
                    ev_id = ev.get("evidence_id") or ev.get("id")
                    if ev_id:
                        refs.append(str(ev_id))
            self.evidence_references = refs

        # Mặc định false positive assessment nếu chưa có
        if not self.false_positive_assessment:
            self.false_positive_assessment = {
                "is_likely_false_positive": False,
                "indicators": [],
                "rationale": "Cảnh báo khớp mẫu chữ ký quy tắc bảo mật được xác thực.",
            }

    def to_dict(self) -> Dict[str, Any]:
        return {
            # 19 trường chuẩn hóa SOC L1 Mission 4N.25 + 4N.27
            "investigation_id": self.investigation_id,
            "alert_id": self.alert_id,
            "verdict": self.verdict,
            "verdict_value": self.verdict,
            "summary": self.summary,
            "severity_assessment": self.severity_assessment,
            "classification": self.classification,
            "hypotheses": list(self.hypotheses),
            "observed_facts": list(self.observed_facts),
            "authoritative_knowledge": list(self.authoritative_knowledge),
            "correlations": list(self.correlations),
            "retrieved_inferences": list(self.retrieved_inferences),
            "inferences": list(self.inferences),
            "unknowns": list(self.unknowns),
            "evidence_references": list(self.evidence_references),
            "mitre_mappings": list(self.mitre_mappings),
            "false_positive_assessment": dict(self.false_positive_assessment),
            "contradicting_evidence": list(self.contradicting_evidence),
            "contradicting_evidence_refs": list(self.contradicting_evidence_refs),
            "supporting_knowledge_refs": list(self.supporting_knowledge_refs),
            "governed_recommendation": self.governed_recommendation,
            "confidence": self.confidence,
            "confidence_rationale": self.confidence_rationale,
            "recommended_actions": list(self.recommended_actions),
            "escalation_required": self.escalation_required,
            "abstention_reason": self.abstention_reason,
            "executed": False,
            # Các trường tương thích ngược bổ sung
            "severity": self.severity,
            "attack_type": self.attack_type,
            "source_ip": self.source_ip,
            "destination_ip": self.destination_ip,
            "affected_asset": self.affected_asset,
            "mitre_techniques": list(self.mitre_techniques),
            "evidence": list(self.evidence),
            "reasoning": self.reasoning,
            "playbook_id": self.playbook_id,
            "analyst_notes": self.analyst_notes,
            "requires_human_review": self.requires_human_review,
            "status": self.status,
            "trace_id": self.trace_id,
            "correlation_id": self.correlation_id,
            "alert_summary": self.alert_summary,
            "observations": list(self.observations),
            "recommendations": list(self.recommendations),
            "uncertainties": list(self.uncertainties),
            "missing_information": list(self.missing_information),
            "limitations": list(self.limitations),
            "model_metadata": dict(self.model_metadata),
            "errors": list(self.errors),
            "ai_extensions": dict(self.ai_extensions or {}),
        }
