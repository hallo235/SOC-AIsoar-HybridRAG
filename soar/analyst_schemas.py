from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional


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

    # Trường phục vụ tương thích ngược
    observations: List[Dict[str, Any]] = field(default_factory=list)
    inferences: List[Dict[str, Any]] = field(default_factory=list)
    recommendations: List[Dict[str, Any]] = field(default_factory=list)
    uncertainties: List[str] = field(default_factory=list)
    missing_information: List[str] = field(default_factory=list)
    limitations: List[str] = field(default_factory=list)
    model_metadata: Dict[str, Any] = field(default_factory=dict)
    errors: List[str] = field(default_factory=list)

    def __post_init__(self):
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
            self.confidence = 0.85

        # Đồng bộ recommendations
        if not self.recommended_actions and self.recommendations:
            self.recommended_actions = list(self.recommendations)
        elif not self.recommendations and self.recommended_actions:
            self.recommendations = list(self.recommended_actions)

        # Mặc định false positive assessment nếu chưa có
        if not self.false_positive_assessment:
            self.false_positive_assessment = {
                "is_likely_false_positive": False,
                "indicators": [],
                "rationale": "Cảnh báo khớp mẫu chữ ký quy tắc bảo mật được xác thực.",
            }

    def to_dict(self) -> Dict[str, Any]:
        return {
            # 17 trường chuẩn hóa SOC L1
            "alert_id": self.alert_id,
            "classification": self.classification,
            "severity": self.severity,
            "confidence": self.confidence,
            "summary": self.summary,
            "attack_type": self.attack_type,
            "source_ip": self.source_ip,
            "destination_ip": self.destination_ip,
            "affected_asset": self.affected_asset,
            "mitre_techniques": list(self.mitre_techniques),
            "evidence": list(self.evidence),
            "reasoning": self.reasoning,
            "false_positive_assessment": dict(self.false_positive_assessment),
            "recommended_actions": list(self.recommended_actions),
            "playbook_id": self.playbook_id,
            "analyst_notes": self.analyst_notes,
            "requires_human_review": self.requires_human_review,
            # Các trường tương thích ngược
            "status": self.status,
            "trace_id": self.trace_id,
            "correlation_id": self.correlation_id,
            "alert_summary": self.alert_summary,
            "severity_assessment": self.severity_assessment,
            "observations": list(self.observations),
            "inferences": list(self.inferences),
            "recommendations": list(self.recommendations),
            "uncertainties": list(self.uncertainties),
            "missing_information": list(self.missing_information),
            "limitations": list(self.limitations),
            "model_metadata": dict(self.model_metadata),
            "errors": list(self.errors),
        }
