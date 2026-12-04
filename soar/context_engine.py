from __future__ import annotations

import ast
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

import os

from graph_rag import query_graph_rag
from graph_rag import query_indicator_context as lookup_indicator

from .schemas import NormalizedAlert

# Chế độ tra ngữ cảnh đồ thị cho alert:
#   "template"   (mặc định) — Cypher tham số hóa cố định, KHÔNG gọi LLM/embedding (0 lượt Gemini).
#   "llm_cypher" (opt-in)   — luồng cũ: LLM sinh Cypher từ câu hỏi chứa dữ liệu alert + LLM viết câu trả lời
#                             (2 lượt Gemini + 1 embedding/alert; câu trả lời không được dùng). Chỉ bật có chủ đích.
CONTEXT_ENGINE_MODES = ("template", "llm_cypher")


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


@dataclass
class ContextEvidence:
    evidence_id: str
    source: str
    entity_type: str
    entity_value: str
    relationship: str = "related_to_alert"
    description: str = ""
    retrieved_at: str = field(default_factory=utc_now_iso)
    confidence: Optional[str] = None
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        payload = {
            "evidence_id": self.evidence_id,
            "source": self.source,
            "entity_type": self.entity_type,
            "entity_value": self.entity_value,
            "relationship": self.relationship,
            "description": self.description,
            "retrieved_at": self.retrieved_at,
            "metadata": self.metadata,
        }
        if self.confidence is not None:
            payload["confidence"] = self.confidence
        return payload


@dataclass
class ContextResult:
    status: str
    trace_id: str
    correlation_id: str
    evidence: List[ContextEvidence] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)
    limitations: List[str] = field(default_factory=list)
    # G-1: Hybrid RAG allowlist of MITRE IDs backed by verified evidence (None = no fusion result available)
    supported_mitre_ids: Optional[List[str]] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "status": self.status,
            "trace_id": self.trace_id,
            "correlation_id": self.correlation_id,
            "evidence": [item.to_dict() for item in self.evidence],
            "errors": list(self.errors),
            "limitations": list(self.limitations),
        }


def _coerce_alert(alert: Any) -> Optional[NormalizedAlert]:
    if isinstance(alert, NormalizedAlert):
        return alert

    if isinstance(alert, dict):
        payload = dict(alert)
        source_alert = payload
    else:
        payload = {
            "alert_id": getattr(alert, "alert_id", None),
            "event_id": getattr(alert, "event_id", None),
            "trace_id": getattr(alert, "trace_id", None),
            "correlation_id": getattr(alert, "correlation_id", None),
            "timestamp": getattr(alert, "timestamp", None),
            "source": getattr(alert, "source", None),
            "source_type": getattr(alert, "source_type", None),
            "source_alert_id": getattr(alert, "source_alert_id", None),
            "original_source": getattr(alert, "original_source", None),
            "rule_id": getattr(alert, "rule_id", None),
            "rule_level": getattr(alert, "rule_level", None),
            "severity": getattr(alert, "severity", None),
            "description": getattr(alert, "description", None),
            "agent": getattr(alert, "agent", None),
            "host": getattr(alert, "host", None),
            "user": getattr(alert, "user", None),
            "ip": getattr(alert, "ip", None),
            "process": getattr(alert, "process", None),
            "status": getattr(alert, "status", None),
            "raw_event": getattr(alert, "raw_event", None),
        }
        source_alert = payload

    candidate_values = [
        payload.get("alert_id"),
        payload.get("event_id"),
        payload.get("trace_id"),
        payload.get("correlation_id"),
        payload.get("source_alert_id"),
        payload.get("rule_id"),
        payload.get("host"),
        payload.get("user"),
        payload.get("ip"),
        payload.get("process"),
    ]
    if not any(
        isinstance(value, str) and value.strip() and value.strip().lower() not in {"unknown", "n/a", "none", "null"}
        or not isinstance(value, str) and value is not None
        for value in candidate_values
    ):
        return None

    try:
        return NormalizedAlert(
            alert_id=str(payload.get("alert_id") or getattr(alert, "alert_id", None) or payload.get("id") or getattr(alert, "id", None) or "unknown"),
            event_id=str(payload.get("event_id") or getattr(alert, "event_id", None) or payload.get("alert_id") or payload.get("id") or getattr(alert, "id", None) or "unknown"),
            trace_id=str(payload.get("trace_id") or getattr(alert, "trace_id", None) or "unknown"),
            correlation_id=str(payload.get("correlation_id") or getattr(alert, "correlation_id", None) or payload.get("trace_id") or getattr(alert, "trace_id", None) or "unknown"),
            timestamp=str(payload.get("timestamp") or getattr(alert, "timestamp", None) or ""),
            source=str(payload.get("source") or getattr(alert, "source", None) or "unknown"),
            source_type=str(payload.get("source_type") or getattr(alert, "source_type", None) or "unknown"),
            source_alert_id=str(payload.get("source_alert_id") or getattr(alert, "source_alert_id", None) or payload.get("alert_id") or payload.get("id") or getattr(alert, "id", None) or "unknown"),
            original_source=payload.get("original_source") if isinstance(payload.get("original_source"), dict) else source_alert,
            rule_id=str(payload.get("rule_id") or getattr(alert, "rule_id", None) or "unknown"),
            rule_level=str(payload.get("rule_level") or getattr(alert, "rule_level", None) or "unknown"),
            severity=str(payload.get("severity") or getattr(alert, "severity", None) or "unknown"),
            description=str(payload.get("description") or getattr(alert, "description", None) or "No description provided"),
            agent=str(payload.get("agent") or getattr(alert, "agent", None) or "unknown"),
            host=str(payload.get("host") or getattr(alert, "host", None) or "unknown"),
            user=str(payload.get("user") or getattr(alert, "user", None) or "unknown"),
            ip=str(payload.get("ip") or getattr(alert, "ip", None) or "unknown"),
            process=str(payload.get("process") or getattr(alert, "process", None) or "unknown"),
            status=str(payload.get("status") or getattr(alert, "status", None) or "NORMALIZED"),
            raw_event=(payload.get("raw_event") if isinstance(payload.get("raw_event"), dict) else source_alert),
        )
    except Exception:
        return None


class ContextEngine:
    """Lightweight enrichment layer for alert context using the existing Graph RAG layer."""

    def __init__(self, source: str = "graph_rag", mode: Optional[str] = None):
        self.source = source
        mode = (mode or os.getenv("SOAR_CONTEXT_ENGINE_MODE", "template")).strip().lower()
        self.mode = mode if mode in CONTEXT_ENGINE_MODES else "template"

    def extract_indicators(self, alert: NormalizedAlert) -> List[Tuple[str, str]]:
        indicators: List[Tuple[str, str]] = []
        candidates = [
            ("ip", alert.ip),
            ("rule_id", alert.rule_id),
            ("process", alert.process),
        ]
        for entity_type, value in candidates:
            if value is None:
                continue
            normalized = str(value).strip()
            if normalized and normalized.lower() not in {"unknown", "n/a", "none", "null"}:
                indicators.append((entity_type, normalized))
        return indicators[:1]

    def _safe_graph_data_to_records(self, graph_data: Sequence[Any]) -> List[Dict[str, Any]]:
        records: List[Dict[str, Any]] = []
        for item in graph_data:
            if item is None:
                continue
            if isinstance(item, dict):
                records.append(item)
                continue
            text = str(item).strip()
            if not text:
                continue
            try:
                parsed = ast.literal_eval(text)
                if isinstance(parsed, dict):
                    records.append(parsed)
                else:
                    records.append({"raw": text})
            except (ValueError, SyntaxError):
                records.append({"raw": text})
        return records

    def _build_evidence(self, entity_type: str, entity_value: str, graph_data: Sequence[Any]) -> List[ContextEvidence]:
        evidence: List[ContextEvidence] = []
        for index, record in enumerate(self._safe_graph_data_to_records(graph_data), start=1):
            description = record.get("description") or record.get("summary") or record.get("raw") or str(record)
            relationship = record.get("relationship") or "related_to_alert"
            raw_evidence_id = record.get("evidence_id") or record.get("id")
            evidence_id = str(raw_evidence_id) if raw_evidence_id not in (None, "", "unknown") else f"evidence-{entity_type}-{index}"
            metadata = {
                "raw_record": record,
                "entity_type": entity_type,
                "entity_value": entity_value,
            }
            evidence.append(
                ContextEvidence(
                    evidence_id=evidence_id,
                    source=self.source,
                    entity_type=entity_type,
                    entity_value=entity_value,
                    relationship=relationship,
                    description=str(description),
                    retrieved_at=utc_now_iso(),
                    confidence=None,
                    metadata=metadata,
                )
            )
        return evidence

    def enrich(self, alert: NormalizedAlert) -> ContextResult:
        normalized = _coerce_alert(alert)
        if normalized is None:
            return ContextResult(
                status="ERROR",
                trace_id="unknown",
                correlation_id="unknown",
                evidence=[],
                errors=["ContextEngine requires a NormalizedAlert-like object."],
                limitations=["No alert data available for context enrichment."],
            )

        trace_id = normalized.trace_id
        correlation_id = normalized.correlation_id
        evidence: List[ContextEvidence] = []
        errors: List[str] = []
        limitations: List[str] = []

        indicators = self.extract_indicators(normalized)
        if not indicators:
            return ContextResult(
                status="NOT_FOUND",
                trace_id=trace_id,
                correlation_id=correlation_id,
                evidence=[],
                errors=[],
                limitations=["No indicator fields were available in the normalized alert for Graph RAG retrieval."],
            )

        for entity_type, entity_value in indicators:
            try:
                if self.mode == "llm_cypher":
                    question = (
                        f"Retrieve relevant Neo4j and security context for {entity_type}={entity_value} "
                        "related to this alert and list exact matching entities and relationships."
                    )
                    answer, cypher_query, graph_data = query_graph_rag(question)
                else:
                    answer, cypher_query, graph_data = lookup_indicator(entity_type, entity_value)
                if isinstance(graph_data, list) and graph_data:
                    evidence.extend(self._build_evidence(entity_type, entity_value, graph_data))
                else:
                    limitations.append(
                        f"No Graph RAG evidence returned for {entity_type}={entity_value}."
                    )
                if isinstance(answer, str) and "[LỖI" in answer:
                    errors.append(f"Graph RAG failure for {entity_type}={entity_value}: {answer}")
                if isinstance(cypher_query, str) and "[LỖI" in cypher_query:
                    errors.append(f"Cypher generation failure for {entity_type}={entity_value}: {cypher_query}")
            except Exception as exc:  # pragma: no cover - defensive guard
                errors.append(f"Context retrieval error for {entity_type}={entity_value}: {type(exc).__name__}: {exc}")
                limitations.append(
                    f"Cannot validate evidence for {entity_type}={entity_value} because the retrieval layer failed."
                )

        if not evidence and errors:
            status = "ERROR"
        elif not evidence:
            status = "NOT_FOUND"
        elif errors:
            status = "PARTIAL"
        else:
            status = "SUCCESS"

        return ContextResult(
            status=status,
            trace_id=trace_id,
            correlation_id=correlation_id,
            evidence=evidence,
            errors=errors,
            limitations=limitations,
        )


def enrich_context(alert: NormalizedAlert, source: str = "graph_rag") -> ContextResult:
    return ContextEngine(source=source).enrich(alert)
