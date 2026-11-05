from __future__ import annotations

import os
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional, Set

from .ai_analyst import AIAnalyst
from .analyst_schemas import AnalystResult
from .approval_store import ApprovalRecord, ApprovalStore
from .audit import AuditTrail
from .context_engine import ContextEngine, ContextEvidence, ContextResult
from .config_store import config_manager
from .ingestion import ingest_wazuh_alert
from .playbook_engine import PlaybookEngine, PlaybookExecutionResult
from .recommendation import RecommendationStore, recommendation_store as default_recommendation_store
from .rule_engine import RuleDecision, RuleEngine
from .schemas import NormalizedAlert
from .case_management import SOC1CaseManager, SOC1CaseResult
from .workflow import WorkflowStateMachine

# Backward compatibility alias for deprecated TheHive integration
TheHiveResult = SOC1CaseResult


@dataclass
class OrchestrationResult:
    status: str  # "PROCESSED", "PENDING_APPROVAL", "DUPLICATE", "ERROR"
    trace_id: str
    event_id: str
    alert: Dict[str, Any]
    rule_decision: Dict[str, Any]
    ai_analysis: Optional[Dict[str, Any]] = None
    playbook_execution: Optional[Dict[str, Any]] = None
    recommendation: Optional[Dict[str, Any]] = None
    case_result: Optional[Dict[str, Any]] = None
    thehive_result: Optional[Dict[str, Any]] = None
    approval_request: Optional[Dict[str, Any]] = None
    workflow_events: List[Dict[str, Any]] = field(default_factory=list)
    audit_records: List[Dict[str, Any]] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)
    pipeline_stages: List[Dict[str, Any]] = field(default_factory=list)

    def __post_init__(self):
        if self.case_result is None and self.thehive_result is not None:
            self.case_result = self.thehive_result
        elif self.thehive_result is None and self.case_result is not None:
            self.thehive_result = self.case_result

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class SOAROrchestrator:
    """Master orchestrator for Wazuh -> SOAR Script -> AI Brain -> SOC1 Case/Approval."""

    def __init__(
        self,
        rule_engine: Optional[RuleEngine] = None,
        ai_analyst: Optional[AIAnalyst] = None,
        thehive_connector: Any = None,
        case_manager: Optional[SOC1CaseManager] = None,
        approval_store: Optional[ApprovalStore] = None,
        context_engine: Optional[ContextEngine] = None,
        playbook_engine: Optional[PlaybookEngine] = None,
        recommendation_store: Optional[RecommendationStore] = None,
        live_enrichment_enabled: Optional[bool] = None,
    ):
        if live_enrichment_enabled is None:
            live_enrichment_enabled = os.getenv("SOAR_ENABLE_LIVE_ENRICHMENT", "").strip().lower() in {"1", "true", "yes", "on"}
        self.live_enrichment_enabled = live_enrichment_enabled
        self.rule_engine = rule_engine or RuleEngine()
        self.ai_analyst = ai_analyst or AIAnalyst(enable_live=self.live_enrichment_enabled)
        self.case_manager = case_manager or SOC1CaseManager(is_mock=False)
        self.thehive_connector = thehive_connector or self.case_manager
        self.approval_store = approval_store or ApprovalStore()
        self.context_engine = context_engine or ContextEngine()
        self.playbook_engine = playbook_engine or PlaybookEngine()
        self.recommendation_store = recommendation_store if recommendation_store is not None else default_recommendation_store
        self.seen_alerts: Set[str] = set()

    def orchestrate(
        self,
        raw_alert: Dict[str, Any],
        source: str = "wazuh",
        source_mode: str = "simulation",
        is_mock: bool = False,
    ) -> OrchestrationResult:
        """Alias for process_raw_alert adhering to standard SOAR orchestrate convention."""
        return self.process_raw_alert(raw_alert, source=source, is_mock=is_mock)

    def process_raw_alert(self, raw_alert: Dict[str, Any], source: str = "wazuh", is_mock: bool = True) -> OrchestrationResult:
        stages = []
        errors = []

        # Stage 1: Ingestion & Normalization
        stages.append({"stage": "INGESTION", "status": "IN_PROGRESS", "label": "Nhận & Chuẩn hóa Alert"})
        ingest_res = ingest_wazuh_alert(raw_alert, source=source, is_mock=is_mock, seen_alerts=self.seen_alerts)

        fingerprint = ingest_res.get("fingerprint")

        raw_event_id = str(raw_alert.get("id") or raw_alert.get("alert_id") or raw_alert.get("event_id") or "unknown")

        # Check duplicate in memory or persistence store
        is_dup = ingest_res.get("status") == "duplicate"
        existing_rec = None
        if not is_dup and self.recommendation_store:
            if fingerprint:
                existing_rec = self.recommendation_store.get_by_fingerprint(fingerprint)
            if not existing_rec and raw_event_id != "unknown":
                existing_rec = self.recommendation_store.get_by_alert_id(raw_event_id)
            if existing_rec:
                is_dup = True

        if is_dup:
            stages[-1]["status"] = "DUPLICATE"
            if not existing_rec and self.recommendation_store and fingerprint:
                existing_rec = self.recommendation_store.get_by_fingerprint(fingerprint)
            if not existing_rec and self.recommendation_store and raw_event_id != "unknown":
                existing_rec = self.recommendation_store.get_by_alert_id(raw_event_id)

            return OrchestrationResult(
                status="DUPLICATE",
                trace_id=existing_rec.get("correlation_id") if existing_rec else (ingest_res.get("trace_id") or "unknown"),
                event_id=existing_rec.get("alert_id") if existing_rec else str(raw_alert.get("id") or "unknown"),
                alert=raw_alert,
                rule_decision={"verdict": "MONITOR", "reason": "Cảnh báo trùng lặp (Idempotent: Đã tiếp nhận trước đó)"},
                recommendation=existing_rec,
                errors=["Duplicate alert detected"],
                pipeline_stages=stages,
            )

        if ingest_res.get("status") != "accepted" or not ingest_res.get("normalized_alert"):
            stages[-1]["status"] = "FAILED"
            return OrchestrationResult(
                status="ERROR",
                trace_id="unknown",
                event_id=str(raw_alert.get("id") or raw_alert.get("alert_id") or raw_alert.get("event_id") or "unknown"),
                alert=raw_alert,
                rule_decision={"verdict": "ERROR", "reason": "Lỗi schema alert"},
                errors=ingest_res.get("errors", ["Invalid alert schema"]),
                pipeline_stages=stages,
            )

        stages[-1]["status"] = "COMPLETED"
        normalized_dict = ingest_res["normalized_alert"]
        trace_id = ingest_res["trace_id"]
        event_id = normalized_dict["event_id"]

        # Re-instantiate NormalizedAlert for type safety
        alert_obj = NormalizedAlert(**normalized_dict)

        # Initialize Workflow & Audit
        workflow = WorkflowStateMachine(trace_id=trace_id, event_id=event_id, source=source, is_mock=is_mock)
        workflow.mark_received({"source": source})
        workflow.mark_normalized({"rule_id": alert_obj.rule_id})

        audit = AuditTrail(source=source)
        audit.add_record(trace_id=trace_id, event_id=event_id, actor="orchestrator", action="ingest_and_normalize", result="accepted")

        # Mock alerts stay offline even when live enrichment is explicitly enabled.
        live_enrichment_allowed = self.live_enrichment_enabled and not is_mock
        live_graph_allowed = (
            live_enrichment_allowed
            and config_manager.get_config().neo4j_kb.live_traversal_enabled
        )
        enrichment_label = (
            "Truy vấn bối cảnh Neo4j Graph"
            if live_graph_allowed
            else "Đối chiếu tri thức cục bộ (mock)"
        )
        stages.append({"stage": "GRAPH_ENRICHMENT", "status": "IN_PROGRESS", "label": enrichment_label})
        context_res: Optional[ContextResult] = None
        evidence = []
        try:
            if live_graph_allowed:
                context_res = self.context_engine.enrich(alert_obj)
            else:
                context_res = ContextResult(
                    status="MOCK_ONLY",
                    trace_id=trace_id,
                    correlation_id=alert_obj.correlation_id,
                    limitations=["Live GraphRAG enrichment is disabled for mock/offline processing."],
                )
            evidence = list(context_res.evidence or [])
            from .knowledge_retriever import knowledge_retriever
            kb_res = knowledge_retriever.retrieve_for_alert(
                alert_obj,
                allow_live=live_graph_allowed,
            )
            for kb_ev in kb_res.evidence:
                evidence.append(ContextEvidence(
                    evidence_id=kb_ev.evidence_id,
                    source=kb_ev.source,
                    entity_type=kb_ev.entity_type,
                    entity_value=kb_ev.entity_value,
                    relationship=kb_ev.relationship,
                    description=kb_ev.description,
                    retrieved_at=kb_ev.retrieved_at,
                    confidence=str(kb_ev.confidence),
                    metadata=kb_ev.metadata,
                ))
            if context_res:
                context_res.evidence = evidence
            stages[-1]["status"] = "COMPLETED" if evidence else "NO_CONTEXT"
            workflow.mark_enriched({"evidence_count": len(evidence)})
            audit.add_record(trace_id=trace_id, event_id=event_id, actor="context_engine", action="retrieve_graph_context", result=context_res.status if context_res else "SUCCESS", details={"evidence_count": len(evidence)})
        except Exception as exc:
            context_res = ContextResult(status="FAILED", trace_id=trace_id, correlation_id=trace_id, errors=[str(exc)])
            stages[-1]["status"] = "FAILED"
            errors.append(f"Context enrichment error: {exc}")
            audit.add_record(trace_id=trace_id, event_id=event_id, actor="context_engine", action="retrieve_graph_context", result="FAILED", details={"error": str(exc)})

        # Stage 3: Deterministic Rule Engine
        stages.append({"stage": "RULE_EVALUATION", "status": "IN_PROGRESS", "label": "Đánh giá Luật & Phân loại Hành động"})
        rule_dec = self.rule_engine.evaluate(alert_obj, evidence)
        stages[-1]["status"] = "COMPLETED"
        audit.add_record(trace_id=trace_id, event_id=event_id, actor="rule_engine", action="evaluate_rule", result=rule_dec.verdict, details=rule_dec.to_dict())

        # Stage 4: AI Brain Reasoning (Advisory & Safe Fallback)
        stages.append({"stage": "AI_REASONING", "status": "IN_PROGRESS", "label": "Bộ não AI SOAR Phân tích"})
        ai_res = None
        if live_enrichment_allowed:
            try:
                ai_res = self.ai_analyst.analyze(alert_obj, context_res)
                stages[-1]["status"] = "COMPLETED" if getattr(ai_res, "status", None) in ("SUCCESS", "PARTIAL") else "PARTIAL"
                audit.add_record(
                    trace_id=trace_id,
                    event_id=event_id,
                    actor="ai_analyst",
                    action="analyze_threat",
                    result=getattr(ai_res, "status", "UNKNOWN"),
                    details={"verdict": rule_dec.verdict, "summary": getattr(ai_res, "summary", getattr(ai_res, "alert_summary", ""))},
                )
            except Exception as exc:
                stages[-1]["status"] = "FAILED"
                errors.append(f"AI Analyst error: {exc}")
                audit.add_record(
                    trace_id=trace_id,
                    event_id=event_id,
                    actor="ai_analyst",
                    action="analyze_threat",
                    result="FAILED",
                    details={"error": str(exc)},
                )
        else:
            stages[-1]["status"] = "PARTIAL"
            audit.add_record(
                trace_id=trace_id,
                event_id=event_id,
                actor="ai_analyst",
                action="analyze_threat",
                result="DISABLED",
                details={"reason": "Live enrichment is disabled for mock/offline processing."},
            )

        # Stage 5: Playbook Execution (Modular DAG Playbook)
        stages.append({"stage": "PLAYBOOK_EXECUTION", "status": "IN_PROGRESS", "label": "Thực thi SOAR Playbook"})
        playbook_res: Optional[PlaybookExecutionResult] = None
        try:
            playbook_res = self.playbook_engine.run(
                alert_obj,
                context_res,
                allow_live=live_graph_allowed,
            )
            stages[-1]["status"] = "COMPLETED"
            audit.add_record(trace_id=trace_id, event_id=event_id, actor="playbook_engine", action="execute_playbook", result=playbook_res.status, details=playbook_res.to_dict())
        except Exception as exc:
            stages[-1]["status"] = "FAILED"
            errors.append(f"Playbook execution error: {exc}")
            audit.add_record(trace_id=trace_id, event_id=event_id, actor="playbook_engine", action="execute_playbook", result="FAILED", details={"error": str(exc)})

        # Stage 6: Action Dispatching (Human-in-the-loop SOC1 Decision)
        stages.append({"stage": "ACTION_DISPATCH", "status": "IN_PROGRESS", "label": "Điều hướng Hành động SOC1"})
        approval_rec: Optional[ApprovalRecord] = None
        final_status = "PROCESSED"

        # Determine effective action for approval
        summary_text = (
            (ai_res.alert_summary if (ai_res and getattr(ai_res, "alert_summary", None)) else None)
            or (playbook_res.summary if (playbook_res and playbook_res.summary) else None)
            or rule_dec.reason
        )
        rec_action = playbook_res.recommended_action if (playbook_res and playbook_res.recommended_action) else "MONITOR"
        effective_action = rec_action if rec_action in ("BLOCK", "KILL", "ISOLATE") else rule_dec.verdict
        if effective_action == "THEHIVE":
            effective_action = "INVESTIGATE"

        effective_target = (playbook_res.target if (playbook_res and playbook_res.target) else None) or rule_dec.target or alert_obj.ip or alert_obj.host or "unknown"
        effective_reason = (playbook_res.summary if (playbook_res and playbook_res.summary) else None) or rule_dec.reason

        if rule_dec.requires_approval or effective_action in ("BLOCK", "KILL", "INVESTIGATE"):
            approval_rec = self.approval_store.create_request(
                event_id=event_id,
                trace_id=trace_id,
                action=effective_action,
                target=effective_target,
                reason=effective_reason,
                risk_score=rule_dec.risk_score,
            )
            workflow.add_event("PENDING_APPROVAL", "WAITING", {"approval_id": approval_rec.approval_id, "action": effective_action})
            audit.add_record(trace_id=trace_id, event_id=event_id, actor="orchestrator", action="create_approval_request", result="PENDING", details=approval_rec.to_dict())
            stages[-1]["status"] = "PENDING_APPROVAL"
            final_status = "PENDING_APPROVAL"
        else:
            stages[-1]["status"] = "COMPLETED"

        # Native SOC1 Case replaces external TheHive dependency
        case_res = self.case_manager.create_case(
            alert=alert_obj,
            template=getattr(rule_dec, "case_template", None) or getattr(rule_dec, "thehive_case_template", None) or {},
            mitre_techniques=playbook_res.mitre_techniques if playbook_res else [],
            summary=summary_text,
        )
        thehive_res = case_res
        workflow.add_event("CASE_INITIALIZED", "SUCCESS", {"case_id": case_res.case_id})
        audit.add_record(trace_id=trace_id, event_id=event_id, actor="soc1_case_engine", action="create_case", result="INITIALIZED", details=case_res.to_dict())

        if not rule_dec.requires_approval and final_status != "PENDING_APPROVAL":
            stages[-1]["status"] = "COMPLETED"

        # Stage 7: Structured Recommendation Generation (Persistence via SQLite)
        stages.append({"stage": "RECOMMENDATION_GENERATION", "status": "IN_PROGRESS", "label": "Tạo bản kiến nghị cho SOC1"})

        # Build proposed actions (strictly advisory, executed: False)
        proposed_actions = []
        if playbook_res and playbook_res.recommended_action and playbook_res.recommended_action != "NO_ACTION":
            proposed_actions.append({
                "action": playbook_res.recommended_action,
                "target": playbook_res.target or alert_obj.src_ip or "unknown",
                "reason": playbook_res.summary or rule_dec.reason,
                "executed": False,
                "status": "RECOMMENDED_ONLY",
                "requires_approval": rule_dec.requires_approval or playbook_res.recommended_action in ("BLOCK", "KILL"),
            })
        elif rule_dec.verdict in ("BLOCK", "KILL", "ISOLATE"):
            proposed_actions.append({
                "action": rule_dec.verdict,
                "target": rule_dec.target or alert_obj.src_ip or "unknown",
                "reason": rule_dec.reason,
                "executed": False,
                "status": "RECOMMENDED_ONLY",
                "requires_approval": rule_dec.requires_approval,
            })
        else:
            proposed_actions.append({
                "action": "MONITOR",
                "target": alert_obj.src_ip or "unknown",
                "reason": rule_dec.reason or "Tiếp tục theo dõi lưu lượng",
                "executed": False,
                "status": "RECOMMENDED_ONLY",
                "requires_approval": False,
            })

        # Knowledge references from graph context
        knowledge_refs = []
        for ev in evidence:
            ev_dict = ev.to_dict() if hasattr(ev, "to_dict") else dict(ev)
            knowledge_refs.append({
                "source": ev_dict.get("source", "neo4j_graph"),
                "entity_type": ev_dict.get("entity_type"),
                "entity_value": ev_dict.get("entity_value"),
                "relationship": ev_dict.get("relationship"),
                "description": ev_dict.get("description"),
            })

        # Determine attack type
        attack_type = "unknown_web_attack"
        if ai_res and getattr(ai_res, "attack_type", None) and ai_res.attack_type != "UNKNOWN":
            attack_type = ai_res.attack_type
        elif playbook_res and playbook_res.playbook_name:
            attack_type = playbook_res.playbook_name.replace("Playbook", "").lower()
        elif rule_dec.matched_patterns:
            attack_type = rule_dec.matched_patterns[0].lower()

        # Confidence: normalize to float 0.0 - 1.0
        confidence_val = 0.8
        if ai_res and getattr(ai_res, "confidence", None) is not None:
            try:
                confidence_val = float(ai_res.confidence)
            except (ValueError, TypeError):
                confidence_val = 0.85
        elif hasattr(rule_dec, "confidence"):
            conf_map = {"HIGH": 0.9, "MEDIUM": 0.7, "LOW": 0.4}
            confidence_val = conf_map.get(rule_dec.confidence, 0.75)

        summary_text = ""
        if ai_res and getattr(ai_res, "alert_summary", None):
            summary_text = ai_res.alert_summary
        elif playbook_res and playbook_res.summary:
            summary_text = playbook_res.summary
        else:
            summary_text = rule_dec.reason

        # Build Native SOC L1 Incident Case File
        case_id = f"CASE-{event_id}"
        observables = []
        if alert_obj.ip and alert_obj.ip != "unknown":
            observables.append({"type": "ip", "value": alert_obj.ip, "role": "Source Attacker IP", "ioc": True})
        if alert_obj.host and alert_obj.host != "unknown":
            observables.append({"type": "hostname", "value": alert_obj.host, "role": "Target Web Host", "ioc": False})
        if getattr(alert_obj, "url_path", None):
            observables.append({"type": "uri", "value": alert_obj.url_path, "role": "Attack URL / Payload", "ioc": True})
        if getattr(alert_obj, "rule_id", None):
            observables.append({"type": "rule", "value": f"Rule {alert_obj.rule_id} (Level {alert_obj.rule_level})", "role": "Wazuh Detection Rule", "ioc": False})
        if playbook_res and playbook_res.mitre_techniques:
            for tech in playbook_res.mitre_techniques:
                observables.append({"type": "technique", "value": tech, "role": "MITRE ATT&CK Technique", "ioc": False})

        case_tasks = [
            {"task_id": "TSK-01", "title": "Tiếp nhận & Trích xuất IOCs (IP, URI, Rule)", "status": "COMPLETED", "completed_by": "SOAR Auto"},
            {"task_id": "TSK-02", "title": "Đối chiếu GraphRAG & Tri thức MITRE ATT&CK", "status": "COMPLETED", "completed_by": "SOAR AI"},
            {"task_id": "TSK-03", "title": "Thẩm định tính hợp lệ (True Positive vs False Positive)", "status": "PENDING", "completed_by": None},
            {"task_id": "TSK-04", "title": "Đánh giá mức độ ảnh hưởng hệ thống (Impact Analysis)", "status": "PENDING", "completed_by": None},
            {"task_id": "TSK-05", "title": "Thực thi biện pháp ngăn chặn (Block IP / WAF Rule / Isolate)", "status": "PENDING", "completed_by": None},
            {"task_id": "TSK-06", "title": "Kết luận & Đóng hồ sơ sự cố (Final Verdict & Closure)", "status": "PENDING", "completed_by": None},
        ]

        case_file = {
            "case_id": case_id,
            "title": f"[SOC L1] {summary_text or alert_obj.description} ({alert_obj.host})",
            "tlp": "TLP:AMBER",
            "pap": "PAP:GREEN",
            "priority": "P1" if rule_dec.severity in ("CRITICAL", "HIGH") else "P2",
            "severity": rule_dec.severity,
            "owner": "SOC1 Analyst",
            "status": "OPEN",
            "observables": observables,
            "tasks": case_tasks,
            "notes": [],
            "verdict": None,
        }

        rec_payload = {
            "recommendation_id": f"rec-{event_id}",
            "correlation_id": trace_id,
            "alert_id": event_id,
            "fingerprint": fingerprint,
            "source": source,
            "source_mode": alert_obj.source_mode,
            "dataset_id": getattr(alert_obj, "dataset_id", None) or raw_alert.get("dataset_id"),
            "domain": "web_waf",
            "attack_type": attack_type,
            "severity": rule_dec.severity,
            "confidence": confidence_val,
            "risk_score": rule_dec.risk_score,
            "summary": summary_text,
            "enrichment_status": "ENRICHED" if evidence else ("FAILED" if (context_res and context_res.status == "FAILED") else "NO_CONTEXT"),
            "ai_status": getattr(ai_res, "status", "DISABLED") if ai_res else "DISABLED",
            "evidence": [ev.to_dict() if hasattr(ev, "to_dict") else ev for ev in evidence],
            "knowledge_references": knowledge_refs,
            "recommended_playbook": playbook_res.to_dict() if playbook_res else {},
            "proposed_actions": proposed_actions,
            "execution_mode": "recommendation_only",
            "status": "NEW",
            "case_file": case_file,
            "analyst_review": {
                "approval": approval_rec.to_dict() if approval_rec else None,
                "case_file": case_file,
                "thehive": thehive_res.to_dict() if thehive_res else None,
                "reviewed_by": None,
                "decision_note": "",
                "reviewed_at": None,
            },
            "source_alert": normalized_dict,
        }

        saved_rec = None
        if self.recommendation_store:
            saved_rec = self.recommendation_store.save_recommendation(rec_payload)
        else:
            saved_rec = rec_payload

        stages[-1]["status"] = "COMPLETED"
        workflow.add_event("RECOMMENDATION_CREATED", "SUCCESS", {"recommendation_id": saved_rec.get("recommendation_id") if isinstance(saved_rec, dict) else None})
        audit.add_record(
            trace_id=trace_id,
            event_id=event_id,
            actor="recommendation_store",
            action="create_recommendation",
            result="SUCCESS",
            details={"recommendation_id": saved_rec.get("recommendation_id") if isinstance(saved_rec, dict) else None},
        )

        return OrchestrationResult(
            status=final_status,
            trace_id=trace_id,
            event_id=event_id,
            alert=normalized_dict,
            rule_decision=rule_dec.to_dict(),
            ai_analysis=ai_res.to_dict() if ai_res else None,
            playbook_execution=playbook_res.to_dict() if playbook_res else None,
            recommendation=saved_rec,
            case_result=case_res.to_dict() if case_res else None,
            thehive_result=thehive_res.to_dict() if thehive_res else None,
            approval_request=approval_rec.to_dict() if approval_rec else None,
            workflow_events=workflow.to_dict(),
            audit_records=audit.to_dict(),
            errors=errors,
            pipeline_stages=stages,
        )
