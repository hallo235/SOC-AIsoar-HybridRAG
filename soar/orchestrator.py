from __future__ import annotations

import json
import os
import time
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional, Set

from .ai_analyst import AIAnalyst
from .approval_store import SYSTEM_REQUESTER, ApprovalRecord, ApprovalStore
from .audit import AuditTrail
from .context_engine import ContextEngine, ContextEvidence, ContextResult
from .config_store import config_manager
from .edr.ar_telemetry import ar_telemetry_log, classify_ar_event
from .ingest_envelope import effective_source_mode, ingest_meta, is_envelope, raw_alert_of
from .ingestion import ingest_wazuh_alert
from .playbook_engine import PlaybookEngine, PlaybookExecutionResult
from .recommendation import RecommendationStore, recommendation_store as default_recommendation_store
from .rule_engine import RuleEngine
from .schemas import NormalizedAlert
from .case_management import SOC1CaseManager, SOC1CaseResult
from .workflow import WorkflowStateMachine

# Backward compatibility alias for deprecated TheHive integration
TheHiveResult = SOC1CaseResult


@dataclass
class OrchestrationResult:
    status: str  # "PROCESSED", "PENDING_APPROVAL", "DUPLICATE", "ERROR", "RESPONSE_TELEMETRY" (EDR-AR-02)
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

    @property
    def message(self) -> str:
        return "; ".join(self.errors) if self.errors else self.status

    def __post_init__(self):
        if self.case_result is None and self.thehive_result is not None:
            self.case_result = self.thehive_result
        elif self.thehive_result is None and self.case_result is not None:
            self.thehive_result = self.case_result

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class _TimedStages(list):
    """List các stage; ghi thời điểm bắt đầu để tính duration_ms (stage chạy tuần tự)."""

    def append(self, item):  # type: ignore[override]
        if isinstance(item, dict):
            item["_started"] = time.perf_counter()
        super().append(item)

    def finalize(self) -> "_TimedStages":
        end = time.perf_counter()
        for idx, st in enumerate(self):
            started = st.pop("_started", None)
            if started is None:
                continue
            nxt = self[idx + 1].get("_started") if idx + 1 < len(self) else None
            st["duration_ms"] = round(((nxt or end) - started) * 1000, 2)
        return self


def _jsonable(obj: Any) -> Any:
    """Bản sao JSON-safe (None nếu không serialize được, vd MagicMock trong test)."""
    try:
        return json.loads(json.dumps(obj, ensure_ascii=False, default=str))
    except Exception:
        return None


# Ánh xạ trạng thái stage của orchestrator sang thang trạng thái thống nhất của UI / pipeline trace.
STAGE_STATUS_MAP = {
    "COMPLETED": "SUCCESS",
    "PENDING_APPROVAL": "SUCCESS",
    "PARTIAL": "DEGRADED",
    "NO_CONTEXT": "DEGRADED",
    "DUPLICATE": "SKIPPED",
    "SKIPPED": "SKIPPED",
    "FAILED": "FAILED",
    "IN_PROGRESS": "NOT_RUN",
}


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
        hybrid_retriever: Any = None,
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
        if hybrid_retriever is None:
            from .hybrid_rag import HybridRAGRetriever
            hybrid_retriever = HybridRAGRetriever()
        self.hybrid_retriever = hybrid_retriever

    def warm_up(self) -> Dict[str, Any]:
        """WARM-01: pay the one-time costs before the first alert instead of during it (measured on the VM
        2026-12-07: first alert after a restart spent 19 s in INGESTION + GRAPH_ENRICHMENT, the next ones < 4 s).
        Builds the BM25 knowledge index, imports the entity/LLM modules and, when live enrichment is on, opens the
        verified Neo4j drivers. Each step is independent and never raises; returns {step: {ok, ms[, error]}}."""
        steps: List[tuple] = [("knowledge_index", self._warm_knowledge_index), ("entity_extractor", self._warm_entities)]
        if self.live_enrichment_enabled:
            steps += [("neo4j_osg", self._warm_osg_driver), ("neo4j_knowledge", self._warm_kb_driver),
                      ("llm_client", self._warm_llm_module)]
        report: Dict[str, Any] = {}
        for name, fn in steps:
            t0 = time.perf_counter()
            try:
                ok = fn() is not False
                report[name] = {"ok": ok, "ms": round((time.perf_counter() - t0) * 1000, 1)}
            except Exception as exc:
                report[name] = {"ok": False, "ms": round((time.perf_counter() - t0) * 1000, 1),
                                "error": type(exc).__name__}
        return report

    def _warm_knowledge_index(self) -> bool:
        index = getattr(self.hybrid_retriever, "index", None)
        if index is not None:
            return True
        from .hybrid_rag import get_default_index
        return get_default_index() is not None

    @staticmethod
    def _warm_entities() -> bool:
        import soar.entity_extractor  # noqa: F401  (heavy module: imported once, reused by every alert)
        return True

    @staticmethod
    def _warm_osg_driver() -> bool:
        from soar.entity_extractor import operational_security_graph
        return operational_security_graph._get_driver() is not None

    def _warm_kb_driver(self) -> bool:
        retriever = getattr(self.hybrid_retriever, "graph_retriever", None)
        if retriever is None:
            from .knowledge_retriever import knowledge_retriever as retriever
        get_driver = getattr(retriever, "_get_driver", None)
        return get_driver() is not None if callable(get_driver) else False

    @staticmethod
    def _warm_llm_module() -> bool:
        import langchain_google_genai  # noqa: F401
        return True

    def orchestrate(
        self,
        raw_alert: Dict[str, Any],
        source: str = "wazuh",
        source_mode: str = "simulation",
        is_mock: bool = False,
        force: bool = False,
    ) -> OrchestrationResult:
        """Alias for process_raw_alert adhering to standard SOAR orchestrate convention."""
        return self.process_raw_alert(raw_alert, source=source, is_mock=is_mock, force=force)

    def process_canonical_event(
        self,
        canonical_event: Any,
        is_mock: bool = True,
        force: bool = False,
    ) -> OrchestrationResult:
        """
        Process a CanonicalSecurityEvent directly through the full SOAR orchestration pipeline.
        Maintains complete state-machine lineage, OSG graph enrichment, Hybrid RAG evidence retrieval,
        rule evaluation, AI analyst investigation, and recommendation creation.
        """
        if hasattr(canonical_event, "to_normalized_alert"):
            normalized_dict = canonical_event.to_normalized_alert()
            src = getattr(canonical_event, "source_product", "canonical")
        else:
            normalized_dict = canonical_event
            src = "canonical"
        return self.process_raw_alert(
            raw_alert=normalized_dict,
            source=src,
            is_mock=is_mock,
            force=force,
        )

    def process_raw_alert(self, raw_alert: Any, source: str = "wazuh", is_mock: bool = True, force: bool = False) -> OrchestrationResult:
        stages = _TimedStages()
        errors = []

        if hasattr(raw_alert, "to_normalized_alert"):
            source = getattr(raw_alert, "source_product", source)
            raw_alert = raw_alert.to_normalized_alert()

        # ADR-29: payload từ webhook là envelope {raw, normalized, ingest}; xử lý alert gốc (không bị sửa) qua
        # cùng adapter ingestion. Payload cũ (simulator, replay, Indexer pull) đi thẳng như trước.
        envelope_meta: Dict[str, Any] = {}
        if is_envelope(raw_alert):
            envelope_meta = ingest_meta(raw_alert)
            raw_alert = raw_alert_of(raw_alert)

        # EDR-AR-02 (ADR-45): Wazuh active-response results (rules 651/652/100150) are the outcome of a response, not a
        # new security alert: recorded and folded into the response gateway, never triaged or analysed (a "Host Blocked"
        # event would otherwise propose blocking the same IP again). The raw alert stays durable in the ingest queue.
        ar_event = classify_ar_event(raw_alert)
        if ar_event is not None:
            ar_telemetry_log.record(ar_event)
            gateway = getattr(self, "response_gateway", None)
            changed = gateway.apply_ar_event(ar_event) if gateway is not None else []
            folded: List[str] = []
            if self.recommendation_store is not None:  # EDR-LIVE-01: persisted executions (API or worker process)
                try:
                    from .edr.live_bridge import fold_ar_event_persisted
                    folded = fold_ar_event_persisted(self.recommendation_store, ar_event)
                except Exception as exc:  # a telemetry fold must never fail the ingestion
                    errors.append(f"active-response fold failed: {type(exc).__name__}")
            stages.append({"stage": "INGESTION", "status": "COMPLETED", "label": "Active-response result recorded"})
            return OrchestrationResult(
                status="RESPONSE_TELEMETRY",
                trace_id=str(envelope_meta.get("correlation_id") or ar_event.alert_id or "unknown"),
                event_id=str(ar_event.alert_id or "unknown"),
                alert={"active_response": ar_event.to_dict()},
                rule_decision={"verdict": "RESPONSE_TELEMETRY", "rule_id": ar_event.rule_id, "kind": ar_event.kind,
                               "requests_updated": [r.request_id for r in changed], "executions_updated": folded},
                pipeline_stages=stages.finalize(),
            )

        if not isinstance(raw_alert, dict):
            stages.append({"stage": "INGESTION", "status": "FAILED", "label": "Nhận & Chuẩn hóa Alert"})
            return OrchestrationResult(
                status="ERROR",
                trace_id="unknown",
                event_id="unknown",
                alert={"unsupported_data": str(raw_alert)},
                rule_decision={"verdict": "ERROR", "reason": "Alert payload must be a dictionary"},
                errors=["Alert payload must be a dictionary"],
                pipeline_stages=stages.finalize(),
            )

        # Stage 1: Ingestion & Normalization
        stages.append({"stage": "INGESTION", "status": "IN_PROGRESS", "label": "Nhận & Chuẩn hóa Alert"})
        ingest_res = ingest_wazuh_alert(
            raw_alert,
            source=source,
            is_mock=is_mock,
            seen_alerts=self.seen_alerts if not force else None,
            default_trace_id=envelope_meta.get("correlation_id"),
            default_correlation_id=envelope_meta.get("correlation_id"),
            # W-07: liveness comes only from the queue record (is_mock), never from envelope/alert content
            source_mode=effective_source_mode(raw_alert, envelope_meta.get("source_mode"), is_mock=is_mock),
        )

        fingerprint = ingest_res.get("fingerprint")

        raw_event_id = str(raw_alert.get("id") or raw_alert.get("alert_id") or raw_alert.get("event_id") or "unknown")

        # Q-01: `seen_alerts` is filled during ingestion, before the recommendation is persisted. When a later step
        # failed, a same-process retry would hit the memory set and be reported as DUPLICATE (the worker then marks the
        # queue item PROCESSED with no recommendation). With a store configured, the persisted recommendation is the
        # source of truth: a memory hit without a persisted recommendation is re-ingested and processed normally.
        if not force and ingest_res.get("status") == "duplicate" and self.recommendation_store:
            persisted = self.recommendation_store.get_by_fingerprint(fingerprint) if fingerprint else None
            if not persisted and raw_event_id != "unknown":
                persisted = self.recommendation_store.get_by_alert_id(raw_event_id)
            if not persisted:
                ingest_res = ingest_wazuh_alert(
                    raw_alert,
                    source=source,
                    is_mock=is_mock,
                    seen_alerts=None,
                    default_trace_id=envelope_meta.get("correlation_id"),
                    default_correlation_id=envelope_meta.get("correlation_id"),
                    source_mode=effective_source_mode(raw_alert, envelope_meta.get("source_mode"), is_mock=is_mock),
                )
                fingerprint = ingest_res.get("fingerprint")

        # Check duplicate in memory or persistence store
        is_dup = (ingest_res.get("status") == "duplicate") if not force else False
        existing_rec = None
        if not force and not is_dup and self.recommendation_store:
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
                pipeline_stages=stages.finalize(),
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
                pipeline_stages=stages.finalize(),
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

        # Entity Extraction & Resolution (Addendum: Alert-to-Knowledge Pipeline)
        from soar.entity_extractor import extract_and_resolve_entities, operational_security_graph
        extracted_entities = extract_and_resolve_entities(alert_obj)

        audit = AuditTrail(source=source)
        audit.add_record(trace_id=trace_id, event_id=event_id, actor="orchestrator", action="ingest_and_normalize", result="accepted")

        # Mock alerts stay offline even when live enrichment is explicitly enabled.
        live_enrichment_allowed = self.live_enrichment_enabled and not is_mock
        live_graph_allowed = (
            live_enrichment_allowed
            and config_manager.get_config().neo4j_kb.live_traversal_enabled
        )

        # Operational Security Graph: Upsert Alert & Entities into Neo4j
        osg_result = operational_security_graph.upsert_alert_graph(
            alert=alert_obj,
            entities=extracted_entities,
            allow_live=live_graph_allowed,
        )
        enrichment_label = (
            "Truy vấn bối cảnh Neo4j Graph"
            if live_graph_allowed
            else "Đối chiếu tri thức cục bộ (mock)"
        )
        stages.append({"stage": "GRAPH_ENRICHMENT", "status": "IN_PROGRESS", "label": enrichment_label})
        context_res: Optional[ContextResult] = None
        evidence = []
        hybrid_res = None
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
            # Hybrid RAG: log evidence + vector (semantic/lexical) + graph (live/static) -> fusion
            hybrid_res = self.hybrid_retriever.retrieve(
                alert_obj,
                allow_live_graph=live_graph_allowed,
                allow_semantic=live_enrichment_allowed,
            )
            evidence.extend(hybrid_to_context_evidence(hybrid_res))
            if context_res:
                context_res.evidence = evidence
                # G-1: the analyst's MITRE allowlist is the fusion's verified-only list, never unverified chunk text
                context_res.supported_mitre_ids = list(hybrid_res.supported_mitre_ids or [])
            stages[-1]["status"] = "COMPLETED" if evidence else "NO_CONTEXT"
            stages[-1]["hybrid_status"] = hybrid_res.status
            stages[-1]["retrievers"] = {r.name: r.status for r in hybrid_res.retrievers}
            workflow.mark_enriched({"evidence_count": len(evidence)})
            workflow.mark_retrieved({"evidence_count": len(evidence)})
            audit.add_record(trace_id=trace_id, event_id=event_id, actor="context_engine", action="retrieve_graph_context", result=context_res.status if context_res else "SUCCESS", details={"evidence_count": len(evidence)})
        except Exception as exc:
            context_res = ContextResult(status="FAILED", trace_id=trace_id, correlation_id=trace_id, errors=[str(exc)])
            stages[-1]["status"] = "FAILED"
            errors.append(f"Context enrichment error: {exc}")
            audit.add_record(trace_id=trace_id, event_id=event_id, actor="context_engine", action="retrieve_graph_context", result="FAILED", details={"error": str(exc)})

        # Stage 3: Deterministic Rule Engine
        stages.append({"stage": "RULE_EVALUATION", "status": "IN_PROGRESS", "label": "Đánh giá Luật & Phân loại Hành động"})
        rule_dec = self.rule_engine.evaluate(alert_obj, evidence)
        # LAB-01: the infrastructure lab's detection contract is authoritative for its rule ids.
        from .detection_catalog import match_detection
        lab_det = match_detection(alert_obj)
        if lab_det is not None:
            rule_dec = lab_det.apply_to(rule_dec)
            audit.add_record(trace_id=trace_id, event_id=event_id, actor="detection_catalog", action="apply_lab_contract",
                             result=lab_det.scenario, details=lab_det.to_dict())
        stages[-1]["status"] = "COMPLETED"
        audit.add_record(trace_id=trace_id, event_id=event_id, actor="rule_engine", action="evaluate_rule", result=rule_dec.verdict, details=rule_dec.to_dict())

        # Stage 4: AI Brain Reasoning (Advisory & Safe Fallback)
        stages.append({"stage": "AI_REASONING", "status": "IN_PROGRESS", "label": "Bộ não AI SOAR Phân tích"})
        workflow.mark_investigating({"analysis_mode": "gemini" if live_enrichment_allowed else "deterministic_offline"})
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
            stages[-1]["status"] = "SKIPPED"
            audit.add_record(
                trace_id=trace_id,
                event_id=event_id,
                actor="ai_analyst",
                action="analyze_threat",
                result="DISABLED",
                details={"reason": "Live enrichment is disabled for mock/offline processing."},
            )
        workflow.mark_analyzed({"status": stages[-1]["status"]})

        # Kết quả phân tích được lưu kèm recommendation, ghi rõ chế độ (không trình bày offline như Gemini).
        analysis_block: Dict[str, Any]
        # Mission 4N.33: chỉ gắn nhãn "gemini" khi lượt gọi LLM THỰC SỰ thành công. Trước đây mọi kết quả có client
        # đều được gắn "gemini" — kể cả khi Gemini lỗi (404/429/timeout) và nội dung là fallback tất định.
        llm_ok = bool(ai_res is not None and (getattr(ai_res, "model_metadata", None) or {}).get("llm_succeeded"))
        if ai_res is not None and getattr(self.ai_analyst, "client", None) is not None and llm_ok:
            analysis_block = {"mode": "gemini", "result": _jsonable(ai_res.to_dict())}
        elif ai_res is not None and (getattr(ai_res, "model_metadata", None) or {}).get("grounding_guard_status") == "FAILED_CLOSED":
            analysis_block = {
                "mode": "ai_guarded",
                "note": "Gemini đã trả lời nhưng grounding guard không xác minh được; toàn bộ output mô hình bị loại "
                        "(fail closed). Nội dung là phân tích tất định.",
                "result": _jsonable(ai_res.to_dict()),
            }
        elif ai_res is not None and getattr(ai_res, "status", None) == "AI_DEGRADED":
            analysis_block = {
                "mode": "ai_degraded",
                "note": "Gemini không khả dụng; nội dung là phân tích xác định (rule/classifier). Cần phân tích lại khi AI khả dụng.",
                "result": _jsonable(ai_res.to_dict()),
            }
        else:
            try:
                offline_res = ai_res if ai_res is not None else self.ai_analyst._build_offline_result(alert_obj, context_res)
                analysis_block = {
                    "mode": "deterministic_offline",
                    "note": "Phân tích xác định (rule/classifier), KHÔNG phải kết quả LLM. Gemini không được gọi.",
                    "result": _jsonable(offline_res.to_dict()),
                }
            except Exception as exc:
                analysis_block = {"mode": "none", "error": f"{type(exc).__name__}: {exc}", "result": None}
            if analysis_block.get("result") is None and analysis_block.get("mode") != "none":
                analysis_block = {"mode": "none", "error": "Kết quả phân tích không serialize được.", "result": None}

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
        if lab_det is not None:
            summary_text = lab_det.reason
        # PB-GOV-01: the playbook registry decides whether this playbook may shape the recommendation.
        from .governance.playbook_registry import governed_playbook, is_usable
        waf_pb_id = (getattr(playbook_res, "waf_playbook_id", "") or "") if playbook_res else ""
        if lab_det is not None:
            waf_pb_id = lab_det.playbook_id
        pb_governance = governed_playbook(waf_pb_id) if waf_pb_id else {"status": "NONE"}
        playbook_usable = pb_governance.get("status") == "NONE" or is_usable(pb_governance)
        audit.add_record(trace_id=trace_id, event_id=event_id, actor="playbook_registry", action="check_playbook_governance",
                         result=pb_governance.get("status", "NONE"),
                         details={k: v for k, v in pb_governance.items() if k != "spec"})
        rec_action = (playbook_res.recommended_action
                      if (playbook_res and playbook_res.recommended_action and playbook_usable) else "MONITOR")
        # PB-GOV-R1: the AI analysis may name a playbook of its own; one the registry disabled is not proposed.
        ai_result = analysis_block.get("result") if isinstance(analysis_block, dict) else None
        if isinstance(ai_result, dict) and ai_result.get("playbook_id"):
            ai_gov = governed_playbook(str(ai_result["playbook_id"]))
            if ai_gov.get("status") not in ("NONE",) and not is_usable(ai_gov):
                ai_result["playbook_registry_note"] = (
                    f"{ai_result['playbook_id']} is {ai_gov.get('status')} in the playbook registry; not proposed.")
                ai_result["playbook_id"] = ""
        if rule_dec.verdict == "MONITOR":
            effective_action = "MONITOR"
        elif rule_dec.verdict == "INVESTIGATE" and rule_dec.risk_score < 50:
            effective_action = "INVESTIGATE"
        else:
            effective_action = rec_action if rec_action in ("BLOCK", "KILL", "ISOLATE") else rule_dec.verdict
        if effective_action == "THEHIVE":
            effective_action = "INVESTIGATE"

        effective_target = (playbook_res.target if (playbook_res and playbook_res.target) else None) or rule_dec.target or alert_obj.ip or alert_obj.host or "unknown"
        effective_reason = (playbook_res.summary if (playbook_res and playbook_res.summary) else None) or rule_dec.reason
        if lab_det is not None:
            # The contract decides the action. If the administrator disabled its playbook, no containment is proposed
            # from it (ADR-40): a BLOCK falls back to INVESTIGATE. MONITOR never creates an approval.
            effective_action = lab_det.action if playbook_usable or lab_det.action != "BLOCK" else "INVESTIGATE"
            effective_target, effective_reason = lab_det.target, lab_det.reason
            if playbook_res is not None:
                playbook_res.mitre_techniques = list(lab_det.mitre)  # techniques of the contract, not the heuristic

        # BLOCK-FIRST-01 (owner 2026-12-07): from SOAR_BLOCK_MIN_SEVERITY up, contain first and investigate after —
        # the proposal becomes BLOCK of the source IP even when the contract/AI said MONITOR or INVESTIGATE. Still
        # advisory: it waits for a human requester and a different approver (Four-Eyes); protected IPs never qualify.
        from .edr.live_bridge import block_first_applies, block_first_min_severity
        block_first = effective_action not in ("BLOCK", "KILL", "ISOLATE") and block_first_applies(rule_dec.severity, alert_obj.ip)
        if block_first:
            effective_action, effective_target = "BLOCK", alert_obj.ip
            effective_reason = (f"Chặn trước, điều tra sau (mức {rule_dec.severity} ≥ {block_first_min_severity()}): "
                                f"{effective_reason}")[:1000]
        if block_first or (rule_dec.verdict != "MONITOR" and not (rule_dec.verdict == "INVESTIGATE" and rule_dec.risk_score < 50) and (rule_dec.requires_approval or effective_action in ("BLOCK", "KILL", "INVESTIGATE"))):
            approval_rec = self.approval_store.create_request(
                event_id=event_id,
                trace_id=trace_id,
                action=effective_action,
                target=effective_target,
                reason=effective_reason,
                risk_score=rule_dec.risk_score,
                requested_by=SYSTEM_REQUESTER,
            )
            workflow.add_event("PENDING_APPROVAL", "WAITING", {"approval_id": approval_rec.approval_id, "action": effective_action})
            workflow.mark_pending_human_approval({"approval_id": approval_rec.approval_id, "action": effective_action})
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
        if effective_action == "MONITOR":
            proposed_actions.append({
                "action": "MONITOR",
                "target": effective_target,
                "reason": effective_reason or rule_dec.reason or "Ghi nhận log giám sát an toàn.",
                "executed": False,
                "status": "RECOMMENDED_ONLY",
                "requires_approval": False,
            })
        elif effective_action in ("BLOCK", "KILL", "ISOLATE"):
            proposed_actions.append({
                "action": effective_action,
                "target": effective_target,
                "reason": effective_reason or rule_dec.reason,
                "executed": False,
                "status": "RECOMMENDED_ONLY",
                "requires_approval": True,
            })
        else:
            proposed_actions.append({
                "action": effective_action,
                "target": effective_target,
                "reason": effective_reason or rule_dec.reason or "Tiếp tục theo dõi và rà soát hệ thống.",
                "executed": False,
                "status": "RECOMMENDED_ONLY",
                "requires_approval": rule_dec.requires_approval,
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
        # SQLI-02: the evidence-based classifier's canonical name comes before the model's free-text label, so one
        # attack class is stored (and grouped by the console) under one name.
        from .attack_classifier import ATTACK_DISPLAY_NAME
        cls_type = str(((hybrid_res.classification if hybrid_res else None) or {}).get("attack_type") or "unknown")
        attack_type = "unknown_web_attack"
        if lab_det is not None:
            attack_type = lab_det.attack_type
        elif cls_type != "unknown":
            attack_type = ATTACK_DISPLAY_NAME.get(cls_type, cls_type.replace("_", " "))
        elif ai_res and getattr(ai_res, "attack_type", None) and ai_res.attack_type != "UNKNOWN":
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
        if lab_det is not None:
            summary_text = lab_det.reason
        elif ai_res and getattr(ai_res, "alert_summary", None):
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
            {
                "task_id": "TSK-02",
                "title": "Đối chiếu Hybrid RAG (Log + Vector + Graph) & Tri thức MITRE ATT&CK",
                "status": "COMPLETED" if (hybrid_res and hybrid_res.status == "SUCCESS") else ("PARTIAL" if hybrid_res and hybrid_res.status == "DEGRADED" else "PENDING"),
                "completed_by": ("SOAR Hybrid RAG" if hybrid_res and hybrid_res.status in ("SUCCESS", "DEGRADED") else None),
                "note": (f"hybrid_status={hybrid_res.status}; " + "; ".join(hybrid_res.status_reasons)) if hybrid_res else "Hybrid RAG không chạy được.",
            },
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

        # Explicit retrieval & AI mode classification (Mission 3 provenance standard)
        rag_mode = "RETRIEVAL_UNAVAILABLE"
        if hybrid_res:
            if any(getattr(r, "method", "") in ("neo4j_parameterized", "semantic_embedding") and getattr(r, "status", "") == "SUCCESS" for r in getattr(hybrid_res, "retrievers", [])):
                rag_mode = "REAL_RETRIEVAL"
            elif hybrid_res.status in ("SUCCESS", "DEGRADED") and evidence:
                rag_mode = "RULE_BASED_FALLBACK"
            elif hybrid_res.status == "FAILED":
                rag_mode = "RETRIEVAL_UNAVAILABLE"

        ai_mode = "RULE_BASED_FALLBACK"
        if analysis_block.get("mode") == "gemini":
            ai_mode = "REAL_AI_ANALYSIS"
        elif analysis_block.get("mode") == "none":
            ai_mode = "AI_ANALYSIS_FAILED"

        analysis_block["standard_status"] = ai_mode

        rec_payload = {
            "rag_mode": rag_mode,
            "ai_mode": ai_mode,
            "recommendation_id": f"rec-{event_id}",
            "correlation_id": trace_id,
            "alert_id": event_id,
            "fingerprint": fingerprint,
            "source": source,
            "source_mode": alert_obj.source_mode,
            "dataset_id": getattr(alert_obj, "dataset_id", None) or raw_alert.get("dataset_id"),
            # Mission 4N.33: miền theo bằng chứng cấu trúc alert (trước đây hard-code "web_waf" cho mọi alert).
            "domain": _recommendation_domain(alert_obj),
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
            "hybrid_rag": hybrid_res.to_dict() if hybrid_res else {"status": "NOT_RUN"},
            "playbook_recommendation": build_playbook_recommendation(alert_obj, playbook_res, hybrid_res, pb_governance,
                                                                     detection=lab_det),
            "analysis": analysis_block,
            "confidence_source": "ai_analyst" if (ai_res and getattr(ai_res, "confidence", None) is not None) else "rule_engine",
            "extracted_entities": {k: [e.to_dict() for e in v] for k, v in extracted_entities.items()} if "extracted_entities" in locals() else {},
            "operational_graph": osg_result if "osg_result" in locals() else {"status": "NOT_RUN"},
        }

        # Lưu kèm trong playbook_json (không đổi schema SQLite); store sẽ đưa lên top-level khi đọc.
        if isinstance(rec_payload.get("recommended_playbook"), dict):
            rec_payload["recommended_playbook"]["rag_mode"] = rag_mode
            rec_payload["recommended_playbook"]["ai_mode"] = ai_mode
            rec_payload["recommended_playbook"]["hybrid_rag"] = rec_payload["hybrid_rag"]
            rec_payload["recommended_playbook"]["playbook_recommendation"] = rec_payload["playbook_recommendation"]
            rec_payload["recommended_playbook"]["analysis"] = analysis_block
            rec_payload["recommended_playbook"]["confidence_source"] = rec_payload["confidence_source"]
            rec_payload["recommended_playbook"]["operational_graph"] = rec_payload.get("operational_graph")
            rec_payload["recommended_playbook"]["extracted_entities"] = rec_payload.get("extracted_entities")
            # Snapshot pipeline + audit tại thời điểm lưu (stage RECOMMENDATION_GENERATION đang chạy -> không đưa vào).
            snapshot = []
            for idx, st in enumerate(stages[:-1]):
                item = {k: v for k, v in st.items() if k != "_started"}
                if "_started" in st and "_started" in stages[idx + 1]:
                    item["duration_ms"] = round((stages[idx + 1]["_started"] - st["_started"]) * 1000, 2)
                snapshot.append(item)
            rec_payload["recommended_playbook"]["pipeline_stages"] = _jsonable([
                {**st, "normalized_status": STAGE_STATUS_MAP.get(str(st.get("status")), str(st.get("status")))}
                for st in snapshot
            ])
            rec_payload["recommended_playbook"]["audit_trail"] = _jsonable(audit.to_dict())

        stages[-1]["status"] = "COMPLETED"
        workflow.add_event(
            "RECOMMENDATION_CREATED",
            "SUCCESS",
            {"recommendation_id": rec_payload["recommendation_id"]},
        )
        workflow.mark_completed({"recommendation_id": rec_payload["recommendation_id"], "final_status": final_status})
        audit.add_record(
            trace_id=trace_id,
            event_id=event_id,
            actor="recommendation_store",
            action="create_recommendation",
            result="SUCCESS",
            details={"recommendation_id": rec_payload["recommendation_id"]},
        )

        saved_rec = rec_payload
        if self.recommendation_store:
            save_execution = getattr(self.recommendation_store, "save_execution", None)
            if callable(save_execution):
                try:
                    saved_rec = save_execution(
                        rec_payload,
                        workflow_events=workflow.to_dict(),
                        audit_records=audit.to_dict(),
                        workflow_status=final_status,
                        force=force,
                    )
                except TypeError:
                    saved_rec = save_execution(
                        rec_payload,
                        workflow_events=workflow.to_dict(),
                        audit_records=audit.to_dict(),
                        workflow_status=final_status,
                    )
            else:
                try:
                    saved_rec = self.recommendation_store.save_recommendation(rec_payload, force=force)
                except TypeError:
                    saved_rec = self.recommendation_store.save_recommendation(rec_payload)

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
            pipeline_stages=stages.finalize(),
        )


ORIGIN_ORDER = {"graph_live": 0, "static_mapping": 1, "vector_semantic": 2, "vector_lexical": 2, "alert_log": 3}
ORIGIN_SOURCE_LABEL = {
    "graph_live": "neo4j_graph", "static_mapping": "local_kb_fallback",
    "vector_semantic": "vector_kb", "vector_lexical": "vector_kb", "alert_log": "alert_log",
}
ORIGIN_ENTITY_TYPE = {"alert_log": "LogSignal", "vector_semantic": "KnowledgeChunk", "vector_lexical": "KnowledgeChunk"}


def _recommendation_domain(alert_obj: Any) -> str:
    try:
        from .attack_classifier import detect_alert_domain
        return {"web": "web_waf", "endpoint": "endpoint"}.get(detect_alert_domain(alert_obj), "unknown")
    except Exception:
        return "unknown"


def hybrid_to_context_evidence(hybrid_res: Any) -> List[ContextEvidence]:
    """Lắp ráp evidence từ HybridRAGResult cho AI Analyst (dùng chung giữa pipeline và bộ đánh giá 4N.33).
    Evidence bị gắn cờ prompt-injection bị loại khỏi context gửi LLM."""
    out: List[ContextEvidence] = []
    for h_ev in sorted(getattr(hybrid_res, "evidence", []) or [], key=lambda e: ORIGIN_ORDER.get(e.origin, 9)):
        if "prompt_injection_suspected" in h_ev.flags:
            continue
        out.append(ContextEvidence(
            evidence_id=h_ev.evidence_id,
            source=ORIGIN_SOURCE_LABEL.get(h_ev.origin, h_ev.origin),
            entity_type=ORIGIN_ENTITY_TYPE.get(h_ev.origin, "Technique"),
            entity_value=(h_ev.entities.get("mitre") or [h_ev.provenance.get("chunk_id") or h_ev.evidence_id])[0],
            relationship="supports_alert",
            description=h_ev.content,
            confidence=f"{h_ev.final_score:.2f}",
            metadata={
                "origin": h_ev.origin,
                "knowledge_class": h_ev.knowledge_class,
                "evidence_category": h_ev.evidence_category,  # RAG-03: carried to the analyst, prompt and UI
                "source_authority": h_ev.source_authority,
                "provenance": h_ev.provenance,
                "final_score": h_ev.final_score,
                "title": h_ev.title,
            },
        ))
    return out


def build_playbook_recommendation(alert_obj: NormalizedAlert, playbook_res: Any, hybrid_res: Any,
                                  governance: Optional[Dict[str, Any]] = None, detection: Any = None) -> Dict[str, Any]:
    """Khuyến nghị playbook có căn cứ: rule khớp, evidence khớp, lý do, mức phù hợp, bước, rủi ro, phê duyệt.
    PB-GOV-01: nội dung lấy từ phiên bản đang ENABLED trong registry; playbook bị vô hiệu hóa thì không đề xuất."""
    if playbook_res is None:
        return {"status": "NOT_RUN"}
    cls = (hybrid_res.classification if hybrid_res else {}) or {}
    waf_id = getattr(playbook_res, "waf_playbook_id", "") or ""
    if detection is not None:
        waf_id = detection.playbook_id
    governance = governance or {"status": "NONE"}
    gov_public = {k: v for k, v in governance.items() if k != "spec"}
    if waf_id and governance.get("status") not in ("ENABLED", "UNGOVERNED", "NONE"):
        return {
            "status": "PLAYBOOK_DISABLED",
            "playbook_id": waf_id,
            "engine_playbook_id": getattr(playbook_res, "playbook_id", ""),
            "reason_for_selection": f"Playbook {waf_id} matched but is {governance.get('status')} in the registry: "
                                    f"{governance.get('reason') or 'no enabled version'}. Its steps and actions are not proposed.",
            "recommended_steps": [],
            "recommended_actions": [],
            "governance": gov_public,
            "requires_human_approval": True,
            "execution_mode": "ADVISORY_ONLY",
        }
    spec: Dict[str, Any] = {}
    if waf_id and governance.get("status") == "ENABLED":
        spec = governance.get("spec") or {}
    elif waf_id:
        try:
            from .playbook_engine import get_waf_playbook_yaml
            spec = get_waf_playbook_yaml(waf_id) or {}
        except Exception:
            spec = {}
    signals = cls.get("signals", [])
    hybrid_evidence = hybrid_res.to_dict()["evidence"] if hybrid_res else []
    matching_evidence = [
        e["evidence_id"] for e in hybrid_evidence
        if waf_id and (waf_id in e.get("entities", {}).get("waf_playbook", []) or e.get("origin") == "alert_log")
    ]
    if detection is not None:
        status = "MATCHED"
        reason = f"Lab detection contract: {detection.reason}"
    elif not waf_id or cls.get("attack_type") in (None, "unknown"):
        status = "INSUFFICIENT_EVIDENCE"
        reason = "Không có tín hiệu phân loại đủ mạnh để khớp WAF playbook; dùng playbook tổng quát, cần analyst đánh giá."
    else:
        status = "MATCHED"
        reason = "; ".join(
            f"{sg['field']}={sg['value']} -> {sg['attack_type']} ({sg['strength']})" for sg in signals if sg.get("attack_type")
        ) or "keyword match"
    return {
        "status": status,
        "playbook_id": waf_id or getattr(playbook_res, "playbook_id", ""),
        "engine_playbook_id": getattr(playbook_res, "playbook_id", ""),
        "playbook_name": spec.get("name") or getattr(playbook_res, "playbook_name", ""),
        "alert_context": {
            "alert_id": alert_obj.alert_id, "rule_id": alert_obj.rule_id, "rule_level": alert_obj.rule_level,
            "src_ip": alert_obj.ip, "url_path": alert_obj.url_path, "description": alert_obj.description,
        },
        "matching_rule": next((f"{sg['field']}={sg['value']}" for sg in signals if sg.get("strength") == "strong"), f"rule.id={alert_obj.rule_id}"),
        "matching_evidence": matching_evidence,
        "reason_for_selection": reason,
        "match_strength": cls.get("match_strength", "none"),
        "match_strength_note": "Thang heuristic thứ tự (strong = CRS id / rule.groups, medium = keyword), không phải xác suất.",
        "attack_succeeded_indicator": bool(cls.get("attack_succeeded")),
        "recommended_steps": [st.get("name") or st.get("action") for st in (spec.get("analysis_steps") or []) if isinstance(st, dict)],
        "recommended_actions": spec.get("recommended_actions") or [],
        "risks": list(spec.get("false_positive_checks") or []) + [
            "Mọi hành động ngăn chặn chỉ là đề xuất (executed=false); chặn nhầm IP có thể ảnh hưởng người dùng hợp lệ."
        ],
        "conflicts": hybrid_res.conflicts if hybrid_res else [],
        "requires_human_approval": True,
        "execution_mode": "ADVISORY_ONLY",
        "governance": gov_public,
        "detection": detection.to_dict() if detection is not None else None,
    }
