"""
soar/pipeline_trace.py
Chạy thử (dry-run) toàn bộ pipeline SOAR cho MỘT alert và trả về trace từng giai đoạn
để kiểm chứng: Input → Normalization → Classification → Hybrid RAG (Vector/Graph/Fusion)
→ AI Analyst → Playbook Matching → Recommendation (chờ phê duyệt).

- KHÔNG ghi SQLite, KHÔNG ghi Neo4j, KHÔNG thực thi hành động (executed=false).
- Trạng thái mỗi stage: SUCCESS | FAILED | SKIPPED | DEGRADED | NOT_RUN.
  Khi một stage FAILED, các stage phụ thuộc phía sau là NOT_RUN.
"""

from __future__ import annotations

import time
import traceback
from typing import Any, Callable, Dict, List, Optional

from .context_engine import ContextEvidence, ContextResult

STAGE_STATUSES = ("SUCCESS", "FAILED", "SKIPPED", "DEGRADED", "NOT_RUN")


def _stage(name: str) -> Dict[str, Any]:
    return {"stage": name, "status": "NOT_RUN", "duration_ms": 0.0, "output": None, "errors": [], "notes": []}


def _run(stage: Dict[str, Any], fn: Callable[[], Any]) -> Any:
    t0 = time.time()
    try:
        out = fn()
        if stage["status"] == "NOT_RUN":
            stage["status"] = "SUCCESS"
        return out
    except Exception as exc:
        stage["status"] = "FAILED"
        stage["errors"].append(f"{type(exc).__name__}: {exc}")
        stage["notes"].append(traceback.format_exc(limit=2))
        return None
    finally:
        stage["duration_ms"] = round((time.time() - t0) * 1000, 2)


def _hybrid_to_context(alert: Any, hybrid: Any) -> ContextResult:
    evidence = [
        ContextEvidence(
            evidence_id=e.evidence_id,
            source=e.origin,
            entity_type=e.knowledge_class,
            entity_value=(e.entities.get("mitre") or [e.provenance.get("chunk_id") or e.evidence_id])[0],
            relationship="supports_alert",
            description=e.content,
            metadata={"provenance": e.provenance, "final_score": e.final_score},
        )
        for e in hybrid.evidence
        if "prompt_injection_suspected" not in e.flags
    ]
    return ContextResult(
        status="SUCCESS" if evidence else "NOT_FOUND",
        trace_id=getattr(alert, "trace_id", "unknown"),
        correlation_id=getattr(alert, "correlation_id", "unknown"),
        evidence=evidence,
    )


def run_pipeline_trace(
    raw_alert: Dict[str, Any],
    *,
    allow_live: bool = False,
    source: str = "wazuh",
    hybrid_retriever: Any = None,
    ai_analyst: Any = None,
) -> Dict[str, Any]:
    from .ingestion import ingest_wazuh_alert
    from .schemas import NormalizedAlert
    from .attack_classifier import classify_alert
    from .hybrid_rag import HybridRAGRetriever, build_llm_context
    from .ai_analyst import AIAnalyst
    from .playbook_engine import PlaybookEngine
    from .orchestrator import build_playbook_recommendation

    names = ["INPUT", "NORMALIZATION", "CLASSIFICATION", "VECTOR_RAG", "GRAPH_RAG", "EVIDENCE_FUSION",
             "AI_ANALYST", "PLAYBOOK_MATCHING", "RECOMMENDATION"]
    stages = {n: _stage(n) for n in names}
    trace: Dict[str, Any] = {"mode": "dry_run", "allow_live": allow_live, "persisted": False, "stages": []}

    # INPUT
    stages["INPUT"]["output"] = raw_alert
    stages["INPUT"]["status"] = "SUCCESS" if isinstance(raw_alert, dict) and raw_alert else "FAILED"
    if stages["INPUT"]["status"] == "FAILED":
        stages["INPUT"]["errors"].append("Input không phải JSON object hợp lệ.")

    alert = None
    if stages["INPUT"]["status"] == "SUCCESS":
        def _normalize():
            res = ingest_wazuh_alert(raw_alert, source=source, is_mock=False, seen_alerts=set())
            if res.get("status") != "accepted" or not res.get("normalized_alert"):
                raise ValueError(f"Ingestion từ chối alert: {res.get('errors') or res.get('status')}")
            return NormalizedAlert(**res["normalized_alert"])
        alert = _run(stages["NORMALIZATION"], _normalize)
        if alert is not None:
            stages["NORMALIZATION"]["output"] = {k: v for k, v in alert.to_dict().items() if k not in ("raw_event", "original_source")}

    hybrid = None
    if alert is not None:
        cls = _run(stages["CLASSIFICATION"], lambda: classify_alert(alert))
        if cls is not None:
            stages["CLASSIFICATION"]["output"] = cls.to_dict()
            if not cls.is_known:
                stages["CLASSIFICATION"]["status"] = "DEGRADED"
                stages["CLASSIFICATION"]["notes"].append("Không có tín hiệu phân loại → INSUFFICIENT_EVIDENCE.")

        retriever = hybrid_retriever or HybridRAGRetriever()
        t0 = time.time()
        try:
            hybrid = retriever.retrieve(alert, allow_live_graph=allow_live, allow_semantic=allow_live)
        except Exception as exc:
            for n in ("VECTOR_RAG", "GRAPH_RAG", "EVIDENCE_FUSION"):
                stages[n]["status"] = "FAILED"
                stages[n]["errors"].append(f"{type(exc).__name__}: {exc}")
        dur = round((time.time() - t0) * 1000, 2)
        if hybrid is not None:
            reports = {r.name: r for r in hybrid.retrievers}
            mapping = {"VECTOR_RAG": "vector_rag", "GRAPH_RAG": "graph_rag"}
            for stage_name, rname in mapping.items():
                rep = reports.get(rname)
                st = stages[stage_name]
                if rep is None:
                    continue
                st["status"] = {"NOT_FOUND": "SUCCESS"}.get(rep.status, rep.status)
                if rep.status == "NOT_FOUND":
                    st["notes"].append("Retriever chạy thành công nhưng không có kết quả liên quan.")
                st["duration_ms"] = rep.duration_ms
                st["errors"] = list(rep.errors)
                st["notes"] += list(rep.notes)
                origins = {"vector_rag": ("vector_semantic", "vector_lexical"), "graph_rag": ("graph_live", "static_mapping")}[rname]
                st["output"] = {
                    "report": rep.to_dict(),
                    "results": [e.to_dict() for e in hybrid.evidence if e.origin in origins],
                }
            fusion = stages["EVIDENCE_FUSION"]
            fusion["duration_ms"] = dur
            fusion["status"] = {"SUCCESS": "SUCCESS", "DEGRADED": "DEGRADED", "INSUFFICIENT_EVIDENCE": "DEGRADED"}.get(hybrid.status, "DEGRADED")
            fusion["notes"] += hybrid.status_reasons
            fusion["output"] = hybrid.to_dict()

    analysis = None
    context = None
    if alert is not None and hybrid is not None:
        context = _hybrid_to_context(alert, hybrid)
        analyst = ai_analyst or AIAnalyst(enable_live=allow_live)
        analysis = _run(stages["AI_ANALYST"], lambda: analyst.analyze(alert, context))
        if analysis is not None:
            out = analysis.to_dict()
            out["llm_context_preview"] = build_llm_context(hybrid)
            stages["AI_ANALYST"]["output"] = out
            if getattr(analyst, "client", None) is None:
                stages["AI_ANALYST"]["status"] = "DEGRADED"
                stages["AI_ANALYST"]["notes"].append(
                    "LLM không bật: kết quả là phân tích offline xác định (deterministic), KHÔNG phải suy luận của Gemini."
                )
            elif analysis.status not in ("SUCCESS",):
                stages["AI_ANALYST"]["status"] = "DEGRADED"
                stages["AI_ANALYST"]["notes"].append(f"Analyst status={analysis.status}")

    playbook_res = None
    if alert is not None:
        engine = PlaybookEngine()
        playbook_res = _run(stages["PLAYBOOK_MATCHING"], lambda: engine.run(alert, context, allow_live=False))
        if playbook_res is not None:
            rec = build_playbook_recommendation(alert, playbook_res, hybrid)
            stages["PLAYBOOK_MATCHING"]["output"] = {"execution": playbook_res.to_dict(), "recommendation": rec}
            if rec.get("status") == "INSUFFICIENT_EVIDENCE":
                stages["PLAYBOOK_MATCHING"]["status"] = "DEGRADED"
                stages["PLAYBOOK_MATCHING"]["notes"].append("Không khớp WAF playbook có căn cứ; dùng playbook tổng quát.")

            def _recommend():
                return {
                    "playbook": rec,
                    "proposed_actions": [{
                        "action": playbook_res.recommended_action,
                        "target": playbook_res.target,
                        "executed": False,
                        "status": "RECOMMENDED_ONLY",
                        "requires_approval": True,
                    }],
                    "approval_state": "PENDING_HUMAN_APPROVAL",
                    "hybrid_status": hybrid.status if hybrid else "NOT_RUN",
                    "ai_status": analysis.status if analysis else "NOT_RUN",
                }
            stages["RECOMMENDATION"]["output"] = _run(stages["RECOMMENDATION"], _recommend)
            if hybrid is not None and hybrid.status != "SUCCESS":
                stages["RECOMMENDATION"]["status"] = "DEGRADED"
                stages["RECOMMENDATION"]["notes"].append(f"Dựa trên evidence {hybrid.status}.")

    trace["stages"] = [stages[n] for n in names]
    statuses = [s["status"] for s in trace["stages"]]
    trace["overall_status"] = (
        "FAILED" if "FAILED" in statuses
        else "DEGRADED" if any(s in ("DEGRADED", "SKIPPED", "NOT_RUN") for s in statuses)
        else "SUCCESS"
    )
    return trace
