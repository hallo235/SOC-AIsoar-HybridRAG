"""
soar/soc_view.py
View-model cho SOC Level 1 console (Streamlit). Hàm thuần, không phụ thuộc Streamlit, không ghi DB.

Nguyên tắc:
- Mỗi nhận định mang nhãn nhận thức: OBSERVED (có trong alert), RETRIEVED (tri thức có provenance),
  INFERENCE (do engine/AI suy luận), UNKNOWN (thiếu dữ liệu).
- Không bịa giá trị mặc định (port 443, host "localhost", playbook WAF-001, "FP thấp"...). Thiếu -> None.
- KPI chỉ đếm từ bản ghi thật.
- Bản ghi cũ (tạo trước engine hiện tại) được đánh giá lại ở chế độ dry-run (không ghi DB) và chỉ ra khác biệt.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional, Sequence

OBSERVED, RETRIEVED, INFERENCE, UNKNOWN = "OBSERVED", "RETRIEVED", "INFERENCE", "UNKNOWN"
# Case note ghi khi analyst phê duyệt khuyến nghị (notes cộng dồn, không bị ghi đè bởi thao tác sau).
APPROVAL_NOTE_MARKER = "[RECOMMENDATION_APPROVED]"

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
CLOSED_STATUSES = {"RESOLVED", "DISMISSED"}
ESCALATED_STATUSES = {"ESCALATED"}
AI_ANALYZED_STATUSES = {"SUCCESS", "PARTIAL"}

_MISSING = {"", "unknown", "none", "null", "n/a", "-"}
_IP_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")

ORIGIN_TYPE = {
    "alert_log": "Log evidence",
    "vector_lexical": "Vector RAG",
    "vector_semantic": "Vector RAG",
    "graph_live": "Graph RAG",
    "static_mapping": "Graph RAG (static mapping)",
}
ORIGIN_METHOD = {
    "alert_log": "field extraction from alert",
    "vector_lexical": "BM25 lexical search (offline)",
    "vector_semantic": "semantic embedding search",
    "graph_live": "Neo4j parameterized read query",
    "static_mapping": "curated static MITRE mapping (Neo4j not queried)",
}
VERIFICATION = {
    "operational_log": "OBSERVED_LOG",
    "curated_knowledge": "CURATED",
    "curated_static_mapping": "CURATED",
    "unverified_knowledge": "UNVERIFIED",
}
RETRIEVER_IMPACT = {
    "graph_rag": {
        "SKIPPED": "Không truy vấn Neo4j: thiếu ngữ cảnh đồ thị (lịch sử IP, quan hệ technique/tool). MITRE chỉ từ mapping tĩnh.",
        "DEGRADED": "Neo4j lỗi hoặc rỗng: đã dùng mapping tĩnh thay thế, không có quan hệ đồ thị thật.",
        "FAILED": "Graph RAG lỗi: không có ngữ cảnh đồ thị.",
        "NOT_FOUND": "Đồ thị không có thông tin liên quan.",
    },
    "vector_rag": {
        "DEGRADED": "Semantic search không chạy: dùng BM25 lexical, có thể bỏ sót tài liệu diễn đạt khác.",
        "SKIPPED": "Không truy xuất tài liệu tri thức (không có truy vấn do không phân loại được).",
        "FAILED": "Vector RAG lỗi: không có tài liệu tri thức hỗ trợ.",
        "NOT_FOUND": "Không có tài liệu tri thức vượt ngưỡng liên quan.",
    },
    "log_evidence": {"NOT_FOUND": "Alert không chứa tín hiệu tấn công trích xuất được."},
}


# ── helpers ───────────────────────────────────────────────────────────────────
def clean(value: Any) -> Optional[str]:
    """Chuẩn hóa giá trị hiển thị: rỗng/unknown -> None (UI hiển thị '—', không bịa)."""
    if value is None:
        return None
    if isinstance(value, (list, dict)):
        return None if not value else str(value)
    text = str(value).strip()
    return None if text.lower() in _MISSING else text


def _d(value: Any) -> Dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _l(value: Any) -> List[Any]:
    return value if isinstance(value, list) else []


def statement(kind: str, text: str, refs: Sequence[str] = (), source: str = "") -> Dict[str, Any]:
    return {"kind": kind, "text": text, "refs": list(refs), "source": source}


def _parse_time(value: Any) -> Optional[datetime]:
    text = clean(value)
    if not text:
        return None
    t = text.replace("Z", "+00:00")
    t = re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", t)  # +0700 -> +07:00
    try:
        dt = datetime.fromisoformat(t)
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


# ── facts ─────────────────────────────────────────────────────────────────────
def alert_facts(rec: Dict[str, Any]) -> Dict[str, Any]:
    """Các trường QUAN SÁT được trực tiếp từ alert đã lưu (không suy luận)."""
    sa = _d(rec.get("source_alert"))
    raw = _d(sa.get("raw_event")) or _d(sa.get("original_source"))
    rule = _d(raw.get("rule"))
    data = _d(raw.get("data"))
    agent = _d(raw.get("agent"))
    mitre = _d(rule.get("mitre"))
    location = clean(raw.get("location"))
    event_time = clean(sa.get("timestamp") or raw.get("timestamp"))
    return {
        "alert_id": clean(rec.get("alert_id") or sa.get("alert_id")),
        "recommendation_id": clean(rec.get("recommendation_id")),
        "event_time": event_time,
        "event_dt": _parse_time(event_time),
        "ingested_at": clean(rec.get("created_at")),
        "source_mode": clean(rec.get("source_mode") or sa.get("source_mode")),
        "rule_id": clean(sa.get("rule_id") or rule.get("id")),
        "rule_level": clean(sa.get("rule_level") or rule.get("level")),
        "rule_description": clean(sa.get("description") or rule.get("description")),
        "rule_groups": [str(g) for g in _l(rule.get("groups"))],
        "rule_mitre_ids": [str(t) for t in _l(mitre.get("id"))],
        "firedtimes": rule.get("firedtimes"),
        "rule_frequency": rule.get("frequency"),
        "modsec_id": clean(data.get("modsec_id")),
        "modsec_msg": clean(data.get("modsec_msg")),
        "modsec_action": clean(data.get("modsec_action")),
        "src_ip": clean(sa.get("ip") or data.get("srcip") or data.get("src_ip")),
        "dst_ip": clean(data.get("dstip") or data.get("dst_ip")),
        "dst_port": clean(data.get("dstport") or data.get("dst_port")),
        "location": location,
        "location_is_ip": bool(location and _IP_RE.match(location)),
        "agent_name": clean(agent.get("name") or sa.get("agent")),
        "agent_id": clean(agent.get("id")),
        "agent_ip": clean(agent.get("ip")),
        "user": clean(sa.get("user") or data.get("user") or data.get("username")),
        "process": clean(sa.get("process") or data.get("process") or data.get("process_name")),
        "http_method": clean(sa.get("http_method") or data.get("method") or data.get("http_method")),
        "url": clean(sa.get("url_path") or data.get("url") or data.get("url_path")),
        "http_status": clean(sa.get("http_status")),
        "user_agent": clean(sa.get("user_agent") or data.get("user_agent")),
        "full_log": clean(raw.get("full_log")),
        "decoder": clean(_d(raw.get("decoder")).get("name")),
    }


def raw_alert_for_replay(rec: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    sa = _d(rec.get("source_alert"))
    raw = _d(sa.get("raw_event")) or _d(sa.get("original_source"))
    return raw or None


# ── current-engine re-evaluation (dry-run) ────────────────────────────────────
def reevaluate(rec: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Chạy pipeline_trace (offline, không ghi DB) trên alert gốc của bản ghi."""
    raw = raw_alert_for_replay(rec)
    if not raw:
        return None
    from .pipeline_trace import run_pipeline_trace
    return run_pipeline_trace(raw, allow_live=False)


def trace_stage(trace: Optional[Dict[str, Any]], name: str) -> Dict[str, Any]:
    for st in _l((trace or {}).get("stages")):
        if st.get("stage") == name:
            return st
    return {}


def resolve_hybrid(rec: Dict[str, Any], trace: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Kết quả Hybrid RAG: ưu tiên bản lưu lúc ingest; bản ghi cũ dùng kết quả dry-run hiện tại."""
    stored = _d(rec.get("hybrid_rag"))
    if stored.get("evidence") is not None and stored.get("status") not in (None, "NOT_RUN"):
        return {**stored, "_origin": "stored"}
    out = _d(trace_stage(trace, "EVIDENCE_FUSION").get("output"))
    return {**out, "_origin": "dry_run"} if out else {"_origin": "none"}


def resolve_playbook_rec(rec: Dict[str, Any], trace: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    stored = _d(rec.get("playbook_recommendation"))
    if stored.get("status") and stored.get("status") != "NOT_RUN":
        return {**stored, "_origin": "stored"}
    out = _d(_d(trace_stage(trace, "PLAYBOOK_MATCHING").get("output")).get("recommendation"))
    return {**out, "_origin": "dry_run"} if out else {"_origin": "none"}


def resolve_analysis(rec: Dict[str, Any], trace: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    stored = _d(rec.get("analysis"))
    if stored.get("result"):
        return {**stored, "_origin": "stored"}
    out = _d(trace_stage(trace, "AI_ANALYST").get("output"))
    if out:
        return {"mode": "deterministic_offline", "result": out, "_origin": "dry_run",
                "note": "Phân tích xác định (dry-run, engine hiện tại), KHÔNG phải kết quả LLM."}
    return {"mode": "none", "result": None, "_origin": "none"}


_ENGINE_TO_WAF: Optional[Dict[str, str]] = None


def engine_to_waf_map() -> Dict[str, str]:
    """playbook_id của engine (PB-WEB-LFI...) -> WAF ID, lấy từ chính PlaybookEngine (không hard-code)."""
    global _ENGINE_TO_WAF
    if _ENGINE_TO_WAF is None:
        try:
            from .playbook_engine import PlaybookEngine
            _ENGINE_TO_WAF = {pb.playbook_id: pb.waf_playbook_id for pb in PlaybookEngine().playbooks
                              if getattr(pb, "waf_playbook_id", "")}
        except Exception:
            _ENGINE_TO_WAF = {}
    return _ENGINE_TO_WAF


def stored_waf_id(rec: Dict[str, Any]) -> Optional[str]:
    pb = _d(rec.get("recommended_playbook"))
    pid = clean(pb.get("playbook_id"))
    if clean(pb.get("waf_playbook_id")):
        return clean(pb.get("waf_playbook_id"))
    if pid and pid.startswith("WAF-"):
        return pid
    return engine_to_waf_map().get(pid or "") or None


def staleness(rec: Dict[str, Any], trace: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """So sánh kết quả lưu lúc ingest với engine hiện tại (dry-run)."""
    legacy = not _d(rec.get("hybrid_rag")).get("evidence") and not rec.get("analysis")
    cls = _d(trace_stage(trace, "CLASSIFICATION").get("output"))
    current_waf = clean(cls.get("waf_playbook_id"))
    stored = stored_waf_id(rec)
    stored_engine_pb = clean(_d(rec.get("recommended_playbook")).get("playbook_id"))
    diffs: List[str] = []
    if trace and current_waf != stored:
        diffs.append(
            f"Playbook lưu lúc ingest: {stored or stored_engine_pb or '—'} · engine hiện tại: {current_waf or 'không xác định'}"
        )
    return {"legacy_record": legacy, "differences": diffs, "current_waf": current_waf,
            "stored_waf": stored, "stored_engine_playbook": stored_engine_pb}


# ── queue & KPI ───────────────────────────────────────────────────────────────
def triage_priority(severity: str, attack_succeeded: bool, status: str) -> str:
    sev = (severity or "").upper()
    if status in CLOSED_STATUSES:
        return "P4"
    if sev == "CRITICAL" or (sev == "HIGH" and attack_succeeded):
        return "P1"
    return {"HIGH": "P2", "MEDIUM": "P3"}.get(sev, "P4")


def ai_assessment_label(rec: Dict[str, Any], current_cls: Optional[Dict[str, Any]] = None) -> str:
    """Nhãn ngắn cho cột queue — luôn ghi nguồn (Gemini / offline / engine)."""
    analysis = _d(rec.get("analysis"))
    res = _d(analysis.get("result"))
    mode = analysis.get("mode")
    if mode == "gemini" and res:
        return f"Gemini: {res.get('classification') or res.get('attack_type') or '?'}"
    if mode == "deterministic_offline" and res:
        return f"Offline: {res.get('attack_type') or res.get('classification') or '?'}"
    if current_cls:
        at = current_cls.get("attack_type") or "unknown"
        return "Offline: INSUFFICIENT_EVIDENCE" if at == "unknown" else f"Offline (dry-run): {at}"
    return "Not analyzed"


def queue_row(rec: Dict[str, Any], current_cls: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    f = alert_facts(rec)
    sev = (clean(rec.get("severity")) or "UNKNOWN").upper()
    status = (clean(rec.get("status")) or "NEW").upper()
    cls = current_cls or {}
    category = cls.get("attack_type") or clean(rec.get("attack_type")) or "unknown"
    return {
        "Priority": triage_priority(sev, bool(cls.get("attack_succeeded")), status),
        "Alert ID": f["alert_id"],
        "Event time": f["event_time"],
        "Severity": sev,
        "Rule ID": f["rule_id"],
        "Alert name": f["rule_description"],
        "Source IP": f["src_ip"],
        "Destination": f["dst_ip"] or (f["location"] if f["location_is_ip"] else None),
        "Host / agent": f["agent_name"],
        "Category": category,
        "AI assessment": ai_assessment_label(rec, cls),
        "Status": status,
        "Mode": f["source_mode"],
        "_event_dt": f["event_dt"],
        "_rec_id": rec.get("recommendation_id"),
        # Trường tìm kiếm ẩn: URL/payload, CRS msg, trích đoạn log (không hiển thị như cột).
        "_search": " ".join(x for x in (f["url"], f["modsec_id"], f["modsec_msg"], f["user_agent"],
                                        (f["full_log"] or "")[:1000]) if x),
    }


def sort_queue(rows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Mở trước, rồi Priority, Severity, thời gian mới nhất."""
    def key(r):
        closed = r["Status"] in CLOSED_STATUSES
        dt = r.get("_event_dt")
        ts = dt.timestamp() if dt else 0.0
        return (closed, r["Priority"], SEVERITY_ORDER.get(r["Severity"], 9), -ts)
    return sorted(rows, key=key)


def filter_queue(
    rows: Iterable[Dict[str, Any]],
    *,
    severities: Optional[Sequence[str]] = None,
    statuses: Optional[Sequence[str]] = None,
    rule_ids: Optional[Sequence[str]] = None,
    text: str = "",
    since: Optional[datetime] = None,
) -> List[Dict[str, Any]]:
    q = (text or "").strip().lower()
    out = []
    for r in rows:
        if severities and r["Severity"] not in severities:
            continue
        if statuses and r["Status"] not in statuses:
            continue
        if rule_ids and r["Rule ID"] not in rule_ids:
            continue
        if since and (r.get("_event_dt") is None or r["_event_dt"] < since):
            continue
        if q:
            hay = " ".join(str(v) for k, v in r.items() if (not k.startswith("_") or k == "_search") and v is not None).lower()
            if q not in hay:
                continue
        out.append(r)
    return out


def compute_kpis(recs: Sequence[Dict[str, Any]]) -> Dict[str, int]:
    """KPI chỉ từ bản ghi thật. 'AI analyzed' = Gemini đã chạy thành công (không đếm offline)."""
    sev = [(clean(r.get("severity")) or "").upper() for r in recs]
    status = [(clean(r.get("status")) or "NEW").upper() for r in recs]
    ai_ok = 0
    for r in recs:
        analysis = _d(r.get("analysis"))
        if analysis.get("mode") == "gemini" and _d(analysis.get("result")).get("status") in AI_ANALYZED_STATUSES:
            ai_ok += 1
        elif not analysis and str(r.get("ai_status") or "").upper() in AI_ANALYZED_STATUSES:
            ai_ok += 1
    return {
        "total": len(recs),
        "critical": sev.count("CRITICAL"),
        "high": sev.count("HIGH"),
        "medium_low": sev.count("MEDIUM") + sev.count("LOW"),
        "pending": sum(1 for s in status if s not in CLOSED_STATUSES | ESCALATED_STATUSES),
        "ai_analyzed": ai_ok,
        "escalated": sum(1 for s in status if s in ESCALATED_STATUSES),
    }


# ── evidence ──────────────────────────────────────────────────────────────────
def evidence_rows(hybrid: Dict[str, Any], alert_id: Optional[str]) -> List[Dict[str, Any]]:
    rows = []
    for e in _l(hybrid.get("evidence")):
        prov = _d(e.get("provenance"))
        origin = e.get("origin") or ""
        is_playbook = prov.get("source_name") == "WAF Playbook Library"
        ev_type = "Playbook evidence" if is_playbook else ORIGIN_TYPE.get(origin, origin)
        rows.append({
            "evidence_id": e.get("evidence_id"),
            "type": ev_type,
            "source": prov.get("source_name") or origin,
            "source_type": e.get("knowledge_class"),
            "verification": VERIFICATION.get(e.get("knowledge_class"), "UNVERIFIED"),
            "excerpt": str(e.get("content") or "")[:600],
            "relevance": e.get("relevance"),
            "score": e.get("final_score"),
            "method": ORIGIN_METHOD.get(origin, origin),
            "provenance": prov,
            "location": prov.get("source_path") or prov.get("field") or prov.get("provenance"),
            "sha256": prov.get("sha256"),
            "version": prov.get("version"),
            "associated_alert": prov.get("alert_id") or alert_id,
            "retrieved_at": prov.get("retrieved_at") or hybrid.get("generated_at"),
            "supporting_origins": e.get("supporting_origins") or [],
            "flags": e.get("flags") or [],
            "mitre": _d(e.get("entities")).get("mitre") or [],
        })
    return rows


def retriever_rows(hybrid: Dict[str, Any]) -> List[Dict[str, Any]]:
    rows = []
    for r in _l(hybrid.get("retrievers")):
        name, status = r.get("name"), r.get("status")
        rows.append({
            "retriever": name, "status": status, "method": r.get("method"), "hits": r.get("hits"),
            "duration_ms": r.get("duration_ms"),
            "impact": RETRIEVER_IMPACT.get(name, {}).get(status, "" if status == "SUCCESS" else "—"),
            "notes": "; ".join(_l(r.get("notes")) + _l(r.get("errors"))),
        })
    return rows


# ── MITRE ─────────────────────────────────────────────────────────────────────
def mitre_rows(facts: Dict[str, Any], hybrid: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Chỉ MITRE ID có căn cứ: tag của Wazuh (OBSERVED) hoặc tri thức đã xác minh (RETRIEVED)."""
    rows: Dict[str, Dict[str, Any]] = {}
    for t in facts["rule_mitre_ids"]:
        rows[t] = {"technique": t, "kind": OBSERVED, "basis": "Wazuh rule.mitre.id (tag của rule, không phải xác nhận khai thác)", "evidence": []}
    supported = set(_l(hybrid.get("supported_mitre_ids")))
    for e in _l(hybrid.get("evidence")):
        if e.get("knowledge_class") in ("operational_log", "unverified_knowledge"):
            continue
        for t in _l(_d(e.get("entities")).get("mitre")):
            if supported and t not in supported:
                continue
            row = rows.setdefault(t, {"technique": t, "kind": RETRIEVED,
                                      "basis": f"{_d(e.get('provenance')).get('source_name') or e.get('origin')}", "evidence": []})
            row["evidence"].append(e.get("evidence_id"))
    return list(rows.values())


# ── assessment (AI / offline) ─────────────────────────────────────────────────
def build_assessment(facts: Dict[str, Any], analysis: Dict[str, Any], hybrid: Dict[str, Any],
                     playbook_rec: Dict[str, Any], escalation: Dict[str, Any]) -> Dict[str, Any]:
    res = _d(analysis.get("result"))
    mode = analysis.get("mode") or "none"
    cls = _d(hybrid.get("classification"))
    ev = _l(hybrid.get("evidence"))
    log_ids = [e.get("evidence_id") for e in ev if e.get("origin") == "alert_log"]
    know = [e for e in ev if e.get("origin") != "alert_log"]
    source_lbl = {"gemini": "Gemini (LLM)", "deterministic_offline": "Offline deterministic engine", "none": "—"}.get(mode, mode)

    what = []
    if facts["rule_id"]:
        what.append(statement(OBSERVED, f"Wazuh rule {facts['rule_id']} (level {facts['rule_level'] or '—'}): {facts['rule_description'] or '—'}", log_ids[:1], "alert"))
    if facts["url"] or facts["src_ip"]:
        what.append(statement(OBSERVED, f"{facts['http_method'] or 'Request'} {facts['url'] or '—'} từ {facts['src_ip'] or 'IP không rõ'}"
                                        + (f" → HTTP {facts['http_status']}" if facts["http_status"] else ""), (), "alert"))
    if facts["modsec_id"]:
        what.append(statement(OBSERVED, f"ModSecurity/CRS {facts['modsec_id']}: {facts['modsec_msg'] or '—'}"
                                        + (f" ({facts['modsec_action']})" if facts["modsec_action"] else ""), (), "alert"))

    why = []
    at = cls.get("attack_type")
    if at and at != "unknown":
        sig = "; ".join(f"{s.get('field')}={s.get('value')}" for s in _l(cls.get("signals")) if s.get("attack_type"))
        why.append(statement(INFERENCE, f"Phân loại: {at} (match_strength={cls.get('match_strength')}) dựa trên {sig or 'tín hiệu log'}", log_ids, "classifier"))
    else:
        why.append(statement(UNKNOWN, "Không xác định được lớp tấn công từ tín hiệu trong alert.", (), "classifier"))
    if cls.get("attack_succeeded"):
        why.append(statement(INFERENCE, "HTTP 2xx cho request mang dấu hiệu tấn công: khai thác CÓ THỂ đã thành công (WAF không chặn).", log_ids, "classifier"))
    elif facts["http_status"] == "403" or (facts["modsec_action"] or "").lower() == "access denied":
        why.append(statement(OBSERVED, "WAF đã từ chối request (403 / Access denied).", (), "alert"))
    if res.get("reasoning") and mode == "gemini":
        why.append(statement(INFERENCE, str(res.get("reasoning")), (), source_lbl))

    related = [
        statement(RETRIEVED if e.get("knowledge_class") != "unverified_knowledge" else UNKNOWN,
                  f"{e.get('title') or e.get('evidence_id')} ({_d(e.get('provenance')).get('source_name') or e.get('origin')})"
                  + (" — CHƯA XÁC MINH" if e.get("knowledge_class") == "unverified_knowledge" else ""),
                  [e.get("evidence_id")], e.get("origin") or "")
        for e in know[:6]
    ]

    conf = res.get("confidence")
    confidence = [statement(INFERENCE, f"{source_lbl}: confidence={conf} (heuristic từ match_strength, không phải xác suất)"
                            if mode != "gemini" else f"Gemini confidence={conf} (tự đánh giá của LLM)", (), source_lbl)] if conf is not None else [
        statement(UNKNOWN, "Không có confidence từ phân tích.", (), source_lbl)]

    actions = []
    for a in _l(playbook_rec.get("recommended_actions"))[:6]:
        if isinstance(a, dict):
            actions.append(statement(INFERENCE, f"{a.get('action')} → {a.get('target')}: {a.get('description') or ''} "
                                                f"(cần phê duyệt: {a.get('requires_approval', True)}; chưa thực thi)", (), "playbook"))

    missing = []
    for name, label in (("dst_ip", "IP đích"), ("user", "user"), ("process", "process"), ("http_status", "HTTP status")):
        if not facts[name]:
            missing.append(statement(UNKNOWN, f"Alert không có {label}.", (), "alert"))
    for r in _l(hybrid.get("retrievers")):
        if r.get("status") in ("SKIPPED", "DEGRADED", "FAILED"):
            missing.append(statement(UNKNOWN, f"{r.get('name')}: {r.get('status')} — "
                                              + RETRIEVER_IMPACT.get(r.get("name"), {}).get(r.get("status"), ""), (), "hybrid_rag"))
    for m in _l(res.get("missing_information"))[:5]:
        missing.append(statement(UNKNOWN, str(m), (), source_lbl))

    raw_status = res.get("status")
    if mode == "gemini":
        display_status = raw_status
    elif raw_status == "INSUFFICIENT_EVIDENCE":
        display_status = "INSUFFICIENT_EVIDENCE"
    else:
        # AIAnalyst trả ERROR khi không có LLM client; với kết quả offline đó là "LLM không được gọi", không phải lỗi phân tích.
        display_status = "DETERMINISTIC_ONLY (LLM not called)" if res else "NOT_RUN"
    return {
        "mode": mode,
        "mode_label": source_lbl,
        "origin": analysis.get("_origin"),
        "note": analysis.get("note"),
        "status": display_status,
        "raw_status": raw_status,
        "what_happened": what,
        "why_it_matters": why,
        "evidence_refs": [e.get("evidence_id") for e in ev],
        "related_knowledge": related,
        "classification": {
            "attack_type": at or "unknown",
            "label": res.get("classification"),
            "waf_playbook": cls.get("waf_playbook_id") or None,
            "match_strength": cls.get("match_strength"),
            "conflicts": _l(hybrid.get("conflicts")),
        },
        "confidence": confidence,
        "recommended_action": actions,
        "missing_information": missing,
        "escalation": statement(INFERENCE, escalation["recommendation_text"], (), "escalation rules"),
        "limitations": _l(res.get("limitations")),
    }


# ── playbook workspace ────────────────────────────────────────────────────────
def build_playbook_workspace(rec: Dict[str, Any], playbook_rec: Dict[str, Any], spec: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    spec = spec or {}
    review = _d(rec.get("analyst_review"))
    approval = _d(review.get("approval"))
    status = (clean(rec.get("status")) or "NEW").upper()
    proposed = _l(rec.get("proposed_actions"))
    decision = clean(approval.get("decision") or approval.get("status"))
    notes = _l(_d(review.get("case_file")).get("notes"))
    approved_by_note = any(str(_d(n).get("text") or "").startswith(APPROVAL_NOTE_MARKER) for n in notes)
    analyst_approved = (decision or "").upper() in {"APPROVED", "APPROVE"} or approved_by_note
    if approved_by_note and (decision or "").upper() in ("", "PENDING"):
        decision = "APPROVED (recorded in case notes)"
    return {
        "playbook_id": clean(playbook_rec.get("playbook_id")) or clean(spec.get("playbook_id")),
        "name": clean(playbook_rec.get("playbook_name")) or clean(spec.get("name")),
        "status": playbook_rec.get("status"),
        "origin": playbook_rec.get("_origin"),
        "matching_rule": playbook_rec.get("matching_rule"),
        "matching_evidence": _l(playbook_rec.get("matching_evidence")),
        "reason": playbook_rec.get("reason_for_selection"),
        "match_strength": playbook_rec.get("match_strength"),
        "procedure": [
            {"step": s.get("step_id"), "name": s.get("name"), "action": s.get("action")}
            for s in _l(spec.get("analysis_steps")) if isinstance(s, dict)
        ],
        "expected_findings": [str(x) for x in _l(spec.get("evidence_requirements"))],
        "risks": [str(x) for x in _l(spec.get("false_positive_checks"))],
        "escalation_conditions": [str(x) for x in _l(spec.get("escalation_conditions"))],
        "verification_steps": [str(x) for x in _l(spec.get("verification_steps"))],
        "closure_criteria": [str(x) for x in _l(spec.get("closure_criteria"))],
        "recommended_actions": [a for a in _l(spec.get("recommended_actions")) if isinstance(a, dict)],
        "states": {
            "ai_recommendation": bool(playbook_rec.get("playbook_id")),
            "analyst_approved": analyst_approved,
            "analyst_decision": decision or (status if status != "NEW" else None),
            "executed": any(bool(_d(a).get("executed")) for a in proposed),
        },
        "requires_human_approval": True,
    }


# ── escalation guidance ───────────────────────────────────────────────────────
def escalation_guidance(facts: Dict[str, Any], rec: Dict[str, Any], hybrid: Dict[str, Any],
                        spec: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Tiêu chí escalate lên SOC L2 (xác định, có căn cứ). Đây là HƯỚNG DẪN, không tự escalate."""
    cls = _d(hybrid.get("classification"))
    sev = (clean(rec.get("severity")) or "").upper()
    try:
        level = int(facts["rule_level"]) if facts["rule_level"] else None
    except ValueError:
        level = None
    criteria = []

    def add(name, status, basis):
        criteria.append({"criterion": name, "status": status, "basis": basis})

    if cls.get("attack_succeeded"):
        add("Tấn công có thể đã thành công (HTTP 2xx)", "MET", f"HTTP status {facts['http_status']}")
    elif facts["http_status"]:
        add("Tấn công có thể đã thành công (HTTP 2xx)", "NOT_MET", f"HTTP status {facts['http_status']}")
    else:
        add("Tấn công có thể đã thành công (HTTP 2xx)", "UNKNOWN", "Alert không có HTTP status")

    if sev == "CRITICAL" or (level is not None and level >= 12):
        add("Mức nghiêm trọng CRITICAL / Wazuh level ≥ 12", "MET", f"severity={sev or '—'}, level={level}")
    else:
        add("Mức nghiêm trọng CRITICAL / Wazuh level ≥ 12", "NOT_MET" if (sev or level is not None) else "UNKNOWN", f"severity={sev or '—'}, level={level}")

    # Chỉ rule tương quan thật (group 'correlation' hoặc rule.frequency) mới chứng minh lặp lại từ cùng nguồn.
    # rule.firedtimes là bộ đếm tích lũy của Wazuh manager (mọi nguồn) -> chỉ hiển thị làm ngữ cảnh, KHÔNG dùng để quyết định.
    groups = {g.lower() for g in facts["rule_groups"]}
    frequency = facts.get("rule_frequency")
    basis = f"groups={sorted(groups)}, rule.frequency={frequency}, firedtimes={facts['firedtimes']} (bộ đếm manager, chỉ tham khảo)"
    if "correlation" in groups or frequency:
        add("Tấn công lặp lại / tương quan nhiều request", "MET", basis)
    else:
        add("Tấn công lặp lại / tương quan nhiều request", "NOT_MET", basis)

    at = cls.get("attack_type")
    if at in {"command_injection", "webshell", "file_upload"}:
        add("Lớp tấn công tác động cao (RCE / webshell / upload)", "MET", f"attack_type={at}")
    else:
        add("Lớp tấn công tác động cao (RCE / webshell / upload)", "NOT_MET" if at and at != "unknown" else "UNKNOWN", f"attack_type={at or '—'}")

    # Mâu thuẫn về LỚP tấn công (tri thức đề xuất playbook khác phân loại log) -> MET.
    # Lệch MITRE giữa tag Wazuh (T1190 gắn cho mọi rule web) và tri thức, hoặc tín hiệu yếu đã bị CRS id ghi đè,
    # là ghi chú cần analyst xác nhận (REVIEW), không phải căn cứ escalate.
    conflicts = _l(hybrid.get("conflicts"))
    class_conflicts = [c for c in conflicts if "playbook" in c.lower()]
    other_conflicts = [c for c in conflicts if c not in class_conflicts]
    if class_conflicts:
        add("Evidence mâu thuẫn về lớp tấn công / playbook", "MET", "; ".join(class_conflicts)[:300])
    else:
        add("Evidence mâu thuẫn về lớp tấn công / playbook", "NOT_MET", "không có")
    if other_conflicts:
        add("Ghi chú lệch evidence cần analyst xác nhận", "REVIEW", "; ".join(other_conflicts)[:300])

    insufficient = hybrid.get("status") == "INSUFFICIENT_EVIDENCE"
    if insufficient and sev in ("HIGH", "CRITICAL"):
        add("Thiếu bằng chứng trên alert HIGH/CRITICAL", "MET", "hybrid_status=INSUFFICIENT_EVIDENCE")
    else:
        add("Thiếu bằng chứng trên alert HIGH/CRITICAL", "NOT_MET", f"hybrid_status={hybrid.get('status') or '—'}, severity={sev or '—'}")

    for cond in _l((spec or {}).get("escalation_conditions")):
        add(f"[Playbook] {cond}", "UNKNOWN", "Cần analyst kiểm tra thủ công (dữ liệu không có trong alert)")

    met = [c for c in criteria if c["status"] == "MET"]
    if met:
        rec_txt = "ĐỀ XUẤT ESCALATE lên SOC L2: " + "; ".join(c["criterion"] for c in met)
        decision = "ESCALATE"
    elif any(c["status"] in ("UNKNOWN", "REVIEW") and not c["criterion"].startswith("[Playbook]") for c in criteria) and sev in ("HIGH", "CRITICAL"):
        rec_txt = "Chưa đủ dữ liệu để kết luận; alert HIGH+ — L1 cần thu thập thêm thông tin trước khi đóng."
        decision = "REVIEW"
    else:
        rec_txt = "Không có tiêu chí escalate tự động nào được đáp ứng; L1 tiếp tục điều tra theo playbook và kiểm tra các điều kiện [Playbook]."
        decision = "L1_CONTINUE"
    return {"decision": decision, "recommendation_text": rec_txt, "criteria": criteria}


# ── audit ─────────────────────────────────────────────────────────────────────
def audit_rows(rec: Dict[str, Any]) -> List[Dict[str, Any]]:
    rows = []
    if rec.get("created_at"):
        rows.append({"time": rec.get("created_at"), "actor": "recommendation_store", "action": "created", "result": "NEW", "details": ""})
    for a in _l(rec.get("audit_trail")):
        if isinstance(a, dict):
            rows.append({"time": a.get("timestamp"), "actor": a.get("actor"), "action": a.get("action"),
                         "result": a.get("result"), "details": ""})
    review = _d(rec.get("analyst_review"))
    case = _d(review.get("case_file"))
    for n in _l(case.get("notes")):
        if isinstance(n, dict):
            rows.append({"time": n.get("timestamp"), "actor": n.get("author"), "action": "case_note", "result": "", "details": n.get("text")})
    if review.get("reviewed_at"):
        rows.append({"time": review.get("reviewed_at"), "actor": review.get("reviewed_by"), "action": "status_update",
                     "result": rec.get("status"), "details": review.get("decision_note") or ""})
    return sorted(rows, key=lambda r: str(r.get("time") or ""))


# ── full workspace ────────────────────────────────────────────────────────────
def build_workspace(rec: Dict[str, Any], trace: Optional[Dict[str, Any]] = None,
                    spec_loader: Any = None) -> Dict[str, Any]:
    facts = alert_facts(rec)
    hybrid = resolve_hybrid(rec, trace)
    pb_rec = resolve_playbook_rec(rec, trace)
    analysis = resolve_analysis(rec, trace)
    waf_id = clean(pb_rec.get("playbook_id")) if str(pb_rec.get("playbook_id", "")).startswith("WAF-") else None
    spec = None
    if waf_id:
        try:
            if spec_loader is None:
                from .playbook_engine import get_waf_playbook_yaml as spec_loader  # noqa: N813
            spec = spec_loader(waf_id)
        except Exception:
            spec = None
    esc = escalation_guidance(facts, rec, hybrid, spec)
    review = _d(rec.get("analyst_review"))
    case = _d(review.get("case_file"))
    return {
        "facts": facts,
        "severity": {
            "severity": (clean(rec.get("severity")) or "UNKNOWN").upper(),
            "severity_source": "rule_engine",
            "wazuh_level": facts["rule_level"],
            "priority": triage_priority(clean(rec.get("severity")) or "", bool(_d(hybrid.get("classification")).get("attack_succeeded")),
                                        (clean(rec.get("status")) or "NEW").upper()),
            "case_priority": case.get("priority"),
            "risk_score": rec.get("risk_score"),
            "stored_confidence": rec.get("confidence"),
            "confidence_source": rec.get("confidence_source") or _d(rec.get("recommended_playbook")).get("confidence_source") or "rule_engine (bản ghi cũ)",
        },
        "staleness": staleness(rec, trace),
        "mitre": mitre_rows(facts, hybrid),
        "hybrid": hybrid,
        "evidence": evidence_rows(hybrid, facts["alert_id"]),
        "retrievers": retriever_rows(hybrid),
        "assessment": build_assessment(facts, analysis, hybrid, pb_rec, esc),
        "playbook": build_playbook_workspace(rec, pb_rec, spec),
        "case_tasks": [t for t in _l(case.get("tasks")) if isinstance(t, dict)],
        "escalation": esc,
        "audit": audit_rows(rec),
        "pipeline_stages": _l(rec.get("pipeline_stages")),
    }
