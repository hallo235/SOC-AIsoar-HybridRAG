"""
soar/agents/analytics.py — shared analytical engine of the role agents (ADR-48).

Deterministic and evidence-bound: every finding cites the tool call it comes from (`evidence`), and is labelled
FACT (read from a store), HYPOTHESIS (an inference to verify) or GAP (missing data that lowers confidence).
Confidence is capped below certainty; lateral movement / persistence / exfiltration are never asserted unless a
detection reported that tactic. The LLM only phrases this result; it never adds facts to it.
"""

from __future__ import annotations

import os
import re
from typing import Any, Dict, List, Optional, Tuple

from .investigation import deep_investigation, plan_recommendations

FACT, HYPOTHESIS, GAP = "FACT", "HYPOTHESIS", "GAP"
CONFIDENCE_CAP = 0.85  # an agent never reports certainty
SEVERITY_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0, "UNKNOWN": 0}
# authentication FAILURE semantics only: "login" alone also appears in web attacks ("SQL injection via login parameter"),
# which must not become a brute-force hypothesis (found by the browser run of 2026-12-01, FKB F-054)
AUTH_FAIL = re.compile(r"(authentication fail|failed password|failed login|login fail|logon fail|invalid user|brute|"
                       r"4625|đăng nhập (sai|thất bại)|multiple .*fail|non-existent user|authentication failure)", re.I)
CONTAINMENT_ACTIONS = ("BLOCK", "KILL", "ISOLATE", "DISABLE", "QUARANTINE")  # QA-L1-4: INVESTIGATE is not containment
WEB_ATTACK = re.compile(r"\b(sqli|sql injection|injection|xss|traversal|rce|lfi|rfi|ssrf|web attack|waf)\b", re.I)
UNVERIFIED_TACTICS = {
    "lateral-movement": "Lateral movement",
    "persistence": "Persistence",
    "exfiltration": "Exfiltration",
    "privilege-escalation": "Privilege escalation",
    "command-and-control": "Command and control",
}


class Findings:
    def __init__(self) -> None:
        self.items: List[Dict[str, Any]] = []
        self.context: List[Dict[str, Any]] = []  # reference knowledge: neither a fact nor a hypothesis about the alert

    def add(self, kind: str, text: str, *refs: str) -> None:
        self.items.append({"id": f"F{len(self.items) + 1}", "kind": kind, "text": text,
                           "evidence": [r for r in refs if r]})

    def count(self, kind: str) -> int:
        return sum(1 for i in self.items if i["kind"] == kind)


def _ok(results: Dict[str, Dict[str, Any]], tool: str) -> Tuple[Optional[Dict[str, Any]], str]:
    r = results.get(tool)
    if not r:
        return None, ""
    return (r.get("output") if r.get("status") == "SUCCESS" else None), r.get("ref", "")


def _confidence(base: float, plus: int, gaps: int, reasons: List[str]) -> Dict[str, Any]:
    score = max(0.1, min(CONFIDENCE_CAP, base + 0.08 * plus - 0.15 * gaps))
    level = "HIGH" if score >= 0.7 else "MEDIUM" if score >= 0.45 else "LOW"
    return {"score": round(score, 2), "level": level, "reasons": reasons,
            "calibration": "deterministic: +0.08 per corroborating fact, -0.15 per data gap, capped at 0.85"}


def _knowledge(results: Dict[str, Dict[str, Any]], f: Findings) -> int:
    """Knowledge hits are CONTEXT to verify (lexical match), never a fact about the alert (QA-L1-3); retrievers that
    returned nothing usable are a GAP (QA-L1-6). Returns the number of gaps added."""
    kb, kref = _ok(results, "knowledge.search")
    if kb is None:
        return 0
    if kb.get("source") == "pipeline_fusion":
        return _fused_knowledge(kb, kref, f)
    statuses = {k: (v or {}).get("status") for k, v in (kb.get("retrievers") or {}).items()}
    if not any(s == "SUCCESS" for s in statuses.values()):
        f.add(GAP, "Không truy xuất được tri thức (" + ", ".join(f"{k}: {v}" for k, v in statuses.items()) + ").", kref)
        return 1
    hits = [r for r in kb.get("results") or [] if not r.get("prompt_injection_suspected")]
    if hits:
        for h in hits[:3]:
            f.context.append({"title": h.get("title"), "origin": h.get("origin"), "score": h.get("score"),
                              "provenance": h.get("provenance"), "evidence": [kref],
                              "note": "khớp từ khoá — tài liệu tham khảo, cần đối chiếu với alert"})
    else:
        f.add(GAP, "Không tìm thấy tri thức liên quan trong kho được quản trị.", kref)
        return 1
    return 0


def _fused_knowledge(kb: Dict[str, Any], kref: str, f: Findings) -> int:
    """G-2: pipeline-fused evidence. Retrieved knowledge stays CONTEXT (never a FACT about the alert); each item keeps its
    evidence_id and provenance; a degraded retriever, an insufficient fusion or a log/knowledge conflict is a GAP."""
    gaps = 0
    for name, r in (kb.get("retrievers") or {}).items():
        if (r or {}).get("status") in ("FAILED", "DEGRADED"):
            f.add(GAP, f"Bộ truy xuất {name} ở trạng thái {r.get('status')} ({r.get('method') or '?'}).", kref)
            gaps += 1
    if kb.get("rag_status") == "INSUFFICIENT_EVIDENCE":
        # AGENT-02: a retriever already reported as degraded above is not repeated inside this gap (it was, with
        # ".;" / ".." punctuation, and counted twice against confidence)
        degraded = {n for n, r in (kb.get("retrievers") or {}).items() if (r or {}).get("status") in ("FAILED", "DEGRADED")}
        reasons = [str(x).strip().rstrip(".; ") for x in kb.get("status_reasons") or []]
        reasons = [x for x in reasons if x and not any(x.startswith(n) for n in degraded)]
        f.add(GAP, "Hybrid RAG không đủ bằng chứng" + (": " + "; ".join(reasons)[:300] if reasons else "") + ".", kref)
        gaps += 1
    for c in (kb.get("conflicts") or [])[:2]:
        f.add(GAP, f"Mâu thuẫn bằng chứng: {c}", kref)
        gaps += 1
    usable = [r for r in kb.get("results") or [] if not r.get("prompt_injection_suspected")
              and r.get("knowledge_class") != "operational_log"]
    for h in usable[:4]:
        f.context.append({"title": h.get("title"), "origin": h.get("origin"), "score": h.get("score"),
                          "evidence_id": h.get("evidence_id"), "knowledge_class": h.get("knowledge_class"),
                          "verified": bool(h.get("verified")), "provenance": h.get("provenance"), "evidence": [kref],
                          "note": ("tri thức đã xác minh — ngữ cảnh, cần đối chiếu với alert" if h.get("verified")
                                   else "tri thức CHƯA xác minh — chỉ tham khảo")})
    if not usable and not kb.get("results"):
        f.add(GAP, "Pipeline không có bằng chứng Hybrid RAG cho alert này.", kref)
        gaps += 1
    return gaps


def _tool_gaps(results: Dict[str, Dict[str, Any]], f: Findings) -> int:
    n = 0
    for tool, r in results.items():
        if r.get("status") in ("UNAVAILABLE", "ERROR"):
            f.add(GAP, f"Công cụ {tool} không trả dữ liệu ({r.get('error') or r.get('status')}).", r.get("ref", ""))
            n += 1
        elif r.get("status") == "DENIED":
            f.add(GAP, f"Không có quyền dùng {tool}: {r.get('error')}.", r.get("ref", ""))
            n += 1
    return n


# ── SOC L1 ───────────────────────────────────────────────────────────────────────────────────────────────────────

def analyze_l1(task: str, results: Dict[str, Dict[str, Any]], message: str) -> Dict[str, Any]:
    f = Findings()
    gaps = _tool_gaps(results, f)
    if task == "knowledge":
        return _knowledge_answer(results, f, gaps)
    if task == "queue":
        return _queue_result(results, f, gaps)
    if task == "top_sources":
        return _top_sources_result(results, f, gaps)
    alert, aref = _ok(results, "alert.get")
    rel, rref = _ok(results, "alert.related")
    kb, kref = _ok(results, "knowledge.search")
    if not alert or not alert.get("found"):
        f.add(GAP, "Không tìm thấy alert đang chọn trong dữ liệu live (hoặc chưa chọn alert).", aref)
        return {"task": task, "headline": "Thiếu dữ liệu để triage", "classification": "INSUFFICIENT_DATA",
                "findings": f.items, "confidence": _confidence(0.3, 0, gaps + 1, ["no alert data"]),
                "escalation": {"recommended": False, "reasons": ["không có alert"]}, "recommendations": [],
                "uncertainty": ["Chọn một alert trong Hàng đợi hoặc Khu điều tra rồi hỏi lại."]}
    sev = str(alert.get("severity") or "UNKNOWN").upper()
    plus, score, reasons = 0, 0, []
    f.add(FACT, f"Mức độ {sev}, rule {alert.get('rule_id') or '?'}: {alert.get('rule_description') or alert.get('attack_type') or '—'}.", aref)
    score += {"CRITICAL": 3, "HIGH": 2, "MEDIUM": 1}.get(sev, -1 if sev in ("LOW", "INFO") else 0)
    if alert.get("src_ip"):
        f.add(FACT, f"IP nguồn {alert['src_ip']}, host {alert.get('host') or '?'}"
                    + (f", user {alert['user']}" if alert.get("user") else "") + ".", aref)
        plus += 1
    else:
        f.add(GAP, "Alert không có IP nguồn: không tương quan được theo nguồn.", aref)
        gaps += 1
    if not alert.get("host"):
        f.add(GAP, "Alert không có host/agent.", aref)
        gaps += 1
    if alert.get("techniques"):
        f.add(FACT, f"Rule gắn MITRE {', '.join(alert['techniques'][:4])}"
                    + (f" (tactic {', '.join(alert['tactics'][:3])})" if alert.get("tactics") else "") + ".", aref)
        plus += 1
        score += 1
    if not alert.get("evidence_count"):
        f.add(GAP, "Chưa có bằng chứng làm giàu (Hybrid RAG) cho alert này.", aref)
        gaps += 1
    if alert.get("rag_status") and str(alert["rag_status"]).upper() not in ("SUCCESS", "OK", "PARTIAL"):
        f.add(GAP, f"Hybrid RAG ở trạng thái {alert['rag_status']}.", aref)
        gaps += 1
    if alert.get("prompt_injection_flags"):
        f.add(FACT, f"{alert['prompt_injection_flags']} trường của alert chứa mẫu prompt injection — coi là nội dung của kẻ tấn công.", aref)
    repeated = dismissed = dup = 0
    if rel and rel.get("found"):
        repeated = int(rel.get("same_src_ip_count") or 0)
        dismissed = len(rel.get("dismissed_same_rule_and_ip") or [])
        dup = len(rel.get("duplicates") or [])
        if repeated:
            f.add(FACT, f"{repeated} alert khác từ cùng IP trong {rel.get('window_hours')}h.", rref)
            plus += 1
        if repeated >= 3:
            score += 1
            text = f"{alert.get('rule_description')} {alert.get('attack_type')}"
            if AUTH_FAIL.search(text) and not WEB_ATTACK.search(text):
                f.add(HYPOTHESIS, "Mẫu xác thực thất bại lặp lại từ một nguồn — có thể là brute force; cần kiểm tra có lần đăng nhập thành công nào sau đó không.", rref, aref)
            else:
                f.add(HYPOTHESIS, "Hoạt động lặp lại từ cùng nguồn — có thể là dò quét/tấn công có chủ đích.", rref)
        if int(rel.get("same_host_count") or 0) >= 3:
            f.add(FACT, f"{rel['same_host_count']} alert khác trên cùng host {rel.get('host')}.", rref)
        if dismissed:
            f.add(FACT, f"{dismissed} alert cùng rule và IP đã được đóng là BỎ QUA trước đây.", rref)
            score -= 2
        if dup:
            f.add(FACT, f"Trùng lặp: {dup} bản ghi có cùng fingerprint.", rref)
    gaps += _knowledge(results, f)
    appr = alert.get("approval") or {}
    is_containment = str(appr.get("action") or "").upper() in CONTAINMENT_ACTIONS
    if appr.get("status"):
        kind_txt = "Đề xuất ngăn chặn" if is_containment else "Đề xuất xử lý"
        f.add(FACT, f"{kind_txt} {appr.get('action') or ''} → {appr.get('target') or '—'}: {appr['status']} (executed: false).", aref)

    corroboration = int(repeated >= 3) + int(bool(alert.get("techniques"))) + int(int((rel or {}).get("same_host_count") or 0) >= 3)
    if (not alert.get("rule_id") and not alert.get("src_ip")) or (not alert.get("src_ip") and not alert.get("host")):
        label = "INSUFFICIENT_DATA"  # QA-L1-5: neither source nor target known
    elif dismissed and SEVERITY_RANK.get(sev, 0) < 3:
        label = "FALSE_POSITIVE_LIKELY"
    elif score >= 3 and corroboration >= 1:
        label = "TRUE_POSITIVE_LIKELY"  # QA-L1-2: severity alone is not enough
    elif SEVERITY_RANK.get(sev, 0) <= 1 and repeated < 3:
        label = "LOW_PRIORITY"
    else:
        label = "NEEDS_INVESTIGATION"
    esc_reasons = []
    if SEVERITY_RANK.get(sev, 0) >= 3:
        esc_reasons.append(f"mức độ {sev}")
    if repeated >= 5:
        esc_reasons.append(f"{repeated} alert lặp lại từ cùng nguồn")
    if appr.get("status") == "PENDING":
        esc_reasons.append("có đề xuất phản ứng đang chờ quyết định L2 (Four-Eyes)")
    if len(alert.get("techniques") or []) > 1:
        esc_reasons.append("nhiều kỹ thuật ATT&CK trên cùng alert")  # QA-L1-1: tactics of ONE technique do not count
    escalate = bool(esc_reasons) and label not in ("FALSE_POSITIVE_LIKELY", "LOW_PRIORITY")
    recs = [{"action": "Nhận xử lý (Acknowledge) và ghi chú kết quả kiểm tra", "requires_approval": False}]
    # AGENT-03: the first checks of the standard procedure for this attack class, with pre-filled Wazuh queries
    l1_plan = deep_investigation(alert, depth="l1")
    recs.extend(plan_recommendations(l1_plan, limit=2))
    if label == "FALSE_POSITIVE_LIKELY":
        recs.append({"action": "Nếu xác nhận nhiễu: đóng là BỎ QUA kèm lý do, đề xuất kỹ sư tinh chỉnh rule",
                     "requires_approval": False})
    if escalate:
        recs.append({"action": "Chuyển L2 (Escalate) kèm gói bàn giao", "requires_approval": False})
    if appr.get("action") and appr.get("status") == "PENDING" and is_containment:
        recs.append({"action": f"Ngăn chặn {appr['action']} → {appr.get('target')}: chỉ L2 quyết định (Four-Eyes)",
                     "requires_approval": True})
    for r in recs:
        r["executed"] = False
    uncertainty = [i["text"] for i in f.items if i["kind"] == GAP]
    uncertainty.append("Phân loại là đánh giá sơ bộ dựa trên dữ liệu hiện có, không phải kết luận.")
    if task == "false_positive" and label != "FALSE_POSITIVE_LIKELY":
        uncertainty.append("Chưa có dấu hiệu dương tính giả rõ ràng (không có alert cùng rule/IP từng bị bỏ qua).")
    result = {
        "task": task, "headline": {"TRUE_POSITIVE_LIKELY": "Nhiều khả năng là tấn công thật — cần xử lý",
                                   "FALSE_POSITIVE_LIKELY": "Nhiều khả năng là dương tính giả",
                                   "NEEDS_INVESTIGATION": "Cần điều tra thêm",
                                   "LOW_PRIORITY": "Ưu tiên thấp",
                                   "INSUFFICIENT_DATA": "Thiếu dữ liệu để kết luận"}[label],
        "classification": label, "severity": sev, "alert_id": alert.get("alert_id"),
        "findings": f.items, "knowledge_context": f.context, "confidence": _confidence(0.5, plus, gaps, reasons or [f"{plus} sự thật, {gaps} khoảng trống"]),
        "escalation": {"recommended": escalate, "reasons": esc_reasons or ["không có tiêu chí chuyển L2"]},
        "recommendations": recs, "uncertainty": uncertainty, "investigation_plan": l1_plan,
    }
    if task == "escalation" or escalate:
        result["handoff_draft"] = {
            "kind": "escalation_package", "to": "soc_l2", "alert_id": alert.get("alert_id"),
            "title": f"Chuyển L2: {alert.get('rule_description') or alert.get('attack_type') or alert.get('alert_id')}"[:200],
            "payload": {"alert_refs": [alert.get("alert_id")] + [a["alert_id"] for a in (rel or {}).get("same_src_ip", [])[:10]],
                        "classification": label, "severity": sev, "confidence": result["confidence"]["score"],
                        "facts": [i["text"] for i in f.items if i["kind"] == FACT],
                        "hypotheses": [i["text"] for i in f.items if i["kind"] == HYPOTHESIS],
                        "gaps": [i["text"] for i in f.items if i["kind"] == GAP],
                        "questions_for_l2": _l2_questions(alert, repeated),
                        "investigation_plan": deep_investigation(alert, depth="l2")}}
    return result


def _l2_questions(alert: Dict[str, Any], repeated: int) -> List[str]:
    q = []
    if alert.get("src_ip"):
        q.append(f"{alert['src_ip']} có chạm tới host nào khác hoặc đăng nhập thành công không?")
    if alert.get("user"):
        q.append(f"Tài khoản {alert['user']} có hoạt động bất thường ở host khác không?")
    if repeated >= 3:
        q.append("Chuỗi lặp lại có tạo thành một sự cố đa giai đoạn không (timeline)?")
    q.append("Có cần ngăn chặn (qua phê duyệt Four-Eyes) không?")
    return q


def _top_sources_result(results: Dict[str, Dict[str, Any]], f: Findings, gaps: int) -> Dict[str, Any]:
    """ASK-01: ranking of source IPs from persisted alerts — facts are counts read from the store."""
    t, ref = _ok(results, "alert.top_sources")
    if not t:
        return {"task": "top_sources", "headline": "Không đọc được thống kê IP nguồn", "findings": f.items,
                "confidence": _confidence(0.3, 0, gaps + 1, []), "recommendations": [], "uncertainty": []}
    top = t.get("top_sources") or []
    f.add(FACT, f"{t['alerts_in_window']} alert trong {t['days']} ngày, từ {t['distinct_sources']} IP nguồn khác nhau"
                + (f"; {t['alerts_without_source_ip']} alert không có IP nguồn" if t.get("alerts_without_source_ip") else "") + ".", ref)
    for i, g in enumerate(top[:5], 1):
        sev = ", ".join(f"{k} {v}" for k, v in sorted(g["severity"].items(), key=lambda kv: -kv[1]))
        f.add(FACT, f"#{i} {g['src_ip']}: {g['alerts']} alert ({sev}); rule {', '.join(g['top_rules']) or '?'}; "
                    f"mục tiêu {', '.join(g['targets']) or '?'}; {g['open']} còn mở.", ref)
    uncertainty = []
    if not top:
        f.add(GAP, f"Không có alert nào có IP nguồn trong {t['days']} ngày.", ref)
        gaps += 1
    if t.get("alerts_without_source_ip"):
        uncertainty.append("Một số alert (vd. Windows/AD) không có IP nguồn nên không được tính vào xếp hạng.")
    if top and top[0]["alerts"] >= 5:
        f.add(HYPOTHESIS, f"{top[0]['src_ip']} hoạt động lặp lại nhiều nhất — có thể là nguồn tấn công chủ động; cần "
                          "kiểm tra có truy cập thành công và IP có thuộc dải nội bộ / máy quét được phép không.", ref)
    recs = [{"action": f"Mở các alert của {g['src_ip']} trong Hàng đợi để triage", "requires_approval": False,
             "executed": False} for g in top[:3]]
    if top:
        recs.append({"action": "Nếu xác nhận độc hại: chuyển L2 kèm lý do để quyết định chặn qua Four-Eyes",
                     "requires_approval": True, "executed": False})
    uncertainty.append("Xếp hạng theo số alert, không phải mức độ nguy hiểm đã xác minh.")
    return {"task": "top_sources", "headline": f"IP tấn công nhiều nhất ({t['days']} ngày)", "findings": f.items,
            "metrics": {"top_sources": top, "days": t["days"], "alerts_in_window": t["alerts_in_window"]},
            "confidence": _confidence(0.7, 1, gaps, ["số liệu đọc trực tiếp từ kho alert"]),
            "recommendations": recs, "uncertainty": uncertainty}


def _knowledge_answer(results: Dict[str, Dict[str, Any]], f: Findings, gaps: int) -> Dict[str, Any]:
    """ADR-61 domain question: the answer is built ONLY from the governed Hybrid RAG corpus (WAF playbooks, curated
    knowledge, RELEASED imports, ChromaDB chunks) and the MITRE lookup (curated SKG mapping; the live Neo4j SKG when the
    deployment enables the live graph). Each passage keeps its source, knowledge class and whether it is verified;
    unverified knowledge is labelled as such. Nothing here is a fact about an alert."""
    kb, kref = _ok(results, "knowledge.search")
    mitre, mref = _ok(results, "mitre.lookup")
    passages: List[Dict[str, Any]] = []
    if kb is not None:
        retr = {k: (v or {}).get("status") for k, v in (kb.get("retrievers") or {}).items()}
        for name, st in retr.items():
            if st not in ("SUCCESS",):
                f.add(GAP, f"Nguồn tri thức {name}: {st}.", kref)
                gaps += 1
        for h in kb.get("results") or []:
            if h.get("prompt_injection_suspected") or not (h.get("text") or "").strip():
                continue
            verified = h.get("knowledge_class") in ("curated_knowledge", "curated_static_mapping")
            passages.append({"id": f"K{len(passages) + 1}", "title": h.get("title"), "origin": h.get("origin"),
                             "knowledge_class": h.get("knowledge_class"), "verified": verified,
                             "score": h.get("score"), "excerpt": (h.get("text") or "")[:700],
                             "source": ((h.get("provenance") or {}).get("source_name")), "evidence": [kref]})
            if len(passages) >= 5:
                break
    # CITE-01: findings carry the knowledge content, never the passage id, document title or source name (those stay
    # in ``knowledge``, which the API does not return).
    for p in passages:
        f.add(FACT if p["verified"] else HYPOTHESIS,
              ("" if p["verified"] else "Thông tin tham khảo, chưa kiểm duyệt: ") + p["excerpt"], kref)
    mitre_summary = None
    if mitre and mitre.get("technique_id") and mitre.get("status") != "NOT_FOUND_IN_LOCAL_MAPPING":
        mitre_summary = {"technique_id": mitre["technique_id"], "title": mitre.get("title"), "tactic": mitre.get("tactic"),
                         "description": mitre.get("description")}
        f.add(FACT, f"MITRE {mitre['technique_id']} {mitre.get('title') or ''} — tactic {mitre.get('tactic') or '?'}"
                    + (f"; {mitre['description']}" if mitre.get("description") else "")
                    + (f"; công cụ thường gặp: {', '.join(mitre['tools'][:5])}" if mitre.get("tools") else "") + ".", mref)
        for sc in (mitre.get("graph") or {}).get("scenarios", [])[:3]:
            f.add(FACT, f"Kịch bản tấn công liên quan: {sc.get('title')} — {str(sc.get('description') or '')[:200]}",
                  mref)
    elif mitre and mitre.get("status") == "NOT_FOUND_IN_LOCAL_MAPPING":
        f.add(GAP, f"Kỹ thuật {mitre.get('technique_id')} không có trong SKG cục bộ"
                   + ("" if mitre.get("graph_live") else " và đồ thị Neo4j live không bật") + ".", mref)
        gaps += 1
    found = f.count(FACT) + f.count(HYPOTHESIS)
    if not found:
        f.add(GAP, "Kho tri thức được quản trị không có tài liệu khớp câu hỏi — không trả lời ngoài tri thức.", kref)
        gaps += 1
    verified = sum(1 for p in passages if p["verified"]) + (1 if mitre and mitre.get("title") else 0)
    uncertainty = ["Câu trả lời chỉ dựa trên kho tri thức đã quản trị của hệ thống, không dùng hiểu biết bên ngoài."]
    if passages and not verified:
        uncertainty.append("Mọi nội dung tìm được đều CHƯA được kiểm duyệt (chỉ tham khảo).")
    return {"task": "knowledge", "headline": "Trả lời chuyên môn", "findings": f.items,
            "knowledge": passages, "mitre": mitre_summary,
            "confidence": _confidence(0.4 if found else 0.2, min(verified, 3), gaps,
                                      [f"{len(passages)} đoạn tri thức, {verified} đã kiểm duyệt"]),
            "recommendations": [], "uncertainty": uncertainty}


def _queue_result(results: Dict[str, Dict[str, Any]], f: Findings, gaps: int) -> Dict[str, Any]:
    q, ref = _ok(results, "alert.queue_summary")
    if not q:
        return {"task": "queue", "headline": "Không đọc được hàng đợi", "findings": f.items,
                "confidence": _confidence(0.3, 0, gaps, []), "recommendations": [], "uncertainty": []}
    f.add(FACT, f"{q['scanned']} alert live gần nhất: mới hôm nay {q['new_today']}, tồn đọng {q['backlog']}.", ref)
    f.add(FACT, "Theo trạng thái: " + ", ".join(f"{k} {v}" for k, v in sorted(q["by_status"].items())) + ".", ref)
    if q["open_high_or_critical_count"]:
        f.add(FACT, f"{q['open_high_or_critical_count']} alert HIGH/CRITICAL còn mở.", ref)
    recs = [{"action": f"Ưu tiên alert {a['alert_id']} ({a['severity']}, {a['status']})", "requires_approval": False,
             "executed": False} for a in q["open_high_or_critical"][:5]]
    if q["backlog"]:
        recs.append({"action": f"Xử lý {q['backlog']} alert tồn đọng từ các ngày trước", "requires_approval": False,
                     "executed": False})
    return {"task": "queue", "headline": "Tình hình hàng đợi", "findings": f.items, "metrics": q,
            "confidence": _confidence(0.7, 1, gaps, ["số liệu đọc trực tiếp từ kho alert"]),
            "recommendations": recs, "uncertainty": []}


# ── SOC L2 ───────────────────────────────────────────────────────────────────────────────────────────────────────

_LIMITATION_VI = (  # AGENT-02: incident_correlation writes English limitations; the L2 answer is Vietnamese
    (re.compile(r"^single alert: no correlated activity within the window$"),
     lambda m: "chỉ có một alert, không có hoạt động liên quan trong cửa sổ thời gian"),
    (re.compile(r"^alert without a parseable timestamp: not time-correlated$"),
     lambda m: "có alert không đọc được thời gian nên không tương quan theo thời gian"),
    (re.compile(r"^(\d+) alert\(s\) carry no MITRE tactic from the detection$"),
     lambda m: f"{m.group(1)} alert không được detection gắn tactic MITRE nên chưa dựng được chuỗi tấn công"),
    (re.compile(r"^hub entities not used for linking \(too many alerts\): (.*)$"),
     lambda m: f"thực thể quá phổ biến không được dùng để liên kết: {m.group(1)}"),
)


def _vi_limitation(text: str) -> str:
    s = str(text or "").strip().rstrip(".")
    for rx, fmt in _LIMITATION_VI:
        m = rx.match(s)
        if m:
            return fmt(m)
    return s


# AGENT-02: rule groups that name an ATT&CK tactic (lab and Wazuh rule sets) — what the RULE is about, not an observation
_GROUP_TACTIC = {"privilege_escalation": "privilege-escalation", "persistence": "persistence",
                 "lateral_movement": "lateral-movement", "exfiltration": "exfiltration",
                 "command_and_control": "command-and-control", "c2": "command-and-control"}
_GROUP_CHANGE = {"group_changed", "privilege_escalation"}
_ACCOUNT_CREATED = {"adduser", "account_created"}


def _detection_findings(alert: Dict[str, Any], det: Dict[str, Any], aref: str, f: Findings,
                        recs: List[Dict[str, Any]]) -> Tuple[List[str], List[str]]:
    """AGENT-02: what the detection says (actor / object / member of the event) as FACTS; what the rule is meant to
    detect (lab contract techniques, tactic-named rule groups) and its usual meaning as HYPOTHESES with concrete checks.
    Returns (tactic keys the rule implies, user names that are really groups/objects of the event)."""
    groups = set(det.get("groups") or [])
    actor, obj, member = det.get("actor"), det.get("object"), det.get("member")
    host = alert.get("host") or "host"
    implied = sorted({_GROUP_TACTIC[g] for g in groups if g in _GROUP_TACTIC})
    group_like: List[str] = []
    contract = det.get("contract") or {}
    if groups & _GROUP_CHANGE and (actor or obj):
        f.add(FACT, f"Sự kiện thay đổi nhóm{(' ' + det['event_id']) if det.get('event_id') else ''}: tài khoản thực hiện "
                    f"{actor or '?'}, nhóm bị thay đổi {obj or '?'}" + (f", thành viên được thêm {member}" if member else "")
                    + ".", aref)
        if obj:
            group_like.append(obj)
        f.add(HYPOTHESIS, f"Thêm thành viên vào nhóm đặc quyền {obj or '?'}: nếu không có yêu cầu thay đổi đã được duyệt, "
                          f"đây có thể là leo thang đặc quyền hoặc tạo chỗ bám (persistence) bằng tài khoản "
                          f"{actor or '?'} đã bị chiếm; cần xác minh với chủ tài khoản.", aref)
        recs.append({"action": f"Đối chiếu thay đổi trên nhóm {obj or '?'} với phiếu thay đổi/được phê duyệt; xác nhận trực "
                               f"tiếp với chủ tài khoản {actor or '?'}", "requires_approval": False})
        if actor:
            recs.append({"action": f"Truy vấn Wazuh các lần đăng nhập (4624/4625) của {actor} trên {host} trong 24 giờ trước: "
                                   "IP nguồn, logon type, giờ bất thường", "requires_approval": False})
        recs.append({"action": f"Kiểm tra danh sách thành viên hiện tại của nhóm {obj or '?'}; gỡ thành viên lạ chỉ qua "
                               "quy trình phê duyệt Four-Eyes", "requires_approval": True})
    elif groups & _ACCOUNT_CREATED and (actor or obj):
        f.add(FACT, f"Sự kiện tạo tài khoản{(' ' + det['event_id']) if det.get('event_id') else ''}: tài khoản thực hiện "
                    f"{actor or '?'}, tài khoản mới {obj or '?'}.", aref)
        f.add(HYPOTHESIS, f"Tài khoản mới {obj or '?'} có thể là tài khoản cửa hậu (persistence) nếu không có yêu cầu "
                          "tạo được duyệt; cần xác minh.", aref)
        recs.append({"action": f"Xác minh yêu cầu tạo tài khoản {obj or '?'} với {actor or 'người thực hiện'}; theo dõi "
                               "đăng nhập đầu tiên và nhóm được gán cho tài khoản này", "requires_approval": False})
    elif actor and obj and actor != obj:
        f.add(FACT, f"Sự kiện Windows{(' ' + det['event_id']) if det.get('event_id') else ''}: tài khoản thực hiện "
                    f"{actor}, đối tượng {obj}.", aref)
    if contract.get("mitre") and not alert.get("techniques"):
        f.add(HYPOTHESIS, f"Theo hợp đồng phát hiện của lab ({contract.get('scenario')}, nhóm {contract.get('category')}), "
                          f"rule này nhằm phát hiện kỹ thuật {', '.join(contract['mitre'])} — đó là mục đích của rule, "
                          "chưa phải kỹ thuật quan sát được trong log; cần xác minh trên sự kiện gốc.", aref)
    return implied, group_like


def _asset_criticality(host: Optional[str]) -> Optional[str]:
    raw = os.getenv("SOAR_ASSET_CRITICALITY", "")  # e.g. "dc01:CRITICAL,web01:HIGH" (names only, no addresses)
    for part in raw.split(","):
        if ":" in part:
            name, level = part.split(":", 1)
            if host and name.strip().lower() == host.lower():
                return level.strip().upper()
    return None


def analyze_l2(task: str, results: Dict[str, Dict[str, Any]], message: str) -> Dict[str, Any]:
    f = Findings()
    gaps = _tool_gaps(results, f)
    if task == "knowledge":
        return _knowledge_answer(results, f, gaps)
    if task == "queue":
        return _queue_result(results, f, gaps)
    if task == "top_sources":
        return _top_sources_result(results, f, gaps)
    alert, aref = _ok(results, "alert.get")
    corr, cref = _ok(results, "incident.correlate")
    rel, rref = _ok(results, "alert.related")
    appr, pref = _ok(results, "approval.of_alert")
    if not alert or not alert.get("found"):
        f.add(GAP, "Không tìm thấy alert đang chọn trong dữ liệu live (hoặc chưa chọn alert).", aref)
        return {"task": task, "headline": "Thiếu dữ liệu để điều tra", "findings": f.items,
                "confidence": _confidence(0.3, 0, gaps + 1, []), "recommendations": [],
                "uncertainty": ["Chọn một alert rồi hỏi lại."]}
    if task == "trace":  # AGENT-03: "điều tra sâu" routes here — the trace also carries the standard procedure
        res = _trace_result(results, alert, aref, f, gaps)
        res["investigation_plan"] = deep_investigation(alert, depth="l2")
        return res
    plus = 0
    f.add(FACT, f"Alert {alert['alert_id']}: {alert.get('severity')}, rule {alert.get('rule_id') or '?'} — {alert.get('rule_description') or alert.get('attack_type') or ''}.", aref)
    domain_recs: List[Dict[str, Any]] = []
    implied_tactics: List[str] = []
    group_like: List[str] = []
    if isinstance(alert.get("detection"), dict):
        implied_tactics, group_like = _detection_findings(alert, alert["detection"], aref, f, domain_recs)
    inc = (corr or {}).get("incident") if corr else None
    timeline: List[Dict[str, Any]] = []
    risk: Dict[str, Any] = {}
    observed_tactics: List[str] = []
    entities: Dict[str, List[str]] = {}
    if inc:
        timeline = inc.get("timeline") or []
        entities = inc.get("entities") or {}
        observed_tactics = [str(s["tactic"]).lower().replace(" ", "-").replace("_", "-")
                            for s in (inc.get("attack_chain") or {}).get("stages", [])]
        f.add(FACT, f"Sự cố {inc['incident_id']}: {inc['alert_count']} alert từ {inc.get('first_seen') or '?'} đến {inc.get('last_seen') or '?'}.", cref)
        plus += 1
        if len(entities.get("host") or []) > 1:
            f.add(FACT, f"Liên quan {len(entities['host'])} host: {', '.join(entities['host'][:6])}.", cref)
        # AGENT-02: for a group change the Windows targetUserName is the GROUP (e.g. "Domain Admins"), not a person
        accounts = [u for u in entities.get("user") or [] if u not in group_like]
        groups_seen = [u for u in entities.get("user") or [] if u in group_like]
        if accounts:  # the changed group is already stated by the event finding
            f.add(FACT, "Tài khoản liên quan trong sự cố: " + ", ".join(accounts[:6])
                  + ("; nhóm bị thay đổi: " + ", ".join(groups_seen[:3]) if groups_seen else "") + ".", cref)
        if observed_tactics:
            f.add(FACT, f"Tactic do detection báo: {', '.join(t.replace('-', ' ') for t in observed_tactics)} (tiến trình {inc['attack_chain'].get('progression')}).", cref)
            plus += 1
        for lim in inc.get("limitations") or []:
            f.add(GAP, f"Giới hạn tương quan: {_vi_limitation(lim)}.", cref)
            gaps += 1
        risk = dict(inc.get("risk") or {})
    else:
        f.add(GAP, "Không dựng được sự cố cho alert này (thiếu thời gian hoặc dữ liệu).", cref)
        gaps += 1
    if rel and rel.get("same_src_ip_count"):
        f.add(FACT, f"{rel['same_src_ip_count']} alert khác cùng IP nguồn {rel.get('src_ip')}.", rref)
        plus += 1
    trace_summary = _trace_scope(results, alert, entities, f) if task == "investigate" else None
    if trace_summary:
        plus += 1
    not_observed = [(f"{label}: detection không gắn tactic này, nhưng rule thuộc nhóm phát hiện {key.replace('-', '_')} "
                     "— chưa xác nhận, cần kiểm chứng trên log gốc.") if key in implied_tactics else
                    f"{label}: không có bằng chứng trong dữ liệu (không detection nào báo tactic này)."
                    for key, label in UNVERIFIED_TACTICS.items() if key not in observed_tactics]
    not_observed.sort(key=lambda s: "chưa xác nhận" not in s)  # what the rule implies comes first
    gaps += _knowledge(results, f)
    mitre, mref = _ok(results, "mitre.lookup")
    if mitre and mitre.get("technique_id"):
        observed_tech = mitre["technique_id"] in (alert.get("techniques") or [])
        if mitre.get("title") and observed_tech:
            f.add(FACT, f"MITRE {mitre['technique_id']}: {mitre['title']} (tactic {mitre.get('tactic') or '?'}, nguồn {mitre.get('source')}).", mref)
        elif mitre.get("title"):  # AGENT-02: looked up from the lab contract, so it describes the rule's purpose only
            f.add(HYPOTHESIS, f"Kỹ thuật dự kiến của rule {mitre['technique_id']} — {mitre['title']} (tactic "
                              f"{mitre.get('tactic') or '?'}): ngữ cảnh để kiểm chứng, không phải quan sát.", mref)
        elif observed_tech:  # a contract technique missing from the SKG is not a gap in the alert's data
            f.add(GAP, f"Kỹ thuật {mitre['technique_id']} không có trong SKG cục bộ.", mref)
    if alert.get("prompt_injection_flags"):
        f.add(FACT, f"{alert['prompt_injection_flags']} trường của alert chứa mẫu prompt injection — coi là nội dung của kẻ tấn công.", aref)
    appr0 = (appr or {}).get("approval") or alert.get("approval") or {}
    if appr0.get("status"):
        f.add(FACT, f"Phê duyệt {appr0.get('action')} → {appr0.get('target') or '—'}: {appr0['status']} (Four-Eyes, executed: false).", pref or aref)
    if alert.get("host"):
        crit = _asset_criticality(alert["host"])
        if crit:
            f.add(FACT, f"Độ quan trọng tài sản {alert['host']}: {crit} (SOAR_ASSET_CRITICALITY).", aref)
            risk["asset_criticality"] = crit
            pts = {"CRITICAL": 15, "HIGH": 10, "MEDIUM": 5}.get(crit, 0)
            if risk.get("factors") is not None:
                risk["factors"] = list(risk["factors"]) + [{"factor": "asset_criticality", "points": pts,
                                                             "detail": f"{alert['host']} is {crit}", "evidence": [alert["host"]]}]
                risk["score"] = min(100, int(risk.get("score") or 0) + pts)
                s_ = risk["score"]
                risk["band"] = "CRITICAL" if s_ >= 75 else "HIGH" if s_ >= 50 else "MEDIUM" if s_ >= 25 else "LOW"
        else:
            f.add(GAP, f"Chưa khai báo độ quan trọng của tài sản {alert['host']}.", aref)
            gaps += 1
    if len(observed_tactics) >= 2:
        f.add(HYPOTHESIS, "Nhiều tactic trong cùng sự cố — có thể là một chuỗi tấn công đa giai đoạn; cần xác minh thứ tự và mục tiêu.", cref)
    if alert.get("src_ip") and (rel or {}).get("same_src_ip_count", 0) >= 3:
        f.add(HYPOTHESIS, f"{alert['src_ip']} hoạt động có chủ đích (lặp lại); cần kiểm tra có truy cập thành công.", rref)
    result: Dict[str, Any] = {"task": task, "alert_id": alert.get("alert_id"), "findings": f.items,
                              "knowledge_context": f.context,
                              "timeline": timeline[:25], "risk": risk, "not_observed": not_observed,
                              "entities": entities}
    if trace_summary:
        result["trace"] = trace_summary
    approval = (appr or {}).get("approval") or alert.get("approval") or {}
    if task == "hunt":
        hunt, href = _ok(results, "hunt.hypotheses")
        result["hunting"] = (hunt or {}).get("hypotheses") or []
        for h in result["hunting"]:
            f.add(HYPOTHESIS, h["hypothesis"], href)
        result["headline"] = f"{len(result['hunting'])} giả thuyết săn mối đe doạ"
    elif task == "response_plan":
        result["response_plan"] = _response_plan(alert, approval, (appr or {}).get("response_execution"))
        result["headline"] = "Kế hoạch ứng phó (khuyến nghị, cần Four-Eyes)"
        result["handoff_draft"] = {
            "kind": "response_review", "to": "admin", "alert_id": alert.get("alert_id"),
            "title": f"Xem xét ứng phó: {alert.get('rule_description') or alert.get('alert_id')}"[:200],
            "payload": {"risk": risk, "response_plan": result["response_plan"], "approval": approval,
                        "facts": [i["text"] for i in f.items if i["kind"] == FACT],
                        "not_observed": not_observed}}
    else:
        result["headline"] = f"Điều tra: rủi ro {risk.get('band', '?')} ({risk.get('score', '?')}/100)"
    # AGENT-03: the standard deep-investigation procedure of the attack class replaces the generic "verify on Wazuh"
    inv_plan = deep_investigation(alert, depth="l2")
    result["investigation_plan"] = inv_plan
    recs = domain_recs[:2] + plan_recommendations(inv_plan, limit=4)
    if approval.get("status") == "PENDING":
        recs.append({"action": f"Quyết định đề xuất {approval.get('action')} → {approval.get('target')} ở màn Duyệt phản ứng (không được duyệt yêu cầu của chính mình)",
                     "requires_approval": True})
    for r in recs:
        r["executed"] = False
    result["recommendations"] = recs
    result["confidence"] = _confidence(0.5, plus, gaps, [f"{plus} nhóm sự thật, {gaps} khoảng trống"])
    result["uncertainty"] = [i["text"] for i in f.items if i["kind"] == GAP] + not_observed[:2]
    return result


_ENTITY_LABEL = {"src_ip": "IP", "host": "host", "user": "tài khoản"}


def _trace_scope(results: Dict[str, Dict[str, Any]], alert: Dict[str, Any], entities: Dict[str, List[str]],
                 f: Findings) -> Optional[Dict[str, Any]]:
    """TRACE-02: the investigate task also reads the multi-hop trace, but only reports what the one-hop incident does
    not already say: hosts reached beyond the incident and the earliest linked alert. Nothing when the trace adds
    nothing, so a simple alert keeps its short answer."""
    tr, tref = _ok(results, "investigation.trace")
    if not tr or not tr.get("found") or (tr.get("alerts_traced") or 0) <= 1:
        return None
    known = {h.lower() for h in (entities.get("host") or [])} | ({str(alert["host"]).lower()} if alert.get("host") else set())
    beyond = [h for h in tr.get("hosts") or [] if str(h.get("host", "")).lower() not in known]
    added = False
    if beyond:
        f.add(FACT, "Truy vết nhiều bước thấy thêm host ngoài sự cố: " + "; ".join(
            f"{h['host']} ({h['alerts']} alert, từ bước {h['first_hop']})" for h in beyond[:4])
            + ". Hỏi \"truy vết sâu\" để xem đường liên kết.", tref)
        added = True
    earliest = tr.get("earliest") or {}
    if earliest.get("alert_id") and earliest["alert_id"] != alert.get("alert_id"):
        f.add(FACT, f"Alert sớm nhất trong chuỗi liên kết: {earliest['alert_id']} lúc {earliest.get('timestamp') or '?'}"
                    f" (trước alert đang xem); chuỗi kéo dài {_duration(tr.get('span_seconds'))}.", tref)
        added = True
    if not added:
        return None
    return {k: tr.get(k) for k in ("hops", "window_hours", "alerts_traced", "max_hop_reached", "weak_links", "earliest",
                                   "span_seconds", "chain_in_attack_order")} | {
        "pivots": (tr.get("pivots") or [])[:10], "kill_chain": tr.get("kill_chain") or [], "hosts": (tr.get("hosts") or [])[:10]}


def _duration(seconds: int) -> str:
    seconds = max(0, int(seconds or 0))
    if seconds < 120:
        return f"{seconds} giây"
    if seconds < 7200:
        return f"{seconds // 60} phút"
    if seconds < 172800:
        return f"{seconds // 3600} giờ"
    return f"{seconds // 86400} ngày"


def _ent(e: Optional[Dict[str, Any]]) -> str:
    return f"{_ENTITY_LABEL.get(e['type'], e['type'])} {e['value']}" if e else "?"


def _trace_result(results: Dict[str, Dict[str, Any]], alert: Dict[str, Any], aref: str, f: Findings,
                  gaps: int) -> Dict[str, Any]:
    """TRACE-01: deep investigation from the multi-hop entity trace. Links and the tactic chain are FACTS (read from
    persisted alerts); what they mean (one campaign, spread to other hosts, shared NAT) stays a HYPOTHESIS."""
    tr, tref = _ok(results, "investigation.trace")
    if not tr or not tr.get("found"):
        f.add(GAP, "Không truy vết được: công cụ truy vết không trả dữ liệu.", tref or aref)
        return {"task": "trace", "alert_id": alert.get("alert_id"), "headline": "Không truy vết được",
                "findings": f.items, "confidence": _confidence(0.3, 0, gaps + 1, []), "recommendations": [],
                "uncertainty": [i["text"] for i in f.items if i["kind"] == GAP]}
    plus = 0
    seed = tr.get("seed_entities") or {}
    seed_txt = ", ".join(f"{_ENTITY_LABEL.get(k, k)} {v}" for k, v in seed.items()) or "không có thực thể nào"
    f.add(FACT, f"Điểm xuất phát: alert {alert['alert_id']} ({alert.get('severity')}, rule {alert.get('rule_id') or '?'}) "
                f"với {seed_txt}.", aref)
    n, hosts, chain = tr.get("alerts_traced") or 1, tr.get("hosts") or [], tr.get("kill_chain") or []
    entities = tr.get("entities") or []
    if n > 1:
        f.add(FACT, f"Truy vết {tr.get('max_hop_reached')} bước trong ±{tr.get('window_hours')} giờ: {n} alert liên kết, "
                    f"{len(hosts)} host, {len(entities)} thực thể.", tref)
        plus += 1
    else:
        f.add(GAP, f"Không có alert nào khác chung IP/host/tài khoản với alert này trong ±{tr.get('window_hours')} giờ.", tref)
        gaps += 1
    for p in (tr.get("pivots") or [])[:5]:
        new = ", ".join(_ent(e) for e in p["new_entities"][:3])
        weak = " (liên kết yếu: chỉ chung một loại thực thể)" if p.get("link_strength") == "weak" else ""
        f.add(FACT, f"Bước {p['hop']}: qua {_ent(p.get('via'))} → alert {p['alert_id']} → thực thể mới {new}{weak}.", tref)
    earliest = tr.get("earliest")
    if earliest and n > 1:
        where = ", ".join(x for x in (earliest.get("host") and f"host {earliest['host']}",
                                      earliest.get("src_ip") and f"IP {earliest['src_ip']}") if x)
        f.add(FACT, f"Alert sớm nhất trong chuỗi: {earliest['alert_id']} lúc {earliest.get('timestamp') or '?'}"
                    f"{' (' + where + ')' if where else ''}; toàn chuỗi kéo dài {_duration(tr.get('span_seconds'))}.", tref)
        plus += 1
    if chain:
        f.add(FACT, "Chuỗi tactic do detection báo, theo thời gian: " + " → ".join(s["tactic"] for s in chain) + ".", tref)
        plus += 1
    spread = [h for h in hosts if h.get("host") != alert.get("host")]
    if spread:
        f.add(FACT, "Host khác trong chuỗi: " + "; ".join(
            f"{h['host']} ({h['alerts']} alert, cao nhất {h['max_severity']}, từ bước {h['first_hop']})" for h in spread[:5]) + ".", tref)
    if tr.get("dismissed_alerts"):
        f.add(FACT, f"{tr['dismissed_alerts']} alert trong chuỗi đã được đánh dấu DISMISSED — nên xem lại vì nay chúng "
                    "nằm trong một chuỗi liên kết.", tref)
    observed = [str(s["tactic"]).lower().replace(" ", "-") for s in chain]
    if tr.get("chain_in_attack_order"):
        f.add(HYPOTHESIS, "Thứ tự tactic theo thời gian khớp trình tự ATT&CK — có thể là một chuỗi tấn công đa giai đoạn; "
                          "cần xác minh trên log gốc.", tref)
    if spread and "lateral-movement" not in observed:
        f.add(HYPOTHESIS, "Thực thể chung xuất hiện trên nhiều host nhưng không detection nào xác nhận kẻ tấn công chuyển "
                          "sang host khác — có thể chỉ là một nguồn nhắm nhiều mục tiêu.", tref)
    if tr.get("weak_links"):
        f.add(HYPOTHESIS, f"{tr['weak_links']} liên kết chỉ dựa trên một loại thực thể (vd. chỉ chung IP) — có thể là NAT "
                          "hoặc máy quét dùng chung, chưa chắc cùng một sự cố.", tref)
    for lim in tr.get("limitations") or []:
        f.add(GAP, f"Giới hạn truy vết: {lim}.", tref)
        gaps += 1
    mitre, mref = _ok(results, "mitre.lookup")
    if mitre and mitre.get("technique_id"):
        if mitre.get("title"):
            f.add(FACT, f"MITRE {mitre['technique_id']}: {mitre['title']} (tactic {mitre.get('tactic') or '?'}).", mref)
        else:
            f.add(GAP, f"Kỹ thuật {mitre['technique_id']} không có trong SKG cục bộ.", mref)
    not_observed = [f"{label}: không có bằng chứng trong dữ liệu (không detection nào báo tactic này)."
                    for key, label in UNVERIFIED_TACTICS.items() if key not in observed]
    hunting = [{"hypothesis": f"Mở rộng phạm vi theo {_ent(q['entity'])} (tìm thấy ở bước {q['hop']})",
                "query": q["query"], "validates": "thực thể này còn xuất hiện ở đâu khác", "basis": "truy vết"}
               for q in (tr.get("follow_up_queries") or [])[:8]]
    timeline = [{"timestamp": t.get("timestamp"), "severity": t.get("severity"), "rule_id": t.get("rule_id"),
                 "alert_id": t.get("alert_id"), "hop": t.get("hop"),
                 "description": f"[bước {t.get('hop')}] {t.get('host') or '—'} · {t.get('description') or ''}"}
                for t in (tr.get("timeline") or [])[:25]]
    grouped: Dict[str, List[str]] = {}
    for e in entities:
        grouped.setdefault(e["type"], []).append(e["value"])
    recs = []
    if hunting:
        recs.append({"action": f"Chạy {len(hunting)} truy vấn mở rộng trên Wazuh Dashboard/Indexer để xác minh từng thực thể mới",
                     "requires_approval": False})
    if (tr.get("open_alerts") or 0) > 1:
        recs.append({"action": f"Gom {tr['open_alerts']} alert còn mở của chuỗi vào cùng một case để xử lý nhất quán",
                     "requires_approval": False})
    if spread:
        recs.append({"action": "Kiểm tra trực tiếp các host " + ", ".join(h["host"] for h in spread[:4])
                               + " (tiến trình, đăng nhập, kết nối) trước khi kết luận phạm vi", "requires_approval": False})
    if n > 1:
        recs.append({"action": "Nếu xác nhận độc hại: lập kế hoạch ứng phó và đề xuất ngăn chặn qua phê duyệt Four-Eyes",
                     "requires_approval": True})
    for r in recs:
        r["executed"] = False
    trace = {k: tr.get(k) for k in ("hops", "window_hours", "alerts_traced", "max_hop_reached", "weak_links",
                                    "earliest", "span_seconds", "open_alerts", "dismissed_alerts", "chain_in_attack_order")}
    trace.update({"pivots": (tr.get("pivots") or [])[:10], "kill_chain": chain, "hosts": hosts[:10],
                  "entities": entities[:20]})
    return {"task": "trace", "alert_id": alert.get("alert_id"), "findings": f.items, "knowledge_context": f.context,
            "headline": f"Truy vết sâu: {n} alert, {len(hosts)} host, {len(chain)} tactic",
            "trace": trace, "timeline": timeline, "hunting": hunting, "entities": grouped, "risk": {},
            "not_observed": not_observed, "recommendations": recs,
            "confidence": _confidence(0.5, plus, gaps, [f"{plus} nhóm sự thật, {gaps} khoảng trống"]),
            "uncertainty": [i["text"] for i in f.items if i["kind"] == GAP] + not_observed[:2]}


def _response_plan(alert: Dict[str, Any], approval: Dict[str, Any], execution: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    ip, host = alert.get("src_ip"), alert.get("host")
    contain = []
    if approval.get("action"):
        contain.append(f"{approval['action']} → {approval.get('target')} qua phê duyệt Four-Eyes "
                       f"(hiện {approval.get('status')}); với S4/S7, khi bật EDR live, lệnh đi qua cổng có kiểm soát.")
    elif ip:
        contain.append(f"Chặn {ip} chỉ sau phê duyệt Four-Eyes; kiểm tra danh sách không được chặn (SOAR_EDR_NEVER_BLOCK).")
    if host:
        contain.append(f"Cô lập {host} KHÔNG được tự động hoá — chỉ đề xuất cho người quản trị hạ tầng nếu có bằng chứng xâm nhập.")
    return {
        "containment": contain or ["Không có mục tiêu ngăn chặn rõ ràng từ dữ liệu."],
        "eradication": ["Xác định và gỡ bỏ công cụ/tài khoản do kẻ tấn công tạo ra NẾU điều tra tìm thấy (hiện chưa có bằng chứng)."],
        "recovery": [f"Khôi phục dịch vụ trên {host or 'host liên quan'} sau khi xác minh sạch; đổi mật khẩu tài khoản bị nhắm nếu có đăng nhập thành công."],
        "validation": ["Theo dõi kết quả active response (651/652, 100151/100152 hoặc 100150) và alert mới từ cùng nguồn trong 24h.",
                       "Truy vấn lại các giả thuyết săn sau khi ngăn chặn."],
        "rollback": (["Lệnh chặn qua Wazuh tự gỡ sau 900 s (AR timeout); không có API gỡ chặn — gỡ sớm do quản trị Wazuh thực hiện."]
                     if (execution or str(approval.get("action") or "").upper() == "BLOCK" or ip)
                     else ["Không có hành động ngăn chặn nào cần rollback."]),
        "current_execution": execution or None,
        "executed": False,
    }


_QUEUE_HEALTH_TEXT = {
    "head_blocked": "Hàng đợi bị CHẶN ĐẦU: có item đang xử lý nhưng {window}s qua không item nào hoàn tất; {pending} alert "
                    "đang chờ, lâu nhất {age:.0f}s",
    "stalled_suspected": "Hàng đợi ĐÌNH TRỆ: {pending} alert chờ (lâu nhất {age:.0f}s) và không có item nào đang xử lý — "
                         "worker có thể không chạy",
    "backlog": "Hàng đợi TỒN ĐỌNG: {pending} alert chờ, lâu nhất {age:.0f}s",
    "ok": "Hàng đợi bình thường: {pending} alert chờ, {done} item hoàn tất trong {window}s qua",
}
_QUEUE_HEALTH_ACTION = {
    "head_blocked": "Xem log soar-worker quanh thời điểm item bắt đầu xử lý để tìm lời gọi bị treo; item quá hạn xử lý "
                    "sẽ tự bị bỏ và thử lại (SOAR_WORKER_MAX_PROCESSING_SECONDS)",
    "stalled_suspected": "Kiểm tra dịch vụ soar-worker (systemctl status soar-worker) và log của nó",
    "backlog": "Theo dõi tốc độ xử lý; nếu tồn đọng kéo dài, cân nhắc tăng SOAR_WORKER_PROCESSES",
}


def _queue_health_finding(qh: Optional[Dict[str, Any]], ref: str, f: Findings, recs: List[Dict[str, Any]]) -> int:
    """QH-01: the shared queue-health verdict as a FACT (counts read from the queue) plus the operator action.
    Returns 1 when health could not be assessed (a data gap)."""
    if not isinstance(qh, dict) or not qh.get("status"):
        f.add(GAP, "Không đánh giá được sức khoẻ hàng đợi.", ref)
        return 1
    st = qh["status"]
    done = qh.get("processed_last_window")
    f.add(FACT, _QUEUE_HEALTH_TEXT.get(st, "Hàng đợi: {pending} alert chờ").format(
        pending=qh.get("pending", 0), age=float(qh.get("oldest_pending_age_seconds") or 0),
        window=qh.get("window_seconds", 300), done="?" if done is None else done) + ".", ref)
    if st in _QUEUE_HEALTH_ACTION:
        recs.append({"action": _QUEUE_HEALTH_ACTION[st], "requires_approval": False})
    return 0


# ── Admin ────────────────────────────────────────────────────────────────────────────────────────────────────────

def analyze_admin(task: str, results: Dict[str, Dict[str, Any]], message: str) -> Dict[str, Any]:
    if task == "alert_review":  # ADR-73: read-only view of the alert in context, same evidence rules as L1 triage
        out = analyze_l1("triage", results, message)
        out["task"] = "alert_review"
        out.pop("handoff_draft", None)  # the admin agent hands nothing to L2: escalation stays an L1 decision
        return out
    f = Findings()
    gaps = _tool_gaps(results, f)
    if task == "top_sources":
        return _top_sources_result(results, f, gaps)
    metrics: Dict[str, Any] = {}
    recs: List[Dict[str, Any]] = []
    health, href = _ok(results, "system.health")
    if health:
        q = health.get("queue") or {}
        counts = q.get("breakdown") or q.get("counts") or {}
        dlq = int(q.get("dead_letter_count") or (counts or {}).get("DEAD_LETTER") or 0)
        metrics["queue"] = q
        f.add(FACT, f"Hàng đợi ingest: DLQ {dlq}, đang chờ {int((counts or {}).get('QUEUED') or 0)}, lỗi chờ retry {int((counts or {}).get('RETRY_PENDING') or 0)}.", href)
        if "queue_health" in health:
            metrics["queue_health"] = health["queue_health"]
            gaps += _queue_health_finding(health["queue_health"], href, f, recs)
        if dlq:
            recs.append({"action": f"Xem {dlq} sự kiện DLQ và phát lại sau khi sửa nguyên nhân (quyền ingest.dlq.replay)",
                         "requires_approval": False})
        for i in health.get("integrations") or [] if isinstance(health.get("integrations"), list) else []:
            f.add(FACT, f"Tích hợp {i.get('name')}: {i.get('status')}" + (f" (bằng chứng: {i['evidence_source']})" if i.get("evidence_source") else "") + ".", href)
            if str(i.get("status")).upper() in ("NO_EVIDENCE", "STALE", "DOWN", "REJECTING"):
                recs.append({"action": f"Kiểm tra luồng {i.get('name')} ({i.get('status')})", "requires_approval": False})
        g = health.get("gemini") or {}
        f.add(FACT, f"Gemini: {g.get('state') or g.get('status') or 'không rõ'}.", href)
    ap, pref = _ok(results, "approvals.overview")
    if ap:
        metrics["approvals"] = ap
        f.add(FACT, "Phê duyệt: " + (", ".join(f"{k} {v}" for k, v in sorted(ap["by_status"].items())) or "không có") + ".", pref)
        if ap["pending_expiring_6h"]:
            f.add(FACT, f"{len(ap['pending_expiring_6h'])} phê duyệt PENDING hết hạn trong 6 giờ tới.", pref)
            recs.append({"action": "Nhắc L2 quyết định các phê duyệt sắp hết hạn", "requires_approval": False})
        if ap["four_eyes_violations"]:
            f.add(FACT, f"PHÁT HIỆN {len(ap['four_eyes_violations'])} phê duyệt do chính người yêu cầu quyết định.", pref)
            recs.append({"action": "Điều tra vi phạm Four-Eyes ngay", "requires_approval": False})
        else:
            f.add(FACT, "Không có phê duyệt nào do chính người yêu cầu quyết định.", pref)
    users, uref = _ok(results, "iam.users")
    if users:
        metrics["iam"] = {k: users[k] for k in ("total", "by_status", "by_role")}
        f.add(FACT, f"{users['total']} tài khoản; theo vai trò: " + ", ".join(f"{k} {v}" for k, v in sorted(users["by_role"].items())) + ".", uref)
        if users["locked_or_failing"]:
            f.add(FACT, f"{len(users['locked_or_failing'])} tài khoản bị khoá/không hoạt động hoặc ≥3 lần đăng nhập sai: "
                        + ", ".join(u["username"] for u in users["locked_or_failing"][:8]) + ".", uref)
        if users["without_role"]:
            f.add(FACT, f"Tài khoản không có vai trò: {', '.join(users['without_role'][:8])}.", uref)
            recs.append({"action": "Gán vai trò hoặc vô hiệu hoá tài khoản không có vai trò (thao tác ở màn IAM)",
                         "requires_approval": False})
    audit, auref = _ok(results, "audit.recent")
    if audit:
        metrics["audit"] = {k: audit[k] for k in ("count", "by_result", "by_action")}
        denied = audit["denied_or_failed"]
        f.add(FACT, f"{audit['count']} sự kiện audit gần nhất; DENIED/FAILED: {len(denied)}.", auref)
        if denied:
            actors = sorted({d["actor"] or "?" for d in denied})
            f.add(FACT, f"Bị từ chối/thất bại gần đây: {', '.join(d['action'] for d in denied[:5])} (tác nhân: {', '.join(actors[:5])}).", auref)
            if len(denied) >= 5:
                f.add(HYPOTHESIS, "Nhiều thao tác bị từ chối — có thể là thử truy cập trái phép hoặc cấu hình quyền sai; cần đối chiếu.", auref)
    usage, gref = _ok(results, "ai.usage")
    if usage:
        tot = usage.get("totals") or usage.get("summary") or {}
        metrics["ai_usage"] = {"window_days": usage.get("window_days") or usage.get("days"), "totals": tot}
        f.add(FACT, f"Gemini {usage.get('window_days') or usage.get('days') or 7} ngày: {tot.get('model_calls', tot.get('calls', 0))} lần gọi, "
                    f"{tot.get('input_tokens', 0)}+{tot.get('output_tokens', 0)} token, chi phí ước tính "
                    f"{tot.get('estimated_cost_usd', 0)} USD (ước tính, không phải hoá đơn).", gref)
    inbox, iref = _ok(results, "handoffs.inbox")
    if inbox is not None and inbox is not False and "open" in (inbox or {}):
        f.add(FACT, f"{inbox['open']} bàn giao đang chờ quản trị xem xét.", iref)
    for r in recs:
        r["executed"] = False
    return {"task": task, "headline": "Tổng quan quản trị" if task == "overview" else f"Quản trị: {task}",
            "findings": f.items, "metrics": metrics, "recommendations": recs,
            "confidence": _confidence(0.7, 1, gaps, ["số liệu đọc trực tiếp từ kho vận hành"]),
            "uncertainty": [i["text"] for i in f.items if i["kind"] == GAP]}


# ── SOAR Dev ─────────────────────────────────────────────────────────────────────────────────────────────────────

def analyze_dev(task: str, results: Dict[str, Dict[str, Any]], message: str) -> Dict[str, Any]:
    f = Findings()
    gaps = _tool_gaps(results, f)
    metrics: Dict[str, Any] = {}
    recs: List[Dict[str, Any]] = []
    pbs, pref = _ok(results, "playbooks.registry")
    if pbs:
        metrics["playbooks"] = {"total": pbs["total"], "by_lifecycle": pbs["by_lifecycle"], "invalid": len(pbs["invalid"])}
        f.add(FACT, f"{pbs['total']} playbook trong repo; " + ", ".join(f"{k} {v}" for k, v in sorted(pbs["by_lifecycle"].items())) + ".", pref)
        for bad in pbs["invalid"][:5]:
            f.add(FACT, f"Playbook {bad['playbook_id']} KHÔNG hợp lệ: {'; '.join(bad['errors'][:2])}.", pref)
            recs.append({"action": f"Sửa {bad['playbook_id']} rồi chạy lại kiểm định", "requires_approval": False})
        if not pbs["invalid"]:
            f.add(FACT, "Mọi playbook trong repo qua kiểm định an toàn.", pref)
    pipe, qref = _ok(results, "pipeline.status")
    if pipe:
        metrics["pipeline"] = pipe.get("queue")
        if "queue_health" in pipe:
            metrics["queue_health"] = pipe["queue_health"]
            gaps += _queue_health_finding(pipe["queue_health"], qref, f, recs)
        n = len(pipe.get("dead_letters") or [])
        if pipe.get("dead_letters_status") == "UNAVAILABLE":
            f.add(GAP, f"Không đọc được danh sách DLQ ({pipe.get('dead_letters_error')}).", qref)
            gaps += 1
        f.add(FACT, f"DLQ hiện có {n} mục" + (": " + "; ".join(f"{k} ×{v}" for k, v in pipe["dead_letter_reasons"].items()) if pipe.get("dead_letter_reasons") else "") + ".", qref)
        if n:
            recs.append({"action": "Phân tích nguyên nhân DLQ, thêm test hồi quy, rồi đề xuất thay đổi gửi quản trị",
                         "requires_approval": False})
    ks, kref = _ok(results, "knowledge.status")
    if ks:
        metrics["retrieval"] = ks
        for name, st in ks.items():
            if isinstance(st, dict):
                f.add(FACT, f"Bộ truy xuất {name}: {st.get('status') or ('cấu hình' if st.get('configured') else 'chưa cấu hình')}"
                            + (f", {st['chunks']} chunk" if st.get("chunks") is not None else "") + ".", kref)
                if st.get("status") in ("EMPTY", "EMPTY_OR_UNAVAILABLE", "FAILED"):
                    recs.append({"action": f"Khôi phục/nạp lại {name}", "requires_approval": False})
    kb, sref = _ok(results, "knowledge.search")
    if kb:
        f.add(FACT, f"Truy xuất thử '{kb['query']}': {len(kb['results'])} kết quả.", sref)
    cat, cref = _ok(results, "agent.tool_catalog")
    if cat:
        metrics["tools"] = len(cat["tools"])
        f.add(FACT, f"{len(cat['tools'])} công cụ agent, tất cả chỉ đọc; mỗi công cụ kiểm tra quyền riêng.", cref)
    for r in recs:
        r["executed"] = False
    result = {"task": task, "headline": "Tổng quan kỹ thuật" if task == "overview" else f"Kỹ thuật: {task}",
              "findings": f.items, "metrics": metrics, "recommendations": recs,
              "confidence": _confidence(0.7, 1, gaps, ["số liệu đọc trực tiếp"]),
              "uncertainty": [i["text"] for i in f.items if i["kind"] == GAP]}
    if re.search(r"(đề xuất|propos|thay đổi|change)", message or "", re.I):
        result["handoff_draft"] = {"kind": "change_proposal", "to": "admin", "alert_id": None,
                                   "title": f"Đề xuất thay đổi: {(message or '')[:150]}",
                                   "payload": {"proposal": (message or "")[:1500],
                                               "evidence": [i["text"] for i in f.items if i["kind"] == FACT],
                                               "test_evidence_required": True}}
    return result


ANALYZERS = {"soc_l1": analyze_l1, "soc_l2": analyze_l2, "admin": analyze_admin, "soar_dev": analyze_dev}
