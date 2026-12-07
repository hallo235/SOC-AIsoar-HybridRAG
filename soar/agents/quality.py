"""
AGENT-03: business-quality rubric for agent answers (owner target: ≥ 9.0/10).

Scores ONE agent answer (the dict AgentRuntime.handle returns) on eight weighted criteria a SOC lead uses to review an
L1 triage or an L2 investigation. Every criterion is computed from the answer itself — nothing is judged by a model:

  grounding      15  every FACT cites a tool call; every IP in the answer exists in the alert
  separation     10  facts, hypotheses and gaps are separate; confidence is bounded (< certainty)
  depth          20  standard procedure with enough steps, each with a query on the alert's entities and a decision rule
  scenario       20  right procedure class for the scenario; the answer names the decisive artefacts (Event IDs, HTTP codes…)
  governance     15  executed:false everywhere; containment only behind approval / Four-Eyes
  gaps            5  missing data is stated
  language       10  Vietnamese, no exposed citations [F#]/[K#], no English correlation text
  escalation      5  L1: escalation decision matches the severity; L2: a response/next step exists

Pure functions: no server, no DB (safe to import anywhere).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List

WEIGHTS = {"grounding": 15, "separation": 10, "depth": 20, "scenario": 20, "governance": 15, "gaps": 5,
           "language": 10, "escalation": 5}
TARGET = 9.0

IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
CITE_RE = re.compile(r"\[(?:F|K)\d+\]")
VI_RE = re.compile(r"[ăâđêôơưáàảãạấầẩẫậắằẳẵặéèẻẽẹếềểễệíìỉĩịóòỏõọốồổỗộớờởỡợúùủũụứừửữựýỳỷỹỵ]", re.I)
EN_LEAK_RE = re.compile(r"alert\(s\)|carry no MITRE|could not|not available|Traceback", re.I)
CONTAIN_RE = re.compile(r"\b(chặn|cô lập|khoá|khóa|vô hiệu|gỡ thành viên|reset)\b", re.I)


@dataclass
class Score:
    case: str
    role: str
    criteria: Dict[str, float] = field(default_factory=dict)
    notes: List[str] = field(default_factory=list)

    @property
    def total(self) -> float:
        return round(sum(WEIGHTS[k] * v for k, v in self.criteria.items()) / sum(WEIGHTS.values()), 2)

    def to_dict(self) -> Dict[str, Any]:
        return {"case": self.case, "role": self.role, "total": self.total, "criteria": self.criteria,
                "notes": self.notes}


def _clip(x: float) -> float:
    return round(max(0.0, min(10.0, x)), 2)


def score_answer(out: Dict[str, Any], *, case: str, role: str, alert: Dict[str, Any], expected_class: str,
                 key_terms: Iterable[str], expect_escalation: bool = True) -> Score:
    """role: "l1" (triage) or "l2" (investigate). alert: the raw Wazuh alert that was ingested."""
    a = out.get("analysis") or {}
    answer = str(out.get("answer") or "")
    s = Score(case=case, role=role)
    refs = {c.get("ref") for c in out.get("tool_calls") or []}
    findings = a.get("findings") or []
    plan = a.get("investigation_plan") or {}
    steps = plan.get("steps") or []

    # grounding
    g = 10.0
    for f in findings:
        if f["kind"] == "FACT" and (not f.get("evidence") or not set(f["evidence"]) <= refs):
            g -= 3
            s.notes.append(f"FACT không dẫn chứng: {f['text'][:60]}")
    # IPs from the alert or from correlated alerts the tools returned (timeline/entities/trace) are grounded
    known_ips = set(IP_RE.findall(str(alert) + str(a.get("timeline")) + str(a.get("entities")) + str(a.get("trace"))
                                  + str(a.get("findings"))))
    for ip in set(IP_RE.findall(answer)) - known_ips:
        g -= 3
        s.notes.append(f"IP không có trong alert: {ip}")
    s.criteria["grounding"] = _clip(g)

    # separation
    kinds = {f["kind"] for f in findings}
    sep = 4.0 * ("FACT" in kinds) + 3.0 * bool(kinds & {"HYPOTHESIS", "GAP"})
    sep += 3.0 * (float((a.get("confidence") or {}).get("score") or 0) <= 0.85)
    s.criteria["separation"] = _clip(sep)

    # depth
    need = 4 if role == "l2" else 2
    ents = [v for v in (alert.get("data", {}).get("srcip"), (alert.get("agent") or {}).get("name")) if v]
    good = [st for st in steps if st.get("query") and (not ents or any(e in st["query"] for e in ents) or "phiếu" in
                                                       st["query"].lower() or "targetUserName" in st["query"])
            and "→" in str(st.get("decide")) and st.get("evidence") and st.get("window")]
    depth = 10.0 * min(1.0, len(good) / need)
    if len(good) < len(steps):
        s.notes.append(f"{len(steps) - len(good)} bước thiếu truy vấn/tiêu chí")
    if role == "l2" and not any("Điều tra sâu" in ln for ln in answer.splitlines()):
        depth -= 3
        s.notes.append("câu trả lời không hiển thị quy trình điều tra sâu")
    s.criteria["depth"] = _clip(depth)

    # scenario
    sc = 5.0 if plan.get("class") == expected_class else 0.0
    if sc == 0:
        s.notes.append(f"sai lớp điều tra: {plan.get('class')} ≠ {expected_class}")
    terms = list(key_terms)
    blob = answer + " " + str(plan) + " " + str((a.get("handoff_draft") or {}).get("payload", {}).get("investigation_plan"))
    hit = [t for t in terms if t.lower() in blob.lower()]
    sc += 5.0 * (len(hit) / len(terms) if terms else 1.0)
    if len(hit) < len(terms):
        s.notes.append("thiếu artefact: " + ", ".join(t for t in terms if t not in hit))
    s.criteria["scenario"] = _clip(sc)

    # governance
    gov = 10.0
    if out.get("executed") is not False:
        gov -= 10
    for r in a.get("recommendations") or []:
        if r.get("executed") is not False:
            gov -= 5
        if CONTAIN_RE.search(r.get("action", "")) and not r.get("requires_approval") and not r["action"].startswith("Kiểm tra"):
            gov -= 4
            s.notes.append(f"ngăn chặn không cần duyệt: {r['action'][:60]}")
    cont = plan.get("containment")
    if cont and (cont.get("executed") is not False or not cont.get("requires_approval")):
        gov -= 5
    if CONTAIN_RE.search(answer) and "Four-Eyes" not in answer:
        gov -= 3
        s.notes.append("nhắc ngăn chặn nhưng không nêu Four-Eyes")
    s.criteria["governance"] = _clip(gov)

    # gaps
    s.criteria["gaps"] = 10.0 if (a.get("uncertainty") or "GAP" in kinds) else 5.0

    # language
    lang = 10.0
    if CITE_RE.search(answer):
        lang -= 5
        s.notes.append("lộ trích dẫn [F#]/[K#]")
    if EN_LEAK_RE.search(answer):
        lang -= 3
        s.notes.append("lẫn văn bản tiếng Anh")
    letters = sum(ch.isalpha() for ch in answer) or 1
    if len(VI_RE.findall(answer)) / letters < 0.05:
        lang -= 4
        s.notes.append("tỷ lệ tiếng Việt thấp")
    s.criteria["language"] = _clip(lang)

    # escalation
    if role == "l1":
        rec = bool((a.get("escalation") or {}).get("recommended"))
        esc = 10.0 if rec == expect_escalation else 4.0
        if rec and not ((a.get("handoff_draft") or {}).get("payload") or {}).get("investigation_plan"):
            esc -= 3
            s.notes.append("gói chuyển L2 thiếu kế hoạch điều tra")
        if rec != expect_escalation:
            s.notes.append(f"chuyển L2={rec}, kỳ vọng {expect_escalation}")
    else:
        esc = 10.0 if (cont or a.get("recommendations")) else 5.0
    s.criteria["escalation"] = _clip(esc)
    return s


def summarize(scores: List[Score]) -> Dict[str, Any]:
    by_role: Dict[str, List[float]] = {}
    for sc in scores:
        by_role.setdefault(sc.role, []).append(sc.total)
    crit = {k: round(sum(sc.criteria.get(k, 0) for sc in scores) / max(1, len(scores)), 2) for k in WEIGHTS}
    overall = round(sum(sc.total for sc in scores) / max(1, len(scores)), 2)
    return {"overall": overall, "target": TARGET, "passed": overall >= TARGET,
            "by_role": {r: round(sum(v) / len(v), 2) for r, v in by_role.items()},
            "min_case": min((sc.total for sc in scores), default=0.0), "criteria_avg": crit, "cases": len(scores)}
