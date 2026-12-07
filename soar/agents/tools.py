"""
soar/agents/tools.py — governed, read-only tools of the role agents (ADR-48).

Permission engine: a call runs only when (1) the tool belongs to the caller's agent profile AND (2) the caller holds
the tool's own permission (the same permission the console screen uses). Denials are returned and audited, never
raised past the runtime. Every handler reads live stores (recommendations, durable queue, IAM, audit, AI usage,
playbook registry, Hybrid RAG indexes); none of them changes state or contacts Wazuh.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import re
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as _FutureTimeout
from dataclasses import dataclass, field
from datetime import timedelta, datetime, timezone
from typing import Any, Callable, Dict, Iterable, List, Optional, Set, Tuple

from soar.tool_registry import redact_secrets

logger = logging.getLogger("soar.agents.tools")
_EXECUTOR = ThreadPoolExecutor(max_workers=4, thread_name_prefix="soar-agent-tool")
_ID_RE = re.compile(r"^[A-Za-z0-9._:\-]{1,200}$")
MAX_OUTPUT_BYTES = 48_000
RECENT_WINDOW = 500  # recommendations scanned for correlation / summaries


class ToolUnavailable(RuntimeError):
    """A backend the tool needs is not reachable/configured — reported, never hidden."""


@dataclass
class Ports:
    """What the tools may read. Built by the API from the running service; tests pass their own."""
    recommendation_store: Any
    live_only: bool = True
    queue: Any = None
    allow_live_graph: bool = False


@dataclass(frozen=True)
class ToolSpec:
    name: str
    permission: str
    description: str
    params: Dict[str, str]
    handler: Callable[..., Dict[str, Any]]
    timeout_s: float = 8.0
    required: tuple = ()


@dataclass
class ToolResult:
    tool: str
    status: str  # SUCCESS / ERROR / DENIED / UNAVAILABLE
    output: Optional[Dict[str, Any]] = None
    error: Optional[str] = None
    duration_ms: float = 0.0
    arguments: Dict[str, Any] = field(default_factory=dict)
    ref: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {"ref": self.ref, "tool": self.tool, "status": self.status, "arguments": self.arguments,
                "error": self.error, "duration_ms": self.duration_ms, "output": self.output}


# ── helpers ───────────────────────────────────────────────────────────────────────────────────────────────────────

def _now() -> datetime:
    return datetime.now(timezone.utc)


def _clean_id(value: Any, name: str) -> str:
    v = str(value or "").strip()
    if not _ID_RE.match(v):
        raise ValueError(f"invalid {name}")
    return v


def _ip(value: Any) -> Optional[str]:
    try:
        return str(ipaddress.ip_address(str(value).strip())) if value not in (None, "") else None
    except ValueError:
        return None


def _entities(rec: Dict[str, Any]) -> Dict[str, Any]:
    from soar.incident_correlation import extract_alert
    a = extract_alert(rec)
    return {"alert_id": a.alert_id, "timestamp": a.ts, "severity": a.severity, "rule_id": a.rule_id,
            "description": a.description, "src_ip": a.entities.get("src_ip"), "host": a.entities.get("host"),
            "user": a.entities.get("user"), "tactics": a.tactics, "techniques": a.techniques,
            "source_mode": a.source_mode}


_CN_RE = re.compile(r"^\s*CN=([^,]+)", re.I)


def _detection(rec: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """AGENT-02: what the detection itself says, read from the persisted raw event: rule groups, the Windows actor /
    object / member of the event, and — for a lab rule — the partner's detection contract (scenario, category, the
    techniques the rule is meant to detect). Contract techniques are what the rule is FOR, never MITRE observed in the
    telemetry; the analytics keep them as hypotheses."""
    src = rec.get("source_alert") if isinstance(rec.get("source_alert"), dict) else rec
    raw = src.get("raw_event") if isinstance(src.get("raw_event"), dict) else {}
    if isinstance(raw.get("alert"), dict):
        raw = raw["alert"]
    if not raw:
        return None
    rule = raw.get("rule") if isinstance(raw.get("rule"), dict) else {}
    groups = rule.get("groups") or []
    groups = [str(g).strip().lower() for g in ([groups] if isinstance(groups, str) else groups) if str(g).strip()]
    data = raw.get("data") if isinstance(raw.get("data"), dict) else {}
    win = data.get("win") if isinstance(data.get("win"), dict) else {}
    ev = win.get("eventdata") if isinstance(win.get("eventdata"), dict) else {}
    sysd = win.get("system") if isinstance(win.get("system"), dict) else {}

    def clean(v: Any) -> Optional[str]:
        s = str(v or "").strip()
        m = _CN_RE.match(s)
        s = (m.group(1) if m else s).strip()[:120]
        return s if s and s not in ("-", "unknown", "N/A") else None

    out: Dict[str, Any] = {"groups": groups[:12], "event_id": clean(sysd.get("eventID")),
                           "actor": clean(ev.get("subjectUserName")), "object": clean(ev.get("targetUserName")),
                           "member": clean(ev.get("memberName"))}
    # AGENT-03: the request of a web alert (path + query = the payload under investigation) and its HTTP status
    url = str(data.get("url") or data.get("url_path") or src.get("url_path") or "").strip()
    if url:
        out["url"] = url[:240]
    status = str(data.get("id") or data.get("status") or src.get("http_status") or "").strip()
    if status.isdigit() and len(status) == 3:
        out["http_status"] = status
    ua = str(data.get("user_agent") or src.get("user_agent") or "").strip()
    if ua:
        out["user_agent"] = ua[:120]
    try:
        from soar.detection_catalog import match_detection
        det = match_detection(raw)
    except Exception:
        det = None
    if det:
        out["contract"] = {"scenario": det.scenario, "attack_type": det.attack_type, "category": det.category,
                           "mitre": list(det.mitre)[:4], "playbook": det.playbook_id}
    return {k: v for k, v in out.items() if v not in (None, [], "")} or None


def _approval(rec: Dict[str, Any]) -> Dict[str, Any]:
    from soar.approval_store import effective_approval_status
    appr = rec.get("approval") or (rec.get("analyst_review") or {}).get("approval") or {}
    if not isinstance(appr, dict) or not appr:
        return {}
    return {"approval_id": appr.get("approval_id"), "status": effective_approval_status(appr),
            "action": appr.get("action"), "target": appr.get("target"), "requested_by": appr.get("requested_by"),
            "decided_by": appr.get("decided_by") or appr.get("approver"), "expires_at": appr.get("expires_at"),
            "executed": False}


def _recent(ports: Ports, limit: int = RECENT_WINDOW) -> List[Dict[str, Any]]:
    store = ports.recommendation_store
    kw = {"limit": limit, "summary": True}
    if ports.live_only:
        kw["source_mode"] = "live"
    try:
        return store.list_recommendations(**kw)
    except TypeError:
        kw.pop("summary", None)
        return store.list_recommendations(**kw)


def _find(ports: Ports, alert_id: str) -> Optional[Dict[str, Any]]:
    store = ports.recommendation_store
    rec = store.get_by_alert_id(alert_id) or store.get_recommendation(alert_id)
    if rec and ports.live_only and str(rec.get("source_mode") or "").lower() != "live":
        return None  # LIVE-01: the agent sees what the console shows
    return rec


# ── alert tools (L1/L2) ──────────────────────────────────────────────────────────────────────────────────────────

def t_alert_get(ports: Ports, alert_id: str) -> Dict[str, Any]:
    aid = _clean_id(alert_id, "alert_id")
    rec = _find(ports, aid)
    if not rec:
        return {"alert_id": aid, "found": False}
    ent = _entities(rec)
    analysis = rec.get("analysis") or {}
    result = analysis.get("result") if isinstance(analysis, dict) else None
    hybrid = rec.get("hybrid_rag") or {}
    evidence = rec.get("evidence") or []
    cats = Counter(((e.get("metadata") or {}).get("evidence_category") or e.get("evidence_category") or "UNCLASSIFIED")
                   for e in evidence if isinstance(e, dict))
    return {
        "found": True, "alert_id": rec.get("alert_id"), "recommendation_id": rec.get("recommendation_id"),
        "fingerprint": rec.get("fingerprint"), "status": rec.get("status"), "severity": rec.get("severity"),
        "attack_type": rec.get("attack_type"), "domain": rec.get("domain"), "risk_score": rec.get("risk_score"),
        "pipeline_confidence": rec.get("confidence"), "summary": str(rec.get("summary") or "")[:600],
        "source_mode": rec.get("source_mode"), "created_at": rec.get("created_at"),
        "timestamp": (ent["timestamp"].isoformat() if hasattr(ent["timestamp"], "isoformat") else ent["timestamp"]),
        "rule_id": ent["rule_id"], "rule_description": ent["description"], "src_ip": ent["src_ip"],
        "host": ent["host"], "user": ent["user"], "tactics": ent["tactics"], "techniques": ent["techniques"],
        "recommended_action": rec.get("recommended_action") or ((rec.get("proposed_actions") or [{}])[0] or {}).get("action"),
        "ai_mode": rec.get("ai_mode"), "ai_status": (result or {}).get("status") if isinstance(result, dict) else None,
        "ai_classification": (result or {}).get("classification") if isinstance(result, dict) else None,
        "rag_status": hybrid.get("status") if isinstance(hybrid, dict) else None,
        "prompt_injection_flags": len((hybrid or {}).get("flagged_prompt_injection") or []) if isinstance(hybrid, dict) else 0,
        "evidence_count": len(evidence), "evidence_categories": dict(cats),
        "evidence_titles": [str(e.get("title") or e.get("entity_value") or "")[:120] for e in evidence[:6] if isinstance(e, dict)],
        "approval": _approval(rec), "detection": _detection(rec),
        "analyst_status_history": [
            {"status": h.get("status"), "by": h.get("reviewed_by") or h.get("by"), "note": str(h.get("decision_note") or "")[:160]}
            for h in ((rec.get("analyst_review") or {}).get("history") or [])[-5:] if isinstance(h, dict)],
    }


def t_alert_related(ports: Ports, alert_id: str, window_hours: int = 24) -> Dict[str, Any]:
    aid = _clean_id(alert_id, "alert_id")
    rec = _find(ports, aid)
    if not rec:
        return {"alert_id": aid, "found": False, "related": []}
    me = _entities(rec)
    hours = max(1, min(int(window_hours or 24), 168))
    rows = _recent(ports)
    same_ip, same_host, same_rule, dismissed_same, dup = [], [], [], [], []
    for r in rows:
        if r.get("alert_id") == me["alert_id"]:
            continue
        e = _entities(r)
        if me["timestamp"] and e["timestamp"] and abs(me["timestamp"] - e["timestamp"]) > hours * 3600:
            continue
        item = {"alert_id": e["alert_id"], "severity": e["severity"], "rule_id": e["rule_id"], "status": r.get("status"),
                "timestamp": datetime.fromtimestamp(e["timestamp"], timezone.utc).isoformat() if e["timestamp"] else None}
        if rec.get("fingerprint") and r.get("fingerprint") == rec.get("fingerprint"):
            dup.append(item)
        if me["src_ip"] and e["src_ip"] == me["src_ip"]:
            same_ip.append(item)
            if me["rule_id"] and e["rule_id"] == me["rule_id"] and str(r.get("status") or "").upper() == "DISMISSED":
                dismissed_same.append(item)
        if me["host"] and e["host"] == me["host"]:
            same_host.append(item)
        if me["rule_id"] and e["rule_id"] == me["rule_id"]:
            same_rule.append(item)
    return {"found": True, "alert_id": me["alert_id"], "window_hours": hours, "scanned": len(rows),
            "src_ip": me["src_ip"], "host": me["host"], "rule_id": me["rule_id"],
            "same_src_ip": same_ip[:20], "same_src_ip_count": len(same_ip),
            "same_host": same_host[:20], "same_host_count": len(same_host),
            "same_rule_count": len(same_rule), "duplicates": dup[:10],
            "dismissed_same_rule_and_ip": dismissed_same[:10]}


def t_top_sources(ports: Ports, days: int = 7, limit: int = 10) -> Dict[str, Any]:
    """ASK-01: which source IPs produced the most alerts in the last `days` (live data when the console is live-only).
    Read-only aggregation of persisted alerts; no external lookup."""
    days = max(1, min(int(days or 7), 90))
    limit = max(1, min(int(limit or 10), 25))
    since = _now() - timedelta(days=days)
    groups: Dict[str, Dict[str, Any]] = {}
    total = no_ip = 0
    for r in _recent(ports, limit=2000):
        try:
            created = datetime.fromisoformat(str(r.get("created_at")).replace("Z", "+00:00"))
        except ValueError:
            continue
        if created.tzinfo is None:
            created = created.replace(tzinfo=timezone.utc)
        if created < since:
            continue
        total += 1
        e = _entities(r)
        ip = str(e.get("src_ip") or "").strip()
        if not ip or ip.lower() == "unknown":
            no_ip += 1
            continue
        g = groups.setdefault(ip, {"src_ip": ip, "alerts": 0, "severity": Counter(), "rules": Counter(),
                                   "hosts": Counter(), "attack_types": Counter(), "open": 0,
                                   "first_seen": r.get("created_at"), "last_seen": r.get("created_at")})
        g["alerts"] += 1
        g["severity"][str(r.get("severity") or "UNKNOWN").upper()] += 1
        if e.get("rule_id"):
            g["rules"][str(e["rule_id"])] += 1
        if e.get("host"):
            g["hosts"][str(e["host"])] += 1
        if r.get("attack_type"):
            g["attack_types"][str(r["attack_type"])[:60]] += 1
        if str(r.get("status") or "NEW").upper() in ("NEW", "ACKNOWLEDGED", "IN_REVIEW", "ESCALATED"):
            g["open"] += 1
        g["first_seen"] = min(g["first_seen"], r.get("created_at"))
        g["last_seen"] = max(g["last_seen"], r.get("created_at"))
    weight = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
    ranked = sorted(groups.values(), key=lambda g: (g["alerts"], sum(weight.get(k, 0) * v for k, v in g["severity"].items())),
                    reverse=True)[:limit]
    out = []
    for g in ranked:
        out.append({"src_ip": g["src_ip"], "alerts": g["alerts"], "open": g["open"], "severity": dict(g["severity"]),
                    "top_rules": [k for k, _ in g["rules"].most_common(3)],
                    "targets": [k for k, _ in g["hosts"].most_common(3)],
                    "attack_types": [k for k, _ in g["attack_types"].most_common(2)],
                    "first_seen": g["first_seen"], "last_seen": g["last_seen"]})
    return {"days": days, "live_only": ports.live_only, "alerts_in_window": total, "alerts_without_source_ip": no_ip,
            "distinct_sources": len(groups), "top_sources": out}


def t_queue_summary(ports: Ports) -> Dict[str, Any]:
    rows = _recent(ports)
    today = _now().date()
    by_status, by_sev = Counter(), Counter()
    backlog = new_today = 0
    open_high = []
    for r in rows:
        st = str(r.get("status") or "NEW").upper()
        by_status[st] += 1
        by_sev[str(r.get("severity") or "UNKNOWN").upper()] += 1
        try:
            d = datetime.fromisoformat(str(r.get("created_at")).replace("Z", "+00:00")).date()
        except ValueError:
            d = None
        if st == "NEW":
            if d == today:
                new_today += 1
            else:
                backlog += 1
        if st in ("NEW", "ACKNOWLEDGED", "IN_REVIEW") and str(r.get("severity") or "").upper() in ("HIGH", "CRITICAL"):
            open_high.append({"alert_id": r.get("alert_id"), "severity": r.get("severity"), "status": st,
                              "created_at": r.get("created_at"), "attack_type": r.get("attack_type")})
    return {"scanned": len(rows), "live_only": ports.live_only, "by_status": dict(by_status), "by_severity": dict(by_sev),
            "new_today": new_today, "backlog": backlog, "open_high_or_critical": open_high[:15],
            "open_high_or_critical_count": len(open_high)}


def t_incident_correlate(ports: Ports, alert_id: str) -> Dict[str, Any]:
    from soar.incident_correlation import correlate_alerts
    aid = _clean_id(alert_id, "alert_id")
    rec = _find(ports, aid)
    if not rec:
        return {"alert_id": aid, "found": False}
    rows = _recent(ports)
    if not any(r.get("alert_id") == rec.get("alert_id") for r in rows):
        rows = [rec] + rows
    out = correlate_alerts(rows)
    for inc in out.get("incidents", []):
        if rec.get("alert_id") in inc.get("alert_ids", []):
            inc = dict(inc)
            inc["timeline"] = inc.get("timeline", [])[:40]
            inc["links"] = inc.get("links", [])[:40]
            return {"found": True, "alert_id": rec.get("alert_id"), "incident": inc, "summary": out.get("summary")}
    return {"found": True, "alert_id": rec.get("alert_id"), "incident": None, "summary": out.get("summary")}


def t_approval_of_alert(ports: Ports, alert_id: str) -> Dict[str, Any]:
    aid = _clean_id(alert_id, "alert_id")
    rec = _find(ports, aid)
    if not rec:
        return {"alert_id": aid, "found": False}
    ex = (rec.get("analyst_review") or {}).get("response_execution")
    return {"found": True, "alert_id": rec.get("alert_id"), "approval": _approval(rec),
            "response_execution": {k: ex.get(k) for k in ("state", "agent_id", "ip", "reason", "error", "submitted_at")}
            if isinstance(ex, dict) else None,
            "rule": "Four-Eyes: the requester never decides; decisions only through /api/v1/approvals/{id}/decision"}


_DQL_UNSAFE = re.compile(r"[\x00-\x1f]")


def _dq(value: Any) -> Optional[str]:
    """A value quoted for a DQL phrase: backslash and double quote escaped; control characters refused (QA-L2-4)."""
    v = str(value or "")
    if not v or _DQL_UNSAFE.search(v) or len(v) > 200:
        return None
    return '"' + v.replace("\\", "\\\\").replace('"', '\\"') + '"'


def t_hunt_hypotheses(ports: Ports, alert_id: str) -> Dict[str, Any]:
    """Deterministic hunting hypotheses and Wazuh/OpenSearch DQL queries built ONLY from the alert's own entities."""
    aid = _clean_id(alert_id, "alert_id")
    rec = _find(ports, aid)
    if not rec:
        return {"alert_id": aid, "found": False}
    e = _entities(rec)
    hyps: List[Dict[str, Any]] = []
    ip, host, user = (_dq(_ip(e["src_ip"])) if e["src_ip"] else None), _dq(e["host"]), _dq(e["user"])
    if ip:
        scope = f"{ip} and not agent.name:{host}" if host else ip
        hyps.append({"hypothesis": f"Nguồn {e['src_ip']} đã chạm tới host khác ngoài {e['host'] or 'host hiện tại'}",
                     "query": f"data.srcip:{scope}",
                     "validates": "phạm vi ảnh hưởng (scope) của nguồn tấn công", "basis": "src_ip của alert"})
        hyps.append({"hypothesis": f"Có đăng nhập thành công từ {e['src_ip']} sau chuỗi thất bại",
                     "query": f"data.srcip:{ip} and rule.groups:(authentication_success)",
                     "validates": "brute force có thành công hay không", "basis": "src_ip của alert"})
    if user:
        hyps.append({"hypothesis": f"Tài khoản {e['user']} được dùng trên nhiều host trong 24h",
                     "query": f"(data.srcuser:{user} or data.dstuser:{user} or data.win.eventdata.targetUserName:{user})",
                     "validates": "tương quan danh tính (identity)", "basis": "user của alert"})
    if host:
        hyps.append({"hypothesis": f"Host {e['host']} có tiến trình hoặc dịch vụ mới bất thường quanh thời điểm alert",
                     "query": f"agent.name:{host} and rule.groups:(process_creation or service_installed or syscheck)",
                     "validates": "dấu hiệu thực thi/persistence (chưa có bằng chứng — cần xác minh)",
                     "basis": "host của alert"})
    for t in e["techniques"][:3]:
        if re.match(r"^T\d{4}(\.\d{3})?$", str(t)):
            hyps.append({"hypothesis": f"Kỹ thuật {t} xuất hiện ở alert khác trong cùng khung thời gian",
                         "query": f'rule.mitre.id:"{t}"', "validates": "chiến dịch rộng hơn", "basis": "MITRE do rule gắn"})
    return {"found": True, "alert_id": e["alert_id"], "hypotheses": hyps,
            "note": "Giả thuyết cần kiểm chứng; truy vấn chạy trên Wazuh Dashboard/Indexer bởi analyst, agent không tự chạy."}


# ── deep investigation trace (TRACE-01) ──────────────────────────────────────────────────────────────────────────

TRACE_MAX_ALERTS = 150     # alerts kept in one trace (earliest first); the rest are counted
TRACE_HUB_LIMIT = 25       # an entity seen in more alerts than this is a hub: recorded, never pivoted through
TRACE_SCAN = 2000          # persisted alerts scanned (same bound as alert.top_sources)
_TRACE_QUERY_FIELDS = {"src_ip": ("data.srcip",), "host": ("agent.name",),
                       "user": ("data.srcuser", "data.dstuser", "data.win.eventdata.targetUserName")}


def _iso_ts(ts: Optional[float]) -> Optional[str]:
    return datetime.fromtimestamp(ts, timezone.utc).isoformat() if ts else None


def t_investigation_trace(ports: Ports, alert_id: str, hops: int = 2, window_hours: int = 72) -> Dict[str, Any]:
    """TRACE-01: multi-hop entity pivot from one alert over persisted alerts (breadth-first, read-only).

    Hop 1 = alerts sharing the seed's src_ip / host / user; hop n+1 = alerts sharing an entity first discovered at hop n.
    Every link names the entity it went through and how many entity types the reached alert shares with what was
    already traced (`link_strength` strong ≥ 2, weak = 1 — a single shared IP may be NAT or a scanner). Hub entities
    (more than TRACE_HUB_LIMIT alerts) are recorded but not pivoted through, so one busy WAF host cannot pull the whole
    store into the trace. The kill chain lists only tactics that detections reported; nothing is inferred."""
    from soar.incident_correlation import TACTIC_ORDER, extract_alert
    aid = _clean_id(alert_id, "alert_id")
    rec = _find(ports, aid)
    if not rec:
        return {"alert_id": aid, "found": False}
    hops = max(1, min(int(hops or 2), 3))
    hours = max(1, min(int(window_hours or 72), 168))
    rows = _recent(ports, limit=TRACE_SCAN)
    if not any(r.get("alert_id") == rec.get("alert_id") for r in rows):
        rows = [rec] + rows
    seed = extract_alert(rec)
    status_of = {str(r.get("alert_id")): str(r.get("status") or "NEW").upper() for r in rows}
    status_of.setdefault(seed.alert_id, str(rec.get("status") or "NEW").upper())
    alerts, untimed, seen_ids = [], 0, set()
    for i, r in enumerate(rows):
        a = extract_alert(r, i)
        if a.alert_id in seen_ids:
            continue
        seen_ids.add(a.alert_id)
        if a.alert_id != seed.alert_id:
            if not a.ts or not seed.ts:
                untimed += 1
                continue
            if abs(a.ts - seed.ts) > hours * 3600:
                continue
        alerts.append(a)
    by_id = {a.alert_id: a for a in alerts}
    index: Dict[Tuple[str, str], List[str]] = {}
    for a in alerts:
        for typ, val in a.entities.items():
            index.setdefault((typ, val), []).append(a.alert_id)

    traced: Dict[str, Dict[str, Any]] = {seed.alert_id: {"hop": 0, "via": None, "from_alert": None, "shared": [],
                                                         "link_strength": "seed"}}
    known: Dict[Tuple[str, str], Dict[str, Any]] = {(t, v): {"hop": 0, "discovered_by": seed.alert_id}
                                                    for t, v in seed.entities.items()}
    hubs: Dict[Tuple[str, str], int] = {}
    frontier = list(known)
    truncated = 0
    for hop in range(1, hops + 1):
        nxt: List[Tuple[str, str]] = []
        for ent in frontier:
            members = index.get(ent, [])
            if len(members) > TRACE_HUB_LIMIT:
                hubs[ent] = len(members)
                continue
            for mid in members:
                if mid in traced:
                    continue
                if len(traced) >= TRACE_MAX_ALERTS:
                    truncated += 1
                    continue
                a = by_id[mid]
                shared = sorted(t for t, v in a.entities.items() if (t, v) in known)
                traced[mid] = {"hop": hop, "via": {"type": ent[0], "value": ent[1]},
                               "from_alert": known[ent]["discovered_by"], "shared": shared,
                               "link_strength": "strong" if len(shared) >= 2 else "weak"}
                for t, v in a.entities.items():
                    if (t, v) not in known:
                        known[(t, v)] = {"hop": hop, "discovered_by": mid}
                        nxt.append((t, v))
        frontier = nxt
        if not frontier:
            break

    members = sorted((by_id[i] for i in traced), key=lambda a: (a.ts or float("inf"), a.alert_id))
    sev_rank = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
    timeline, stages, hosts = [], {}, {}
    for a in members:
        t = traced[a.alert_id]
        timeline.append({"alert_id": a.alert_id, "timestamp": _iso_ts(a.ts), "hop": t["hop"], "via": t["via"],
                         "link_strength": t["link_strength"], "severity": a.severity, "rule_id": a.rule_id,
                         "description": a.description[:160], "tactics": a.tactics, "techniques": a.techniques[:5],
                         "status": status_of.get(a.alert_id), **{k: a.entities.get(k) for k in ("src_ip", "host", "user")}})
        for tac in a.tactics:
            s = stages.setdefault(tac, {"tactic": tac, "first_seen": a.ts, "alert_ids": [], "hosts": set()})
            if a.ts and (not s["first_seen"] or a.ts < s["first_seen"]):
                s["first_seen"] = a.ts
            if len(s["alert_ids"]) < 5:
                s["alert_ids"].append(a.alert_id)
            if a.entities.get("host"):
                s["hosts"].add(a.entities["host"])
        h = a.entities.get("host")
        if h:
            e = hosts.setdefault(h, {"host": h, "alerts": 0, "max_severity": "UNKNOWN", "tactics": set(),
                                     "sources": set(), "first_hop": t["hop"], "first_seen": a.ts})
            e["alerts"] += 1
            if sev_rank.get(a.severity, 0) > sev_rank.get(e["max_severity"], 0):
                e["max_severity"] = a.severity
            e["tactics"].update(a.tactics)
            if a.entities.get("src_ip"):
                e["sources"].add(a.entities["src_ip"])
            e["first_hop"] = min(e["first_hop"], t["hop"])
            if a.ts and (not e["first_seen"] or a.ts < e["first_seen"]):
                e["first_seen"] = a.ts
    order = {name: i for i, name in enumerate(TACTIC_ORDER)}
    chain = sorted(stages.values(), key=lambda s: (s["first_seen"] or float("inf"), order.get(s["tactic"], 99)))
    idx = [order.get(s["tactic"], 99) for s in chain]
    timed = [a for a in members if a.ts]
    first, last = (timed[0], timed[-1]) if timed else (None, None)
    pivots = [{"hop": traced[a.alert_id]["hop"], "via": traced[a.alert_id]["via"], "alert_id": a.alert_id,
               "from_alert": traced[a.alert_id]["from_alert"], "link_strength": traced[a.alert_id]["link_strength"],
               "new_entities": [{"type": t, "value": v} for (t, v), k in known.items()
                                if k["discovered_by"] == a.alert_id and k["hop"] > 0]}
              for a in members if traced[a.alert_id]["hop"] > 0]
    pivots = [p for p in pivots if p["new_entities"]][:30]
    queries = []
    for (typ, val), k in sorted(known.items(), key=lambda kv: kv[1]["hop"]):
        if k["hop"] == 0:
            continue
        q = _dq(_ip(val) if typ == "src_ip" else val)
        if q:
            queries.append({"entity": {"type": typ, "value": val}, "hop": k["hop"],
                            "query": " or ".join(f"{fld}:{q}" for fld in _TRACE_QUERY_FIELDS[typ]),
                            "purpose": "mở rộng phạm vi: thực thể mới tìm thấy khi truy vết (cần kiểm chứng trên Wazuh)"})
    limitations = []
    if not seed.ts:
        limitations.append("alert gốc không có thời gian nên không xác định được khung thời gian để truy vết")
    elif untimed:
        limitations.append(f"{untimed} alert không có thời gian nên không được xét")
    if hubs:
        limitations.append("thực thể quá phổ biến không được dùng để truy vết tiếp: "
                           + ", ".join(f"{t} {v} ({n} alert)" for (t, v), n in list(hubs.items())[:4]))
    if truncated:
        limitations.append(f"đã dừng ở {TRACE_MAX_ALERTS} alert; {truncated} alert liên kết khác chưa được đưa vào")
    if len(rows) >= TRACE_SCAN:
        limitations.append(f"chỉ quét {TRACE_SCAN} alert gần nhất")
    return {
        "found": True, "alert_id": seed.alert_id, "hops": hops, "window_hours": hours, "scanned": len(rows),
        "seed_entities": dict(seed.entities),
        "alerts_traced": len(members), "max_hop_reached": max((t["hop"] for t in traced.values()), default=0),
        "weak_links": sum(1 for t in traced.values() if t["link_strength"] == "weak"),
        "entities": [{"type": t, "value": v, "hop": k["hop"], "discovered_by": k["discovered_by"],
                      "alerts": len(index.get((t, v), [])), "hub": (t, v) in hubs}
                     for (t, v), k in sorted(known.items(), key=lambda kv: (kv[1]["hop"], kv[0]))][:60],
        "pivots": pivots,
        "kill_chain": [{"tactic": s["tactic"], "first_seen": _iso_ts(s["first_seen"]), "alert_ids": s["alert_ids"],
                        "hosts": sorted(s["hosts"])[:6]} for s in chain],
        "chain_in_attack_order": len(idx) >= 2 and idx == sorted(idx),
        "hosts": [{**{k: v for k, v in h.items() if k not in ("tactics", "sources", "first_seen")},
                   "tactics": sorted(h["tactics"]), "sources": sorted(h["sources"])[:6],
                   "first_seen": _iso_ts(h["first_seen"])}
                  for h in sorted(hosts.values(), key=lambda h: (h["first_hop"], -h["alerts"]))][:20],
        "earliest": {"alert_id": first.alert_id, "timestamp": _iso_ts(first.ts), "host": first.entities.get("host"),
                     "src_ip": first.entities.get("src_ip"), "rule_id": first.rule_id} if first else None,
        "span_seconds": int(last.ts - first.ts) if first and last else 0,
        "open_alerts": sum(1 for a in members if status_of.get(a.alert_id) in ("NEW", "ACKNOWLEDGED", "IN_REVIEW", "ESCALATED")),
        "dismissed_alerts": sum(1 for a in members if status_of.get(a.alert_id) == "DISMISSED"),
        "timeline": timeline[:60],
        "follow_up_queries": queries[:12],
        "limitations": limitations,
        "note": "Truy vết chỉ đọc dữ liệu alert đã lưu; liên kết là quan hệ thực thể, không phải kết luận tấn công.",
    }


# ── knowledge tools ──────────────────────────────────────────────────────────────────────────────────────────────

def _prov(ch: Any) -> Dict[str, Any]:
    p = getattr(ch, "provenance", None) or {}
    keep = ("source_name", "source", "sha256", "version", "license", "release_id", "path")
    return {k: p.get(k) for k in keep if isinstance(p, dict) and p.get(k)} or {"doc_id": getattr(ch, "doc_id", None)}


VERIFIED_CLASSES = ("operational_log", "curated_knowledge", "curated_static_mapping")


def _fused_evidence(ports: Ports, alert_id: str, lim: int) -> Optional[Dict[str, Any]]:
    """G-2 (ADR-54): the evidence the pipeline already fused for this alert (log + vector + graph, trust-ranked), with
    its evidence ids, origin, knowledge class and provenance — one evidence model shared by pipeline and agents."""
    rec = _find(ports, _clean_id(alert_id, "alert_id"))
    hyb = (rec or {}).get("hybrid_rag") if rec else None
    if not isinstance(hyb, dict) or not isinstance(hyb.get("evidence"), list) or hyb.get("status") in (None, "NOT_RUN"):
        return None
    retrievers = {}
    for r in hyb.get("retrievers") or []:
        if isinstance(r, dict) and r.get("name"):
            retrievers[str(r["name"])] = {"status": r.get("status"), "method": r.get("method"), "hits": r.get("hits")}
    results = []
    for ev in hyb["evidence"][: max(lim * 2, 8)]:
        if not isinstance(ev, dict) or not ev.get("evidence_id"):
            continue
        flagged = "prompt_injection_suspected" in (ev.get("flags") or [])
        results.append({"origin": ev.get("origin"), "id": ev.get("evidence_id"), "evidence_id": ev.get("evidence_id"),
                        "title": ev.get("title"), "text": "" if flagged else str(ev.get("content") or "")[:280],
                        "score": ev.get("final_score"), "knowledge_class": ev.get("knowledge_class"),
                        "evidence_category": ev.get("evidence_category"),
                        "verified": ev.get("knowledge_class") in VERIFIED_CLASSES and not flagged,
                        "prompt_injection_suspected": flagged, "provenance": ev.get("provenance") or {},
                        "supporting_origins": ev.get("supporting_origins") or []})
    return {"source": "pipeline_fusion", "rag_status": hyb.get("status"), "status_reasons": hyb.get("status_reasons") or [],
            "conflicts": hyb.get("conflicts") or [], "supported_mitre_ids": hyb.get("supported_mitre_ids") or [],
            "retrievers": retrievers, "results": results[:lim * 2]}


def t_knowledge_search(ports: Ports, query: str, limit: int = 4, alert_id: Optional[str] = None) -> Dict[str, Any]:
    """Evidence for the agents. With an alert: the pipeline's fused Hybrid RAG evidence (G-2). Without one (or when
    the pipeline produced none): BM25 over the governed corpus and the ChromaDB chunks, reported as such."""
    from soar.hybrid_rag import BM25Index, detect_prompt_injection, get_default_index, load_chroma_chunks
    q = str(query or "").strip()[:300]
    if not q:
        raise ValueError("query is required")
    lim = max(1, min(int(limit or 4), 6))
    if alert_id:
        fused = _fused_evidence(ports, alert_id, lim)
        if fused is not None:
            return {"query": q, **fused}
    out: Dict[str, Any] = {"query": q, "source": "governed_bm25", "retrievers": {}, "results": []}
    try:
        hits = get_default_index().search(q, k=lim)
        out["retrievers"]["bm25_governed"] = {"status": "SUCCESS", "hits": len(hits)}
        for ch, score in hits:
            flagged = bool(detect_prompt_injection(ch.text))
            out["results"].append({"origin": "bm25_governed", "id": ch.chunk_id, "title": ch.title,
                                   "text": "" if flagged else ch.text[:280], "score": round(score, 3),
                                   "knowledge_class": ch.knowledge_class, "prompt_injection_suspected": flagged,
                                   "provenance": _prov(ch)})
    except Exception as exc:
        out["retrievers"]["bm25_governed"] = {"status": "FAILED", "error": type(exc).__name__}
    try:
        chunks = load_chroma_chunks()
        if not chunks:
            out["retrievers"]["chroma_chunks"] = {"status": "EMPTY_OR_UNAVAILABLE", "hits": 0}
        else:
            hits = BM25Index(chunks).search(q, k=lim)
            out["retrievers"]["chroma_chunks"] = {"status": "SUCCESS", "hits": len(hits), "corpus": len(chunks),
                                                  "method": "lexical ranking over ChromaDB chunks (no live embedding)"}
            for ch, score in hits:
                flagged = bool(detect_prompt_injection(ch.text))
                out["results"].append({"origin": "chroma_chunks", "id": ch.chunk_id, "title": ch.title,
                                       "text": "" if flagged else ch.text[:280], "score": round(score, 3),
                                       "knowledge_class": ch.knowledge_class, "prompt_injection_suspected": flagged,
                                       "provenance": _prov(ch)})
    except Exception as exc:
        out["retrievers"]["chroma_chunks"] = {"status": "FAILED", "error": type(exc).__name__}
    return out


def t_mitre_lookup(ports: Ports, technique_id: str) -> Dict[str, Any]:
    from soar.tool_registry import bounded_tool_registry
    tid = str(technique_id or "").strip().upper()
    if not re.match(r"^T\d{4}(\.\d{3})?$", tid):
        raise ValueError("technique_id must look like T1110 or T1110.001")
    out = bounded_tool_registry._tool_read_mitre_graph(tid)
    out["graph_live"] = bool(ports.allow_live_graph)
    if ports.allow_live_graph:
        # ADR-61: the live SKG (Neo4j, READ session, fixed parameterised Cypher) adds the technique's tactics and the
        # Security-Datasets attack scenarios that use it. Only when the deployment enabled the live graph.
        from soar.knowledge_retriever import Neo4jKnowledgeRetriever
        retriever = Neo4jKnowledgeRetriever(timeout=5.0)
        try:
            techs, _, tools = retriever._query_live_neo4j(tid)
            out["graph"] = {"status": "SUCCESS", "techniques": techs[:3], "tools": tools[:8],
                            "scenarios": [{k: (str(v)[:300] if v is not None else None) for k, v in sc.items()}
                                          for sc in (getattr(retriever, "_last_scenarios", None) or [])[:3]]}
            if techs and out.get("status") == "NOT_FOUND_IN_LOCAL_MAPPING":
                out.update(status="FOUND_IN_LIVE_GRAPH", title=techs[0].get("title"),
                           tactic=", ".join(techs[0].get("tactics") or []) or None, tools=tools[:8],
                           source="neo4j_skg_live")
        except Exception as exc:
            out["graph"] = {"status": "UNAVAILABLE", "error": type(exc).__name__}
        finally:
            retriever.close()
    return out


def t_knowledge_status(ports: Ports) -> Dict[str, Any]:
    import os
    from soar.hybrid_rag import get_default_index, load_chroma_chunks
    status: Dict[str, Any] = {}
    try:
        idx = get_default_index()
        classes = Counter(c.knowledge_class for c in idx.chunks)
        status["bm25_governed"] = {"status": "READY" if idx.chunks else "EMPTY", "chunks": len(idx.chunks),
                                   "knowledge_classes": dict(classes)}
    except Exception as exc:
        status["bm25_governed"] = {"status": "FAILED", "error": type(exc).__name__}
    try:
        n = len(load_chroma_chunks())
        status["chroma"] = {"status": "READY" if n else "EMPTY_OR_UNAVAILABLE", "chunks": n}
    except Exception as exc:
        status["chroma"] = {"status": "FAILED", "error": type(exc).__name__}
    status["neo4j"] = {"configured": bool(os.getenv("NEO4J_URI")), "live_graph_enabled": bool(ports.allow_live_graph),
                       "note": "the agent never probes Neo4j; live graph is used by the pipeline when enabled"}
    return status


# ── platform / governance tools (Admin, SOAR Dev) ────────────────────────────────────────────────────────────────

def _queue(ports: Ports) -> Any:
    if ports.queue is not None:
        return ports.queue
    from soar.durable_queue import durable_queue
    return durable_queue


def t_system_health(ports: Ports) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    try:
        from soar.durable_queue import assess_queue_health
        out["queue"] = _queue(ports).get_metrics()
        out["queue_health"] = assess_queue_health(out["queue"])  # QH-01: backlog / head_blocked / stalled
    except Exception as exc:
        out["queue"] = {"status": "UNAVAILABLE", "error": type(exc).__name__}
    try:
        from soar.integration_health import integration_health
        rep = integration_health()
        out["integrations"] = [{"name": i.get("name"), "status": i.get("status"),
                                "evidence_source": i.get("evidence_source"),
                                "last_accepted_at": (i.get("ingress") or {}).get("last_accepted_at")}
                               for i in (rep.get("integrations") or [])]
    except Exception as exc:
        out["integrations"] = {"status": "UNAVAILABLE", "error": type(exc).__name__}
    try:
        from soar.model_router import model_router
        h = model_router.get_provider_health()
        g = (h or {}).get("gemini") or {}
        out["gemini"] = {"state": g.get("health_state") or g.get("status"), "configured": bool(g)}
    except Exception as exc:
        out["gemini"] = {"status": "UNAVAILABLE", "error": type(exc).__name__}
    return out


def t_approvals_overview(ports: Ports) -> Dict[str, Any]:
    rows = _recent(ports)
    by_status: Counter = Counter()
    expiring, self_decided = [], []
    now = _now()
    for r in rows:
        a = _approval(r)
        if not a:
            continue
        by_status[a["status"]] += 1
        if a["status"] == "PENDING" and a.get("expires_at"):
            try:
                left = (datetime.fromisoformat(str(a["expires_at"]).replace("Z", "+00:00")) - now).total_seconds()
                if left < 6 * 3600:
                    expiring.append({"approval_id": a["approval_id"], "alert_id": r.get("alert_id"),
                                     "expires_in_minutes": round(left / 60)})
            except ValueError:
                pass
        if a.get("decided_by") and a.get("requested_by") and a["decided_by"] == a["requested_by"]:
            self_decided.append(a["approval_id"])
    return {"scanned": len(rows), "by_status": dict(by_status), "pending_expiring_6h": expiring[:20],
            "four_eyes_violations": self_decided, "executed_true": 0,
            "note": "decisions are taken by L2 in Response Approvals; the agent never decides"}


def t_iam_users(ports: Ports) -> Dict[str, Any]:
    from soar.iam.db import get_iam_db
    from soar.iam.models import User
    with get_iam_db() as db:
        users = db.query(User).order_by(User.created_at.desc()).limit(200).all()
        rows = [u.to_dict(include_roles=True, include_scopes=False) for u in users]
    keep = ("username", "display_name", "status", "roles", "must_change_password", "failed_login_attempts",
            "locked_until", "last_login_at")
    users_out = [{k: r.get(k) for k in keep} for r in rows]
    roles = Counter(role for r in rows for role in (r.get("roles") or []))
    return {"total": len(rows), "by_status": dict(Counter(r.get("status") for r in rows)), "by_role": dict(roles),
            "locked_or_failing": [u for u in users_out if u["status"] != "ACTIVE" or (u["failed_login_attempts"] or 0) >= 3],
            "without_role": [u["username"] for u in users_out if not u["roles"]], "users": users_out[:50]}


def t_audit_recent(ports: Ports, limit: int = 40) -> Dict[str, Any]:
    from soar.iam.db import get_iam_db
    from soar.iam.models import IAMAuditLog
    lim = max(5, min(int(limit or 40), 100))
    with get_iam_db() as db:
        rows = db.query(IAMAuditLog).order_by(IAMAuditLog.timestamp.desc()).limit(lim).all()
        items = [{"timestamp": r.timestamp.isoformat() if r.timestamp else None, "actor": r.actor_username,
                  "action": r.action, "resource": f"{r.resource_type}:{r.resource_id or '-'}", "result": r.result}
                 for r in rows]
    return {"count": len(items), "by_result": dict(Counter(i["result"] for i in items)),
            "denied_or_failed": [i for i in items if i["result"] in ("DENIED", "FAILED")][:20],
            "by_action": dict(Counter(i["action"] for i in items).most_common(12)), "recent": items[:20]}


def t_ai_usage(ports: Ports, days: int = 7) -> Dict[str, Any]:
    from soar.ai_usage_store import usage_summary
    d = max(1, min(int(days or 7), 31))
    s = usage_summary(days=d, recent_limit=0)
    s.pop("recent", None)
    return s


def t_handoffs_inbox(ports: Ports) -> Dict[str, Any]:
    from soar.agents.store import AgentStore
    items = AgentStore().list_handoffs(to_profile="admin", status="OPEN", limit=20)
    return {"open": len(items), "items": [{k: h.get(k) for k in ("id", "kind", "from_profile", "title", "created_by",
                                                                  "created_at", "alert_id")} for h in items]}


def t_playbooks_registry(ports: Ports) -> Dict[str, Any]:
    from soar.governance.playbook_registry import repository_playbooks, validate_playbook_yaml
    items = []
    for pb in repository_playbooks():
        ok, errors, _ = validate_playbook_yaml(pb.get("content_yaml") or "", expected_id=pb.get("playbook_id"))
        items.append({"playbook_id": pb.get("playbook_id"), "lifecycle": pb.get("lifecycle"),
                      "classification": pb.get("classification"), "valid": bool(ok), "errors": list(errors)[:5]})
    return {"total": len(items), "invalid": [i for i in items if not i["valid"]],
            "by_lifecycle": dict(Counter(i["lifecycle"] for i in items)), "playbooks": items[:60]}


def t_pipeline_status(ports: Ports) -> Dict[str, Any]:
    from soar.durable_queue import assess_queue_health
    q = _queue(ports)
    metrics = q.get_metrics()
    dlq: List[Dict[str, Any]] = []
    status, err = "OK", None
    try:
        for item in q.list_dead_letter_items(limit=20):
            reason = item.get("error") or item.get("last_error")  # QueueItem.to_dict() names it "error" (QA-SOAR-1)
            dlq.append({"ingress_id": item.get("ingress_id"), "source": item.get("source"),
                        "attempts": item.get("attempts"), "reason": str(reason or "")[:200] or None,
                        "updated_at": item.get("updated_at")})
    except Exception as exc:  # a failed listing is not a DLQ item (QA-SOAR-2)
        status, err = "UNAVAILABLE", type(exc).__name__
    reasons = Counter(str(d["reason"])[:80] for d in dlq if d.get("reason"))
    return {"queue": metrics, "queue_health": assess_queue_health(metrics), "dead_letters": dlq,
            "dead_letter_reasons": dict(reasons),
            "dead_letters_status": status, "dead_letters_error": err}


def t_tool_catalog(ports: Ports) -> Dict[str, Any]:
    from soar.agents.profiles import PROFILES
    return {"tools": [{"name": s.name, "permission": s.permission, "description": s.description,
                       "profiles": sorted(p for p, prof in PROFILES.items() if s.name in prof.tools)}
                      for s in TOOLS.values()],
            "invariants": ["read-only handlers", "tool permission checked per caller", "no Wazuh/EDR call",
                           "outputs redacted and bounded", "every call persisted with status"]}


TOOLS: Dict[str, ToolSpec] = {s.name: s for s in [
    ToolSpec("alert.get", "alert.view", "Chi tiết alert đã chuẩn hoá (live)", {"alert_id": "str"}, t_alert_get,
             required=("alert_id",)),
    ToolSpec("alert.related", "alert.view", "Alert cùng IP/host/rule, trùng lặp, đã bỏ qua trước đó",
             {"alert_id": "str", "window_hours": "int"}, t_alert_related, required=("alert_id",)),
    ToolSpec("alert.top_sources", "alert.view", "IP nguồn có nhiều alert nhất trong N ngày (mức độ, rule, mục tiêu)",
             {"days": "int", "limit": "int"}, t_top_sources),
    ToolSpec("alert.queue_summary", "alert.view", "Tổng quan hàng đợi (mới hôm nay, tồn đọng, mức độ)", {},
             t_queue_summary),
    ToolSpec("incident.correlate", "alert.view", "Sự cố chứa alert: dòng thời gian, thực thể, chuỗi tactic, rủi ro",
             {"alert_id": "str"}, t_incident_correlate, timeout_s=12.0, required=("alert_id",)),
    ToolSpec("approval.of_alert", "alert.view", "Trạng thái phê duyệt Four-Eyes và thực thi EDR của alert",
             {"alert_id": "str"}, t_approval_of_alert, required=("alert_id",)),
    ToolSpec("hunt.hypotheses", "investigation.execute", "Giả thuyết săn và truy vấn DQL từ thực thể của alert",
             {"alert_id": "str"}, t_hunt_hypotheses, required=("alert_id",)),
    ToolSpec("investigation.trace", "investigation.execute",
             "Truy vết đa bước: pivot IP/host/user qua các alert đã lưu, chuỗi tactic, host bị ảnh hưởng, truy vấn mở rộng",
             {"alert_id": "str", "hops": "int", "window_hours": "int"}, t_investigation_trace, timeout_s=12.0,
             required=("alert_id",)),
    ToolSpec("knowledge.search", "rag.query", "Bằng chứng Hybrid RAG đã hợp nhất của alert (log + vector + graph); "
             "không có alert thì BM25 trên tri thức được quản trị và ChromaDB",
             {"query": "str", "limit": "int", "alert_id": "str"}, t_knowledge_search, timeout_s=10.0, required=("query",)),
    ToolSpec("mitre.lookup", "rag.query", "Tra cứu kỹ thuật MITRE ATT&CK trong SKG", {"technique_id": "str"},
             t_mitre_lookup, required=("technique_id",)),
    ToolSpec("knowledge.status", "knowledge.read", "Trạng thái các bộ truy xuất (BM25, Chroma, Neo4j)", {},
             t_knowledge_status),
    ToolSpec("system.health", "platform.health.read", "Hàng đợi, tích hợp, Gemini", {}, t_system_health),
    ToolSpec("approvals.overview", "audit.read", "Thống kê phê duyệt, sắp hết hạn, vi phạm Four-Eyes", {},
             t_approvals_overview),
    ToolSpec("iam.users", "iam.user.read", "Người dùng, vai trò, tài khoản khoá/lỗi đăng nhập", {}, t_iam_users),
    ToolSpec("audit.recent", "audit.read", "Sự kiện audit gần đây, truy cập bị từ chối", {"limit": "int"},
             t_audit_recent),
    ToolSpec("ai.usage", "platform.dashboard.read", "Token và chi phí ước tính của Gemini", {"days": "int"},
             t_ai_usage),
    ToolSpec("handoffs.inbox", "audit.read", "Bàn giao đang chờ quản trị xem xét", {}, t_handoffs_inbox),
    ToolSpec("playbooks.registry", "playbook.read", "Playbook trong repo và kết quả kiểm định", {},
             t_playbooks_registry),
    ToolSpec("pipeline.status", "workflow.read", "Hàng đợi ingest, DLQ và nguyên nhân lỗi", {}, t_pipeline_status),
    ToolSpec("agent.tool_catalog", "workflow.read", "Danh mục công cụ agent và quyền", {}, t_tool_catalog),
]}


def check_permission(profile: Any, tool: str, permissions: Iterable[str]) -> Optional[str]:
    """None when allowed, else the denial reason."""
    spec = TOOLS.get(tool)
    if spec is None:
        return f"unknown tool '{tool}'"
    if tool not in profile.tools:
        return f"tool '{tool}' is not part of the {profile.profile_id} agent"
    if spec.permission not in set(permissions or ()):
        return f"caller lacks permission '{spec.permission}'"
    return None


def run_tool(profile: Any, tool: str, arguments: Dict[str, Any], permissions: Set[str], ports: Ports,
             ref: str = "") -> ToolResult:
    started = time.perf_counter()
    args = {k: v for k, v in (arguments or {}).items() if v is not None}
    denial = check_permission(profile, tool, permissions)
    if denial:
        return ToolResult(tool, "DENIED", error=denial, arguments=redact_secrets(args), ref=ref)
    spec = TOOLS[tool]
    unknown = set(args) - set(spec.params)
    if unknown:
        return ToolResult(tool, "ERROR", error=f"unexpected argument(s): {sorted(unknown)}", arguments={}, ref=ref)
    missing = [p for p in spec.required if not args.get(p)]
    if missing:
        return ToolResult(tool, "ERROR", error=f"missing argument(s): {missing}", arguments=redact_secrets(args), ref=ref)
    fut = _EXECUTOR.submit(spec.handler, ports, **args)
    try:
        out = fut.result(timeout=spec.timeout_s)
        out = redact_secrets(out)
        blob = json.dumps(out, default=str)
        if len(blob) > MAX_OUTPUT_BYTES:
            out = {"truncated": True, "preview": blob[:MAX_OUTPUT_BYTES]}
        status = "SUCCESS"
        err = None
    except _FutureTimeout:
        fut.cancel()
        out, status, err = None, "UNAVAILABLE", f"timeout after {spec.timeout_s}s"
    except ToolUnavailable as exc:
        out, status, err = None, "UNAVAILABLE", str(exc)[:300]
    except ValueError as exc:
        out, status, err = None, "ERROR", str(exc)[:300]
    except Exception as exc:  # a backend failure is reported, never raised into the chat
        logger.warning("agent tool %s failed: %s", tool, type(exc).__name__)
        out, status, err = None, "UNAVAILABLE", f"{type(exc).__name__}"
    return ToolResult(tool, status, output=out, error=err, duration_ms=round((time.perf_counter() - started) * 1000, 1),
                      arguments=redact_secrets(args), ref=ref)
