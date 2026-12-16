"""
soar/edr/xdr_correlation.py — Đồ thị incident XDR truy ngược được bằng chứng.

Liên kết giữa hai alert được chấm theo loại bằng chứng chung:
- STRONG (nhân quả): cùng tiến trình cha -> con (parentCommandLine của A == commandLine của B), cùng SID/tài khoản
  bị tác động (memberSid/targetSid/targetUserName không phải tài khoản hệ thống), cùng Windows logon session.
- MEDIUM: cùng IP nguồn bên ngoài endpoint + cùng host đích; cùng user chủ thể (subject) trên cùng host.
- WEAK: cùng host, cùng IP, cùng MITRE technique — CHỈ là ngữ cảnh.

Quy tắc kết luận (không suy diễn quá mức):
- ``SAME_INCIDENT_CANDIDATE`` chỉ khi có >= 1 liên kết STRONG hoặc >= 2 loại MEDIUM khác nhau, trong cửa sổ thời gian.
- Chỉ trùng IP / host / technique => ``RELATED_CONTEXT`` (không gộp incident).
Mỗi cạnh lưu danh sách bằng chứng {field, value, alert_ids} để analyst kiểm chứng.
"""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timedelta
from typing import Any, Dict, Iterable, List, Optional, Tuple

SYSTEM_ACCOUNTS = {"system", "nt authority\\system", "local service", "network service", "users", "administrators",
                   "none", "-", "", "domain users", "everyone"}


def _ts(v: Any) -> Optional[datetime]:
    if not v:
        return None
    s = str(v).replace("Z", "+00:00")
    for fmt in ("%Y-%m-%dT%H:%M:%S.%f%z", "%Y-%m-%dT%H:%M:%S%z"):
        try:
            return datetime.strptime(s, fmt)
        except ValueError:
            continue
    try:
        return datetime.fromisoformat(s)
    except ValueError:
        return None


def _norm_cmd(c: Any) -> str:
    return " ".join(str(c or "").replace('"', "").lower().split())


def _features(a: Dict[str, Any]) -> Dict[str, Any]:
    agent = a.get("agent") or {}
    data = a.get("data") or {}
    ed = ((data.get("win") or {}).get("eventdata") or {}) if isinstance(data, dict) else {}
    rule = a.get("rule") or {}
    host = agent.get("name")
    acct = {str(ed.get(k)).lower() for k in ("targetUserName",) if ed.get(k)} - SYSTEM_ACCOUNTS
    sids = {str(ed.get(k)) for k in ("memberSid", "targetSid") if ed.get(k) and str(ed.get(k)).count("-") >= 7}
    return {
        "id": str(a.get("id")), "ts": _ts(a.get("timestamp")), "host": host,
        "cmd": _norm_cmd(ed.get("commandLine")), "parent_cmd": _norm_cmd(ed.get("parentCommandLine")),
        "accounts": {f"{host}:{x}" for x in acct}, "sids": sids,
        "subject": f"{host}:{str(ed.get('subjectUserName')).lower()}" if ed.get("subjectUserName") else None,
        "src_ip": ed.get("ipAddress") or data.get("srcip"),
        "logon_id": ed.get("targetLogonId") or ed.get("subjectLogonId"),
        "mitre": set((rule.get("mitre") or {}).get("id") or []),
        "rule": str(rule.get("id")),
    }


def build_incident_graph(alerts: Iterable[Dict[str, Any]], *, window_minutes: int = 30) -> Dict[str, Any]:
    feats = [_features(a) for a in alerts if isinstance(a, dict)]
    window = timedelta(minutes=window_minutes)
    edges: List[Dict[str, Any]] = []
    for i in range(len(feats)):
        for j in range(i + 1, len(feats)):
            a, b = feats[i], feats[j]
            if a["ts"] and b["ts"] and abs(a["ts"] - b["ts"]) > window:
                continue
            ev: List[Tuple[str, str, str]] = []  # (strength, field, value)
            if a["cmd"] and (a["cmd"] == b["parent_cmd"] or (b["cmd"] and b["cmd"] == a["parent_cmd"])):
                ev.append(("STRONG", "process_lineage", (a["cmd"] if a["cmd"] == b["parent_cmd"] else b["cmd"])[:120]))
            for s in a["sids"] & b["sids"]:
                ev.append(("STRONG", "account_sid", s))
            for acc in a["accounts"] & b["accounts"]:
                ev.append(("STRONG", "target_account", acc))
            if a["logon_id"] and a["logon_id"] == b["logon_id"] and a["host"] == b["host"]:
                ev.append(("STRONG", "logon_session", str(a["logon_id"])))
            if a["src_ip"] and a["src_ip"] == b["src_ip"] and a["host"] == b["host"]:
                ev.append(("MEDIUM", "src_ip_same_host", str(a["src_ip"])))
            if a["subject"] and a["subject"] == b["subject"]:
                ev.append(("MEDIUM", "subject_user", a["subject"]))
            if a["host"] and a["host"] == b["host"]:
                ev.append(("WEAK", "host", str(a["host"])))
            for t in a["mitre"] & b["mitre"]:
                ev.append(("WEAK", "mitre_technique", t))
            if not ev:
                continue
            strong = [e for e in ev if e[0] == "STRONG"]
            medium_kinds = {e[1] for e in ev if e[0] == "MEDIUM"}
            relation = "SAME_INCIDENT_CANDIDATE" if strong or len(medium_kinds) >= 2 else "RELATED_CONTEXT"
            edges.append({"a": a["id"], "b": b["id"], "relation": relation,
                          "evidence": [{"strength": s, "field": f, "value": v} for s, f, v in ev]})
    # Cụm incident: chỉ nối qua cạnh SAME_INCIDENT_CANDIDATE
    parent = {f["id"]: f["id"] for f in feats}

    def find(x: str) -> str:
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    for e in edges:
        if e["relation"] == "SAME_INCIDENT_CANDIDATE":
            parent[find(e["a"])] = find(e["b"])
    clusters: Dict[str, List[str]] = defaultdict(list)
    for f in feats:
        clusters[find(f["id"])].append(f["id"])
    by_id = {f["id"]: f for f in feats}
    incidents = []
    for members in clusters.values():
        if len(members) < 2:
            continue
        ts = sorted(t for t in (by_id[m]["ts"] for m in members) if t)
        incidents.append({
            "alert_ids": sorted(members), "size": len(members),
            "rules": sorted({by_id[m]["rule"] for m in members}),
            "hosts": sorted({str(by_id[m]["host"]) for m in members}),
            "first_seen": ts[0].isoformat() if ts else None, "last_seen": ts[-1].isoformat() if ts else None,
            "status": "CANDIDATE — cần analyst xác nhận",
        })
    incidents.sort(key=lambda x: -x["size"])
    return {
        "alerts": len(feats), "edges": edges,
        "edge_counts": {r: sum(1 for e in edges if e["relation"] == r) for r in ("SAME_INCIDENT_CANDIDATE", "RELATED_CONTEXT")},
        "incident_candidates": incidents, "window_minutes": window_minutes,
        "rule": "SAME_INCIDENT_CANDIDATE cần >=1 bằng chứng STRONG hoặc >=2 loại MEDIUM; chỉ trùng host/IP/technique không gộp.",
    }
