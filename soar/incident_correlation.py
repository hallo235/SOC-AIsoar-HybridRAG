"""
COR-01: deterministic, evidence-based incident correlation and attack-chain reconstruction (advisory only).

Alerts are linked when they share an entity (source IP, user, host) and occur within `window_seconds` of the previous
alert carrying that entity (sessionised chaining). Every link records *why* (entity type/value, time delta), every
incident lists its alert ids, and the attack chain uses only the MITRE ATT&CK tactics the detection itself reported
(`rule.mitre.tactic` from Wazuh) — nothing is inferred by an LLM. Rules that keep the output honest:

* provenance never mixes: synthetic/demo alerts are never correlated with live ones (`source_mode` is part of the key);
* hub entities (one value on more than `hub_threshold` alerts — NAT gateways, scanners, shared service accounts) do not
  create links, otherwise one IP would glue unrelated activity together; they are reported as a limitation. A source IP
  is a hub only when it also reaches `hub_min_targets` distinct hosts: an attacker focused on one host stays linked;
* the incident risk score is a transparent sum of named factors, each with its points and evidence alert ids;
  it is a triage heuristic, not a probability, and never triggers an action.
"""

from __future__ import annotations

import hashlib
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional, Tuple

# MITRE ATT&CK Enterprise tactic order (kill-chain progression).
TACTIC_ORDER: Tuple[str, ...] = (
    "Reconnaissance", "Resource Development", "Initial Access", "Execution", "Persistence", "Privilege Escalation",
    "Defense Evasion", "Credential Access", "Discovery", "Lateral Movement", "Collection", "Command and Control",
    "Exfiltration", "Impact",
)
_TACTIC_INDEX = {t.lower(): i for i, t in enumerate(TACTIC_ORDER)}
# ATT&CK v20 đổi TA0005 "Defense Evasion" -> "Stealth" và tách TA0112 "Defense Impairment"; SKG nạp v20 (STIX)
# còn Wazuh vẫn gắn tên cũ -> quy về cùng một bậc kill-chain.
_TACTIC_ALIASES = {"command & control": "command and control", "c2": "command and control",
                   "stealth": "defense evasion", "defense impairment": "defense evasion"}

ENTITY_TYPES = ("src_ip", "user", "host")
_NULL_VALUES = {"", "unknown", "none", "null", "n/a", "na", "-", "0.0.0.0", "127.0.0.1", "::1", "localhost",
                "wazuh-server"}

SEVERITY_POINTS = {"CRITICAL": 40, "HIGH": 30, "MEDIUM": 15, "LOW": 5}
MAX_ALERTS = 5000


@dataclass
class CorrelationConfig:
    window_seconds: float = 1800.0
    hub_threshold: int = 50
    # VM 2026-12-04: one attacker IP hammering ONE host (kali → web01, 156 alerts) is the incident to reconstruct, not
    # shared infrastructure. A source IP is a hub only when it also reaches many distinct hosts (gateway/NAT pattern).
    hub_min_targets: int = 5
    max_alerts: int = MAX_ALERTS


@dataclass
class _Alert:
    alert_id: str
    ts: Optional[float]
    source_mode: str
    severity: str
    rule_id: str
    description: str
    entities: Dict[str, str]
    tactics: List[str]
    techniques: List[str]
    raw_index: int = 0


def _dig(d: Any, *path: str) -> Any:
    for key in path:
        if not isinstance(d, dict):
            return None
        d = d.get(key)
    return d


def _as_list(value: Any) -> List[str]:
    if value is None:
        return []
    if isinstance(value, (list, tuple, set)):
        return [str(v) for v in value if v not in (None, "")]
    return [str(value)] if str(value) else []


def _parse_ts(value: Any) -> Optional[float]:
    if value in (None, ""):
        return None
    if isinstance(value, (int, float)):
        return float(value) / (1000.0 if value > 1e12 else 1.0)
    if isinstance(value, datetime):
        return (value if value.tzinfo else value.replace(tzinfo=timezone.utc)).timestamp()
    text = str(value).strip().replace("Z", "+00:00")
    # Wazuh writes "+0000" (no colon)
    if len(text) > 5 and text[-5] in "+-" and text[-4:].isdigit() and ":" not in text[-5:]:
        text = text[:-2] + ":" + text[-2:]
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    return (dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)).timestamp()


def _clean_entity(value: Any) -> Optional[str]:
    if value is None:
        return None
    v = str(value).strip()
    return None if v.lower() in _NULL_VALUES else v[:256]


def _mitre_block(alert: Dict[str, Any]) -> Dict[str, Any]:
    for path in (("mitre",), ("rule", "mitre"), ("raw_event", "rule", "mitre"), ("original_source", "rule", "mitre"),
                 ("source_alert", "rule", "mitre")):
        block = _dig(alert, *path)
        if isinstance(block, dict) and block:
            return block
    return {}


def normalize_tactic(name: str) -> Optional[str]:
    key = _TACTIC_ALIASES.get(str(name).strip().lower(), str(name).strip().lower())
    idx = _TACTIC_INDEX.get(key)
    return TACTIC_ORDER[idx] if idx is not None else None


def extract_alert(record: Dict[str, Any], index: int = 0) -> _Alert:
    """Accepts a normalized alert dict or a persisted recommendation dict (`source_alert` inside)."""
    src = record.get("source_alert") if isinstance(record.get("source_alert"), dict) else record
    raw = src.get("raw_event") if isinstance(src.get("raw_event"), dict) else {}
    mitre = _mitre_block(src) or _mitre_block(record)
    tactics: List[str] = []
    for t in _as_list(mitre.get("tactic") or mitre.get("tactics")):
        n = normalize_tactic(t)
        if n and n not in tactics:
            tactics.append(n)
    techniques = sorted(set(_as_list(mitre.get("id") or mitre.get("technique_id"))
                            + _as_list(_dig(record, "hybrid_rag", "classification", "alert_mitre_ids"))))
    entities = {
        "src_ip": _clean_entity(src.get("ip") or src.get("source_ip") or src.get("src_ip") or _dig(raw, "data", "srcip")),
        # QA-L2-6: the normalizer stores "unknown" when it cannot read a user; fall back to Wazuh srcuser/dstuser
        "user": (_clean_entity(src.get("user")) or _clean_entity(_dig(raw, "data", "srcuser"))
                 or _clean_entity(_dig(raw, "data", "dstuser"))),
        "host": _clean_entity(src.get("host") or src.get("agent_name") or _dig(raw, "agent", "name")),
    }
    return _Alert(
        alert_id=str(record.get("alert_id") or src.get("alert_id") or src.get("id") or f"alert-{index}"),
        ts=_parse_ts(src.get("timestamp") or record.get("timestamp") or raw.get("timestamp")),
        source_mode=str(record.get("source_mode") or src.get("source_mode") or "unknown").lower(),
        severity=str(record.get("severity") or src.get("severity") or "UNKNOWN").upper(),
        rule_id=str(src.get("rule_id") or _dig(raw, "rule", "id") or ""),
        description=str(src.get("description") or _dig(raw, "rule", "description") or "")[:300],
        entities={k: v for k, v in entities.items() if v},
        tactics=tactics,
        techniques=techniques,
        raw_index=index,
    )


class _UnionFind:
    def __init__(self, n: int):
        self.parent = list(range(n))

    def find(self, i: int) -> int:
        while self.parent[i] != i:
            self.parent[i] = self.parent[self.parent[i]]
            i = self.parent[i]
        return i

    def union(self, a: int, b: int) -> None:
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            self.parent[max(ra, rb)] = min(ra, rb)


def _iso(ts: Optional[float]) -> Optional[str]:
    return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat() if ts is not None else None


def _attack_chain(members: List[_Alert]) -> Dict[str, Any]:
    stages: List[Dict[str, Any]] = []
    seen = set()
    for a in members:  # time-ordered
        for t in a.tactics:
            if t not in seen:
                seen.add(t)
                stages.append({"tactic": t, "first_alert_id": a.alert_id, "first_seen": _iso(a.ts)})
    mapped = [a.alert_id for a in members if a.tactics]
    unmapped = [a.alert_id for a in members if not a.tactics]
    if not stages:
        progression = "UNMAPPED"
    elif len(stages) == 1:
        progression = "SINGLE_STAGE"
    else:
        order = [_TACTIC_INDEX[s["tactic"].lower()] for s in stages]
        progression = "FORWARD" if order == sorted(order) else "NON_MONOTONIC"
    return {"stages": stages, "progression": progression, "mapped_alerts": mapped, "unmapped_alerts": unmapped,
            "basis": "MITRE tactics reported by the detection rule (rule.mitre.tactic); not inferred"}


def _risk(members: List[_Alert], chain: Dict[str, Any], entities: Dict[str, List[str]]) -> Dict[str, Any]:
    factors: List[Dict[str, Any]] = []
    top = max(members, key=lambda a: SEVERITY_POINTS.get(a.severity, 0))
    sev_pts = SEVERITY_POINTS.get(top.severity, 0)
    factors.append({"factor": "max_severity", "points": sev_pts, "detail": f"highest alert severity {top.severity}",
                    "evidence": [a.alert_id for a in members if a.severity == top.severity][:20]})
    n = len(members)
    factors.append({"factor": "alert_volume", "points": min(15, 3 * (n - 1)), "detail": f"{n} correlated alert(s)",
                    "evidence": [a.alert_id for a in members][:20]})
    hosts = entities.get("host", [])
    factors.append({"factor": "host_breadth", "points": min(15, 5 * max(0, len(hosts) - 1)),
                    "detail": f"{len(hosts)} distinct host(s)", "evidence": hosts[:20]})
    stages = chain["stages"]
    factors.append({"factor": "tactic_coverage", "points": min(20, 5 * len(stages)),
                    "detail": f"{len(stages)} distinct ATT&CK tactic(s) reported",
                    "evidence": [s["first_alert_id"] for s in stages]})
    fwd = chain["progression"] == "FORWARD"
    factors.append({"factor": "forward_progression", "points": 10 if fwd else 0,
                    "detail": "tactics appear in kill-chain order" if fwd else f"progression {chain['progression']}",
                    "evidence": [s["first_alert_id"] for s in stages] if fwd else []})
    score = min(100, sum(f["points"] for f in factors))
    band = "CRITICAL" if score >= 75 else "HIGH" if score >= 50 else "MEDIUM" if score >= 25 else "LOW"
    return {"score": score, "band": band, "factors": factors,
            "method": "deterministic sum of named factors (heuristic triage priority, not a probability)"}


def correlate_alerts(records: Iterable[Dict[str, Any]], config: Optional[CorrelationConfig] = None) -> Dict[str, Any]:
    """Group alerts into incidents. Returns {"incidents": [...], "summary": {...}} — advisory output only."""
    cfg = config or CorrelationConfig()
    recs = list(records)
    truncated = len(recs) > cfg.max_alerts
    alerts = [extract_alert(r, i) for i, r in enumerate(recs[:cfg.max_alerts])]
    # deduplicate by alert_id (the same alert can appear through several recommendations)
    unique: Dict[str, _Alert] = {}
    for a in alerts:
        unique.setdefault(a.alert_id, a)
    alerts = sorted(unique.values(), key=lambda a: (a.ts is None, a.ts or 0.0, a.alert_id))

    counts: Dict[Tuple[str, str, str], int] = defaultdict(int)
    for a in alerts:
        for et, ev in a.entities.items():
            counts[(a.source_mode, et, ev)] += 1
    targets: Dict[Tuple[str, str], set] = defaultdict(set)
    for a in alerts:
        if a.entities.get("src_ip") and a.entities.get("host"):
            targets[(a.source_mode, a.entities["src_ip"])].add(a.entities["host"])
    hubs = {k for k, c in counts.items() if c > cfg.hub_threshold
            and (k[1] != "src_ip" or len(targets.get((k[0], k[2]), ())) >= cfg.hub_min_targets)}

    uf = _UnionFind(len(alerts))
    links: List[Tuple[int, int, str, str, float]] = []
    last_seen: Dict[Tuple[str, str, str], int] = {}
    for i, a in enumerate(alerts):
        if a.ts is None:
            continue  # cannot be placed in time: stays its own incident (limitation below)
        for et, ev in sorted(a.entities.items()):
            key = (a.source_mode, et, ev)
            if key in hubs:
                continue
            j = last_seen.get(key)
            if j is not None and alerts[j].ts is not None and a.ts - alerts[j].ts <= cfg.window_seconds:
                uf.union(i, j)
                links.append((j, i, et, ev, round(a.ts - alerts[j].ts, 3)))
            last_seen[key] = i

    groups: Dict[int, List[int]] = defaultdict(list)
    for i in range(len(alerts)):
        groups[uf.find(i)].append(i)
    links_by_root: Dict[int, List[Tuple[int, int, str, str, float]]] = defaultdict(list)
    for link in links:
        links_by_root[uf.find(link[0])].append(link)

    incidents: List[Dict[str, Any]] = []
    for root, idxs in groups.items():
        members = [alerts[i] for i in idxs]
        ids = sorted(a.alert_id for a in members)
        entities: Dict[str, List[str]] = {et: sorted({a.entities[et] for a in members if et in a.entities})
                                          for et in ENTITY_TYPES}
        chain = _attack_chain(members)
        limitations: List[str] = []
        if len(members) == 1:
            limitations.append("single alert: no correlated activity within the window")
        if any(a.ts is None for a in members):
            limitations.append("alert without a parseable timestamp: not time-correlated")
        if chain["unmapped_alerts"]:
            limitations.append(f"{len(chain['unmapped_alerts'])} alert(s) carry no MITRE tactic from the detection")
        member_hubs = sorted({f"{et}={ev}" for a in members for et, ev in a.entities.items()
                              if (a.source_mode, et, ev) in hubs})
        if member_hubs:
            limitations.append("hub entities not used for linking (too many alerts): " + ", ".join(member_hubs[:5]))
        ts_vals = [a.ts for a in members if a.ts is not None]
        incidents.append({
            "incident_id": "inc-" + hashlib.sha256("|".join(ids).encode()).hexdigest()[:16],
            "source_mode": members[0].source_mode,
            "alert_count": len(members),
            "alert_ids": ids,
            "first_seen": _iso(min(ts_vals)) if ts_vals else None,
            "last_seen": _iso(max(ts_vals)) if ts_vals else None,
            "duration_seconds": round(max(ts_vals) - min(ts_vals), 3) if ts_vals else None,
            "entities": entities,
            "links": [{"from": alerts[j].alert_id, "to": alerts[i].alert_id, "entity_type": et, "value": ev,
                       "delta_seconds": d} for j, i, et, ev, d in links_by_root.get(root, [])],
            "timeline": [{"alert_id": a.alert_id, "timestamp": _iso(a.ts), "severity": a.severity,
                          "rule_id": a.rule_id, "description": a.description, "tactics": a.tactics,
                          "techniques": a.techniques} for a in members],
            "attack_chain": chain,
            "risk": _risk(members, chain, entities),
            "limitations": limitations,
            "advisory_only": True,
        })
    incidents.sort(key=lambda inc: (-inc["risk"]["score"], -(inc["alert_count"]), inc["incident_id"]))
    return {
        "incidents": incidents,
        "summary": {
            "alerts_considered": len(alerts),
            "incidents": len(incidents),
            "multi_alert_incidents": sum(1 for i in incidents if i["alert_count"] > 1),
            "hub_entities": sorted(f"{m}:{et}={ev}" for m, et, ev in hubs)[:50],
            "truncated": truncated,
            "window_seconds": cfg.window_seconds,
            "hub_threshold": cfg.hub_threshold,
        },
    }
