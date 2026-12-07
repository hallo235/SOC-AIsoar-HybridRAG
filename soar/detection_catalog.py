"""
soar/detection_catalog.py — the infrastructure lab's detection contract applied to triage (LAB-01, 2026-11-29).

`playbooks/lab/detection_catalog.yaml` maps each lab rule id (S1, S2, S4–S8) to its scenario, attack type, severity,
risk, playbook and proposed action. For these rule ids it is authoritative: before LAB-01 the heuristics assumed a
different numbering, so a port scan (100201) became "SQL injection / confirmed brute force", firewall policy
violations (100205/100206) became "HTTP flood" / "directory traversal" and an internal host was proposed for blocking.

Proposed actions stay advisory (executed: false, Four-Eyes for anything but MONITOR). An internal source is never
proposed for blocking: it is investigated as a possibly compromised host.
"""

from __future__ import annotations

import dataclasses
import ipaddress
import logging
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, List, Optional

logger = logging.getLogger("soar.detection_catalog")
CATALOG_PATH = Path(__file__).resolve().parent.parent / "playbooks" / "lab" / "detection_catalog.yaml"
INTERNAL_ZONES = {"DMZ", "Internal", "SOC"}
_ORCHESTRATOR_ACTION = {  # catalog action -> orchestrator verdict vocabulary
    "BLOCK_SOURCE": "BLOCK",
    "MONITOR": "MONITOR",
    "INVESTIGATE_HOST": "INVESTIGATE",
    "VERIFY_ACCOUNT": "INVESTIGATE",
}


@lru_cache(maxsize=1)
def load_catalog() -> Dict[str, Dict[str, Any]]:
    import yaml
    try:
        data = yaml.safe_load(CATALOG_PATH.read_text(encoding="utf-8")) or {}
    except Exception as exc:
        logger.warning("detection catalog unreadable: %s", type(exc).__name__)
        return {}
    return {str(k): dict(v) for k, v in (data.get("rules") or {}).items() if isinstance(v, dict)}


@dataclasses.dataclass
class LabDetection:
    rule_id: str
    scenario: str
    attack_type: str
    category: str
    severity: str
    risk: int
    playbook_id: str
    catalog_action: str
    action: str
    target: str
    summary: str
    reason: str
    mitre: List[str]
    context: Dict[str, Any]

    def to_dict(self) -> Dict[str, Any]:
        d = dataclasses.asdict(self)
        d["source"] = "lab detection contract (playbooks/lab/detection_catalog.yaml)"
        return d

    def apply_to(self, rule_dec: Any) -> Any:
        """Rule-engine decision rewritten to the contract (severity, risk, verdict, target, reason)."""
        return dataclasses.replace(
            rule_dec,
            verdict=self.action,
            severity=self.severity,
            risk_score=self.risk,
            reason=self.reason,
            target=self.target,
            requires_approval=self.action != "MONITOR",
            matched_patterns=[f"LAB_{self.scenario.replace('/', '_')}_{self.rule_id}"],
            response_class="MONITOR" if self.action == "MONITOR" else (
                "CONTAINMENT_PENDING_APPROVAL" if self.action == "BLOCK" else "INVESTIGATE"),
        )


def _raw(alert: Any) -> Dict[str, Any]:
    raw = getattr(alert, "raw_event", None) or (alert if isinstance(alert, dict) else {})
    inner = raw.get("alert") if isinstance(raw.get("alert"), dict) else None  # wrapped webhook envelope
    return inner or raw


def _is_internal_ip(value: str) -> bool:
    """Internal = inside SOAR_INTERNAL_CIDRS (comma-separated, set in .env on the host; never in git).

    RFC 1918 alone cannot decide: the lab's simulated WAN is itself a private range, so an attacker address would look
    internal. Without the variable, only the zone implied by the rule id (S6) is used."""
    import os
    cidrs = [c.strip() for c in os.getenv("SOAR_INTERNAL_CIDRS", "").split(",") if c.strip()]
    if not cidrs:
        return False
    try:
        ip = ipaddress.ip_address(str(value).strip())
    except ValueError:
        return False
    for c in cidrs:
        try:
            if ip in ipaddress.ip_network(c, strict=False):
                return True
        except ValueError:
            continue
    return False


def match_detection(alert: Any) -> Optional[LabDetection]:
    raw = _raw(alert)
    rule = raw.get("rule") if isinstance(raw.get("rule"), dict) else {}
    rule_id = str(rule.get("id") or getattr(alert, "rule_id", "") or "").strip()
    spec = load_catalog().get(rule_id)
    if not spec:
        return None
    expected = {str(g).lower() for g in (spec.get("groups") or [])}
    groups = rule.get("groups") or []
    groups = {str(g).lower() for g in ([groups] if isinstance(groups, str) else groups)}
    if expected and not (expected & groups):
        return None  # same id, different rule set (e.g. the older lab numbering): leave it to the heuristics
    data = raw.get("data") if isinstance(raw.get("data"), dict) else {}
    win = ((data.get("win") or raw.get("win") or {}).get("eventdata") or {}) if isinstance(
        data.get("win") or raw.get("win") or {}, dict) else {}
    src = str(data.get("srcip") or getattr(alert, "ip", "") or "").strip()
    ctx: Dict[str, Any] = {k: v for k, v in {
        "source_ip": src or None, "destination_ip": data.get("dstip"), "destination_port": data.get("dstport"),
        "source_zone": spec.get("source_zone"), "destination_zone": spec.get("destination_zone"),
        "agent": (raw.get("agent") or {}).get("name") if isinstance(raw.get("agent"), dict) else None,
        "rule_level": rule.get("level"), "rule_groups": rule.get("groups"),
        "subject_user": win.get("subjectUserName"), "target_user": win.get("targetUserName"),
    }.items() if v not in (None, "", [])}

    catalog_action = str(spec.get("action") or "MONITOR")
    action = _ORCHESTRATOR_ACTION.get(catalog_action, "INVESTIGATE")
    target = src or "unknown"
    note = ""
    if catalog_action == "BLOCK_SOURCE" and (spec.get("source_zone") in INTERNAL_ZONES
                                             or (spec.get("source_zone") != "WAN" and src and _is_internal_ip(src))):
        # never propose blocking an internal address; investigate the host instead
        action, catalog_action = "INVESTIGATE", "INVESTIGATE_HOST"
        note = " Source is internal: investigate the host instead of blocking it."
    if catalog_action == "VERIFY_ACCOUNT":
        target = str(ctx.get("subject_user") or "unknown account")
    zone = (f" ({spec.get('source_zone')} → {spec.get('destination_zone')})"
            if spec.get("source_zone") and spec.get("destination_zone") else "")
    who = (f" Actor: {ctx['subject_user']}; object: {ctx.get('target_user', '?')}." if ctx.get("subject_user") else "")
    reason = f"{spec.get('scenario')} rule {rule_id}{zone}: {spec.get('summary')}.{who}{note}"
    return LabDetection(
        rule_id=rule_id, scenario=str(spec.get("scenario")), attack_type=str(spec.get("attack_type")),
        category=str(spec.get("category")), severity=str(spec.get("severity") or "HIGH"),
        risk=int(spec.get("risk") or 70), playbook_id=str(spec.get("playbook") or ""),
        catalog_action=catalog_action, action=action, target=target, summary=str(spec.get("summary")),
        reason=reason.strip(), mitre=list(spec.get("mitre") or []), context=ctx,
    )
