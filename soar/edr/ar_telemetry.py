"""
soar/edr/ar_telemetry.py — Wazuh active-response results arriving through the webhook (EDR-AR-02, ADR-45).

The lab pushes rules 651 / 652 / 100150 / 100151 / 100152 with a second <integration> block (rule_id filter). They are the *outcome* of a
response, not new security alerts: they must never reach triage, the AI analyst or the recommendation engine (a "Host
Blocked" event would otherwise propose blocking the same IP again).

Contract (lab evidence, Wazuh 4.14.11, 2026-11-29):
  651 + data.srcip      firewall-drop add ran with that IP           -> BLOCK_REPORTED (agent's own report)
  651 without srcip     companion of a failed call                    -> BLOCK_FAILED (no IP: matched by agent + time)
  100150                "Cannot read 'srcip'": the script blocked nothing -> BLOCK_FAILED (no IP field at all)
  652 + data.srcip      removed by the active-response timeout (900 s) -> UNBLOCKED
EDR-AR-03 (lab commit 98d7245, 2026-12-01): 651/652 only match firewall-drop (web01, Linux). For netsh on dc01 (Windows)
the lab added children of the generic rule 657: 100151 = block (as 651), 100152 = unblock (as 652); 100151 without srcip
is the companion of a failed call (as 651). 100150 is now shared by both agents (groups soc_lab,active_response,ar_failed,
no "web" label; SOAR never filtered on groups). On dc01 the AR log line carries local time (UTC+7); only alert.timestamp
(always UTC) is used here.
The agent is alert.agent.id / alert.agent.name. Rule 651 alone is not independent proof: the firewall state is not
observed by SOAR (the lab chose failure detection only), so a block stays "reported", never "verified", automatically.
"""

from __future__ import annotations

import ipaddress
import threading
from collections import deque
from dataclasses import asdict, dataclass
from typing import Any, Deque, Dict, List, Optional

from soar.timestamps import parse_timestamp_utc

RULE_BLOCKED = "651"
RULE_UNBLOCKED = "652"
RULE_FAILED = "100150"
RULE_BLOCKED_NETSH = "100151"
RULE_UNBLOCKED_NETSH = "100152"
BLOCK_RULES = frozenset({RULE_BLOCKED, RULE_BLOCKED_NETSH})
UNBLOCK_RULES = frozenset({RULE_UNBLOCKED, RULE_UNBLOCKED_NETSH})
# Lab-defined rule ids (1001xx) are unambiguous; the stock 651/652 also need the ar_log_json decoder.
LAB_RULES = frozenset({RULE_FAILED, RULE_BLOCKED_NETSH, RULE_UNBLOCKED_NETSH})
AR_RULE_IDS = BLOCK_RULES | UNBLOCK_RULES | {RULE_FAILED}
AR_DECODER = "ar_log_json"

BLOCK_REPORTED = "BLOCK_REPORTED"
BLOCK_FAILED = "BLOCK_FAILED"
UNBLOCKED = "UNBLOCKED"


@dataclass(frozen=True)
class ArEvent:
    kind: str
    rule_id: str
    agent_id: Optional[str]
    agent_name: Optional[str]
    ip: Optional[str]
    command: Optional[str]
    program: Optional[str]
    timestamp: Optional[str]
    alert_id: Optional[str]

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def _valid_ip(value: Any) -> Optional[str]:
    try:
        return str(ipaddress.ip_address(str(value).strip())) if value not in (None, "") else None
    except ValueError:
        return None


def classify_ar_event(alert: Any) -> Optional[ArEvent]:
    """ArEvent for an active-response result alert, else None. Only the contract rules qualify; a rule id alone
    from another decoder is not enough for 651/652 (they belong to the ar_log_json decoder)."""
    if not isinstance(alert, dict):
        return None
    rule = alert.get("rule") if isinstance(alert.get("rule"), dict) else {}
    rule_id = str(rule.get("id") or "").strip()
    if rule_id not in AR_RULE_IDS:
        return None
    decoder = alert.get("decoder") if isinstance(alert.get("decoder"), dict) else {}
    if rule_id not in LAB_RULES and decoder.get("name") != AR_DECODER and decoder.get("parent") != AR_DECODER:
        return None
    data = alert.get("data") if isinstance(alert.get("data"), dict) else {}
    params = data.get("parameters") if isinstance(data.get("parameters"), dict) else {}
    inner = ((params.get("alert") or {}).get("data") or {}) if isinstance(params.get("alert"), dict) else {}
    ip = _valid_ip(data.get("srcip")) or _valid_ip(inner.get("srcip") if isinstance(inner, dict) else None)
    if rule_id == RULE_FAILED or (rule_id in BLOCK_RULES and not ip):
        kind = BLOCK_FAILED
    elif rule_id in BLOCK_RULES:
        kind = BLOCK_REPORTED
    else:
        kind = UNBLOCKED
    agent = alert.get("agent") if isinstance(alert.get("agent"), dict) else {}
    try:
        ts = parse_timestamp_utc(alert.get("timestamp")).isoformat() if alert.get("timestamp") else None
    except ValueError:
        ts = None
    return ArEvent(kind=kind, rule_id=rule_id, agent_id=str(agent["id"]) if agent.get("id") is not None else None,
                   agent_name=agent.get("name"), ip=ip, command=data.get("command"),
                   program=params.get("program"), timestamp=ts,
                   alert_id=str(alert["id"]) if alert.get("id") is not None else None)


class ArTelemetryLog:
    """Bounded, idempotent (by Wazuh alert id) record of active-response results seen by this process. The raw alert is
    durable in the ingest queue row; this log only serves the response view and the gateway correlation."""

    def __init__(self, maxlen: int = 1000) -> None:
        self._events: Deque[ArEvent] = deque(maxlen=maxlen)
        self._ids: Deque[str] = deque(maxlen=maxlen)
        self._lock = threading.Lock()

    def record(self, event: ArEvent) -> bool:
        with self._lock:
            if event.alert_id and event.alert_id in self._ids:
                return False
            self._events.append(event)
            if event.alert_id:
                self._ids.append(event.alert_id)
            return True

    def recent(self, limit: int = 100) -> List[Dict[str, Any]]:
        with self._lock:
            return [e.to_dict() for e in list(self._events)[-limit:]][::-1]


ar_telemetry_log = ArTelemetryLog()
