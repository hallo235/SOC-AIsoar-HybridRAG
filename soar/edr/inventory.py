"""
soar/edr/inventory.py — Endpoint inventory có provenance theo từng trường.

Mỗi trường mang nguồn gốc:
- ``wazuh_verified``: do Wazuh API (agent registry) báo cáo — tin cậy cho trạng thái kỹ thuật.
- ``observed_in_alert``: suy ra từ alert Wazuh đã nhận (agent.name/agent.ip trong alert) — chưa phải registry.
- ``user_declared``: người vận hành khai báo (owner, asset_criticality, environment, tags).
Dữ liệu khai báo KHÔNG được ghi đè trường wazuh_verified (vd. không thể "khai báo" agent đang active).
"""

from __future__ import annotations

import enum
import hashlib
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Iterable, List, Optional

WAZUH_FIELDS = ("wazuh_agent_id", "hostname", "os_name", "os_platform", "os_version", "ip_addresses", "agent_version",
                "agent_status", "last_seen", "groups")
DECLARED_FIELDS = ("asset_criticality", "environment", "owner", "tags")
VALID_CRITICALITY = {"LOW", "MEDIUM", "HIGH", "CRITICAL", "UNKNOWN"}
DISCONNECTED_AFTER = timedelta(minutes=10)


class FieldProvenance(str, enum.Enum):
    WAZUH_VERIFIED = "wazuh_verified"
    OBSERVED_IN_ALERT = "observed_in_alert"
    USER_DECLARED = "user_declared"
    UNKNOWN = "unknown"


def _parse_ts(v: Any) -> Optional[datetime]:
    if not v:
        return None
    if isinstance(v, datetime):
        return v if v.tzinfo else v.replace(tzinfo=timezone.utc)
    s = str(v).replace("Z", "+00:00")
    try:
        d = datetime.fromisoformat(s)
        return d if d.tzinfo else d.replace(tzinfo=timezone.utc)
    except ValueError:
        try:  # Wazuh "2026-11-11T00:10:26.692+0700"
            return datetime.strptime(s, "%Y-%m-%dT%H:%M:%S.%f%z")
        except ValueError:
            return None


@dataclass
class EndpointRecord:
    endpoint_id: str
    wazuh_agent_id: Optional[str] = None
    hostname: Optional[str] = None
    os_name: Optional[str] = None
    os_platform: Optional[str] = None  # windows | linux | darwin
    os_version: Optional[str] = None
    ip_addresses: List[str] = field(default_factory=list)
    agent_version: Optional[str] = None
    agent_status: str = "unknown"  # active | disconnected | never_connected | pending | unknown
    last_seen: Optional[str] = None
    groups: List[str] = field(default_factory=list)
    asset_criticality: str = "UNKNOWN"
    environment: Optional[str] = None
    owner: Optional[str] = None
    tags: List[str] = field(default_factory=list)
    field_provenance: Dict[str, str] = field(default_factory=dict)
    alert_count: int = 0

    def health(self, now: Optional[datetime] = None) -> Dict[str, Any]:
        now = now or datetime.now(timezone.utc)
        seen = _parse_ts(self.last_seen)
        issues: List[str] = []
        status = self.agent_status
        if self.field_provenance.get("agent_status") != FieldProvenance.WAZUH_VERIFIED.value:
            issues.append("agent_status chưa được Wazuh API xác nhận")
        if seen is None:
            issues.append("không có last_seen")
        elif now - seen > DISCONNECTED_AFTER and status == "active":
            status = "stale"
            issues.append(f"last_seen cũ hơn {int(DISCONNECTED_AFTER.total_seconds() // 60)} phút")
        if status in ("disconnected", "never_connected"):
            issues.append(f"agent {status}")
        level = "HEALTHY" if not issues else ("DEGRADED" if status in ("active", "stale") else "UNHEALTHY")
        if self.field_provenance.get("agent_status") != FieldProvenance.WAZUH_VERIFIED.value:
            level = "UNVERIFIED"
        return {"level": level, "effective_status": status, "issues": issues}

    def to_dict(self) -> Dict[str, Any]:
        d = {k: getattr(self, k) for k in self.__dataclass_fields__}
        d["health"] = self.health()
        return d


# EDR-AR-01: Wazuh agents report the distribution in os.platform (ubuntu, centos, rhel, debian, amzn, ...), never
# "linux"; the response catalog is keyed by OS family, so a Linux agent was refused every response capability.
_LINUX_PLATFORMS = frozenset({"linux", "ubuntu", "debian", "centos", "rhel", "redhat", "fedora", "amzn", "ol",
                              "oracle", "rocky", "almalinux", "sles", "opensuse", "opensuse-leap", "opensuse-tumbleweed",
                              "arch", "kali", "alpine", "raspbian", "linuxmint"})


def normalize_os_platform(os_info: Dict[str, Any]) -> Optional[str]:
    raw = str(os_info.get("platform") or "").strip().lower()
    uname = str(os_info.get("uname") or "").strip().lower()
    if raw in ("windows", "darwin"):
        return raw
    if raw in _LINUX_PLATFORMS or uname.startswith("linux"):
        return "linux"
    return raw or None


class EndpointInventory:
    """Kho inventory trong bộ nhớ, idempotent theo endpoint_id (= wazuh agent id nếu có, nếu không = hash hostname)."""

    def __init__(self) -> None:
        self._items: Dict[str, EndpointRecord] = {}

    @staticmethod
    def endpoint_id_for(agent_id: Optional[str], hostname: Optional[str]) -> str:
        if agent_id:
            return f"wazuh-agent-{agent_id}"
        return "host-" + hashlib.sha256(str(hostname or "unknown").lower().encode()).hexdigest()[:12]

    def get(self, endpoint_id: str) -> Optional[EndpointRecord]:
        return self._items.get(endpoint_id)

    def find_by_agent(self, agent_id: str) -> Optional[EndpointRecord]:
        return self._items.get(self.endpoint_id_for(agent_id, None))

    def list(self) -> List[EndpointRecord]:
        return sorted(self._items.values(), key=lambda e: e.endpoint_id)

    def upsert_from_wazuh(self, agent: Dict[str, Any]) -> EndpointRecord:
        """Bản ghi agent từ Wazuh API (GET /agents). Ghi đè mọi trường kỹ thuật, giữ trường khai báo."""
        aid = str(agent.get("id") or "").strip()
        if not aid:
            raise ValueError("Wazuh agent thiếu id")
        eid = self.endpoint_id_for(aid, agent.get("name"))
        rec = self._items.get(eid) or EndpointRecord(endpoint_id=eid)
        os_ = agent.get("os") if isinstance(agent.get("os"), dict) else {}
        values = {
            "wazuh_agent_id": aid,
            "hostname": agent.get("name"),
            "os_name": os_.get("name"),
            "os_platform": normalize_os_platform(os_),
            "os_version": os_.get("version"),
            "ip_addresses": [agent["ip"]] if agent.get("ip") else [],
            "agent_version": agent.get("version"),
            "agent_status": str(agent.get("status") or "unknown").lower(),
            "last_seen": agent.get("lastKeepAlive") or agent.get("last_keep_alive"),
            "groups": list(agent.get("group") or []),
        }
        for k, v in values.items():
            if v not in (None, [], ""):
                setattr(rec, k, v)
                rec.field_provenance[k] = FieldProvenance.WAZUH_VERIFIED.value
        self._items[eid] = rec
        return rec

    def observe_alert(self, raw_alert: Dict[str, Any]) -> Optional[EndpointRecord]:
        """Ghi nhận endpoint từ alert (agent.id/name/ip). Không ghi đè trường đã wazuh_verified."""
        agent = raw_alert.get("agent") if isinstance(raw_alert.get("agent"), dict) else {}
        if not agent.get("id") and not agent.get("name"):
            return None
        eid = self.endpoint_id_for(agent.get("id"), agent.get("name"))
        rec = self._items.get(eid) or EndpointRecord(endpoint_id=eid)
        win = ((raw_alert.get("data") or {}).get("win") or {}) if isinstance(raw_alert.get("data"), dict) else {}
        observed = {
            "wazuh_agent_id": agent.get("id"),
            "hostname": agent.get("name"),
            "ip_addresses": [agent["ip"]] if agent.get("ip") else [],
            "os_platform": "windows" if win else None,
        }
        for k, v in observed.items():
            if v in (None, [], ""):
                continue
            if rec.field_provenance.get(k) == FieldProvenance.WAZUH_VERIFIED.value:
                continue
            if k == "ip_addresses":
                v = sorted(set(rec.ip_addresses) | set(v))
            setattr(rec, k, v)
            rec.field_provenance[k] = FieldProvenance.OBSERVED_IN_ALERT.value
        ts = raw_alert.get("timestamp")
        if ts and rec.field_provenance.get("last_seen") != FieldProvenance.WAZUH_VERIFIED.value:
            prev, cur = _parse_ts(rec.last_seen), _parse_ts(ts)
            if cur and (prev is None or cur > prev):  # sự kiện đến trễ không làm lùi last_seen
                rec.last_seen = cur.isoformat()
                rec.field_provenance["last_seen"] = FieldProvenance.OBSERVED_IN_ALERT.value
        rec.alert_count += 1
        self._items[eid] = rec
        return rec

    def declare(self, endpoint_id: str, **fields: Any) -> EndpointRecord:
        rec = self._items.get(endpoint_id)
        if rec is None:
            raise KeyError(f"endpoint {endpoint_id} không tồn tại")
        for k, v in fields.items():
            if k not in DECLARED_FIELDS:
                raise PermissionError(f"Trường '{k}' không được khai báo thủ công (chỉ {DECLARED_FIELDS})")
            if k == "asset_criticality":
                v = str(v).upper()
                if v not in VALID_CRITICALITY:
                    raise ValueError(f"asset_criticality không hợp lệ: {v}")
            setattr(rec, k, v)
            rec.field_provenance[k] = FieldProvenance.USER_DECLARED.value
        return rec

    @classmethod
    def from_alerts(cls, alerts: Iterable[Dict[str, Any]]) -> "EndpointInventory":
        inv = cls()
        for a in alerts:
            inv.observe_alert(a)
        return inv
