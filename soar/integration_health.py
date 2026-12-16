"""
soar/integration_health.py — Mission 4N.39: evidence-based integration health for external SOC sources.

Three independent kinds of evidence, never merged into one "connected" flag:

1. Ingress evidence (push integrations, e.g. Wazuh integratord -> POST /api/webhook/wazuh):
   the last time an event from a source was ACCEPTED by the webhook, rejection counts and the rejection
   category (auth / signature / replay_or_clock / rate_limit / schema / too_large / unavailable / internal).
   Only categories and timestamps are kept — never headers, tokens or payloads.
2. Endpoint probe evidence (pull/telemetry endpoints configured for adapters): a bounded TCP handshake via the
   adapters' own `validate_connection()` — ONLY when SOAR_INTEGRATION_PROBES_ENABLED=true (operator authorization).
   A successful probe means "port reachable", not "integration working".
3. Tailscale device evidence: `tailscale status --json` of THIS host (when the CLI exists). A peer being online
   says nothing about the application on it and is reported separately.

Status per integration (most to least proven):
  RECEIVING        events accepted within SOAR_INTEGRATION_FRESH_SECONDS (default 900 s)
  STALE            events were accepted before, but not recently
  AUTH_FAILING     the source reached the webhook recently but was rejected (auth/signature/replay)
  REACHABLE_ONLY   TCP probe OK, no accepted events yet
  UNREACHABLE      TCP probe failed
  NO_EVIDENCE      configured or expected, but nothing observed and no probe allowed
State is per API process and in-memory (resets on restart); durable history is the ingest queue / audit log.
"""
from __future__ import annotations

import ipaddress
import json
import os
import shutil
import subprocess
import threading
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional

TAILNET_V4 = ipaddress.ip_network("100.64.0.0/10")
TAILNET_V6 = ipaddress.ip_network("fd7a:115c:a1e0::/48")
AUTH_CATEGORIES = {"auth", "signature", "replay_or_clock"}

# Integrations the SOC expects. "push" = the source calls our webhook; "pull" = an adapter endpoint we may probe.
KNOWN_INTEGRATIONS = (
    # 4N.40: Wazuh = push (webhook). Pull là Wazuh **Indexer** (:9200) — báo cáo riêng ở khóa "wazuh_indexer"
    # (soar/wazuh_indexer/health.py); probe ở đây chỉ là TCP tới Manager API (WAZUH_API_HOST), không phải pull.
    {"name": "wazuh", "label": "Wazuh manager", "mode": "push", "env": "WAZUH_API_HOST",
     "adapter": "WazuhAdapter", "config_key": "wazuh_host"},
    {"name": "waf", "label": "WAF / ModSecurity", "mode": "push+pull", "env": "WAF_LOG_ENDPOINT",
     "adapter": "WAFAdapter", "config_key": "waf_endpoint"},
    {"name": "edr", "label": "Windows EDR / endpoint", "mode": "push+pull", "env": "EDR_SERVER_URL",
     "adapter": "EndpointAdapter", "config_key": "edr_server_url"},
    {"name": "linux", "label": "Linux telemetry", "mode": "push+pull", "env": "LINUX_TELEMETRY_URL",
     "adapter": "LinuxAdapter", "config_key": "server_url"},
)
# Webhook "source" values that belong to each integration.
SOURCE_ALIASES = {
    "wazuh": "wazuh", "waf": "waf", "modsecurity": "waf", "nginx_waf": "waf",
    "edr": "edr", "sysmon": "edr", "windows": "edr", "endpoint": "edr",
    "linux": "linux", "auditd": "linux",
}


def _iso(ts: Optional[float]) -> Optional[str]:
    if ts is None:
        return None
    return datetime.fromtimestamp(ts, timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def is_tailnet_address(ip: Optional[str]) -> bool:
    try:
        addr = ipaddress.ip_address(str(ip))
    except ValueError:
        return False
    return addr in (TAILNET_V4 if addr.version == 4 else TAILNET_V6)


def classify_rejection(status: int, detail: str = "") -> str:
    text = (detail or "").lower()
    if status == 401:
        if "timestamp" in text or "replay" in text:
            return "replay_or_clock"
        if "signature" in text or "hmac" in text:
            return "signature"
        return "auth"
    return {429: "rate_limit", 413: "too_large", 400: "schema", 422: "schema", 503: "unavailable"}.get(
        status, "internal" if status >= 500 else "rejected")


@dataclass
class IngressStats:
    source: str
    accepted: int = 0
    duplicates: int = 0
    rejected: int = 0
    last_accepted_at: Optional[float] = None
    last_rejected_at: Optional[float] = None
    last_rejection_category: Optional[str] = None
    rejection_categories: Dict[str, int] = field(default_factory=dict)
    last_peer_ip: Optional[str] = None
    last_peer_is_tailnet: Optional[bool] = None

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["last_accepted_at"] = _iso(self.last_accepted_at)
        d["last_rejected_at"] = _iso(self.last_rejected_at)
        return d


class IngressRegistry:
    """Thread-safe, bounded in-memory record of webhook outcomes."""

    MAX_SOURCES = 64

    def __init__(self, clock: Callable[[], float] = time.time) -> None:
        self._lock = threading.Lock()
        self._stats: Dict[str, IngressStats] = {}
        self._clock = clock

    def _get(self, source: str) -> IngressStats:
        key = (source or "unknown").strip().lower()[:64] or "unknown"
        if key not in self._stats and len(self._stats) >= self.MAX_SOURCES:
            key = "other"
        return self._stats.setdefault(key, IngressStats(source=key))

    def record(self, *, source: str, status: int, detail: str = "", peer_ip: Optional[str] = None,
               duplicate: bool = False) -> None:
        now = self._clock()
        with self._lock:
            st = self._get(source)
            st.last_peer_ip = peer_ip
            st.last_peer_is_tailnet = is_tailnet_address(peer_ip) if peer_ip else None
            if 200 <= status < 300:
                st.accepted += 1
                st.duplicates += 1 if duplicate else 0
                st.last_accepted_at = now
            else:
                category = classify_rejection(status, detail)
                st.rejected += 1
                st.last_rejected_at = now
                st.last_rejection_category = category
                st.rejection_categories[category] = st.rejection_categories.get(category, 0) + 1

    def snapshot(self) -> Dict[str, IngressStats]:
        with self._lock:
            return {k: IngressStats(**{**asdict(v), "rejection_categories": dict(v.rejection_categories)})
                    for k, v in self._stats.items()}

    def reset(self) -> None:
        with self._lock:
            self._stats.clear()


ingress_registry = IngressRegistry()

# EVID-01 (2026-12-01): the ingress registry lives in the API process memory, so every restart (a patch, a reboot)
# showed NO_EVIDENCE although hundreds of authenticated live alerts were stored. A source may register a function that
# returns the epoch of its newest PERSISTED live record; it is used only when this process has not accepted an event yet,
# and the result says so (evidence_source = "persisted_live_record").
_persisted_evidence: Dict[str, Callable[[], Optional[float]]] = {}


def register_persisted_evidence(source: str, fn: Callable[[], Optional[float]]) -> None:
    _persisted_evidence[source] = fn


# ---------------------------------------------------------------------------- Tailscale (this host only)

def tailscale_status(runner: Callable[..., Any] = subprocess.run, which: Callable[[str], Optional[str]] = shutil.which,
                     timeout: float = 3.0) -> Dict[str, Any]:
    """Local device status. Read-only (`tailscale status --json`); never runs `up`, `set` or `login`."""
    binary = which("tailscale")
    if not binary:
        return {"available": False, "state": "NOT_INSTALLED", "detail": "tailscale CLI not found on this host"}
    try:
        proc = runner([binary, "status", "--json"], capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.SubprocessError) as exc:
        return {"available": True, "state": "UNKNOWN", "detail": f"status failed: {exc.__class__.__name__}"}
    if proc.returncode != 0 and not (proc.stdout or "").strip():
        return {"available": True, "state": "UNKNOWN", "detail": (proc.stderr or "").strip()[:200]}
    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError:
        return {"available": True, "state": "UNKNOWN", "detail": "unparseable status output"}
    me = data.get("Self") or {}
    peers = list((data.get("Peer") or {}).values())
    return {
        "available": True,
        "state": str(data.get("BackendState") or "UNKNOWN"),   # Running / Stopped / NeedsLogin / ...
        "hostname": me.get("HostName"),
        "dns_name": me.get("DNSName"),
        "tailscale_ips": list(me.get("TailscaleIPs") or []),
        "online": bool(me.get("Online")),
        "tags": list(me.get("Tags") or []),
        "peers_total": len(peers),
        "peers_online": sum(1 for p in peers if p.get("Online")),
        "detail": "Device-level status only; says nothing about application endpoints.",
    }


# ---------------------------------------------------------------------------- probes & aggregation

def probes_enabled() -> bool:
    return os.getenv("SOAR_INTEGRATION_PROBES_ENABLED", "").strip().lower() in ("1", "true", "yes")


def _probe(spec: Dict[str, Any], target: str) -> Dict[str, Any]:
    from soar import adapters

    cls = getattr(adapters, spec["adapter"])
    adapter = cls(config={spec["config_key"]: target, "allow_live_connect": True,
                          "probe_timeout_seconds": float(os.getenv("SOAR_INTEGRATION_PROBE_TIMEOUT", "3"))})
    return adapter.validate_connection().to_dict()


def _overall(ingress: Optional[IngressStats], probe: Optional[Dict[str, Any]], fresh_seconds: float,
             now: float) -> str:
    if ingress and ingress.last_accepted_at and now - ingress.last_accepted_at <= fresh_seconds:
        return "RECEIVING"
    if (ingress and ingress.last_rejected_at and now - ingress.last_rejected_at <= fresh_seconds
            and ingress.last_rejection_category in AUTH_CATEGORIES
            and (not ingress.last_accepted_at or ingress.last_rejected_at > ingress.last_accepted_at)):
        return "AUTH_FAILING"
    if ingress and ingress.last_accepted_at:
        return "STALE"
    if probe:
        if probe.get("connection_state") == "CONNECTED":
            return "REACHABLE_ONLY"
        if probe.get("connection_state") in ("DISCONNECTED", "DEGRADED"):
            return "UNREACHABLE"
    return "NO_EVIDENCE"


def wazuh_indexer_health() -> Dict[str, Any]:
    """Chẩn đoán phân tầng Wazuh Indexer; không chạm mạng khi WAZUH_PULL_ENABLED != true."""
    try:
        from soar.wazuh_indexer.config import load_config
        from soar.wazuh_indexer.health import run_health
        cfg = load_config()
        if not cfg.enabled:
            return {"component": "wazuh_indexer", "overall": "NOT_CONFIGURED", "integration_verified": False,
                    "detail": "WAZUH_PULL_ENABLED is not true"}
        return run_health(cfg, include_soar=False)
    except Exception as exc:  # trang health không được vỡ vì chẩn đoán
        return {"component": "wazuh_indexer", "overall": "NOT_VERIFIED", "integration_verified": False,
                "detail": f"health check error: {exc.__class__.__name__}"}


def integration_health(*, registry: IngressRegistry = ingress_registry, now: Optional[float] = None,
                       probe_fn: Callable[[Dict[str, Any], str], Dict[str, Any]] = _probe,
                       tailscale_fn: Callable[[], Dict[str, Any]] = tailscale_status,
                       indexer_fn: Optional[Callable[[], Dict[str, Any]]] = None) -> Dict[str, Any]:
    now = time.time() if now is None else now
    fresh = float(os.getenv("SOAR_INTEGRATION_FRESH_SECONDS", "900"))
    snap = registry.snapshot()
    allow_probe = probes_enabled()

    grouped: Dict[str, List[IngressStats]] = {}
    for key, st in snap.items():
        grouped.setdefault(SOURCE_ALIASES.get(key, key), []).append(st)

    def merged(name: str) -> Optional[IngressStats]:
        parts = grouped.get(name) or []
        if not parts:
            return None
        out = IngressStats(source=name)
        for st in parts:
            out.accepted += st.accepted
            out.duplicates += st.duplicates
            out.rejected += st.rejected
            for cat, n in st.rejection_categories.items():
                out.rejection_categories[cat] = out.rejection_categories.get(cat, 0) + n
            if st.last_accepted_at and (not out.last_accepted_at or st.last_accepted_at > out.last_accepted_at):
                out.last_accepted_at, out.last_peer_ip, out.last_peer_is_tailnet = (
                    st.last_accepted_at, st.last_peer_ip, st.last_peer_is_tailnet)
            if st.last_rejected_at and (not out.last_rejected_at or st.last_rejected_at > out.last_rejected_at):
                out.last_rejected_at, out.last_rejection_category = st.last_rejected_at, st.last_rejection_category
        return out

    integrations = []
    for spec in KNOWN_INTEGRATIONS:
        target = os.getenv(spec["env"], "").strip()
        ingress = merged(spec["name"])
        evidence_source = "this_process" if ingress and ingress.last_accepted_at else None
        use_persisted = os.getenv("SOAR_HEALTH_PERSISTED_EVIDENCE", "true").strip().lower() not in ("0", "false", "no", "off")
        if use_persisted and (ingress is None or not ingress.last_accepted_at) and spec["name"] in _persisted_evidence:
            try:
                persisted_ts = _persisted_evidence[spec["name"]]()
            except Exception:  # evidence lookup must never break the health page
                persisted_ts = None
            if persisted_ts:
                ingress = ingress or IngressStats(source=spec["name"])
                ingress.last_accepted_at = persisted_ts
                evidence_source = "persisted_live_record"
        probe = None
        if target and allow_probe:
            try:
                probe = probe_fn(spec, target)
            except Exception as exc:  # a broken probe must not break the health page
                probe = {"connection_state": "DEGRADED", "detail": f"probe error: {exc.__class__.__name__}"}
        integrations.append({
            "name": spec["name"],
            "label": spec["label"],
            "mode": spec["mode"],
            "endpoint_configured": bool(target),
            "probe": probe if probe is not None else {
                "connection_state": "NOT_PROBED",
                "detail": ("probes disabled (SOAR_INTEGRATION_PROBES_ENABLED is not true)" if target
                           else f"{spec['env']} not set"),
            },
            "ingress": ingress.to_dict() if ingress else None,
            "evidence_source": evidence_source,
            "status": _overall(ingress, probe, fresh, now),
        })

    unattributed = {k: v.to_dict() for k, v in snap.items()
                    if SOURCE_ALIASES.get(k, k) not in {s["name"] for s in KNOWN_INTEGRATIONS}}
    return {
        "checked_at": _iso(now),
        "fresh_window_seconds": fresh,
        "probes_enabled": allow_probe,
        "tailscale": tailscale_fn(),
        "integrations": integrations,
        "wazuh_indexer": (indexer_fn or wazuh_indexer_health)(),
        "unattributed_ingress": unattributed,
        "note": "Network reachability (Tailscale/TCP) is not application-level authorization; "
                "RECEIVING requires events accepted by the authenticated webhook.",
    }
