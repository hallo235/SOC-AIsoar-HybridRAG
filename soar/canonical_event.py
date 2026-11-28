"""
soar/canonical_event.py
Mission 4N.12: Canonical Security Event Contract & Schema Normalization.

Defines the enterprise canonical security event representation for all incoming
security telemetry (SIEM, WAF, Endpoint/EDR, Network IDS, Cloud).
Enforces:
- Strict validation (IP addresses, ports, severity enums, UTC timestamps).
- Original raw event provenance preservation.
- Controlled extension structure for source-specific telemetry.
- Bounded error handling without crashing ingestion workers.
- Seamless bidirectional conversion with legacy NormalizedAlert.
- Schema versioning (schema_version = "1.0.0").
"""

from __future__ import annotations

import enum
import hashlib
import ipaddress
import json
import logging
import re
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple, Union

from .timestamps import parse_timestamp_utc

logger = logging.getLogger("soar.canonical_event")

SCHEMA_VERSION = "1.0.0"


class SeverityLevel(str, enum.Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFORMATIONAL = "INFORMATIONAL"
    UNKNOWN = "UNKNOWN"

    @classmethod
    def from_any(cls, value: Any) -> "SeverityLevel":
        if isinstance(value, SeverityLevel):
            return value
        if value is None:
            return cls.UNKNOWN
        v_str = str(value).strip().upper()
        # Handle numeric scale (e.g. Wazuh 0-16, Syslog 0-7)
        if v_str.isdigit():
            num = int(v_str)
            if num >= 12:
                return cls.CRITICAL
            elif num >= 8:
                return cls.HIGH
            elif num >= 5:
                return cls.MEDIUM
            elif num >= 3:
                return cls.LOW
            else:
                return cls.INFORMATIONAL
        
        mapping = {
            "CRITICAL": cls.CRITICAL,
            "FATAL": cls.CRITICAL,
            "VERY HIGH": cls.CRITICAL,
            "HIGH": cls.HIGH,
            "ERROR": cls.HIGH,
            "MEDIUM": cls.MEDIUM,
            "MODERATE": cls.MEDIUM,
            "WARNING": cls.MEDIUM,
            "WARN": cls.MEDIUM,
            "LOW": cls.LOW,
            "NOTICE": cls.LOW,
            "INFO": cls.INFORMATIONAL,
            "INFORMATIONAL": cls.INFORMATIONAL,
            "DEBUG": cls.INFORMATIONAL,
        }
        return mapping.get(v_str, cls.UNKNOWN)


class NormalizationStatus(str, enum.Enum):
    NORMALIZED = "NORMALIZED"
    PARTIALLY_NORMALIZED = "PARTIALLY_NORMALIZED"
    DEGRADED = "DEGRADED"
    MALFORMED = "MALFORMED"


class SourceType(str, enum.Enum):
    SIEM = "SIEM"
    WAF = "WAF"
    ENDPOINT_EDR = "ENDPOINT_EDR"
    NETWORK_IDS = "NETWORK_IDS"
    IAM_AUDIT = "IAM_AUDIT"
    CLOUD_SECURITY = "CLOUD_SECURITY"
    SYNTHETIC = "SYNTHETIC"
    UNKNOWN = "UNKNOWN"


EventSourceType = SourceType


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def utc_now_iso() -> str:
    return utc_now().replace(microsecond=0).isoformat().replace("+00:00", "Z")


def parse_to_utc_iso(timestamp_val: Any) -> Tuple[str, Optional[datetime]]:
    """Parse various timestamp representations into timezone-aware UTC ISO-8601 string."""
    if not timestamp_val:
        now = utc_now()
        return now.replace(microsecond=0).isoformat().replace("+00:00", "Z"), now

    if isinstance(timestamp_val, datetime):
        dt = timestamp_val if timestamp_val.tzinfo else timestamp_val.replace(tzinfo=timezone.utc)
        dt_utc = dt.astimezone(timezone.utc)
        return dt_utc.replace(microsecond=0).isoformat().replace("+00:00", "Z"), dt_utc

    if isinstance(timestamp_val, (int, float)):
        # Epoch timestamp (seconds or milliseconds)
        try:
            val = float(timestamp_val)
            if val > 1e11:  # milliseconds
                val = val / 1000.0
            dt = datetime.fromtimestamp(val, tz=timezone.utc)
            return dt.replace(microsecond=0).isoformat().replace("+00:00", "Z"), dt
        except Exception:
            pass

    s = str(timestamp_val).strip()
    try:
        # Standard ISO-8601
        dt_utc = parse_timestamp_utc(s)  # ISO-8601 + Wazuh "+0000", Python-version-independent
        return dt_utc.replace(microsecond=0).isoformat().replace("+00:00", "Z"), dt_utc
    except Exception:
        pass

    # Common Syslog / Wazuh formats (e.g. 2026-11-13T02:00:00.000+0000)
    for fmt in (
        "%Y-%m-%dT%H:%M:%S.%f%z",
        "%Y-%m-%dT%H:%M:%S%z",
        "%Y-%m-%d %H:%M:%S",
        "%b %d %H:%M:%S",
    ):
        try:
            dt = datetime.strptime(s, fmt)
            if not dt.tzinfo:
                dt = dt.replace(tzinfo=timezone.utc)
            dt_utc = dt.astimezone(timezone.utc)
            return dt_utc.replace(microsecond=0).isoformat().replace("+00:00", "Z"), dt_utc
        except Exception:
            continue

    # Fallback to current UTC time if unparseable, returning None for parsed dt to signal failure
    now = utc_now()
    return now.replace(microsecond=0).isoformat().replace("+00:00", "Z"), None


def validate_ip(ip_str: Optional[str]) -> Optional[str]:
    """Validate IPv4 or IPv6 address. Returns sanitized IP or None if invalid/unspecified."""
    if not ip_str:
        return None
    cleaned = str(ip_str).strip()
    if not cleaned or cleaned.lower() in {"unknown", "none", "null", "-", "0.0.0.0"}:
        return None
    try:
        # Strip port if present e.g. 192.168.1.1:8080
        if ":" in cleaned and not (cleaned.startswith("[") or "::" in cleaned):
            cleaned = cleaned.split(":")[0]
        addr = ipaddress.ip_address(cleaned)
        return str(addr)
    except ValueError:
        return None


def validate_port(port_val: Any) -> Optional[int]:
    """Validate port number in range 0-65535."""
    if port_val is None:
        return None
    try:
        p = int(port_val)
        if 0 <= p <= 65535:
            return p
        return None
    except (ValueError, TypeError):
        return None


def compute_idempotency_key(
    source_product: str,
    source_event_id: str,
    event_timestamp: str,
    rule_id: str,
    source_ip: Optional[str],
    raw_payload: Optional[Dict[str, Any]] = None,
) -> str:
    """Compute deterministic SHA-256 idempotency fingerprint."""
    core = {
        "source_product": str(source_product).lower().strip(),
        "source_event_id": str(source_event_id).strip(),
        "event_timestamp": str(event_timestamp).strip(),
        "rule_id": str(rule_id).strip(),
        "source_ip": str(source_ip or "").strip(),
    }
    encoded = json.dumps(core, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


@dataclass
class CanonicalSecurityEvent:
    """
    Canonical Security Event contract conforming to Mission 4N.12.
    Serves as the unified ingestion model for all security adapters.
    """
    # 1. Identifiers & Lineage
    event_id: str = field(default_factory=lambda: f"evt-{uuid.uuid4().hex[:12]}")
    source_event_id: str = "unknown"
    source_type: str = SourceType.UNKNOWN.value
    event_source: Optional[str] = None
    source_product: str = "unknown"
    source_instance: str = "default"
    correlation_id: str = field(default_factory=lambda: f"corr-{uuid.uuid4().hex[:12]}")
    idempotency_key: str = ""

    # 2. Timestamps (Timezone-Aware UTC)
    event_timestamp: str = field(default_factory=utc_now_iso)
    ingestion_timestamp: str = field(default_factory=utc_now_iso)

    # 3. Entity & Host Attributes
    hostname: Optional[str] = None
    agent_id: Optional[str] = None
    source_ip: Optional[str] = None
    destination_ip: Optional[str] = None
    source_port: Optional[int] = None
    destination_port: Optional[int] = None
    protocol: Optional[str] = None
    username: Optional[str] = None

    # 4. Detection & Rule Taxonomy
    event_category: str = "SECURITY_ALERT"
    event_action: str = "DETECTED"
    severity: str = SeverityLevel.UNKNOWN.value
    rule_id: str = "RULE-GENERIC"
    rule_description: str = "Unspecified Security Event"
    mitre_tactics: List[str] = field(default_factory=list)
    mitre_techniques: List[str] = field(default_factory=list)

    # 5. Provenance & Raw Evidence
    raw_event_reference: str = ""
    raw_payload: Dict[str, Any] = field(default_factory=dict)
    normalization_status: str = NormalizationStatus.NORMALIZED.value
    normalization_errors: List[str] = field(default_factory=list)
    provenance: Dict[str, Any] = field(default_factory=dict)

    # 6. Controlled Extensions (Domain-Specific Attributes)
    extensions: Dict[str, Any] = field(default_factory=dict)
    schema_version: str = SCHEMA_VERSION

    def __post_init__(self):
        # Sync source_type and event_source
        if self.event_source and self.source_type == SourceType.UNKNOWN.value:
            self.source_type = self.event_source
        elif not self.event_source:
            self.event_source = self.source_type

        # Validate required identifiers
        if not self.event_id:
            self.normalization_errors.append("event_id: missing required field")
            self.normalization_status = NormalizationStatus.MALFORMED.value
        if not self.rule_id:
            self.normalization_errors.append("rule_id: missing required field")
            self.normalization_status = NormalizationStatus.MALFORMED.value

        # Validate & normalize timestamps
        orig_ts = self.event_timestamp
        self.event_timestamp, dt_parsed = parse_to_utc_iso(self.event_timestamp)
        if orig_ts and dt_parsed is None:
            self.normalization_errors.append(f"timestamp: invalid or unparseable format '{orig_ts}'")

        self.ingestion_timestamp, _ = parse_to_utc_iso(self.ingestion_timestamp)

        # Validate IPs
        if self.source_ip:
            sanitized = validate_ip(self.source_ip)
            if not sanitized and self.source_ip:
                self.normalization_errors.append(f"source_ip: invalid format '{self.source_ip}'")
            self.source_ip = sanitized

        if self.destination_ip:
            sanitized = validate_ip(self.destination_ip)
            if not sanitized and self.destination_ip:
                self.normalization_errors.append(f"destination_ip: invalid format '{self.destination_ip}'")
            self.destination_ip = sanitized

        # Validate Ports
        if self.source_port is not None:
            v_sp = validate_port(self.source_port)
            if v_sp is None:
                self.normalization_errors.append(f"source_port: out of bounds '{self.source_port}'")
            self.source_port = v_sp

        if self.destination_port is not None:
            v_dp = validate_port(self.destination_port)
            if v_dp is None:
                self.normalization_errors.append(f"destination_port: out of bounds '{self.destination_port}'")
            self.destination_port = v_dp

        # Normalize Protocol
        if self.protocol:
            self.protocol = str(self.protocol).strip().upper()

        # Normalize Severity
        self.severity = SeverityLevel.from_any(self.severity).value

        # Compute raw payload reference / hash if not provided
        if not self.raw_event_reference and self.raw_payload:
            raw_bytes = json.dumps(self.raw_payload, sort_keys=True, default=str).encode("utf-8")
            self.raw_event_reference = f"sha256:{hashlib.sha256(raw_bytes).hexdigest()}"

        # Compute Idempotency Key
        if not self.idempotency_key:
            self.idempotency_key = compute_idempotency_key(
                source_product=self.source_product,
                source_event_id=self.source_event_id,
                event_timestamp=self.event_timestamp,
                rule_id=self.rule_id,
                source_ip=self.source_ip,
                raw_payload=self.raw_payload,
            )

        # Compute Normalization Status
        if self.normalization_status != NormalizationStatus.MALFORMED.value:
            if self.normalization_errors:
                if not self.rule_id or not self.source_event_id:
                    self.normalization_status = NormalizationStatus.MALFORMED.value
                else:
                    self.normalization_status = NormalizationStatus.PARTIALLY_NORMALIZED.value

    def compute_idempotency_key(self) -> str:
        """Compute or re-compute deterministic SHA-256 fingerprint."""
        return compute_idempotency_key(
            source_product=self.source_product,
            source_event_id=self.source_event_id,
            event_timestamp=self.event_timestamp,
            rule_id=self.rule_id,
            source_ip=self.source_ip,
            raw_payload=self.raw_payload,
        )

    # Convenience alias properties
    @property
    def src_ip(self) -> Optional[str]:
        return self.source_ip

    @property
    def dst_ip(self) -> Optional[str]:
        return self.destination_ip

    @property
    def src_port(self) -> Optional[int]:
        return self.source_port

    @property
    def dst_port(self) -> Optional[int]:
        return self.destination_port

    @property
    def src_host(self) -> Optional[str]:
        return self.hostname

    @property
    def src_user(self) -> Optional[str]:
        return self.username

    @property
    def action(self) -> str:
        return self.event_action

    @property
    def blocked(self) -> bool:
        return bool(self.provenance.get("is_blocked_verified", False))

    @property
    def mitre_attack_ids(self) -> List[str]:
        return self.mitre_techniques

    @property
    def process_name(self) -> Optional[str]:
        return self.extensions.get("endpoint", {}).get("process_name")

    @property
    def process_pid(self) -> Optional[int]:
        return self.extensions.get("endpoint", {}).get("process_id")

    @property
    def process_command_line(self) -> Optional[str]:
        return self.extensions.get("endpoint", {}).get("command_line")

    @property
    def parent_process_name(self) -> Optional[str]:
        return self.extensions.get("endpoint", {}).get("parent_process_name")

    @property
    def parent_process_pid(self) -> Optional[int]:
        return self.extensions.get("endpoint", {}).get("parent_process_id")

    @property
    def http_method(self) -> Optional[str]:
        return self.extensions.get("http", {}).get("method")

    @property
    def http_uri(self) -> Optional[str]:
        return self.extensions.get("http", {}).get("url")

    @property
    def http_status_code(self) -> Optional[int]:
        return self.extensions.get("http", {}).get("status")

    @property
    def http_user_agent(self) -> Optional[str]:
        return self.extensions.get("http", {}).get("user_agent")

    def to_dict(self) -> Dict[str, Any]:
        """Serialize canonical event to standard dictionary."""
        return asdict(self)

    def to_normalized_alert(self) -> Dict[str, Any]:
        """
        Convert to legacy NormalizedAlert dictionary for backward compatibility
        with existing SOAROrchestrator, RuleEngine, CaseManager, and UI views.
        """
        # Determine host/agent
        agent_str = self.agent_id or self.hostname or "unknown-agent"
        host_str = self.hostname or self.agent_id or "unknown-host"
        user_str = self.username or "unknown"
        ip_str = self.source_ip or self.destination_ip or "0.0.0.0"

        # HTTP metadata from extensions
        http_ext = self.extensions.get("http", {})
        http_method = http_ext.get("method")
        url_path = http_ext.get("url") or http_ext.get("uri")
        http_status = http_ext.get("status")
        user_agent = http_ext.get("user_agent")

        # Endpoint metadata from extensions
        endpoint_ext = self.extensions.get("endpoint", {})
        process_str = endpoint_ext.get("process_name") or endpoint_ext.get("command_line") or "unknown"
        parent_proc = endpoint_ext.get("parent_process_name")
        cmd_line = endpoint_ext.get("command_line")
        win_event_id = endpoint_ext.get("windows_event_id")

        return {
            "id": self.event_id,
            "alert_id": self.event_id,
            "event_id": self.event_id,
            "trace_id": self.correlation_id,
            "correlation_id": self.correlation_id,
            "timestamp": self.event_timestamp,
            "source": self.source_product,
            "source_type": self.source_type,
            "source_alert_id": self.source_event_id,
            "original_source": self.raw_payload or {"source": self.source_product},
            "rule_id": self.rule_id,
            "rule_level": self.severity,
            "severity": self.severity,
            "description": self.rule_description,
            "agent": agent_str,
            "host": host_str,
            "user": user_str,
            "ip": ip_str,
            "process": process_str,
            "status": "NORMALIZED",
            "raw_event": self.raw_payload,
            "http_method": http_method,
            "url_path": url_path,
            "http_status": http_status,
            "user_agent": user_agent,
            "source_mode": self.provenance.get("source_mode", "live"),
            "dataset_id": self.provenance.get("dataset_id"),
            "parent_process": parent_proc,
            "command_line": cmd_line,
            "windows_event_id": win_event_id,
            "target_filename": endpoint_ext.get("target_filename"),
            "channel": endpoint_ext.get("channel"),
        }
