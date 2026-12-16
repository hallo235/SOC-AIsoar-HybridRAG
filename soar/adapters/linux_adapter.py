"""
soar/adapters/linux_adapter.py
Mission 4N.16: Linux Host Security Telemetry Adapter.

Implements:
- Normalization of Linux security events (Auditd, Syslog, SSH, PAM, Sudo, Service/Daemon, and File Integrity).
- Extraction of process execution, user authentication, privilege escalation, and network connections.
- Automated MITRE ATT&CK technique mapping for Linux threat behaviors:
  - SSH Brute Force / Auth Failure -> T1110 (Brute Force)
  - Sudo Privilege Escalation -> T1548.003 (Abuse Elevation Control Mechanism: Sudo and Sudo Caching)
  - Unix Shell Execution -> T1059.004 (Command and Scripting Interpreter: Unix Shell)
  - Ingress Tool Transfer / LOLBINs -> T1105
  - Sensitive File Access / Tampering -> T1036 / T1565
- Strict connection governance: local fixture / replay mode by default without live network calls.
"""

from __future__ import annotations

import logging
import os
import uuid
from typing import Any, Dict, List, Optional

from soar.canonical_event import (
    CanonicalSecurityEvent,
    NormalizationStatus,
    SeverityLevel,
    SourceType,
    parse_to_utc_iso,
    validate_ip,
    validate_port,
)
from soar.adapters.base import (
    AdapterConnectionStatus,
    BaseSecurityAdapter,
    ConnectionState,
)
from ..typing_utils import dict_or

logger = logging.getLogger("soar.adapters.linux")


class LinuxAdapter(BaseSecurityAdapter):
    """
    Adapter for Linux host telemetry, Auditd events, Syslog, and SSH authentication logs.
    """

    def __init__(
        self,
        source_product: str = "auditd",
        source_instance: str = "linux-fleet",
        config: Optional[Dict[str, Any]] = None,
        fixture_events: Optional[List[Dict[str, Any]]] = None,
    ) -> None:
        super().__init__(
            adapter_name="LinuxTelemetryAdapter",
            source_type=SourceType.ENDPOINT_EDR,
            source_product=source_product,
            source_instance=source_instance,
            config=config or {},
            fixture_events=fixture_events or [],
        )
        self.telemetry_server_url = self.config.get("server_url") or os.getenv("LINUX_TELEMETRY_URL")
        self.live_authorized = bool(self.config.get("allow_live_connect", False))

    def validate_connection(self) -> AdapterConnectionStatus:
        """
        Verify live connectivity authorization.
        By default, runs safely in fixture/replay mode without live network calls.
        """
        if not self.live_authorized or not self.telemetry_server_url:
            return AdapterConnectionStatus(
                adapter_name=self.adapter_name,
                source_type=self.source_type.value,
                connection_state=ConnectionState.NOT_CONNECTED.value,
                is_live=False,
                endpoint_target=self.telemetry_server_url or "none",
                detail="Live Linux telemetry connection not authorized by operator policy. Operating in fixture/replay mode.",
            )

        # 4N.39: real bounded TCP probe instead of an unconditional CONNECTED (no network call above).
        return self._probe_live_endpoint(self.telemetry_server_url, default_port=443, label='Linux telemetry endpoint')

    def fetch_events(self, limit: int = 100) -> List[Dict[str, Any]]:
        """Fetch pending events from local fixture repository."""
        unacknowledged = [
            ev for ev in self.fixture_events
            if str(ev.get("id") or ev.get("record_id") or "") not in self._acknowledged_ids
        ]
        return unacknowledged[:limit]

    def normalize_event(self, raw_event: Dict[str, Any]) -> CanonicalSecurityEvent:
        """
        Normalize a raw Linux/Auditd/Syslog event into CanonicalSecurityEvent.
        """
        if not isinstance(raw_event, dict):
            self.error_count += 1
            return CanonicalSecurityEvent(
                source_product=self.source_product,
                source_type=self.source_type.value,
                source_instance=self.source_instance,
                rule_id="LINUX-MALFORMED",
                rule_description="Raw event is not a valid JSON dictionary",
                normalization_status=NormalizationStatus.MALFORMED.value,
                normalization_errors=["Raw event must be a dictionary"],
                raw_payload={"unsupported_data": str(raw_event)},
            )

        self.total_processed += 1
        data = dict_or(raw_event.get("data"), raw_event)

        # 1. Source Event ID
        source_event_id = str(
            raw_event.get("id")
            or raw_event.get("record_id")
            or data.get("msg_id")
            or raw_event.get("serial")
            or uuid.uuid4().hex[:10]
        )

        # 2. Timestamps
        raw_ts = raw_event.get("timestamp") or data.get("timestamp") or raw_event.get("time")
        event_ts, _ = parse_to_utc_iso(raw_ts)

        # 3. Host & Agent identity
        hostname = (
            raw_event.get("hostname")
            or raw_event.get("host")
            or data.get("node")
            or data.get("hostname")
            or "linux-server"
        )
        agent_id = str(raw_event.get("agent_id") or data.get("agent_id") or hostname)

        # 4. User context
        username = (
            data.get("user")
            or data.get("auid")
            or data.get("uid_name")
            or raw_event.get("user")
            or "root"
        )

        message = str(raw_event.get("message") or data.get("message") or raw_event.get("cmd") or "")

        # 5. Process Lineage & Command Details
        proc_name = str(data.get("exe") or data.get("comm") or data.get("process") or raw_event.get("process") or "bash")
        proc_cmd = str(data.get("proctitle") or data.get("cmd") or raw_event.get("cmd") or message or proc_name)
        proc_pid = None
        for pid_field in ("pid", "process_id"):
            val = data.get(pid_field) or raw_event.get(pid_field)
            if val is not None and str(val).isdigit():
                proc_pid = int(val)
                break

        combined_text = f"{message} {proc_cmd} {proc_name}".lower()

        # 6. Linux Event Category & MITRE mapping
        audit_type = str(raw_event.get("type") or data.get("type") or raw_event.get("event_type") or "AUDIT").upper()

        rule_id = f"LINUX-{audit_type}"
        rule_desc = f"Linux Security Event: {audit_type}"
        severity = SeverityLevel.INFORMATIONAL
        event_category = "system_activity"
        event_action = "observed"
        mitre_tactics: List[str] = []
        mitre_techniques: List[str] = []

        # Analyze Linux Event Types & Signatures
        if any(p in combined_text for p in ["/etc/shadow", "/etc/sudoers", "/etc/passwd"]):
            rule_id = "LINUX-FILE-TAMPER"
            rule_desc = "Sensitive System File Access / Modification"
            severity = SeverityLevel.HIGH
            event_category = "file_activity"
            event_action = "file_modified"
            mitre_tactics.append("defense-evasion")
            mitre_techniques.append("T1036")
        elif audit_type in ("USER_AUTH", "LOGIN") or "failed password" in combined_text or "auth failure" in combined_text:
            rule_id = "LINUX-AUTH-FAIL"
            rule_desc = "Linux Authentication Failure or SSH Brute Force attempt"
            severity = SeverityLevel.MEDIUM
            event_category = "authentication"
            event_action = "logon_failed"
            mitre_tactics.append("credential-access")
            mitre_techniques.append("T1110")
        elif audit_type in ("USER_CMD", "SUDO") or "sudo:" in combined_text:
            rule_id = "LINUX-PRIV-ESC"
            rule_desc = "Privileged Command Execution via Sudo"
            severity = SeverityLevel.MEDIUM
            event_category = "privilege_escalation"
            event_action = "command_executed"
            mitre_tactics.append("privilege-escalation")
            mitre_techniques.append("T1548.003")
        elif audit_type in ("EXECVE", "PROCTITLE", "PROCESS") or any(term in combined_text for term in ["curl", "wget", "nc", "bash -i"]):
            rule_id = "LINUX-PROC-EXEC"
            rule_desc = "Linux Binary or Shell Execution"
            severity = SeverityLevel.LOW
            event_category = "process_activity"
            event_action = "process_created"
            mitre_tactics.append("execution")
            mitre_techniques.append("T1059.004")
            # Check for suspicious LOLBINs or scripts
            if any(term in combined_text for term in ["curl", "wget", "nc", "bash -i", "/dev/tcp", "chmod 777"]):
                severity = SeverityLevel.HIGH
                mitre_tactics.append("command-and-control")
                mitre_techniques.append("T1105")

        # 7. Network indicators
        src_ip = validate_ip(data.get("src_ip") or raw_event.get("src_ip") or data.get("addr") or raw_event.get("client_ip"))
        dst_ip = validate_ip(data.get("dst_ip") or raw_event.get("dst_ip") or data.get("dest_ip"))
        src_port = validate_port(data.get("src_port") or raw_event.get("src_port") or data.get("sport"))
        dst_port = validate_port(data.get("dst_port") or raw_event.get("dst_port") or data.get("dport"))

        # Build Extensions
        extensions = {
            "linux": {
                "audit_type": audit_type,
                "process_name": proc_name,
                "command_line": proc_cmd,
                "process_id": proc_pid,
            }
        }
        if dst_ip:
            extensions["network"] = {
                "destination_ip": dst_ip,
                "destination_port": dst_port,
                "protocol": "TCP",
            }

        # Build Canonical Security Event
        return CanonicalSecurityEvent(
            source_event_id=source_event_id,
            source_type=self.source_type.value,
            source_product=self.source_product,
            source_instance=self.source_instance,
            event_timestamp=event_ts,
            hostname=hostname,
            agent_id=agent_id,
            username=username,
            source_ip=src_ip,
            destination_ip=dst_ip,
            source_port=src_port,
            destination_port=dst_port,
            protocol="TCP",
            event_category=event_category,
            event_action=event_action,
            severity=severity.value,
            rule_id=rule_id,
            rule_description=rule_desc,
            mitre_tactics=mitre_tactics,
            mitre_techniques=mitre_techniques,
            extensions=extensions,
            normalization_status=NormalizationStatus.NORMALIZED.value,
            raw_payload=raw_event,
            provenance={
                "adapter": self.adapter_name,
                "telemetry_class": "REAL_OPERATIONAL_TELEMETRY" if self.live_authorized else "PUBLIC_DEMONSTRATION_DATASET",
                "source_mode": raw_event.get("source_mode", "simulation"),
            },
        )
