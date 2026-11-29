"""
soar/adapters/endpoint_adapter.py
Mission 4N.12: Windows / Endpoint Detection & Response (EDR) Telemetry Adapter.

Implements:
- Source-neutral endpoint telemetry parsing (Sysmon, Windows Security, Defender, generic EDR).
- Normalization of process creation, parent-child process lineages, command lines, and LOLBINs.
- File and network activity extraction (Event IDs 1, 3, 11, 4688, etc.).
- Automated MITRE ATT&CK mapping for execution, defense evasion, and persistence.
- Safe local fixture processing without connecting to real Windows EDR agents.
"""

from __future__ import annotations

import logging
import ntpath  # Windows agents send C:\...\x.exe; posix basename would keep the whole path on Ubuntu
import os
import re
import uuid
from typing import Any, Dict, List, Optional, Tuple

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

logger = logging.getLogger("soar.adapters.endpoint")


class EndpointAdapter(BaseSecurityAdapter):
    """
    Adapter for Endpoint Detection & Response (EDR) and Windows Event telemetry.
    Supports Sysmon, Windows Event Log, and simulated EDR alerts.
    """

    FIXTURE_MODE_IS_HEALTHY = True  # operational on fixtures/replay (pre-4N.39 behaviour)

    def __init__(
        self,
        source_product: str = "sysmon",
        source_instance: str = "edr-agent-fleet",
        config: Optional[Dict[str, Any]] = None,
        fixture_events: Optional[List[Dict[str, Any]]] = None,
    ) -> None:
        super().__init__(
            adapter_name="EndpointEDRAdapter",
            source_type=SourceType.ENDPOINT_EDR,
            source_product=source_product,
            source_instance=source_instance,
            config=config or {},
            fixture_events=fixture_events or [],
        )
        self.edr_server_url = self.config.get("edr_server_url") or os.getenv("EDR_SERVER_URL")
        self.live_authorized = bool(self.config.get("allow_live_connect", False))

    def validate_connection(self) -> AdapterConnectionStatus:
        """
        Adheres to Mission 4N.12 directive 2.1:
        Do not connect to real Windows EDR agents unless explicitly authorized.
        """
        if not self.live_authorized or not self.edr_server_url:
            return AdapterConnectionStatus(
                adapter_name=self.adapter_name,
                source_type=self.source_type.value,
                connection_state=ConnectionState.NOT_CONNECTED.value,
                is_live=False,
                endpoint_target=self.edr_server_url or "none",
                detail="Live EDR connection is NOT AUTHORIZED by operator policy. Operating in fixture/mock mode.",
            )

        # 4N.39: real bounded TCP probe instead of an unconditional CONNECTED (no network call above).
        return self._probe_live_endpoint(self.edr_server_url, default_port=443, label='EDR server')


    def fetch_events(self, limit: int = 100) -> List[Dict[str, Any]]:
        unacknowledged = [
            ev for ev in self.fixture_events
            if str(ev.get("id") or ev.get("event_record_id") or "") not in self._acknowledged_ids
        ]
        return unacknowledged[:limit]

    def normalize_event(self, raw_event: Dict[str, Any]) -> CanonicalSecurityEvent:
        """
        Normalize a raw endpoint/Sysmon/EDR dictionary into CanonicalSecurityEvent.
        Preserves process lineage, command line, user context, and file indicators.
        """
        if not isinstance(raw_event, dict):
            self.error_count += 1
            return CanonicalSecurityEvent(
                source_product=self.source_product,
                source_type=self.source_type.value,
                source_instance=self.source_instance,
                rule_id="EDR-MALFORMED",
                rule_description="Raw event is not a valid JSON object",
                normalization_status=NormalizationStatus.MALFORMED.value,
                normalization_errors=["Raw event must be a dictionary"],
                raw_payload={"unsupported_data": str(raw_event)},
            )

        self.total_processed += 1
        data = raw_event.get("data") if isinstance(raw_event.get("data"), dict) else raw_event
        event_data = data.get("event_data") if isinstance(data.get("event_data"), dict) else data

        # 1. Source Event ID
        source_event_id = str(
            raw_event.get("event_record_id")
            or raw_event.get("id")
            or raw_event.get("event_id")
            or data.get("record_id")
            or uuid.uuid4().hex[:10]
        )

        # 2. Timestamps
        raw_ts = raw_event.get("timestamp") or raw_event.get("UtcTime") or data.get("timestamp")
        event_ts, _ = parse_to_utc_iso(raw_ts)

        # 3. Host & User Identity
        hostname = (
            raw_event.get("hostname")
            or raw_event.get("computer_name")
            or data.get("Computer")
            or data.get("computer_name")
            or data.get("host")
            or "endpoint-host"
        )
        agent_id = str(raw_event.get("agent_id") or data.get("agent_id") or hostname)
        username = (
            event_data.get("User")
            or event_data.get("TargetUserName")
            or event_data.get("SubjectUserName")
            or raw_event.get("user_name")
            or raw_event.get("user")
            or "SYSTEM"
        )

        # 4. Process Lineage & Command Line
        proc_obj = raw_event.get("process") or event_data.get("process")
        parent_obj = raw_event.get("parent_process") or event_data.get("parent_process")

        if isinstance(proc_obj, dict):
            image_path = str(proc_obj.get("path") or proc_obj.get("name") or "")
            process_name = str(proc_obj.get("name") or (ntpath.basename(image_path) if image_path else "unknown_process"))
            command_line = str(proc_obj.get("command_line") or image_path)
            raw_pid = proc_obj.get("pid")
            process_id = int(str(raw_pid), 0) if raw_pid and str(raw_pid).isalnum() else None
        else:
            image_path = str(
                event_data.get("Image")
                or event_data.get("process")
                or event_data.get("NewProcessName")
                or raw_event.get("process")
                or ""
            )
            process_name = ntpath.basename(image_path) if image_path else "unknown_process"
            command_line = str(
                event_data.get("CommandLine")
                or event_data.get("command_line")
                or raw_event.get("command_line")
                or image_path
            )
            raw_pid = event_data.get("ProcessId") or event_data.get("pid")
            process_id = int(str(raw_pid), 0) if raw_pid and str(raw_pid).isalnum() else None

        if isinstance(parent_obj, dict):
            parent_image = str(parent_obj.get("path") or parent_obj.get("name") or "")
            parent_process_name = str(parent_obj.get("name") or (ntpath.basename(parent_image) if parent_image else ""))
            raw_ppid = parent_obj.get("pid")
            parent_pid = int(str(raw_ppid), 0) if raw_ppid and str(raw_ppid).isalnum() else None
        else:
            parent_image = str(event_data.get("ParentImage") or event_data.get("ParentProcessName") or "")
            parent_process_name = ntpath.basename(parent_image) if parent_image else None
            raw_ppid = event_data.get("ParentProcessId") or event_data.get("ppid")
            parent_pid = int(str(raw_ppid), 0) if raw_ppid and str(raw_ppid).isalnum() else None

        # 5. Windows Event ID & Category
        win_event_id = str(
            raw_event.get("event_code")
            or raw_event.get("windows_event_id")
            or data.get("EventID")
            or raw_event.get("event_id")
            or "1"
        )
        target_filename = event_data.get("TargetFilename") or event_data.get("TargetName")
        hashes = (
            proc_obj.get("hashes") if isinstance(proc_obj, dict) else None
        ) or event_data.get("Hashes") or event_data.get("sha256")

        # 6. Network Telemetry (e.g. Sysmon Event ID 3)
        source_ip = (
            raw_event.get("host_ip")
            or event_data.get("SourceIp")
            or event_data.get("src_ip")
            or raw_event.get("srcip")
        )
        dest_ip = event_data.get("DestinationIp") or event_data.get("dst_ip") or raw_event.get("dstip")
        src_port = validate_port(event_data.get("SourcePort") or event_data.get("src_port"))
        dst_port = validate_port(event_data.get("DestinationPort") or event_data.get("dst_port"))
        protocol = str(event_data.get("Protocol") or "TCP").upper()

        # 7. Classify Endpoint Activity & MITRE ATT&CK
        event_category, event_action, rule_id, rule_desc, severity_hint, mitre_tactics, mitre_techniques = (
            self._classify_endpoint_activity(win_event_id, process_name, command_line, target_filename, dest_ip)
        )
        severity = SeverityLevel.from_any(raw_event.get("severity") or severity_hint).value

        # LOLBIN and encoded flags
        proc_lower = process_name.lower()
        cmd_lower = command_line.lower()
        is_lolbin = any(l in proc_lower for l in ("certutil", "bitsadmin", "rundll32", "mshta", "regsvr32", "wmic", "cscript"))
        is_encoded = any(flag in cmd_lower for flag in ("-enc", "-encodedcommand"))
        try:
            event_code_val = int(win_event_id)
        except (ValueError, TypeError):
            event_code_val = win_event_id

        # 8. Controlled Extension Structure
        extensions = {
            "endpoint": {
                "windows_event_id": win_event_id,
                "process_name": process_name,
                "image_path": image_path,
                "process_id": process_id,
                "parent_process_name": parent_process_name,
                "parent_process_id": parent_pid,
                "command_line": command_line,
                "target_filename": target_filename,
                "file_hashes": hashes,
                "channel": data.get("Channel") or "Microsoft-Windows-Sysmon/Operational",
            },
            "is_lolbin": is_lolbin,
            "is_encoded_command": is_encoded,
            "windows_event_code": event_code_val,
        }
        if dest_ip:
            extensions["network"] = {
                "destination_ip": dest_ip,
                "destination_port": dst_port,
                "protocol": protocol,
            }

        return CanonicalSecurityEvent(
            source_event_id=source_event_id,
            source_type=self.source_type.value,
            source_product=self.source_product,
            source_instance=self.source_instance,
            event_timestamp=event_ts,
            hostname=hostname,
            agent_id=agent_id,
            source_ip=source_ip,
            destination_ip=dest_ip,
            source_port=src_port,
            destination_port=dst_port,
            protocol=protocol,
            username=username,
            event_category=event_category,
            event_action=event_action,
            severity=severity,
            rule_id=rule_id,
            rule_description=rule_desc,
            mitre_tactics=mitre_tactics,
            mitre_techniques=mitre_techniques,
            raw_payload=raw_event,
            normalization_status=NormalizationStatus.NORMALIZED.value,
            provenance={
                "adapter": self.adapter_name,
                "windows_event_id": win_event_id,
                "source_mode": raw_event.get("source_mode", "simulation"),
            },
            extensions=extensions,
        )

    def _classify_endpoint_activity(
        self,
        event_id: str,
        proc: str,
        cmd: str,
        target_file: Optional[str],
        dest_ip: Optional[str],
    ) -> Tuple[str, str, str, str, str, List[str], List[str]]:
        """Determine taxonomy, rule, severity, and MITRE mapping from endpoint telemetry."""
        proc_lower = proc.lower()
        cmd_lower = cmd.lower()

        # Case 1: Ransomware / Shadow Copy Deletion
        if any(term in cmd_lower for term in ("delete shadows", "vssadmin", "resize shadowstorage", "wbadmin delete")):
            return (
                "IMPACT",
                "SHADOW_COPY_DELETED",
                "EDR-100003",
                "Inhibit System Recovery: Volume Shadow Copy deletion attempted",
                "CRITICAL",
                ["Impact"],
                ["T1490"],
            )

        # Case 2: Credential Dumping
        if any(term in cmd_lower for term in ("sekurlsa", "lsadump", "procdump", "mimikatz", "minidump")):
            return (
                "CREDENTIAL_ACCESS",
                "CREDENTIAL_DUMPING",
                "EDR-100201",
                "Credential Access: Memory dump of Local Security Authority (LSASS)",
                "CRITICAL",
                ["Credential Access"],
                ["T1003.001"],
            )

        # Case 3: Encoded PowerShell / Script Execution
        if "powershell" in proc_lower and any(flag in cmd_lower for flag in ("-enc", "-encodedcommand", "iex", "downloadstring")):
            return (
                "EXECUTION",
                "ENCODED_SCRIPT_EXECUTION",
                "EDR-100005",
                "Execution: Encoded or Obfuscated PowerShell execution detected",
                "HIGH",
                ["Execution", "Defense Evasion"],
                ["T1059.001", "T1027"],
            )

        # Case 4: LOLBIN Tool Transfer (certutil, bitsadmin)
        if any(tool in proc_lower for tool in ("certutil", "bitsadmin", "curl.exe")) and any(arg in cmd_lower for arg in ("-urlcache", "-split", "http://", "https://")):
            return (
                "COMMAND_AND_CONTROL",
                "INGRESS_TOOL_TRANSFER",
                "EDR-100007",
                "Command and Control: LOLBIN utilized for ingress binary download",
                "HIGH",
                ["Command and Control", "Defense Evasion"],
                ["T1105", "T1218"],
            )

        # Case 5: Network Connection from Suspicious Binary
        if event_id in ("3", "5156") and dest_ip:
            return (
                "NETWORK_TRAFFIC",
                "NETWORK_CONNECTION",
                "EDR-100008",
                f"Network Connection: Endpoint initiated outbound connection to {dest_ip}",
                "MEDIUM",
                ["Command and Control"],
                ["T1071"],
            )

        # Case 6: Signed Binary Proxy Execution (rundll32, regsvr32)
        if any(tool in proc_lower for tool in ("rundll32", "regsvr32", "mshta")):
            return (
                "DEFENSE_EVASION",
                "SIGNED_BINARY_PROXY_EXECUTION",
                "EDR-100009",
                f"Defense Evasion: Signed Binary Proxy Execution via {proc}",
                "MEDIUM",
                ["Defense Evasion"],
                ["T1218.011"],
            )

        # Default Process Creation
        return (
            "PROCESS_EXECUTION",
            "PROCESS_CREATED",
            "EDR-GENERIC",
            f"Process creation observed: {proc}",
            "LOW",
            ["Execution"],
            ["T1059"],
        )
