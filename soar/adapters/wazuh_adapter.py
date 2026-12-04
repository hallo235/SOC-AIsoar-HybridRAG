"""
soar/adapters/wazuh_adapter.py
Mission 4N.12: Wazuh SIEM Telemetry Adapter.

Implements:
- Architectural contract for Wazuh alerts (JSON).
- Mapping of rule metadata, levels, descriptions, agent details, and MITRE ATT&CK.
- Strict connection boundary: reports NOT_CONNECTED when live Wazuh server is not authorized.
- Safe parsing of local synthetic fixtures with complete provenance preservation.
"""

from __future__ import annotations

import logging
import ntpath  # Windows agents send C:\...\x.exe; posix basename would keep the whole path on Ubuntu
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

logger = logging.getLogger("soar.adapters.wazuh")


class WazuhAdapter(BaseSecurityAdapter):
    """
    Adapter for Wazuh SIEM telemetry ingestion.
    Supports both simulated/fixture playback and webhook receiver mode.
    """

    FIXTURE_MODE_IS_HEALTHY = True  # operational on fixtures/replay (pre-4N.39 behaviour)

    def __init__(
        self,
        source_instance: str = "wazuh-primary",
        config: Optional[Dict[str, Any]] = None,
        fixture_events: Optional[List[Dict[str, Any]]] = None,
        secret_key: Optional[str] = None,
    ) -> None:
        cfg = dict(config or {})
        if secret_key:
            cfg["secret_key"] = secret_key
        super().__init__(
            adapter_name="WazuhSIEMAdapter",
            source_type=SourceType.SIEM,
            source_product="wazuh",
            source_instance=source_instance,
            config=cfg,
            fixture_events=fixture_events or [],
        )
        self.live_host = self.config.get("wazuh_host") or os.getenv("WAZUH_API_HOST")
        self.live_authorized = bool(self.config.get("allow_live_connect", False))

    def validate_connection(self) -> AdapterConnectionStatus:
        """
        Adheres to Mission 4N.12 directive 2.1:
        Do not automatically connect to external Wazuh manager unless explicitly authorized.
        """
        if not self.live_authorized or not self.live_host:
            return AdapterConnectionStatus(
                adapter_name=self.adapter_name,
                source_type=self.source_type.value,
                connection_state=ConnectionState.NOT_CONNECTED.value,
                is_live=False,
                endpoint_target=self.live_host or "none",
                detail="Live Wazuh connection is NOT AUTHORIZED by operator policy. Operating in fixture/mock mode.",
            )

        # 4N.39: real bounded TCP probe instead of an unconditional CONNECTED (no network call above).
        return self._probe_live_endpoint(self.live_host, default_port=55000, label='Wazuh manager API')


    def fetch_events(self, limit: int = 100) -> List[Dict[str, Any]]:
        """Fetch pending events from synthetic fixtures or inbound queue."""
        unacknowledged = [
            ev for ev in self.fixture_events
            if str(ev.get("id") or ev.get("alert_id") or "") not in self._acknowledged_ids
        ]
        return unacknowledged[:limit]

    def normalize_event(self, raw_event: Dict[str, Any]) -> CanonicalSecurityEvent:
        """
        Normalize a raw Wazuh alert dictionary into CanonicalSecurityEvent.
        Preserves original raw alert and maps rule, agent, network, and MITRE metadata.
        """
        if not isinstance(raw_event, dict):
            self.error_count += 1
            return CanonicalSecurityEvent(
                source_product=self.source_product,
                source_type=self.source_type.value,
                source_instance=self.source_instance,
                rule_id="RULE-MALFORMED",
                rule_description="Raw event is not a valid JSON object",
                normalization_status=NormalizationStatus.MALFORMED.value,
                normalization_errors=["Raw event must be a dictionary"],
                raw_payload={"unsupported_data": str(raw_event)},
            )

        self.total_processed += 1
        rule = raw_event.get("rule") or {}
        agent = raw_event.get("agent") or {}
        data = raw_event.get("data") or {}
        decoder = raw_event.get("decoder") or {}

        # 1. Source Event ID
        source_event_id = str(
            raw_event.get("id") or raw_event.get("alert_id") or raw_event.get("event_id") or uuid.uuid4().hex[:10]
        )

        # 2. Timestamps
        raw_ts = raw_event.get("timestamp") or raw_event.get("timestamp_utc") or raw_event.get("@timestamp")
        event_ts, _ = parse_to_utc_iso(raw_ts)

        # 3. Rule & Severity
        rule_id = str(rule.get("id") or raw_event.get("rule_id") or "WAZUH-UNKNOWN")
        rule_desc = str(rule.get("description") or raw_event.get("description") or "Wazuh detection")
        raw_level = rule.get("level") if rule.get("level") is not None else raw_event.get("level")
        severity = SeverityLevel.from_any(raw_level).value

        # 4. MITRE ATT&CK
        mitre_data = rule.get("mitre") or {}
        mitre_ids = mitre_data.get("id") or []
        if isinstance(mitre_ids, str):
            mitre_ids = [mitre_ids]
        mitre_tactics = mitre_data.get("tactic") or []
        if isinstance(mitre_tactics, str):
            mitre_tactics = [mitre_tactics]

        # 5. Entity Identifiers
        hostname = agent.get("name") or raw_event.get("hostname")
        agent_id = str(agent.get("id")) if agent.get("id") is not None else None
        source_ip = data.get("srcip") or data.get("src_ip") or agent.get("ip") or raw_event.get("srcip")
        dest_ip = data.get("dstip") or data.get("dst_ip") or raw_event.get("dstip")
        src_port = validate_port(data.get("srcport") or raw_event.get("srcport"))
        dst_port = validate_port(data.get("dstport") or raw_event.get("dstport"))
        protocol = str(data.get("protocol") or raw_event.get("protocol") or "TCP").upper()
        username = data.get("srcuser") or data.get("dstuser") or data.get("user") or raw_event.get("user")

        # 6. Extensions
        win_data = data.get("win", {}) if isinstance(data.get("win"), dict) else {}
        win_eventdata = win_data.get("eventdata", {}) if isinstance(win_data, dict) else {}
        process_name = (
            data.get("process")
            or win_eventdata.get("sourceProcessName")
            or win_eventdata.get("image")
            or win_eventdata.get("Image")
        )
        if process_name and ("\\" in str(process_name) or "/" in str(process_name)):
            proc_basename = ntpath.basename(str(process_name))
        else:
            proc_basename = str(process_name) if process_name else None

        cmd_line = (
            data.get("command_line")
            or win_eventdata.get("commandLine")
            or win_eventdata.get("CommandLine")
        )
        target_process = win_eventdata.get("targetProcessName")

        extensions = {
            "wazuh": {
                "rule_id": rule_id,
                "rule_level": raw_level,
                "groups": rule.get("groups", []),
                "firedtimes": rule.get("firedtimes", 1),
                "location": raw_event.get("location"),
                "decoder_name": decoder.get("name"),
                "full_log": raw_event.get("full_log"),
            },
            "wazuh_rule_id": rule_id,
            "wazuh_rule_level": raw_level,
            "target_process_name": target_process,
        }
        if proc_basename or cmd_line or target_process:
            extensions["endpoint"] = {
                "process_name": proc_basename,
                "command_line": cmd_line,
                "target_process_name": target_process,
            }

        # 7. Construct Canonical Event
        errors = []
        if not raw_event.get("rule"):
            errors.append("Wazuh alert missing rule metadata")
        if not raw_ts:
            errors.append("Wazuh alert missing timestamp")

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
            event_category="INTRUSION_DETECTION",
            event_action="ALERT_TRIGGERED",
            severity=severity,
            rule_id=rule_id,
            rule_description=rule_desc,
            mitre_tactics=mitre_tactics,
            mitre_techniques=mitre_ids,
            raw_payload=raw_event,
            normalization_status=NormalizationStatus.PARTIALLY_NORMALIZED.value if errors else NormalizationStatus.NORMALIZED.value,
            normalization_errors=errors,
            provenance={
                "adapter": self.adapter_name,
                "source_mode": raw_event.get("source_mode", "simulation"),
                "dataset_id": raw_event.get("dataset_id"),
            },
            extensions=extensions,
        )
