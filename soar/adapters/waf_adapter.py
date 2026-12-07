"""
soar/adapters/waf_adapter.py
Mission 4N.12: Web Application Firewall (WAF) Telemetry Adapter.

Implements:
- Parsing of WAF event telemetry (ModSecurity, Cloud WAF, OWASP CRS).
- Extraction of web application attack classes: SQLi, XSS, Path Traversal, RCE.
- HTTP metadata normalization: method, URL, status code, user agent, client IP.
- Critical safety rule: Strict distinction between DETECTED and BLOCKED.
  Never report an event as blocked unless source evidence explicitly verifies it.
- Safe local fixture processing without connecting to real WAF infrastructure.
"""

from __future__ import annotations

import logging
import os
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

logger = logging.getLogger("soar.adapters.waf")


class WAFAdapter(BaseSecurityAdapter):
    """
    Adapter for Web Application Firewall (WAF) event ingestion.
    Supports ModSecurity, AWS WAF, Cloudflare WAF, and synthetic web attack fixtures.
    """

    FIXTURE_MODE_IS_HEALTHY = True  # operational on fixtures/replay (pre-4N.39 behaviour)

    def __init__(
        self,
        source_product: str = "modsecurity",
        source_instance: str = "waf-ingress-01",
        config: Optional[Dict[str, Any]] = None,
        fixture_events: Optional[List[Dict[str, Any]]] = None,
    ) -> None:
        super().__init__(
            adapter_name="WebapplicationFirewallAdapter",
            source_type=SourceType.WAF,
            source_product=source_product,
            source_instance=source_instance,
            config=config or {},
            fixture_events=fixture_events or [],
        )
        self.endpoint_url = self.config.get("waf_endpoint") or os.getenv("WAF_LOG_ENDPOINT")
        self.live_authorized = bool(self.config.get("allow_live_connect", False))

    def validate_connection(self) -> AdapterConnectionStatus:
        """
        Adheres to Mission 4N.12 directive 2.1:
        Do not connect to external WAF or activate live blocking rules unless authorized.
        """
        if not self.live_authorized or not self.endpoint_url:
            return AdapterConnectionStatus(
                adapter_name=self.adapter_name,
                source_type=self.source_type.value,
                connection_state=ConnectionState.NOT_CONNECTED.value,
                is_live=False,
                endpoint_target=self.endpoint_url or "none",
                detail="Live WAF connection is NOT AUTHORIZED by operator policy. Operating in fixture/mock mode.",
            )

        # 4N.39: real bounded TCP probe instead of an unconditional CONNECTED (no network call above).
        return self._probe_live_endpoint(self.endpoint_url, default_port=443, label='WAF telemetry endpoint')


    def fetch_events(self, limit: int = 100) -> List[Dict[str, Any]]:
        unacknowledged = [
            ev for ev in self.fixture_events
            if str(ev.get("id") or ev.get("transaction_id") or "") not in self._acknowledged_ids
        ]
        return unacknowledged[:limit]

    def normalize_event(self, raw_event: Dict[str, Any]) -> CanonicalSecurityEvent:
        """
        Normalize a raw WAF alert dictionary into CanonicalSecurityEvent.
        Strictly preserves the distinction between DETECTED and BLOCKED actions.
        """
        if not isinstance(raw_event, dict):
            self.error_count += 1
            return CanonicalSecurityEvent(
                source_product=self.source_product,
                source_type=self.source_type.value,
                source_instance=self.source_instance,
                rule_id="WAF-MALFORMED",
                rule_description="Raw event is not a valid JSON object",
                normalization_status=NormalizationStatus.MALFORMED.value,
                normalization_errors=["Raw event must be a dictionary"],
                raw_payload={"unsupported_data": str(raw_event)},
            )

        self.total_processed += 1
        data = raw_event.get("data") if isinstance(raw_event.get("data"), dict) else raw_event
        rule = raw_event.get("rule") if isinstance(raw_event.get("rule"), dict) else {}

        # 1. Source Event ID
        source_event_id = str(
            raw_event.get("transaction_id")
            or raw_event.get("id")
            or raw_event.get("event_id")
            or data.get("unique_id")
            or uuid.uuid4().hex[:10]
        )

        # 2. Timestamps
        raw_ts = raw_event.get("timestamp") or raw_event.get("time_stamp") or data.get("timestamp")
        event_ts, _ = parse_to_utc_iso(raw_ts)

        # 3. HTTP Request Metadata
        http_method = str(data.get("method") or data.get("http_method") or raw_event.get("method") or raw_event.get("http_method") or "GET").upper()
        url_path = str(data.get("url") or data.get("uri") or data.get("http_uri") or data.get("request_uri") or raw_event.get("url") or raw_event.get("http_uri") or "/")
        user_agent = data.get("user_agent") or data.get("useragent") or data.get("http_user_agent") or raw_event.get("user_agent") or raw_event.get("http_user_agent")
        
        # HTTP Status Code
        raw_status = data.get("status") or data.get("http_status") or data.get("status_code") or raw_event.get("status") or raw_event.get("status_code")
        try:
            http_status = int(raw_status) if raw_status is not None else None
        except (ValueError, TypeError):
            http_status = None

        # 4. Strict Detection vs Blocking Action Check
        # Rule: Never report an event as blocked unless source evidence explicitly establishes it!
        raw_action = str(data.get("action") or data.get("modsec_action") or raw_event.get("action") or "").lower()
        is_blocked = (
            raw_event.get("blocked") is True
            or data.get("blocked") is True
            or "deny" in raw_action
            or "drop" in raw_action
            or "block" in raw_action
            or http_status in (403, 406)
        )
        event_action = "REQUEST_BLOCKED" if is_blocked else "REQUEST_DETECTED"

        # 5. Rule & Attack Classification
        rule_id = str(rule.get("id") or data.get("rule_id") or raw_event.get("rule_id") or "WAF-942100")
        rule_desc = str(
            rule.get("description")
            or data.get("msg")
            or data.get("rule_message")
            or raw_event.get("rule_message")
            or raw_event.get("description")
            or "Web application security violation"
        )

        # Classify Attack Type & MITRE ATT&CK
        attack_type, mitre_tactics, mitre_techniques = self._classify_waf_attack(rule_id, rule_desc, url_path)

        # Determine Severity
        severity_hint = raw_event.get("severity") or rule.get("level") or ("HIGH" if is_blocked else "MEDIUM")
        severity = SeverityLevel.from_any(severity_hint).value

        # 6. Network Entities
        source_ip = data.get("srcip") or data.get("client_ip") or raw_event.get("srcip") or raw_event.get("client_ip")
        dest_ip = data.get("dstip") or data.get("server_ip") or raw_event.get("dstip") or raw_event.get("server_ip")
        src_port = validate_port(
            data.get("srcport") or data.get("client_port") or raw_event.get("srcport") or raw_event.get("client_port")
        )
        dst_port = validate_port(
            data.get("dstport") or data.get("server_port") or raw_event.get("dstport") or raw_event.get("server_port") or 443
        )

        # 7. Controlled Extension Structure
        extensions = {
            "http": {
                "method": http_method,
                "url": url_path,
                "status": http_status,
                "user_agent": user_agent,
                "waf_action": "BLOCKED" if is_blocked else "DETECTED",
                "attack_type": attack_type,
                "matched_rules": [rule_id],
                "payload_snippet": data.get("payload") or data.get("matched_var"),
            },
            "attack_type": attack_type,
            "waf_rule_id": rule_id,
        }

        return CanonicalSecurityEvent(
            source_event_id=source_event_id,
            source_type=self.source_type.value,
            source_product=self.source_product,
            source_instance=self.source_instance,
            event_timestamp=event_ts,
            hostname=data.get("hostname") or raw_event.get("hostname") or "web-frontend",
            source_ip=source_ip,
            destination_ip=dest_ip,
            source_port=src_port,
            destination_port=dst_port,
            protocol="HTTPS" if dst_port == 443 else "HTTP",
            event_category="WEB_APPLICATION_ATTACK",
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
                "is_blocked_verified": is_blocked,
                "source_mode": raw_event.get("source_mode", "simulation"),
            },
            extensions=extensions,
        )

    def _classify_waf_attack(
        self, rule_id: str, desc: str, url: str
    ) -> Tuple[str, List[str], List[str]]:
        """Map WAF signatures to MITRE ATT&CK techniques."""
        lower_context = f"{desc} {url}".lower()
        if any(term in lower_context for term in ("sqli", "sql injection", "union select", "select *", "sleep(")):
            return "SQL_INJECTION", ["Initial Access"], ["T1190"]
        elif any(term in lower_context for term in ("xss", "cross-site scripting", "<script>", "alert(")):
            return "CROSS_SITE_SCRIPTING", ["Initial Access"], ["T1189"]
        elif any(term in lower_context for term in ("path traversal", "../", "..\\", "lfi", "rfi")):
            return "PATH_TRAVERSAL", ["Initial Access"], ["T1083", "T1190"]
        elif any(term in lower_context for term in ("rce", "command injection", "powershell", "cmd.exe", "/bin/sh")):
            return "COMMAND_INJECTION", ["Execution"], ["T1059"]
        return "GENERIC_WAF_ANOMALY", ["Initial Access"], ["T1190"]


# Alias for naming consistency
WafAdapter = WAFAdapter

