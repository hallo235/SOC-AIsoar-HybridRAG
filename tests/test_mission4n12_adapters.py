"""
tests/test_mission4n12_adapters.py
===================================
Mission 4N.12 - Phase 2: Comprehensive Security Infrastructure Adapter Unit & Verification Tests.

Validates:
1. BaseSecurityAdapter lifecycle, connection states, health reporting.
2. WazuhAdapter: Ingestion, normalization, MITRE extraction, idempotency, NOT_CONNECTED boundary.
3. WafAdapter: Ingestion, normalization, attack classification, strict REQUEST_DETECTED vs REQUEST_BLOCKED distinction.
4. EndpointAdapter: Sysmon & Security log ingestion, LOLBIN detection, parent-child process lineage.
5. CanonicalSecurityEvent interoperability with existing SOAR NormalizedAlert schema.
6. Execution safety: executed == False invariant strictly maintained.
"""

from typing import Any
import json
from pathlib import Path
import pytest

from soar.canonical_event import (
    CanonicalSecurityEvent,
    SeverityLevel,
    NormalizationStatus,
)
from soar.adapters.base import (
    BaseSecurityAdapter,
    AdapterConnectionStatus,
    ConnectionState,
)
from soar.adapters.wazuh_adapter import WazuhAdapter
from soar.adapters.waf_adapter import WafAdapter
from soar.adapters.endpoint_adapter import EndpointAdapter


FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures" / "mission_4n12"  # was artifacts/ (not committed)


@pytest.fixture
def wazuh_fixtures():
    fixtures_file = FIXTURES_DIR / "wazuh_fixtures.json"
    with open(fixtures_file, "r", encoding="utf-8") as f:
        return json.load(f)


@pytest.fixture
def waf_fixtures():
    fixtures_file = FIXTURES_DIR / "waf_fixtures.json"
    with open(fixtures_file, "r", encoding="utf-8") as f:
        return json.load(f)


@pytest.fixture
def endpoint_fixtures():
    fixtures_file = FIXTURES_DIR / "endpoint_fixtures.json"
    with open(fixtures_file, "r", encoding="utf-8") as f:
        return json.load(f)


# ============================================================================
# 1. BaseSecurityAdapter Contract Tests
# ============================================================================

def test_base_adapter_contract_instantiation():
    """Verify that a minimal concrete subclass of BaseSecurityAdapter implements all contracts."""
    from soar.canonical_event import SourceType

    class DummyAdapter(BaseSecurityAdapter):
        def validate_connection(self):
            return AdapterConnectionStatus(
                adapter_name=self.adapter_id,
                source_type="generic",
                connection_state=ConnectionState.NOT_CONNECTED.value,
                is_live=False,
                detail="Dummy not connected",
            )

        def fetch_events(self, limit=100):
            return []

        def normalize_event(self, raw_event: Any) -> Any:
            return None

    adapter = DummyAdapter(
        adapter_name="Dummy Test Adapter",
        source_type=SourceType.UNKNOWN,
        source_product="dummy",
        adapter_id="dummy-01",
    )
    assert adapter.adapter_id == "dummy-01"
    conn_status = adapter.validate_connection()
    assert conn_status.state == ConnectionState.NOT_CONNECTED.value
    assert conn_status.is_live is False

    health = adapter.health_check()
    assert health.state == ConnectionState.NOT_CONNECTED
    assert health.events_ingested == 0

    meta = adapter.get_source_metadata()
    assert meta["adapter_id"] == "dummy-01"
    assert meta["source_type"] == "UNKNOWN"


# ============================================================================
# 2. Wazuh Adapter Tests
# ============================================================================

def test_wazuh_adapter_safety_boundary():
    """Verify WazuhAdapter strictly enforces NOT_CONNECTED in staging when live config is absent."""
    adapter = WazuhAdapter()
    status = adapter.validate_connection()
    assert status.state == ConnectionState.NOT_CONNECTED.value
    assert status.is_live is False
    assert "NOT AUTHORIZED" in status.details


def test_wazuh_adapter_normalization_mimikatz(wazuh_fixtures):
    """Verify Wazuh Mimikatz alert is correctly normalized into CanonicalSecurityEvent."""
    adapter = WazuhAdapter()
    raw = wazuh_fixtures[0]  # wazuh-alert-001-mimikatz

    event = adapter.normalize_event(raw)
    assert isinstance(event, CanonicalSecurityEvent)
    assert event.source_type in ("SIEM", "wazuh")
    assert event.source_product == "wazuh"
    assert event.source_event_id == "wazuh-alert-001-mimikatz"
    assert event.severity == SeverityLevel.CRITICAL.value  # level 12 -> CRITICAL
    assert "Mimikatz" in event.rule_description
    assert event.src_ip == "10.0.1.45"
    assert event.src_user == "CORP\\jdoe"
    assert event.src_host == "WS-FINANCE-01"
    assert "T1003.001" in event.mitre_attack_ids
    assert event.extensions["wazuh_rule_id"] == "100201"
    assert event.extensions["wazuh_rule_level"] == 12
    assert event.extensions["target_process_name"] == "C:\\Windows\\System32\\lsass.exe"

    # Verify deterministic idempotency key
    key1 = event.compute_idempotency_key()
    key2 = event.compute_idempotency_key()
    assert key1 == key2
    assert len(key1) == 64


def test_wazuh_adapter_normalization_kerberoasting(wazuh_fixtures):
    """Verify Wazuh Kerberoasting alert normalization."""
    adapter = WazuhAdapter()
    raw = wazuh_fixtures[1]  # wazuh-alert-002-kerberoast

    event = adapter.normalize_event(raw)
    assert event.source_type in ("SIEM", "wazuh")
    assert event.severity == SeverityLevel.HIGH.value  # level 10 -> HIGH
    assert "T1558.003" in event.mitre_attack_ids
    assert event.src_ip == "10.0.1.55"  # extracted from ::ffff:10.0.1.55
    assert event.src_user == "CORP\\attacker"
    assert event.src_host == "DC-PRIMARY-01"


def test_wazuh_adapter_normalization_ssh_brute(wazuh_fixtures):
    """Verify Wazuh SSH brute-force alert normalization."""
    adapter = WazuhAdapter()
    raw = wazuh_fixtures[2]  # wazuh-alert-003-ssh-brute

    event = adapter.normalize_event(raw)
    assert event.source_type in ("SIEM", "wazuh")
    assert event.severity == SeverityLevel.HIGH.value
    assert "T1110.001" in event.mitre_attack_ids
    assert event.src_ip == "203.0.113.88"
    assert event.src_port == 49214
    assert event.dst_ip == "192.168.10.15"
    assert event.dst_port == 22


def test_wazuh_adapter_normalization_ransomware_vss(wazuh_fixtures):
    """Verify Wazuh Ransomware Volume Shadow Copy alert normalization."""
    adapter = WazuhAdapter()
    raw = wazuh_fixtures[3]  # wazuh-alert-004-vss-delete

    event = adapter.normalize_event(raw)
    assert event.source_type in ("SIEM", "wazuh")
    assert event.severity == SeverityLevel.CRITICAL.value  # level 14 -> CRITICAL
    assert "T1490" in event.mitre_attack_ids
    assert event.process_name == "vssadmin.exe"
    assert "delete shadows" in event.process_command_line


def test_windows_process_paths_are_split_on_a_linux_host(wazuh_fixtures, monkeypatch):
    r"""Production runs on Ubuntu: os.path is posixpath there and does not split C:\...\vssadmin.exe.
    Simulate it on any OS by swapping os.path for posixpath inside both adapters."""
    import posixpath
    from soar.adapters import endpoint_adapter, wazuh_adapter
    monkeypatch.setattr(wazuh_adapter.os, "path", posixpath)
    monkeypatch.setattr(endpoint_adapter.os, "path", posixpath)
    event = WazuhAdapter().normalize_event(wazuh_fixtures[3])
    assert event.process_name == "vssadmin.exe"


def test_wazuh_adapter_interoperability_with_normalized_alert(wazuh_fixtures):
    """Verify to_normalized_alert produces fully compatible dictionary for existing SOAR pipelines."""
    adapter = WazuhAdapter()
    raw = wazuh_fixtures[0]
    canonical = adapter.normalize_event(raw)
    legacy = canonical.to_normalized_alert()

    assert legacy["id"] == canonical.event_id
    assert legacy["rule_id"] == "100201"
    assert legacy["rule_level"] in (12, "CRITICAL")
    assert legacy["host"] == "WS-FINANCE-01"
    assert legacy["agent"] in ("004", "WS-FINANCE-01")
    assert legacy["ip"] == "10.0.1.45"
    assert legacy["source"] == "wazuh"


# ============================================================================
# 3. WAF Adapter Tests
# ============================================================================

def test_waf_adapter_safety_boundary():
    """Verify WafAdapter enforces NOT_CONNECTED in staging."""
    adapter = WafAdapter()
    status = adapter.validate_connection()
    assert status.state == ConnectionState.NOT_CONNECTED
    assert status.is_live is False


def test_waf_adapter_strict_blocked_vs_detected_invariant(waf_fixtures):
    """
    CRITICAL INVARIANT TEST:
    Strictly verify distinction between REQUEST_DETECTED and REQUEST_BLOCKED.
    An event must NOT be classified as blocked unless the source telemetry proves it.
    """
    adapter = WafAdapter()

    # Fixture 0: SQLi Detected (HTTP 200, action detect) -> REQUEST_DETECTED, blocked == False
    ev_detected = adapter.normalize_event(waf_fixtures[0])
    assert ev_detected.action == "REQUEST_DETECTED"
    assert ev_detected.blocked is False
    assert ev_detected.http_status_code == 200

    # Fixture 1: SQLi Blocked (HTTP 403, action block) -> REQUEST_BLOCKED, blocked == True
    ev_blocked = adapter.normalize_event(waf_fixtures[1])
    assert ev_blocked.action == "REQUEST_BLOCKED"
    assert ev_blocked.blocked is True
    assert ev_blocked.http_status_code == 403

    # Fixture 2: Path Traversal (HTTP 403, action drop) -> REQUEST_BLOCKED, blocked == True
    ev_drop = adapter.normalize_event(waf_fixtures[2])
    assert ev_drop.action == "REQUEST_BLOCKED"
    assert ev_drop.blocked is True
    assert ev_drop.http_status_code == 403

    # Fixture 3: XSS Detected (HTTP 200, action alert) -> REQUEST_DETECTED, blocked == False
    ev_xss = adapter.normalize_event(waf_fixtures[3])
    assert ev_xss.action == "REQUEST_DETECTED"
    assert ev_xss.blocked is False
    assert ev_xss.http_status_code == 200


def test_waf_adapter_payload_normalization(waf_fixtures):
    """Verify WafAdapter extracts URI, IP, user-agent, attack category, and MITRE mapping."""
    adapter = WafAdapter()
    raw = waf_fixtures[0]  # SQLi detected

    event = adapter.normalize_event(raw)
    assert event.source_type in ("WAF", "waf")
    assert event.src_ip == "198.51.100.42"
    assert event.src_port == 51234
    assert event.dst_ip == "10.0.1.200"
    assert event.dst_port == 443
    assert event.http_method == "GET"
    assert "/api/v1/products" in event.http_uri
    assert "sqlmap" in event.http_user_agent
    assert "T1190" in event.mitre_attack_ids
    assert event.extensions["attack_type"] == "SQL_INJECTION"
    assert event.extensions["waf_rule_id"] == "942100"


# ============================================================================
# 4. Endpoint Adapter Tests
# ============================================================================

def test_endpoint_adapter_safety_boundary():
    """Verify EndpointAdapter enforces NOT_CONNECTED in staging."""
    adapter = EndpointAdapter()
    status = adapter.validate_connection()
    assert status.state == ConnectionState.NOT_CONNECTED
    assert status.is_live is False


def test_endpoint_adapter_certutil_lolbin(endpoint_fixtures):
    """Verify Sysmon Event ID 1 process creation with LOLBIN certutil detection."""
    adapter = EndpointAdapter()
    raw = endpoint_fixtures[0]  # certutil

    event = adapter.normalize_event(raw)
    assert event.source_type in ("ENDPOINT_EDR", "endpoint")
    assert event.src_host == "FINANCE-PC01.corp.internal"
    assert event.src_ip == "10.0.1.50"
    assert event.src_user == "CORP\\alice"
    assert event.process_name == "certutil.exe"
    assert event.process_pid == 4920
    assert "stage2.bin" in event.process_command_line
    assert event.parent_process_name == "cmd.exe"
    assert event.parent_process_pid == 3112
    assert "T1105" in event.mitre_attack_ids
    assert event.extensions["is_lolbin"] is True
    assert event.extensions["windows_event_code"] == 1


def test_endpoint_adapter_encoded_powershell(endpoint_fixtures):
    """Verify Security Event 4688 with base64 encoded PowerShell."""
    adapter = EndpointAdapter()
    raw = endpoint_fixtures[1]  # powershell -Enc

    event = adapter.normalize_event(raw)
    assert event.source_type in ("ENDPOINT_EDR", "endpoint")
    assert event.src_host == "HR-WORKSTATION-04.corp.internal"
    assert event.process_name == "powershell.exe"
    assert event.parent_process_name == "explorer.exe"
    assert event.extensions["is_encoded_command"] is True
    assert "T1059.001" in event.mitre_attack_ids
    assert event.severity in (SeverityLevel.HIGH.value, "HIGH")


def test_endpoint_adapter_vssadmin_ransomware(endpoint_fixtures):
    """Verify Sysmon Event 1 shadow copy deletion."""
    adapter = EndpointAdapter()
    raw = endpoint_fixtures[2]  # vssadmin delete shadows

    event = adapter.normalize_event(raw)
    assert event.process_name == "vssadmin.exe"
    assert "delete shadows" in event.process_command_line
    assert event.parent_process_name == "ransom_payload.exe"
    assert "T1490" in event.mitre_attack_ids
    assert event.severity in (SeverityLevel.CRITICAL.value, "CRITICAL")


# ============================================================================
# 5. Cross-Adapter Invariants and Error Resilience
# ============================================================================

def test_adapter_invalid_event_handling():
    """Verify adapters safely flag non-dictionary or structurally invalid payloads without crashing."""
    wazuh = WazuhAdapter()
    waf = WafAdapter()
    endpoint = EndpointAdapter()

    ev_wazuh = wazuh.normalize_event("not a dict")
    assert ev_wazuh.normalization_status == NormalizationStatus.MALFORMED.value
    assert len(ev_wazuh.normalization_errors) > 0

    ev_waf = waf.normalize_event([])
    assert ev_waf.normalization_status == NormalizationStatus.MALFORMED.value
    assert len(ev_waf.normalization_errors) > 0

    ev_endpoint = endpoint.normalize_event(None)
    assert ev_endpoint.normalization_status == NormalizationStatus.MALFORMED.value
    assert len(ev_endpoint.normalization_errors) > 0


def test_adapter_missing_optional_fields():
    """Verify adapters can handle minimal valid payloads without missing-field crashes."""
    wazuh = WazuhAdapter()
    minimal_wazuh = {
        "id": "min-01",
        "timestamp": "2026-11-13T10:00:00Z",
        "rule": {"id": "1", "level": 3, "description": "Generic rule"}
    }
    event = wazuh.normalize_event(minimal_wazuh)
    assert event.event_id is not None
    assert event.source_event_id == "min-01"
    assert event.severity in (SeverityLevel.LOW.value, "LOW")
    assert event.src_ip is None
    assert event.src_host is None

    waf = WafAdapter()
    minimal_waf = {
        "timestamp": "2026-11-13T10:00:00Z",
        "rule_id": "MIN-WAF"
    }
    waf_event = waf.normalize_event(minimal_waf)
    assert waf_event.source_type in ("WAF", "waf")
    assert waf_event.action == "REQUEST_DETECTED"
    assert waf_event.blocked is False


def test_permanent_containment_safety_invariant(wazuh_fixtures, waf_fixtures, endpoint_fixtures):
    """
    MANDATORY SYSTEM-WIDE INVARIANT:
    Strictly verify executed == false across all normalized alerts and legacy translations.
    No adapter output can EVER trigger an automated containment action.
    """
    wazuh_adapter = WazuhAdapter()
    waf_adapter = WafAdapter()
    endpoint_adapter = EndpointAdapter()

    all_raws = [
        (wazuh_adapter, wazuh_fixtures),
        (waf_adapter, waf_fixtures),
        (endpoint_adapter, endpoint_fixtures),
    ]

    for adapter, fixtures in all_raws:
        for raw in fixtures:
            event = adapter.normalize_event(raw)
            legacy = event.to_normalized_alert()
            # If any containment field exists, it must be strictly unexecuted
            assert legacy.get("executed", False) is False
            assert legacy.get("automated_response", False) is False
