"""
tests/test_mission4n39_adapter_probe.py
Mission 4N.39 — adapters must never report CONNECTED without proof.

Before 4N.39 every adapter returned CONNECTED/is_live=True (and a constant latency) as soon as a host was
configured and live access authorized, without any network call. Over Tailscale that would show a remote
integration as "connected" merely because it was configured. Now: unauthorized -> no network call at all;
authorized -> real bounded TCP probe; failures -> DISCONNECTED with the real reason.
"""
import socket

import pytest

from soar.adapters import EndpointAdapter, LinuxAdapter, WAFAdapter, WazuhAdapter
from soar.adapters.base import BaseSecurityAdapter, ConnectionState

ADAPTERS = [
    (WazuhAdapter, "wazuh_host"),
    (WAFAdapter, "waf_endpoint"),
    (EndpointAdapter, "edr_server_url"),
    (LinuxAdapter, "server_url"),
]


@pytest.fixture()
def listener():
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(4)
    yield srv.getsockname()[1]
    srv.close()


@pytest.fixture()
def closed_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


@pytest.mark.parametrize("cls,key", ADAPTERS)
def test_unauthorized_adapter_makes_no_network_call(monkeypatch, cls, key):
    def boom(*a, **k):
        raise AssertionError("network call while live access is not authorized")
    monkeypatch.setattr(socket, "create_connection", boom)
    adapter = cls(config={key: "https://10.0.0.5:9999"})  # configured but NOT authorized
    conn = adapter.validate_connection()
    assert conn.connection_state == ConnectionState.NOT_CONNECTED.value
    assert conn.is_live is False and conn.verification == "none"
    adapter.health_check()  # must not probe either


@pytest.mark.parametrize("cls,key", ADAPTERS)
def test_authorized_reachable_endpoint_is_connected_with_measured_latency(cls, key, listener):
    adapter = cls(config={key: f"https://127.0.0.1:{listener}", "allow_live_connect": True})
    conn = adapter.validate_connection()
    assert conn.connection_state == ConnectionState.CONNECTED.value
    assert conn.is_live is True and conn.verification == "tcp"
    assert conn.latency_ms is not None and conn.latency_ms >= 0
    assert "application authentication not verified" in conn.detail
    health = adapter.health_check()
    assert health.is_healthy is True


@pytest.mark.parametrize("cls,key", ADAPTERS)
def test_authorized_unreachable_endpoint_is_disconnected_not_fabricated(cls, key, closed_port):
    adapter = cls(config={key: f"https://127.0.0.1:{closed_port}", "allow_live_connect": True,
                          "probe_timeout_seconds": 1})
    conn = adapter.validate_connection()
    assert conn.connection_state == ConnectionState.DISCONNECTED.value
    assert conn.is_live is False
    assert "failed" in conn.detail or "timed out" in conn.detail
    health = adapter.health_check()
    assert health.is_healthy is False
    assert adapter.error_count >= 1


def test_dns_failure_reported_as_dns(monkeypatch):
    def gai(*a, **k):
        raise socket.gaierror(-2, "Name or service not known")
    monkeypatch.setattr(socket, "create_connection", gai)
    adapter = WazuhAdapter(config={"wazuh_host": "wazuh.tailnet-name.ts.net", "allow_live_connect": True})
    conn = adapter.validate_connection()
    assert conn.connection_state == ConnectionState.DISCONNECTED.value
    assert "DNS resolution failed for wazuh.tailnet-name.ts.net" in conn.detail


def test_timeout_is_bounded(monkeypatch):
    seen = {}

    def slow(addr, timeout=None):
        seen["timeout"] = timeout
        raise socket.timeout("timed out")
    monkeypatch.setattr(socket, "create_connection", slow)
    adapter = WAFAdapter(config={"waf_endpoint": "https://waf:8443", "allow_live_connect": True,
                                 "probe_timeout_seconds": 2})
    conn = adapter.validate_connection()
    assert seen["timeout"] == 2.0
    assert "timed out after 2s" in conn.detail


@pytest.mark.parametrize("target,default,expected", [
    ("https://wazuh.example.ts.net", 55000, ("wazuh.example.ts.net", 443)),
    ("wazuh.example.ts.net", 55000, ("wazuh.example.ts.net", 55000)),
    ("100.101.102.103:55000", 1, ("100.101.102.103", 55000)),
    ("http://waf:8080/logs", 443, ("waf", 8080)),
])
def test_parse_endpoint(target, default, expected):
    assert BaseSecurityAdapter.parse_endpoint(target, default) == expected


def test_invalid_endpoint_is_not_configured():
    conn = WazuhAdapter(config={"wazuh_host": "https://", "allow_live_connect": True}).validate_connection()
    assert conn.connection_state == ConnectionState.NOT_CONFIGURED.value
