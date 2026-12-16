"""
Mission 4N.40 — chẩn đoán phân tầng Wazuh Indexer (10 tầng) + tích hợp vào /api/v1/integrations/health.

NHÃN: **MOCK** — dùng server HTTPS cục bộ của tests/test_mission4n40_wazuh_indexer.py; không phải hạ tầng thật.
"""

from __future__ import annotations

import json
import socket

import pytest

pytest.importorskip("cryptography")

from soar.wazuh_indexer.config import load_config  # noqa: E402
from soar.wazuh_indexer.health import CHECK_ORDER, run_health  # noqa: E402
from test_mission4n40_wazuh_indexer import PASSWORD, env_for, indexer, pki, stores, wazuh_doc  # noqa: E402,F401


# ── layered health (MOCK) ─────────────────────────────────────────────────────
def _states(report):
    return {c["check"]: c["state"] for c in report["checks"]}


class TestHealthMock:
    def test_all_indexer_layers_healthy_on_mock(self, indexer, pki, stores):
        indexer.docs = [wazuh_doc(0)]
        rep = run_health(load_config(env_for(indexer.port, pki["ca"])))
        st = _states(rep)
        assert [c["check"] for c in rep["checks"]] == list(CHECK_ORDER)
        assert all(st[k] == "HEALTHY" for k in ("config", "dns", "tcp", "tls", "auth", "api", "index_pattern",
                                                 "read_permission"))
        assert rep["integration_verified"] is True
        assert st["postgresql"] == "DEGRADED"  # engine test là SQLite, không phải PostgreSQL
        assert rep["overall"] == "DEGRADED"
        assert PASSWORD not in json.dumps(rep) and "dvwa" not in json.dumps(rep)

    def test_disabled_is_not_configured(self):
        rep = run_health(load_config({}), include_soar=False)
        assert rep["overall"] == "NOT_CONFIGURED" and rep["integration_verified"] is False
        assert _states(rep)["dns"] == "NOT_VERIFIED"

    def test_auth_failure_stops_and_marks_rest_not_verified(self, indexer, pki):
        rep = run_health(load_config(env_for(indexer.port, pki["ca"], WAZUH_INDEXER_PASSWORD="bad")), include_soar=False)
        st = _states(rep)
        assert st["tcp"] == "HEALTHY" and st["tls"] == "HEALTHY" and st["auth"] == "UNAVAILABLE"
        assert st["read_permission"] == "NOT_VERIFIED" and rep["integration_verified"] is False
        assert rep["overall"] == "UNAVAILABLE"

    def test_tcp_ok_but_wrong_ca_is_not_integration(self, indexer, pki):
        rep = run_health(load_config(env_for(indexer.port, pki["other_ca"])), include_soar=False)
        st = _states(rep)
        assert st["tcp"] == "HEALTHY" and st["tls"] == "UNAVAILABLE" and st["auth"] == "NOT_VERIFIED"
        assert rep["integration_verified"] is False

    def test_connection_refused(self, pki):
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
        rep = run_health(load_config(env_for(port, pki["ca"], WAZUH_CONNECT_TIMEOUT="10")), include_soar=False)
        assert _states(rep)["tcp"] == "UNAVAILABLE" and rep["integration_verified"] is False
        assert "refused" in next(c for c in rep["checks"] if c["check"] == "tcp")["detail"]

    def test_read_forbidden(self, indexer, pki):
        indexer.forbid = {"/wazuh-alerts-*/_search", "/wazuh-alerts-%2A/_search"}
        rep = run_health(load_config(env_for(indexer.port, pki["ca"])), include_soar=False)
        assert _states(rep)["read_permission"] == "UNAVAILABLE" and rep["integration_verified"] is False

    def test_dns_failure_via_resolver(self, pki):
        def fail(*a, **k):
            raise socket.gaierror(11001, "getaddrinfo failed")
        rep = run_health(load_config(env_for(9200, pki["ca"])), resolver=fail, include_soar=False)
        st = _states(rep)
        assert st["dns"] == "UNAVAILABLE" and st["tcp"] == "NOT_VERIFIED"


def test_integration_health_reports_indexer_without_network_when_disabled(monkeypatch):
    from soar import integration_health as ih
    monkeypatch.delenv("WAZUH_PULL_ENABLED", raising=False)
    rep = ih.integration_health(tailscale_fn=lambda: {"state": "NOT_CHECKED"})
    assert rep["wazuh_indexer"]["overall"] == "NOT_CONFIGURED"
    assert rep["wazuh_indexer"]["integration_verified"] is False
    wazuh = next(i for i in rep["integrations"] if i["name"] == "wazuh")
    assert wazuh["mode"] == "push"  # không còn tự nhận "push+pull"


def test_integration_health_includes_layered_indexer_report(monkeypatch, indexer, pki):
    from soar import integration_health as ih
    indexer.docs = [wazuh_doc(0)]
    for k, v in env_for(indexer.port, pki["ca"]).items():
        monkeypatch.setenv(k, v)
    rep = ih.integration_health(tailscale_fn=lambda: {"state": "NOT_CHECKED"})
    assert rep["wazuh_indexer"]["integration_verified"] is True
    assert PASSWORD not in json.dumps(rep)
