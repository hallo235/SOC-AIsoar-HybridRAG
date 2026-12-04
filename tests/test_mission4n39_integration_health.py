"""
tests/test_mission4n39_integration_health.py
Mission 4N.39 — evidence-based integration health; a device being online on Tailscale is never "connected".

Includes a loopback end-to-end run: the real Wazuh-side sender (integrations/wazuh/custom-soar-integration.py)
-> real uvicorn HTTP server running the SOAR app -> webhook (token + HMAC + required timestamp) -> durable queue
-> GET /api/v1/integrations/health reports RECEIVING. No external network is used.
"""
import json
import os
import socket
import threading
import time
import uuid
from unittest.mock import patch

import pytest
from starlette.testclient import TestClient

from soar import integration_health as ih
from iam_test_support import login_client  # strict IAM (production mode) needs a session

KEY = "4n39-test-webhook-key"
TAILSCALE_ONLINE = {"available": True, "state": "Running", "online": True, "peers_total": 3, "peers_online": 3}


@pytest.fixture(autouse=True)
def clean_registry(monkeypatch):
    for var in ("SOAR_INTEGRATION_PROBES_ENABLED", "WAZUH_API_HOST", "WAF_LOG_ENDPOINT", "EDR_SERVER_URL",
                "LINUX_TELEMETRY_URL", "SOAR_INTEGRATION_FRESH_SECONDS"):
        monkeypatch.delenv(var, raising=False)
    ih.ingress_registry.reset()
    yield
    ih.ingress_registry.reset()


def _by_name(report):
    return {i["name"]: i for i in report["integrations"]}


# ------------------------------------------------------------------ pure logic

def test_tailscale_online_alone_is_no_evidence_and_makes_no_probe(monkeypatch):
    monkeypatch.setenv("WAZUH_API_HOST", "https://wazuh.example.ts.net:55000")

    def no_probe(*a, **k):
        raise AssertionError("probe while probes are disabled")
    report = ih.integration_health(probe_fn=no_probe, tailscale_fn=lambda: TAILSCALE_ONLINE)
    wazuh = _by_name(report)["wazuh"]
    assert report["tailscale"]["online"] is True
    assert wazuh["status"] == "NO_EVIDENCE"
    assert wazuh["probe"]["connection_state"] == "NOT_PROBED"


@pytest.mark.parametrize("status,detail,category", [
    (401, "invalid webhook token", "auth"),
    (401, "invalid HMAC signature", "signature"),
    (401, "stale X-SOC-Timestamp (replay?)", "replay_or_clock"),
    (429, "", "rate_limit"), (413, "", "too_large"), (400, "", "schema"), (503, "", "unavailable"), (500, "", "internal"),
])
def test_rejection_categories(status, detail, category):
    assert ih.classify_rejection(status, detail) == category


def test_status_transitions_with_fake_clock(monkeypatch):
    monkeypatch.setenv("SOAR_INTEGRATION_FRESH_SECONDS", "60")
    clock = {"t": 1_000.0}
    reg = ih.IngressRegistry(clock=lambda: clock["t"])
    report = lambda: _by_name(ih.integration_health(registry=reg, now=clock["t"], tailscale_fn=dict))["wazuh"]  # noqa: E731

    reg.record(source="wazuh", status=401, detail="invalid webhook token", peer_ip="100.90.1.2")
    assert report()["status"] == "AUTH_FAILING"
    clock["t"] += 10
    reg.record(source="wazuh", status=202, peer_ip="100.90.1.2")
    r = report()
    assert r["status"] == "RECEIVING"
    assert r["ingress"]["last_peer_is_tailnet"] is True and r["ingress"]["accepted"] == 1
    clock["t"] += 3600
    assert report()["status"] == "STALE"


def test_source_aliases_group_into_integrations():
    reg = ih.IngressRegistry()
    reg.record(source="modsecurity", status=202)
    reg.record(source="sysmon", status=202)
    reg.record(source="something-else", status=202)
    report = ih.integration_health(registry=reg, tailscale_fn=dict)
    byname = _by_name(report)
    assert byname["waf"]["status"] == "RECEIVING" and byname["edr"]["status"] == "RECEIVING"
    assert "something-else" in report["unattributed_ingress"]


def test_probes_only_when_enabled_and_report_truthfully(monkeypatch):
    srv = socket.socket(); srv.bind(("127.0.0.1", 0)); srv.listen(1)
    closed = socket.socket(); closed.bind(("127.0.0.1", 0)); closed_port = closed.getsockname()[1]; closed.close()
    try:
        monkeypatch.setenv("SOAR_INTEGRATION_PROBES_ENABLED", "true")
        monkeypatch.setenv("SOAR_INTEGRATION_PROBE_TIMEOUT", "1")
        monkeypatch.setenv("WAZUH_API_HOST", f"127.0.0.1:{srv.getsockname()[1]}")
        monkeypatch.setenv("WAF_LOG_ENDPOINT", f"https://127.0.0.1:{closed_port}/logs")
        byname = _by_name(ih.integration_health(tailscale_fn=dict))
    finally:
        srv.close()
    assert byname["wazuh"]["status"] == "REACHABLE_ONLY"
    assert byname["wazuh"]["probe"]["verification"] == "tcp"
    assert byname["waf"]["status"] == "UNREACHABLE"
    assert byname["edr"]["probe"]["connection_state"] == "NOT_PROBED"


def test_tailscale_status_parsing_without_cli():
    assert ih.tailscale_status(which=lambda _: None)["state"] == "NOT_INSTALLED"


def test_tailscale_status_parsing_is_read_only():
    calls = []

    class Proc:
        returncode = 0
        stderr = ""
        stdout = json.dumps({"BackendState": "Running",
                             "Self": {"HostName": "soar", "DNSName": "soar.x.ts.net.", "TailscaleIPs": ["100.64.0.5"],
                                      "Online": True, "Tags": ["tag:soar"], "PublicKey": "nodekey:secret-ish"},
                             "Peer": {"a": {"Online": True}, "b": {"Online": False}}})

    def runner(cmd, **kw):
        calls.append(cmd)
        return Proc()
    st = ih.tailscale_status(runner=runner, which=lambda _: "/usr/bin/tailscale")
    assert calls == [["/usr/bin/tailscale", "status", "--json"]]
    assert st["state"] == "Running" and st["tags"] == ["tag:soar"] and st["peers_online"] == 1
    assert "nodekey" not in json.dumps(st)


@pytest.mark.parametrize("ip,expected", [("100.64.0.1", True), ("100.127.255.254", True), ("100.128.0.1", False),
                                         ("192.0.2.131", False), ("fd7a:115c:a1e0::1", True), ("bogus", False)])
def test_tailnet_address_detection(ip, expected):
    assert ih.is_tailnet_address(ip) is expected


# ------------------------------------------------------------------ API (TestClient)

def test_health_endpoint_requires_permission_in_strict_mode(request):
    from soc_dashboard.server import app
    from iam_test_support import TEST_IAM_USERS

    with patch.dict(os.environ, {"SOC_IAM_STRICT": "true"}):
        with TestClient(app, raise_server_exceptions=False) as client:
            request.getfixturevalue("test_iam_accounts")  # after app startup created the IAM tables
            client.cookies.clear()
            assert client.get("/api/v1/integrations/health").status_code == 401
            # AUDITOR_READONLY holds legacy telemetry.view (alias of platform.health.read): read-only view is allowed.
            acct = TEST_IAM_USERS["auditor"]
            tok = client.post("/api/v1/auth/login", json={"username": acct["username"], "password": acct["password"]}).json()["token"]
            client.cookies.clear()
            assert client.get("/api/v1/integrations/health", headers={"Authorization": f"Bearer {tok}"}).status_code == 200
            assert client.get("/api/v1/integrations/health", headers={"Authorization": "Bearer not-a-token"}).status_code == 401
            acct = TEST_IAM_USERS["soc_l1"]
            tok = client.post("/api/v1/auth/login", json={"username": acct["username"], "password": acct["password"]}).json()["token"]
            client.cookies.clear()
            resp = client.get("/api/v1/integrations/health", headers={"Authorization": f"Bearer {tok}"})
            assert resp.status_code == 200
            assert KEY not in resp.text


def test_webhook_rejections_and_acceptance_are_recorded_without_secrets():
    from soc_dashboard.server import app

    with patch.dict(os.environ, {"SOAR_WEBHOOK_TOKEN": KEY}):
        with TestClient(app) as client:
            login_client(client, "soc_l2")
            bad = client.post("/api/webhook/wazuh", json={"id": "x1", "rule": {"id": "1", "description": "t"}},
                              headers={"X-SOAR-Webhook-Token": "wrong"})
            assert bad.status_code == 401
            report = client.get("/api/v1/integrations/health").json()
            wazuh = _by_name(report)["wazuh"]
            assert wazuh["status"] == "AUTH_FAILING"
            assert wazuh["ingress"]["rejection_categories"] == {"auth": 1}
            ok = client.post("/api/webhook/wazuh",
                             json={"id": f"x2-{uuid.uuid4().hex[:6]}", "rule": {"id": "1", "description": "t"}},
                             headers={"X-SOAR-Webhook-Token": KEY, "X-SOC-Delivery": "async"})
            assert ok.status_code == 202
            report = client.get("/api/v1/integrations/health")
            assert _by_name(report.json())["wazuh"]["status"] == "RECEIVING"
            assert KEY not in report.text and "wrong" not in report.text
            assert "ai" in report.json()


# ------------------------------------------------------------------ loopback end-to-end with the real sender

def test_real_wazuh_sender_to_real_http_server_end_to_end(tmp_path, monkeypatch):
    import uvicorn

    from integrations.wazuh import custom_soar_integration as sender
    from soc_dashboard.server import app

    env = {"SOAR_WEBHOOK_TOKEN": KEY, "SOAR_WEBHOOK_SECRET": KEY, "SOAR_WEBHOOK_REQUIRE_TIMESTAMP": "true",
           "SOAR_SPOOL_DIR": str(tmp_path / "spool")}
    with patch.dict(os.environ, env):
        sock = socket.socket(); sock.bind(("127.0.0.1", 0)); port = sock.getsockname()[1]; sock.close()
        server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning", lifespan="on"))
        thread = threading.Thread(target=server.run, daemon=True)
        thread.start()
        try:
            deadline = time.time() + 20
            while not server.started and time.time() < deadline:
                time.sleep(0.05)
            assert server.started, "uvicorn did not start"
            url = f"http://127.0.0.1:{port}/api/webhook/wazuh"
            alert = {"id": f"e2e-4n39-{uuid.uuid4().hex[:8]}", "timestamp": "2026-11-25T10:00:00.000+0000",
                     "rule": {"id": "31103", "level": 7, "description": "SQL injection attempt"},
                     "agent": {"id": "001", "name": "web01"}, "data": {"srcip": "198.51.100.23"}}
            result = sender.send_to_soar(alert, url, KEY)
            assert result.get("status") in ("QUEUED", "ACCEPTED", "DUPLICATE") or "ingress_id" in result
            # Same alert again: accepted at transport level, deduplicated downstream (no second processing)
            again = sender.send_to_soar(alert, url, KEY)
            assert again.get("ingress_id") == result.get("ingress_id") or "DUPLICATE" in json.dumps(again).upper()
            # Wrong key: rejected, never queued, recorded as an auth failure (sender does not spool... it spools 401)
            with pytest.raises(sender.DeliveryError) as info:
                sender.send_to_soar({**alert, "id": "e2e-4n39-badkey"}, url, "not-the-key", max_retries=1)
            assert info.value.status == 401
            import urllib.request
            from starlette.testclient import TestClient
            token = login_client(TestClient(app), "soc_l1")  # strict IAM: health needs a session (same IAM DB)
            req = urllib.request.Request(f"http://127.0.0.1:{port}/api/v1/integrations/health",
                                         headers={"Authorization": f"Bearer {token}"})
            with urllib.request.urlopen(req, timeout=10) as resp:
                report = json.loads(resp.read())
        finally:
            server.should_exit = True
            thread.join(timeout=15)
    wazuh = _by_name(report)["wazuh"]
    assert wazuh["ingress"]["accepted"] >= 2 and wazuh["ingress"]["rejected"] >= 1
    assert wazuh["ingress"]["rejection_categories"].get("auth", 0) + wazuh["ingress"]["rejection_categories"].get("signature", 0) >= 1
    assert wazuh["ingress"]["last_peer_is_tailnet"] is False  # loopback, not a tailnet peer
    assert KEY not in json.dumps(report)


# ------------------------------------------------------------------ /api/v1/system/integrations is no longer constant

def test_system_integrations_reflects_evidence_not_constants():
    from soc_dashboard.server import app

    with patch.dict(os.environ, {"SOAR_WEBHOOK_TOKEN": KEY}):
        with TestClient(app) as client:
            login_client(client, "soar_admin")
            before = client.get("/api/v1/system/integrations").json()
            assert before["subsystems"]["wazuh"]["state"] == "NOT VERIFIED"
            assert "27 tables intact" not in json.dumps(before)          # old hard-coded claim is gone
            assert before["subsystems"]["workers"]["state"] in ("QUEUE_METRICS_ONLY", "FAILED")
            assert before["subsystems"]["gemini"]["is_live"] is False    # never claimed without a probe
            pg = before["subsystems"]["postgresql"]
            # measured or a real error (in the hermetic suite the SQLite file may not exist yet) - never a constant
            assert pg["detail"] and (pg["latency_ms"] is not None or pg["is_live"] is False)
            ok = client.post("/api/webhook/wazuh",
                             json={"id": f"si-{uuid.uuid4().hex[:6]}", "rule": {"id": "1", "description": "t"}},
                             headers={"X-SOAR-Webhook-Token": KEY, "X-SOC-Delivery": "async"})
            assert ok.status_code == 202
            after = client.get("/api/v1/system/integrations").json()
            assert after["subsystems"]["wazuh"]["state"] == "CONNECTED"
            assert after["subsystems"]["wazuh"]["evidence_status"] == "RECEIVING"
