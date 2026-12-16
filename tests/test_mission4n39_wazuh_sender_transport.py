"""
tests/test_mission4n39_wazuh_sender_transport.py
Mission 4N.39 — Wazuh-side sender (integrations/wazuh/custom-soar-integration.py) over a private network.

Real loopback HTTP/HTTPS servers (no external network):
  * TLS verification is enforced; a self-signed SOAR certificate is trusted only via SOAR_CA_FILE.
  * Plain http:// to a non-loopback host is refused (token would travel in clear).
  * An alert that cannot be delivered is spooled (0600, bounded) and re-sent by replay_spool; permanent
    rejections go to rejected/; 4xx schema errors are not retried forever.
"""
from typing import Any
import datetime
import ipaddress
import json
import os
import ssl
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from integrations.wazuh import custom_soar_integration as sender

ALERT = {"id": "1732500000.42", "rule": {"id": "31103", "level": 7}, "agent": {"name": "web01"}}


class _Handler(BaseHTTPRequestHandler):
    status = 202
    received: list = []

    def do_POST(self):  # noqa: N802
        body = self.rfile.read(int(self.headers.get("content-length", 0)))
        type(self).received.append((dict(self.headers), json.loads(body)))
        payload = json.dumps({"status": "QUEUED"}).encode()
        self.send_response(type(self).status)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, format: str, *args: Any) -> None:
        pass


def _serve(status=202, tls_files=None):
    handler = type("H", (_Handler,), {"status": status, "received": []})
    srv = HTTPServer(("127.0.0.1", 0), handler)
    if tls_files:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(*tls_files)
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, handler


@pytest.fixture()
def self_signed(tmp_path):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "soar-test")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5)).not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    cert_path, key_path = tmp_path / "cert.pem", tmp_path / "key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                           serialization.NoEncryption()))
    return str(cert_path), str(key_path)


@pytest.fixture(autouse=True)
def isolated_env(monkeypatch, tmp_path):
    for var in ("SOAR_CA_FILE", "SOAR_ALLOW_PLAINTEXT_HTTP"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("SOAR_SPOOL_DIR", str(tmp_path / "spool"))
    monkeypatch.setattr(sender._mod, "DEFAULT_CA_FILE", str(tmp_path / "absent-ca.pem"))
    monkeypatch.setattr(sender._mod, "BACKOFF_FACTOR", 0.01)
    return tmp_path / "spool"


def _spooled(spool):
    return sorted(p for p in spool.glob("*.json")) if spool.exists() else []


# ------------------------------------------------------------------ transport policy

@pytest.mark.parametrize("url", ["http://100.101.102.103/api/webhook/wazuh", "http://soar.tailnet.ts.net/api/webhook/wazuh"])
def test_plain_http_to_remote_host_refused(url):
    with pytest.raises(ValueError, match="Refusing plain http"):
        sender.enforce_transport(url)


def test_plain_http_allowed_only_with_explicit_override(monkeypatch):
    monkeypatch.setenv("SOAR_ALLOW_PLAINTEXT_HTTP", "1")
    sender.enforce_transport("http://100.101.102.103/api/webhook/wazuh")


@pytest.mark.parametrize("url", ["https://soar.tailnet.ts.net/api/webhook/wazuh", "http://127.0.0.1:8765/api/webhook/wazuh"])
def test_https_and_loopback_http_allowed(url):
    sender.enforce_transport(url)


def test_ssl_context_never_disables_verification():
    ctx = sender.build_ssl_context()
    assert ctx.verify_mode == ssl.CERT_REQUIRED and ctx.check_hostname is True


# ------------------------------------------------------------------ TLS against a real self-signed server

def test_self_signed_server_rejected_without_ca_and_alert_spooled(self_signed, isolated_env):
    srv, handler = _serve(tls_files=self_signed)
    try:
        with pytest.raises(sender.DeliveryError) as info:
            sender.send_to_soar(ALERT, f"https://127.0.0.1:{srv.server_port}/api/webhook/wazuh", "k", max_retries=2)
    finally:
        srv.shutdown()
    assert info.value.status is None
    assert handler.received == []  # nothing reached the server
    files = _spooled(isolated_env)
    assert len(files) == 1 and json.loads(files[0].read_text(encoding="utf-8")) == ALERT


def test_self_signed_server_trusted_via_ca_file(self_signed, monkeypatch, isolated_env):
    monkeypatch.setenv("SOAR_CA_FILE", self_signed[0])
    srv, handler = _serve(tls_files=self_signed)
    try:
        res = sender.send_to_soar(ALERT, f"https://127.0.0.1:{srv.server_port}/api/webhook/wazuh", "k")
    finally:
        srv.shutdown()
    assert res["status"] == "QUEUED"
    headers, body = handler.received[0]
    assert body["alert"] == ALERT and body["source"] == "wazuh"
    lowered = {k.lower(): v for k, v in headers.items()}
    assert "x-soc-signature" in lowered and "x-soc-timestamp" in lowered
    assert _spooled(isolated_env) == []


# ------------------------------------------------------------------ outage, spool and replay

def _closed_port():
    import socket
    s = socket.socket(); s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]; s.close()
    return port


def test_outage_spools_then_replay_delivers_and_deletes(isolated_env):
    down = f"http://127.0.0.1:{_closed_port()}/api/webhook/wazuh"
    for i in range(3):
        with pytest.raises(sender.DeliveryError):
            sender.send_to_soar({**ALERT, "id": f"a{i}"}, down, "k", max_retries=2)
    assert len(_spooled(isolated_env)) == 3

    # still down: replay keeps everything and stops early
    assert sender.replay_spool(down, "k") == {"delivered": 0, "rejected": 0, "kept": 3}

    srv, handler = _serve(status=202)
    try:
        stats = sender.replay_spool(f"http://127.0.0.1:{srv.server_port}/api/webhook/wazuh", "k")
    finally:
        srv.shutdown()
    assert stats == {"delivered": 3, "rejected": 0, "kept": 0}
    assert [b["alert"]["id"] for _, b in handler.received] == ["a0", "a1", "a2"]  # oldest first
    assert _spooled(isolated_env) == []


def test_permanent_rejection_is_not_retried_or_spooled(isolated_env):
    srv, handler = _serve(status=400)
    try:
        with pytest.raises(sender.DeliveryError) as info:
            sender.send_to_soar(ALERT, f"http://127.0.0.1:{srv.server_port}/x", "k", max_retries=3)
    finally:
        srv.shutdown()
    assert info.value.status == 400
    assert len(handler.received) == 1  # no retry on schema rejection
    assert _spooled(isolated_env) == []


def test_replay_moves_permanently_rejected_to_rejected_dir(isolated_env):
    assert sender.spool_alert(ALERT, "test") is not None
    srv, _ = _serve(status=400)
    try:
        stats = sender.replay_spool(f"http://127.0.0.1:{srv.server_port}/x", "k")
    finally:
        srv.shutdown()
    assert stats["rejected"] == 1
    assert len(list((isolated_env / "rejected").glob("*.json"))) == 1


def test_auth_failure_is_spooled_for_later_replay(isolated_env):
    """401 (e.g. token rotated on one side) must not lose the alert."""
    srv, handler = _serve(status=401)
    try:
        with pytest.raises(sender.DeliveryError):
            sender.send_to_soar(ALERT, f"http://127.0.0.1:{srv.server_port}/x", "k", max_retries=3)
    finally:
        srv.shutdown()
    assert len(handler.received) == 1
    assert len(_spooled(isolated_env)) == 1


def test_spool_is_bounded(monkeypatch, isolated_env):
    monkeypatch.setattr(sender._mod, "SPOOL_MAX_FILES", 2)
    assert sender.spool_alert({"id": "1"}, "t") and sender.spool_alert({"id": "2"}, "t")
    assert sender.spool_alert({"id": "3"}, "t") is None
    assert len(_spooled(isolated_env)) == 2


@pytest.mark.skipif(os.name == "nt", reason="POSIX file modes")
def test_spool_file_mode_is_0600(isolated_env):
    path = sender.spool_alert(ALERT, "t")
    assert oct(os.stat(path).st_mode & 0o777) == "0o600"
