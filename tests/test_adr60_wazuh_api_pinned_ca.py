"""
ADR-60 — Wazuh Manager API TLS with the lab's root CA (owner, VM 2026-12-02).

The lab's wazuh-certs-tool root CA has BasicConstraints CA:TRUE but no Key Usage; SOAR's strict RFC 5280 profile
rejected it ("CA cert does not include key usage extension") although openssl verified the chain. Owner decision: a
pinned exception — only when WAZUH_API_CA_PIN_SHA256 equals the fingerprint of the single CA certificate is the strict
profile relaxed; chain, signature, validity, hostname and TLS >= 1.2 stay verified. Real TLS server on 127.0.0.1.
"""
from __future__ import annotations

from typing import Any
import datetime as dt
import hashlib
import ssl
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from soar.edr.live_bridge import api_tls_context, make_transport
from soar.edr.wazuh_client import WazuhApiError


def _name(cn):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _ca_like_wazuh_certs_tool(key_usage: bool):
    key = ec.generate_private_key(ec.SECP256R1())
    now = dt.datetime.now(dt.timezone.utc)
    b = (x509.CertificateBuilder().subject_name(_name("Wazuh")).issuer_name(_name("Wazuh")).public_key(key.public_key())
         .serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(days=1))
         .not_valid_after(now + dt.timedelta(days=30))
         .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
         .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False))
    if key_usage:
        b = b.add_extension(x509.KeyUsage(True, False, False, False, False, True, True, False, False), critical=True)
    return key, b.sign(key, hashes.SHA256())


def _leaf(ca_key, ca_cert, host="localhost"):
    key = ec.generate_private_key(ec.SECP256R1())
    now = dt.datetime.now(dt.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(_name("wazuh-server")).issuer_name(ca_cert.subject)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(days=1)).not_valid_after(now + dt.timedelta(days=30))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(host)]), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_cert.public_key()), critical=False)
            .sign(ca_key, hashes.SHA256()))
    return key, cert


def _pem(path, obj, key=False):
    path.write_bytes(obj.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                       serialization.NoEncryption()) if key else obj.public_bytes(serialization.Encoding.PEM))
    return str(path)


def _fp(cert):
    return hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()


@pytest.fixture
def lab(tmp_path):
    """A Manager-API-like HTTPS server whose root CA has NO Key Usage (as the lab's)."""
    ca_key, ca = _ca_like_wazuh_certs_tool(key_usage=False)
    leaf_key, leaf = _leaf(ca_key, ca)
    ca_file = _pem(tmp_path / "root-ca.pem", ca)

    class H(BaseHTTPRequestHandler):
        def do_GET(self):
            body = b'{"data": {"title": "Wazuh API REST"}, "error": 0}'
            self.send_response(200); self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)

        def log_message(self, format: str, *args: Any) -> None:
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    sctx.load_cert_chain(_pem(tmp_path / "leaf.pem", leaf), _pem(tmp_path / "leaf.key", leaf_key, key=True))
    srv.socket = sctx.wrap_socket(srv.socket, server_side=True)
    t = threading.Thread(target=srv.serve_forever, daemon=True); t.start()
    yield {"ca": ca, "ca_file": ca_file, "port": srv.server_address[1], "tmp": tmp_path}
    srv.shutdown(); srv.server_close()


def _get(lab, host="localhost", ca_file=None):
    return make_transport(ca_file or lab["ca_file"])("GET", f"https://{host}:{lab['port']}/", timeout=5)


def test_without_pin_the_strict_profile_rejects_the_lab_ca(lab, monkeypatch):
    monkeypatch.delenv("WAZUH_API_CA_PIN_SHA256", raising=False)
    with pytest.raises(ssl.SSLCertVerificationError, match="key usage"):
        _get(lab)


def test_matching_pin_connects_and_keeps_verification(lab, monkeypatch):
    fp = _fp(lab["ca"])
    monkeypatch.setenv("WAZUH_API_CA_PIN_SHA256", ":".join(fp[i:i + 2].upper() for i in range(0, 64, 2)))  # openssl style
    r = _get(lab)
    assert r["status"] == 200 and r["json"]["error"] == 0
    ctx = api_tls_context(lab["ca_file"])
    assert ctx.check_hostname and ctx.verify_mode == ssl.CERT_REQUIRED
    assert not ctx.verify_flags & ssl.VERIFY_X509_PARTIAL_CHAIN
    assert ctx.minimum_version >= ssl.TLSVersion.TLSv1_2


def test_pinned_context_still_checks_the_hostname(lab, monkeypatch):
    monkeypatch.setenv("WAZUH_API_CA_PIN_SHA256", _fp(lab["ca"]))
    with pytest.raises(ssl.SSLCertVerificationError, match="(?i)hostname|IP address mismatch"):
        _get(lab, host="127.0.0.1")  # the certificate names 'localhost' only


def test_pinned_context_still_requires_the_chain_to_the_pinned_root(lab, monkeypatch):
    other_key, other = _ca_like_wazuh_certs_tool(key_usage=False)  # an attacker's CA, also without Key Usage
    other_file = _pem(lab["tmp"] / "other-ca.pem", other)
    monkeypatch.setenv("WAZUH_API_CA_PIN_SHA256", _fp(other))  # pin matches the file, but the server is not signed by it
    with pytest.raises(ssl.SSLCertVerificationError):
        _get(lab, ca_file=other_file)


def test_wrong_pin_refuses_fail_closed(lab, monkeypatch):
    monkeypatch.setenv("WAZUH_API_CA_PIN_SHA256", "00" * 32)
    with pytest.raises(WazuhApiError, match="does not match"):
        _get(lab)


@pytest.mark.parametrize("pin", ["abc", "zz" * 32])
def test_malformed_pin_is_refused(lab, monkeypatch, pin):
    monkeypatch.setenv("WAZUH_API_CA_PIN_SHA256", pin)
    with pytest.raises(WazuhApiError):
        api_tls_context(lab["ca_file"])


def test_pin_requires_exactly_one_certificate_and_no_key(lab, monkeypatch):
    monkeypatch.setenv("WAZUH_API_CA_PIN_SHA256", _fp(lab["ca"]))
    two = lab["tmp"] / "bundle.pem"
    two.write_bytes(open(lab["ca_file"], "rb").read() * 2)
    with pytest.raises(WazuhApiError, match="exactly one certificate"):
        api_tls_context(str(two))
    withkey = lab["tmp"] / "withkey.pem"
    k = ec.generate_private_key(ec.SECP256R1())
    withkey.write_bytes(open(lab["ca_file"], "rb").read() + k.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    with pytest.raises(WazuhApiError, match="exactly one certificate"):
        api_tls_context(str(withkey))


def test_a_ca_with_key_usage_needs_no_pin(tmp_path, monkeypatch):
    monkeypatch.delenv("WAZUH_API_CA_PIN_SHA256", raising=False)
    ca_key, ca = _ca_like_wazuh_certs_tool(key_usage=True)
    ctx = api_tls_context(_pem(tmp_path / "ok-ca.pem", ca))
    assert ctx.verify_flags & ssl.VERIFY_X509_STRICT  # default stays strict
