"""
tests/test_mission4n39_tailscale_package.py
Mission 4N.39 — the Tailscale readiness package is consistent, least-privilege and side-effect free.

* The proposed policy parses as HuJSON, passes the offline validator, and satisfies network_flows.json.
* Every least-privilege violation (wildcards, extra flows, exit nodes, subnet routes, Tailscale SSH, via, missing
  required flow, wrong test expectation) is caught by the validator (mutation tests).
* The diagnostic tool really connects (loopback only) and reports required flows as PASS only when they work,
  and denied flows as FAIL when they are open.
* No script runs a state-changing tailscale command (up/set/login/logout/down/serve/funnel).
"""
from typing import Any
import copy
import datetime
import ipaddress
import json
import re
import shutil
import socket
import ssl
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
PKG = ROOT / "docs" / "infrastructure" / "tailscale"
SCRIPTS = ROOT / "scripts" / "tailscale"
sys.path.insert(0, str(SCRIPTS))

import validate_policy as vp  # noqa: E402
import soar_net_diag as diag  # noqa: E402

POLICY = vp.load_policy(PKG / "TAILSCALE_ACCESS_POLICY.hujson")
FLOWS = json.loads((PKG / "network_flows.json").read_text(encoding="utf-8"))


def errors_of(policy, flows=FLOWS, strict=False):
    return vp.validate(policy, flows, strict)[0]


# ------------------------------------------------------------------ package completeness

REQUIRED_DOCS = ["NETWORK_ARCHITECTURE.md", "DEVICE_INVENTORY.md", "NETWORK_FLOW_MATRIX.md",
                 "TAILSCALE_ACCESS_POLICY.hujson", "SUBNET_ROUTER_DESIGN.md", "SECURITY_REQUIREMENTS.md",
                 "CONNECTIVITY_RUNBOOK.md", "ROLLBACK_PLAN.md", "FRIEND_INFRASTRUCTURE_ONBOARDING.md"]


@pytest.mark.parametrize("name", REQUIRED_DOCS)
def test_package_file_exists(name):
    assert (PKG / name).is_file(), name


# ------------------------------------------------------------------ policy

def test_proposed_policy_is_valid_offline():
    errors, warnings, counts = vp.validate(POLICY, FLOWS, strict=False)
    assert errors == []
    assert counts["policy_tests"] >= 7 and counts["flow_checks"] == (
        len(FLOWS["required_flows"]) + len(FLOWS["must_be_denied"]) + len(FLOWS["optional_flows"]))
    assert any("placeholder" in w for w in warnings)


def test_strict_mode_refuses_placeholders():
    assert any("placeholder" in e for e in errors_of(POLICY, strict=True))


def test_cli_exit_codes():
    assert vp.main(["--json"]) == 0
    assert vp.main(["--strict", "--json"]) == 1


def test_hujson_parser_handles_comments_trailing_commas_and_urls_in_strings():
    text = '{\n // comment\n "a": "http://x//y", /* block */ "b": [1, 2,],\n}'
    assert json.loads(vp.hujson_to_json(text)) == {"a": "http://x//y", "b": [1, 2]}


def test_only_one_machine_to_machine_flow_is_granted():
    machine_grants = [g for g in POLICY["grants"] if all(s.startswith("tag:") for s in g["src"])]
    assert machine_grants == [{"src": ["tag:wazuh"], "dst": ["tag:soar"], "ip": ["tcp:443"]}]


MUTATIONS = {
    "wildcard dst": lambda p: p["grants"].append({"src": ["tag:wazuh"], "dst": ["*"], "ip": ["tcp:443"]}),
    "wildcard src": lambda p: p["grants"].append({"src": ["*"], "dst": ["tag:soar"], "ip": ["tcp:443"]}),
    "all ports": lambda p: p["grants"][0].__setitem__("ip", ["*"]),
    "soar->wazuh ssh": lambda p: p["grants"].append({"src": ["tag:soar"], "dst": ["tag:wazuh"], "ip": ["tcp:22"]}),
    "wazuh->postgres": lambda p: p["grants"][0].__setitem__("ip", ["tcp:443", "tcp:5432"]),
    "drop F1": lambda p: p["grants"].pop(0),
    "exit node": lambda p: p["grants"].append({"src": ["tag:soar"], "dst": ["autogroup:internet"], "ip": ["tcp:443"]}),
    "autoapprove exit": lambda p: p.__setitem__("autoApprovers", {"exitNode": ["tag:soar"]}),
    "autoapprove routes": lambda p: p.__setitem__("autoApprovers", {"routes": {"192.168.50.0/24": ["tag:subnet-router"]}}),
    "tailscale ssh": lambda p: p.__setitem__("ssh", [{"action": "accept", "src": ["group:soar-admins"], "dst": ["tag:soar"], "users": ["root"]}]),
    "via": lambda p: p["grants"][0].__setitem__("via", ["tag:subnet-router"]),
    "undefined tag": lambda p: p["grants"].append({"src": ["tag:ghost"], "dst": ["tag:soar"], "ip": ["tcp:443"]}),
    "bad ip spec": lambda p: p["grants"][0].__setitem__("ip", ["tcp443"]),
    "wrong test expectation": lambda p: p["tests"][0]["deny"].append("tag:soar:443"),
    "enable O1 without flows": lambda p: p["grants"].append({"src": ["tag:soar"], "dst": ["tag:wazuh"], "ip": ["tcp:55000"]}),
    "unknown section": lambda p: p.__setitem__("aclz", []),
    "bad tag name": lambda p: p["tagOwners"].__setitem__("tag:bad_name", ["group:soar-admins"]),
}


@pytest.mark.parametrize("name", sorted(MUTATIONS))
def test_validator_catches_least_privilege_violations(name):
    mutated = copy.deepcopy(POLICY)
    MUTATIONS[name](mutated)
    assert errors_of(mutated), f"mutation '{name}' was not detected"


def test_every_flow_identity_is_defined_in_policy():
    defined = set(POLICY["tagOwners"]) | set(POLICY["groups"])
    used = {f[k] for section in ("required_flows", "optional_flows", "must_be_denied")
            for f in FLOWS[section] for k in ("src", "dst")}
    assert used <= defined


def test_database_and_api_ports_never_granted():
    ev = vp.Evaluator(POLICY)
    for src in ("tag:wazuh", "tag:waf", "tag:windows-endpoint", "tag:linux-endpoint", "infra-partner@example.com"):
        for port in (5432, 8765, 7687, 8000, 6379):
            assert not ev.allowed(src, "tag:soar", "tcp", port), (src, port)


# ------------------------------------------------------------------ diagnostics against real loopback services

@pytest.fixture()
def tls_healthz(tmp_path):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "soar-lab")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(minutes=1))
            .not_valid_after(now + datetime.timedelta(hours=1))
            .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False)
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(key, hashes.SHA256()))
    cert_p, key_p = tmp_path / "c.pem", tmp_path / "k.pem"
    cert_p.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_p.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                        serialization.NoEncryption()))

    class H(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            self.send_response(200 if self.path == "/healthz" else 404)
            self.send_header("content-length", "2"); self.end_headers(); self.wfile.write(b"ok")

        def log_message(self, format: str, *args: Any) -> None:
            pass
    srv = HTTPServer(("127.0.0.1", 0), H)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(str(cert_p), str(key_p))
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv.server_port, str(cert_p)
    srv.shutdown()


@pytest.fixture()
def open_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); s.listen(8)
    yield s.getsockname()[1]
    s.close()


@pytest.fixture()
def closed_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close()
    return p


def _args(*argv):
    return diag.main(list(argv) + ["--json", "--timeout", "1"])


def test_diag_dry_run_makes_no_connection(monkeypatch, capsys):
    monkeypatch.setattr(socket, "create_connection", lambda *a, **k: (_ for _ in ()).throw(AssertionError("connected")))
    assert diag.main(["--role", "wazuh", "--map", "tag:soar=soar.example.ts.net", "--dry-run", "--json"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert {c["result"] for c in report["checks"]} == {"PLANNED"}
    assert [c["port"] for c in report["checks"] if c["kind"] == "required"] == [443]


def test_diag_admin_all_good(tls_healthz, open_port, closed_port, capsys):
    port443, cacert = tls_healthz
    # tag:wazuh -> 127.0.0.2 (nothing listens there), so the must-be-closed admin->wazuh:22 check holds
    rc = _args("--role", "admin", "--map", "tag:soar=127.0.0.1", "--map", "tag:wazuh=127.0.0.2",
               "--port-map", f"443:{port443}", "--port-map", f"22:{open_port}", "--cacert", cacert)
    report = json.loads(capsys.readouterr().out)
    by = {(c["kind"], c["dst"], c["port"]): c for c in report["checks"]}
    assert rc == 0, report
    assert by[("required", "tag:soar", 443)]["https"]["tls_verified"] is True
    assert by[("required", "tag:soar", 22)]["result"] == "PASS"
    assert by[("denied", "tag:wazuh", 22)]["result"] == "PASS"


def test_diag_detects_open_port_that_must_be_closed(open_port, capsys):
    rc = _args("--role", "wazuh", "--map", "tag:soar=127.0.0.1", "--port-map", f"5432:{open_port}",
               "--port-map", "443:1", "--port-map", "22:1", "--port-map", "8765:1", "--port-map", "7687:1",
               "--port-map", "8000:1")
    report = json.loads(capsys.readouterr().out)
    pg = next(c for c in report["checks"] if c["port"] == 5432)
    assert pg["result"] == "FAIL" and rc == 1


def test_diag_fails_closed_without_ca_and_when_service_down(tls_healthz, closed_port, capsys):
    port443, _ = tls_healthz
    rc = _args("--role", "wazuh", "--map", "tag:soar=127.0.0.1", "--port-map", f"443:{port443}")
    report = json.loads(capsys.readouterr().out)
    https = next(c for c in report["checks"] if c["kind"] == "required")
    assert https["result"] == "FAIL" and https["https"]["tls_verified"] is False and rc == 1
    rc = _args("--role", "wazuh", "--map", "tag:soar=127.0.0.1", "--port-map", f"443:{closed_port}")
    report = json.loads(capsys.readouterr().out)
    assert next(c for c in report["checks"] if c["kind"] == "required")["result"] == "FAIL" and rc == 1


def test_diag_dns_failure(monkeypatch, capsys):
    def gai(*a, **k):
        raise socket.gaierror(-2, "Name or service not known")
    monkeypatch.setattr(socket, "getaddrinfo", gai)
    rc = _args("--role", "wazuh", "--map", "tag:soar=soar.missing.ts.net")
    report = json.loads(capsys.readouterr().out)
    req = next(c for c in report["checks"] if c["kind"] == "required")
    assert req["tcp"]["dns"] is False and req["result"] == "FAIL" and rc == 1


def test_diag_config_errors():
    assert diag.main(["--role", "wazuh", "--map", "tag:soar"]) == 2


# ------------------------------------------------------------------ scripts never mutate Tailscale state

MUTATING = re.compile(r"\btailscale\b[^\n]*\b(up|set|login|logout|down|serve|funnel|cert)\b")


def _strip_heredocs(text: str) -> str:
    text = re.sub(r"cat <<'EOF'.*?\nEOF\n", "", text, flags=re.S)
    return re.sub(r"<#.*?#>", "", text, flags=re.S)  # PowerShell comment-based help


@pytest.mark.parametrize("path", sorted(p for p in SCRIPTS.iterdir() if p.suffix in (".py", ".sh", ".ps1")),
                         ids=lambda p: p.name)
def test_scripts_never_run_state_changing_tailscale_commands(path):
    text = path.read_text(encoding="utf-8")
    code = _strip_heredocs(text) if path.suffix in (".sh", ".ps1") else text
    code_lines = [ln for ln in code.splitlines() if not ln.lstrip().startswith(("#", "//", "<#")) and '"""' not in ln]
    if path.suffix == ".py":  # ignore docstrings: only subprocess argument lists matter
        code_lines = [ln for ln in code_lines if "subprocess" in ln or "[binary" in ln]
    offenders = [ln for ln in code_lines if MUTATING.search(ln)]
    assert offenders == [], offenders


@pytest.mark.skipif(shutil.which("bash") is None, reason="needs bash")
def test_readiness_script_parses_and_validates_arguments():
    script = str(SCRIPTS / "ts_readiness_ubuntu.sh")
    assert subprocess.run(["bash", "-n", script], capture_output=True).returncode == 0
    assert subprocess.run(["bash", script, "--role", "bogus"], capture_output=True).returncode == 2
    assert subprocess.run(["bash", script, "--help"], capture_output=True).returncode == 0
