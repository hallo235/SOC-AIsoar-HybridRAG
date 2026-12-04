"""
CLI-01 (2026-11-29): `soar` console commands run the SOC workflow from a terminal, in parity with the web console.

Every CLI call here goes through the real Starlette app (in-process transport replacing urllib), so what these tests
prove is that the CLI uses the same endpoints/bodies as the dashboard and that the BACKEND enforces RBAC and Four-Eyes
for it: the CLI holds no authorization logic of its own.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import urllib.error
import urllib.parse
from pathlib import Path

import pytest
from starlette.testclient import TestClient

import soar.cli_api as cli_api
import test_mission4n32_four_eyes_e2e as fe
from iam_test_support import TEST_IAM_USERS
from soar.cli import main
from soc_dashboard.server import app, service

ROOT = Path(__file__).resolve().parents[1]
URL = "http://cli.test"


@pytest.fixture()
def cli(test_iam_accounts, tmp_path, monkeypatch, capsys):
    """Run `soar …` against the in-process app; returns (exit_code, stdout, stderr)."""
    monkeypatch.setenv("SOAR_CLI_CONFIG_DIR", str(tmp_path / "cfg"))
    monkeypatch.setenv("SOAR_API_URL", URL)
    monkeypatch.delenv("SOAR_TOKEN", raising=False)
    monkeypatch.setenv("NO_COLOR", "1")
    with TestClient(app, raise_server_exceptions=False) as tc:
        def transport(method, url, body, headers):
            tc.cookies.clear()  # the CLI must authenticate with its Bearer token, never a leftover cookie
            parts = urllib.parse.urlsplit(url)
            path = parts.path + (f"?{parts.query}" if parts.query else "")
            resp = tc.request(method, path, content=body, headers=headers)
            return resp.status_code, resp.content

        monkeypatch.setattr(cli_api, "_urllib_transport", lambda ca, timeout: transport)

        def run(*argv, stdin=None):
            capsys.readouterr()
            if stdin is not None:
                monkeypatch.setattr(sys, "stdin", __import__("io").StringIO(stdin))
            code = main(list(argv))
            out = capsys.readouterr()
            return code, out.out, out.err

        yield run


def login(cli, key):
    cred = TEST_IAM_USERS[key]
    code, out, err = cli("login", "-u", cred["username"], "--password-stdin", stdin=cred["password"] + "\n")
    assert code == 0, err
    return out


def _approval(rec_id):
    rec = service.orchestrator.recommendation_store.get_recommendation(rec_id)
    return (rec.get("analyst_review") or {}).get("approval") or {}


def test_login_saves_a_private_session_and_whoami_reads_it(cli, tmp_path):
    out = login(cli, "soc_l1")
    assert "soc_l1" in out and "SOC_ANALYST_L1" in out
    session = tmp_path / "cfg" / "session.json"
    data = json.loads(session.read_text(encoding="utf-8"))
    assert data["username"] == "soc_l1" and data["token"] and "password" not in json.dumps(data).lower()
    if os.name == "posix":
        assert (session.stat().st_mode & 0o077) == 0
    code, out, _ = cli("whoami", "--json")
    assert code == 0 and json.loads(out)["user"]["username"] == "soc_l1"


def test_password_is_never_accepted_on_the_command_line(cli):
    code, _, err = cli("login", "-u", "soc_l1", "--password", "x")
    assert code == 2 and "unrecognized arguments" in err


def test_cli_login01_wrong_password_is_reported_as_rejected_sign_in(cli, tmp_path):
    """VM 2026-12-04: a pasted block fed the next command line to the password prompt; the 401 was shown as
    "session missing or expired", which hid the real cause."""
    code, _, err = cli("login", "-u", "soc_l1", "--password-stdin", stdin="soar whoami\n")
    assert code == 4 and "wrong username or password" in err and "expired" not in err
    assert not (tmp_path / "cfg" / "session.json").exists()


def test_not_logged_in_and_unreachable_have_distinct_exit_codes(cli, monkeypatch):
    code, _, err = cli("alerts", "list")
    assert code == 4 and "soar login" in err

    def down(ca, timeout):
        def send(*_a):
            raise urllib.error.URLError("connection refused")
        return send
    monkeypatch.setattr(cli_api, "_urllib_transport", down)
    monkeypatch.setenv("SOAR_TOKEN", "anything")
    code, _, err = cli("alerts", "list")
    assert code == 3 and "cannot reach" in err


def test_l1_triage_flow_list_show_ack_note(cli):
    _, rec = fe._create_pending_approval()
    rid = rec["recommendation_id"]
    login(cli, "soc_l1")

    code, out, _ = cli("alerts", "list", "--severity", "high", "--limit", "500")
    assert code == 0 and rid in out and "APPROVAL" in out and "SIMULATION" in out
    code, out, _ = cli("alerts", "list", "--json", "--limit", "500")
    assert any(r["recommendation_id"] == rid for r in json.loads(out)["recommendations"])

    code, out, _ = cli("alerts", "show", rid)
    assert code == 0 and "executed: false" in out and "Path Traversal" in out

    code, out, _ = cli("alerts", "ack", rid)
    assert code == 0 and "ACKNOWLEDGED" in out
    code, out, _ = cli("alerts", "note", rid, "checked", "the", "WAF", "logs")
    assert code == 0
    detail = service.orchestrator.recommendation_store.get_recommendation(rid)
    assert detail["status"] == "ACKNOWLEDGED"
    notes = detail["analyst_review"]["case_file"]["notes"]
    assert notes[-1]["text"] == "checked the WAF logs" and notes[-1]["author"] == "soc_l1"  # identity from the session
    code, out, _ = cli("alerts", "show", rid)
    assert "checked the WAF logs" in out


def test_l1_cannot_decide_an_approval_backend_rbac(cli):
    approval, _ = fe._create_pending_approval()
    login(cli, "soc_l1")
    code, _, err = cli("approvals", "approve", approval["approval_id"], "--reason", "looks bad", "--yes")
    assert code == 5 and "403" in err


def test_four_eyes_escalator_cannot_approve_but_another_l2_can(cli):
    approval, rec = fe._create_pending_approval()
    aid, rid = approval["approval_id"], rec["recommendation_id"]
    login(cli, "soc_l2")

    code, _, err = cli("alerts", "escalate", rid, "--reason", "no")
    assert code == 2 and "at least 5" in err
    code, out, _ = cli("alerts", "escalate", rid, "--reason", "confirmed path traversal")
    assert code == 0 and "you cannot approve your own request" in out
    assert _approval(rid)["requested_by"] == "soc_l2"

    code, out, _ = cli("approvals", "list")
    assert code == 0 and aid in out and "soc_l2 (you)" in out

    code, _, err = cli("approvals", "approve", aid, "--reason", "self approval", "--yes")
    assert code == 5 and ("four-eyes" in err.lower() or "dual control" in err.lower())
    assert _approval(rid)["status"] == "PENDING"

    login(cli, "manager")
    code, out, _ = cli("approvals", "approve", aid, "--reason", "independently verified", "--yes")
    assert code == 0 and "APPROVED" in out and "executed: false" in out
    stored = _approval(rid)
    assert stored["status"] == "APPROVED" and stored["approver"] == "manager" and stored["executed"] is False


def test_decision_needs_confirmation_when_not_interactive(cli):
    approval, _ = fe._create_pending_approval()
    login(cli, "manager")
    code, _, err = cli("approvals", "reject", approval["approval_id"], "--reason", "false positive", stdin="")
    assert code == 2 and "--yes" in err


def test_health_and_overview(cli):
    code, out, _ = cli("health", "--json")
    body = json.loads(out)
    assert code == 0 and body["readiness"]["status"] == "ready" and body["ok"] is True
    login(cli, "soc_l1")
    code, out, _ = cli("overview")
    assert code == 0 and "approvals" in out and "CRITICAL" in out


def test_watch_prints_only_new_alerts(cli, monkeypatch):
    login(cli, "soc_l1")
    created = {}

    def fake_sleep(_s):
        created["rec"] = fe._create_pending_approval()[1]  # a new alert arrives between two polls

    monkeypatch.setattr("soar.cli_console.time.sleep", fake_sleep)
    code, out, _ = cli("watch", "--interval", "1", "--max-iterations", "2")
    assert code == 0
    new_lines = [ln for ln in out.splitlines() if " NEW " in ln]
    assert len(new_lines) == 1 and created["rec"]["recommendation_id"] in new_lines[0]


def test_services_and_logs_are_read_only(cli, monkeypatch):
    calls = []

    class P:
        def __init__(self, out):
            self.stdout = out

    def runner(cmd, **_kw):
        calls.append(cmd)
        unit = cmd[2]
        active = "inactive" if unit == "soar-worker.service" else "active"
        return P(f"ActiveState={active}\nSubState=running\nUnitFileState=enabled\nMainPID=42\nNRestarts=0\n"
                 "ActiveEnterTimestamp=Sun 2026-11-29 08:00:00 UTC\nMemoryCurrent=104857600\nResult=success\n")

    monkeypatch.setattr("soar.cli_ubuntu._need", lambda b: f"/usr/bin/{b}")
    monkeypatch.setattr("soar.cli_ubuntu.subprocess.run", runner)
    code, out, _ = cli("services")
    assert code == 1 and "soar-worker.service" in out and "100 MiB" in out
    assert all(c[1] == "show" for c in calls), "services must only query systemd"

    code, out, _ = cli("logs", "worker", "-n", "50", "--since", "1 hour ago", "-p", "warning", "--print-command")
    assert code == 0
    assert out.strip() == "/usr/bin/journalctl -u soar-worker.service --no-pager -o short-iso -n 50 --since 1 hour ago -p warning"


def test_bash_completion_matches_the_parser(cli):
    code, out, _ = cli("completion", "bash")
    assert code == 0 and "complete -F _soar_complete soar" in out
    assert '"approvals") opts="--help approve list reject"' in out
    assert '"alerts") opts="--help ack escalate list note set-status show task"' in out
    assert '"alerts list") opts="--ca-file --help --json --limit --severity --status --url"' in out
    bash = shutil.which("bash")
    if bash and os.name == "posix":
        assert subprocess.run([bash, "-n"], input=out, text=True).returncode == 0


def test_cli_starts_without_importing_the_ai_pipeline():
    """`import soar` used to load Gemini/LangChain/graph RAG (~2.3 s) before any command could run."""
    code = ("import sys, soar; heavy=[m for m in ('soar.ai_analyst','soar.orchestrator','langchain_google_genai') "
            "if m in sys.modules]; print(heavy); from soar import SOAROrchestrator, TheHiveConnector, SOC1CaseManager;"
            " assert TheHiveConnector is SOC1CaseManager")
    res = subprocess.run([sys.executable, "-c", code], cwd=ROOT, capture_output=True, text=True, timeout=120)
    assert res.returncode == 0, res.stderr
    assert res.stdout.strip() == "[]"


def test_status_reports_no_fabricated_integration_values(capsys):
    assert main(["status", "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    blob = json.dumps(data["integrations"])
    assert "195 nodes" not in blob and "24 chunks" not in blob and "OPERATIONAL" not in blob


def test_incidents_graph_and_audit_commands(cli):
    """CLI-03: the remaining console views (incidents, OSG, audit) through the same API and permissions."""
    _, rec = fe._create_pending_approval()
    login(cli, "soc_l1")
    code, out, _ = cli("incidents", "--hours", "720")
    assert code == 0 and ("INCIDENT" in out or "No incidents" in out)
    code, out, _ = cli("graph")
    assert code == 0 and "shared entities" in out
    code, out, _ = cli("graph", rec["alert_id"])
    assert code == 0 and "1 alert(s)" in out and "OBSERVED_IP" in out
    assert cli("audit")[0] == 5, "L1 has no audit.view"
    login(cli, "soc_l2")
    code, out, _ = cli("audit", "--limit", "5")
    assert code == 0 and "audit records" in out
