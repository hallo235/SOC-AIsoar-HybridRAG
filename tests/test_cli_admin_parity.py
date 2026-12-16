"""
CLI-02 (2026-11-29): the administrator's console work (accounts, playbook registry) is available from `soar`, through
the same API; analysts are refused by the server.
"""

from __future__ import annotations

import json
import secrets

from test_cli_console_parity import cli, login  # noqa: F401  (fixture + helper reused)
from soar.governance.playbook_registry import governed_playbook


def test_admin_manages_an_account_end_to_end(cli):
    login(cli, "admin")
    name = "cli" + secrets.token_hex(3)
    pw = "Cl-" + secrets.token_urlsafe(10) + "9a!"
    code, out, err = cli("users", "create", name, "--role", "soc_analyst_l1", "--email", f"{name}@example.test",
                         "--password-stdin", stdin=pw + "\n")
    assert code == 0, err
    code, out, _ = cli("users", "list")
    assert code == 0 and name in out and "SOC_ANALYST_L1" in out
    code, out, err = cli("users", "update", name, "--role", "senior_soc_analyst")
    assert code == 0 and "SENIOR_SOC_ANALYST" in out, err
    code, out, err = cli("users", "delete", name, "--yes")
    assert code == 0 and "Deleted" in out, err
    code, out, _ = cli("users", "list", "--json")
    assert name not in [u["username"] for u in json.loads(out)["users"]]


def test_admin_disables_and_enables_a_playbook(cli):
    login(cli, "admin")
    code, out, _ = cli("playbooks", "list")
    assert code == 0 and "WAF-001" in out and "enabled of" in out
    code, _, err = cli("playbooks", "disable", "WAF-010", "--reason", "no")
    assert code == 2 and "at least 5" in err
    code, out, err = cli("playbooks", "disable", "WAF-010", "--reason", "noisy in this environment")
    assert code == 0, err
    assert governed_playbook("WAF-010")["status"] == "DISABLED"
    code, out, err = cli("playbooks", "enable", "WAF-010", "--reason", "tuned and re-enabled")
    assert code == 0, err
    assert governed_playbook("WAF-010")["status"] == "ENABLED"


def test_analysts_are_refused_by_the_server(cli):
    for user in ("soc_l1", "soc_l2"):
        login(cli, user)
        assert cli("users", "list")[0] == 5
        assert cli("playbooks", "disable", "WAF-001", "--reason", "should not be allowed")[0] == 5
    assert governed_playbook("WAF-001")["status"] == "ENABLED"
