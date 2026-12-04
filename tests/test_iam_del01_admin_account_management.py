"""
IAM-DEL-01 / ROLE-WS-01 (2026-11-29): only the administrator manages accounts (create with a role, edit, reset
password, delete); every other account is confined to its own role. The server enforces all of it; the console only
mirrors it (workspace list derived from the roles /api/v1/auth/me returns).
"""

from __future__ import annotations

import re
import secrets
from pathlib import Path

import pytest
from starlette.testclient import TestClient

from iam_test_support import TEST_IAM_USERS
from soc_dashboard.server import app

WEB = Path(__file__).resolve().parents[1] / "soc_dashboard" / "web"


def _pw() -> str:
    return "Tt-" + secrets.token_urlsafe(12) + "9a!"


@pytest.fixture()
def api(test_iam_accounts):
    with TestClient(app, raise_server_exceptions=False) as c:
        def token(username, password=None):
            c.cookies.clear()
            password = password or TEST_IAM_USERS[username]["password"]
            r = c.post("/api/v1/auth/login", json={"username": username, "password": password})
            return r.json().get("token") if r.status_code == 200 else None

        def call(tok, method, path, body=None):
            c.cookies.clear()
            return c.request(method, path, json=body, headers={"Authorization": f"Bearer {tok}"} if tok else {})

        yield c, token, call


def _create(call, admin, role="SOC_ANALYST_L1", password=None):
    name = "u" + secrets.token_hex(4)
    password = password or _pw()
    r = call(admin, "POST", "/api/v1/iam/users",
             {"username": name, "email": f"{name}@example.test", "password": password, "roles": [role]})
    assert r.status_code == 201, r.text
    return r.json()["user"], name, password


def test_only_admin_can_manage_accounts(api):
    _, token, call = api
    admin, l1, l2 = token("admin"), token("soc_l1"), token("soc_l2")
    victim, _, _ = _create(call, admin)
    for tok in (l1, l2):
        assert call(tok, "GET", "/api/v1/iam/users").status_code == 403
        assert call(tok, "POST", "/api/v1/iam/users", {"username": "x", "email": "x@example.test",
                                                        "password": _pw(), "roles": ["SUPER_ADMIN"]}).status_code == 403
        assert call(tok, "PATCH", f"/api/v1/iam/users/{victim['id']}", {"roles": ["SUPER_ADMIN"]}).status_code == 403
        assert call(tok, "DELETE", f"/api/v1/iam/users/{victim['id']}").status_code == 403
    assert call(admin, "GET", "/api/v1/iam/users").status_code == 200


def test_create_with_role_rejects_unknown_roles(api):
    _, token, call = api
    admin = token("admin")
    user, name, password = _create(call, admin, role="SENIOR_SOC_ANALYST")
    assert user["roles"] == ["SENIOR_SOC_ANALYST"]
    assert token(name, password), "the new account must be able to sign in"
    r = call(admin, "POST", "/api/v1/iam/users", {"username": "ghost1", "email": "ghost1@example.test",
                                                   "password": _pw(), "roles": ["NOT_A_ROLE"]})
    assert r.status_code == 400 and "Unknown role" in r.text


def test_edit_role_status_and_password(api):
    _, token, call = api
    admin = token("admin")
    user, name, old_pw = _create(call, admin)
    session = token(name, old_pw)
    new_pw = _pw()
    r = call(admin, "PATCH", f"/api/v1/iam/users/{user['id']}",
             {"display_name": "Night shift", "roles": ["SENIOR_SOC_ANALYST"], "password": new_pw})
    assert r.status_code == 200, r.text
    assert r.json()["user"]["roles"] == ["SENIOR_SOC_ANALYST"] and r.json()["user"]["display_name"] == "Night shift"
    assert call(session, "GET", "/api/v1/auth/me").status_code == 401, "a password reset revokes existing sessions"
    assert token(name, old_pw) is None and token(name, new_pw)

    r = call(admin, "PATCH", f"/api/v1/iam/users/{user['id']}", {"status": "DISABLED"})
    assert r.status_code == 200 and token(name, new_pw) is None


def test_delete_unused_account_removes_it(api):
    _, token, call = api
    admin = token("admin")
    user, name, _ = _create(call, admin)
    r = call(admin, "DELETE", f"/api/v1/iam/users/{user['id']}")
    assert r.status_code == 200 and r.json()["result"] == "DELETED"
    names = [u["username"] for u in call(admin, "GET", "/api/v1/iam/users").json()["users"]]
    assert name not in names
    assert call(admin, "DELETE", f"/api/v1/iam/users/{user['id']}").status_code == 404


def test_delete_account_with_history_retires_it(api):
    _, token, call = api
    admin = token("admin")
    user, name, pw = _create(call, admin)
    assert token(name, pw)  # the login itself is audit history
    r = call(admin, "DELETE", f"/api/v1/iam/users/{user['id']}")
    assert r.status_code == 200 and r.json()["result"] == "RETIRED", r.text
    row = next(u for u in call(admin, "GET", "/api/v1/iam/users").json()["users"] if u["username"] == name)
    assert row["status"] == "DISABLED" and row["roles"] == []
    assert token(name, pw) is None


def test_admin_cannot_delete_or_disable_itself(api):
    _, token, call = api
    admin = token("admin")
    me = call(admin, "GET", "/api/v1/auth/me").json()["user"]["id"]
    assert call(admin, "DELETE", f"/api/v1/iam/users/{me}").status_code == 400
    assert call(admin, "PATCH", f"/api/v1/iam/users/{me}", {"status": "DISABLED"}).status_code == 400
    assert call(admin, "GET", "/api/v1/auth/me").status_code == 200


# ------------------------------------------------------------------ console contracts (static)

def _soc1() -> str:
    from console_source import console_source  # MAINT-01: markup + css + js
    return console_source()


def test_workspaces_come_only_from_server_roles():
    html = _soc1()
    m = re.search(r"const ROLE_WORKSPACES = \{(.*?)\};", html, re.S)
    assert m, "role -> workspace map missing"
    block = m.group(1)
    assert "SOC_ANALYST_L1: ['soc_l1']" in block and "SENIOR_SOC_ANALYST: ['soc_l2']" in block
    assert "SUPER_ADMIN: ['admin', 'soc_l2', 'soc_l1', 'developer', 'break_glass']" in block
    # no hard-coded workspace list in the markup, and URL/session overrides only within the allowed set
    assert '<option value="break_glass">' not in html and '<option value="admin">' not in html
    assert "qWs && appState.allowedWorkspaces.includes(qWs)" in html
    assert "if (!allowedViews().has(viewId))" in html


def test_login_error_banner_hidden_until_a_failed_attempt():
    html = (WEB / "login.html").read_text(encoding="utf-8")
    assert re.search(r'id="error-message"[^>]*style="display:none;"', html)
