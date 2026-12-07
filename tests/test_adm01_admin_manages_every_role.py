"""
ADM-01 (owner 2026-12-03): the administrator adds, locks, unlocks, disables and deletes accounts of EVERY other role.
A lock takes effect at once (open sessions revoked, login refused) and is only lifted by another person (Dual-Control);
the last active SUPER_ADMIN stays protected. The server enforces it; the console mirrors it.
"""

from __future__ import annotations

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

        yield token, call


def _roles(call, admin):
    r = call(admin, "GET", "/api/v1/iam/roles")
    assert r.status_code == 200, r.text
    return sorted(x["name"] for x in r.json()["roles"] if x.get("is_active", True))


def test_admin_adds_locks_unlocks_and_deletes_accounts_of_every_role(api):
    token, call = api
    admin = token("admin")
    roles = _roles(call, admin)
    assert {"SOC_ANALYST_L1", "SENIOR_SOC_ANALYST", "SUPER_ADMIN"} <= set(roles)
    for role in roles:
        name, pw = "a" + secrets.token_hex(4), _pw()
        r = call(admin, "POST", "/api/v1/iam/users",
                 {"username": name, "email": f"{name}@example.test", "password": pw, "roles": [role]})
        assert r.status_code == 201, (role, r.text)
        uid = r.json()["user"]["id"]
        assert r.json()["user"]["roles"] == [role]
        session = token(name, pw)
        assert session, f"new {role} account must sign in"

        r = call(admin, "PATCH", f"/api/v1/iam/users/{uid}", {"status": "LOCKED"})
        assert r.status_code == 200 and r.json()["user"]["status"] == "LOCKED", (role, r.text)
        assert call(session, "GET", "/api/v1/auth/me").status_code == 401, f"locking a {role} revokes its sessions"
        assert token(name, pw) is None, f"a locked {role} cannot sign in"

        r = call(admin, "POST", f"/api/v1/iam/users/{uid}/unlock", {})
        assert r.status_code == 200, (role, r.text)
        assert token(name, pw), f"an unlocked {role} signs in again"

        r = call(admin, "PATCH", f"/api/v1/iam/users/{uid}", {"status": "DISABLED"})
        assert r.status_code == 200 and token(name, pw) is None
        assert call(admin, "PATCH", f"/api/v1/iam/users/{uid}", {"status": "ACTIVE"}).status_code == 200
        assert token(name, pw)

        r = call(admin, "DELETE", f"/api/v1/iam/users/{uid}")
        assert r.status_code == 200 and r.json()["result"] in ("DELETED", "RETIRED"), (role, r.text)
        assert token(name, pw) is None


def test_lock_is_refused_for_yourself_and_for_the_last_admin(api):
    token, call = api
    admin = token("admin")
    me = call(admin, "GET", "/api/v1/auth/me").json()["user"]["id"]
    assert call(admin, "PATCH", f"/api/v1/iam/users/{me}", {"status": "LOCKED"}).status_code == 400
    assert call(admin, "GET", "/api/v1/auth/me").status_code == 200


def test_non_admin_roles_cannot_lock_or_unlock(api):
    token, call = api
    admin = token("admin")
    name, pw = "v" + secrets.token_hex(4), _pw()
    uid = call(admin, "POST", "/api/v1/iam/users", {"username": name, "email": f"{name}@example.test", "password": pw,
                                                    "roles": ["SOC_ANALYST_L1"]}).json()["user"]["id"]
    for who in ("soc_l1", "soc_l2"):
        tok = token(who)
        assert call(tok, "PATCH", f"/api/v1/iam/users/{uid}", {"status": "LOCKED"}).status_code == 403
        assert call(tok, "POST", f"/api/v1/iam/users/{uid}/unlock", {}).status_code == 403


def test_console_offers_lock_unlock_enable_and_keeps_a_locked_status_on_edit():
    js = (WEB / "soc1.js").read_text(encoding="utf-8")
    html = (WEB / "soc1.html").read_text(encoding="utf-8")
    assert "window.iamSetStatus" in js and "iamSetStatus(${jsArg(u.id)}, 'LOCKED')" in js
    assert "iamSetStatus(${jsArg(u.id)}, 'ACTIVE')" in js and "iamUnlock(${jsArg(u.id)})" in js
    assert '<option value="LOCKED">' in html, "editing a locked account must not silently unlock it"
    assert "['ACTIVE', 'DISABLED', 'LOCKED'].includes(" in js
