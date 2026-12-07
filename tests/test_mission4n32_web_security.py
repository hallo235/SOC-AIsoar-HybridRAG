"""
tests/test_mission4n32_web_security.py
Mission 4N.32 — open-redirect / DOM-XSS sau đăng nhập, token trên URL, cờ Secure của cookie khi deploy.

F-05  /api/v1/auth/sso-exchange chấp nhận next=/\\evil.com (trình duyệt chuẩn hóa thành //evil.com).
F-06  login.html gán thẳng ?next= vào window.location.href -> next=javascript:... chạy được (CSP có 'unsafe-inline').
F-07  soc1.html lưu ?token= từ URL vào localStorage (token lộ qua history/log/Referer).
F-08  docker-compose.vps.yml chạy sau TLS nhưng không bật SOC_COOKIE_SECURE.
"""

from __future__ import annotations

import os
import re
from pathlib import Path

import pytest
import yaml
from starlette.testclient import TestClient

from iam_test_support import TEST_IAM_USERS
from soc_dashboard.iam_routes import safe_next_path
from soc_dashboard.server import app

ROOT = Path(__file__).resolve().parent.parent
WEB = ROOT / "soc_dashboard" / "web"


@pytest.mark.parametrize("payload", [
    "//evil.example", "/\\evil.example", "/\\/evil.example", "https://evil.example/x",
    "javascript:alert(1)", "/ok\r\nSet-Cookie: x=1", "/\tevil", "evil.example", "",
])
def test_safe_next_path_rejects_offsite_and_control_chars(payload):
    assert safe_next_path(payload) == "/"


@pytest.mark.parametrize("payload", ["/", "/soc1", "/config?tab=iam", "/soc1#alerts"])
def test_safe_next_path_keeps_same_origin_paths(payload):
    assert safe_next_path(payload) == payload


@pytest.fixture(scope="module")
def client(test_iam_accounts):
    old = os.environ.get("SOC_IAM_STRICT")
    os.environ["SOC_IAM_STRICT"] = "true"
    with TestClient(app, raise_server_exceptions=False) as c:
        yield c
    if old is None:
        os.environ.pop("SOC_IAM_STRICT", None)
    else:
        os.environ["SOC_IAM_STRICT"] = old


def test_sso_exchange_never_redirects_offsite(client):
    cred = TEST_IAM_USERS["soc_l2"]
    token = client.post("/api/v1/auth/login", json={"username": cred["username"], "password": cred["password"]}).json()["token"]
    client.cookies.clear()
    for nxt in ("/\\evil.example", "//evil.example", "https://evil.example"):
        resp = client.get("/api/v1/auth/sso-exchange", params={"token": token, "next": nxt}, follow_redirects=False)
        assert resp.status_code == 303
        assert resp.headers["location"] == "/", f"next={nxt!r} -> {resp.headers['location']!r}"
        cookie = resp.headers.get("set-cookie", "").lower()
        assert "httponly" in cookie and "samesite=lax" in cookie


def test_login_page_validates_next_before_navigation():
    html = (WEB / "login.html").read_text(encoding="utf-8")
    assert "window.location.href = nextUrl;" not in html, "next chưa kiểm tra được gán thẳng vào location"
    assert re.search(r"nextUrl\.origin === window\.location\.origin", html)
    assert "startsWith('//')" in html and "includes('\\\\')" in html


def test_console_does_not_persist_url_token_to_local_storage():
    from console_source import console_source  # MAINT-01: markup + css + js
    html = console_source()
    assert "localStorage.setItem('soc_token', urlToken)" not in html
    assert "/api/v1/auth/sso-exchange?token=" in html


def test_vps_compose_enables_secure_session_cookie():
    compose = yaml.safe_load((ROOT / "docker-compose.vps.yml").read_text(encoding="utf-8"))
    env = next(svc["environment"] for svc in compose["services"].values()
               if isinstance(svc.get("environment"), dict) and svc["environment"].get("SOC_IAM_STRICT"))
    assert str(env.get("SOC_COOKIE_SECURE", "")).endswith("true}") or str(env.get("SOC_COOKIE_SECURE")) == "true"
