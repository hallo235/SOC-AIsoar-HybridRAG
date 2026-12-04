"""
SEC-02 (query-string token only on the SSO/UI exchange), SEC-03 (exact CSRF origin match), SEC-04 (login `next` cannot
redirect off-site). Hermetic IAM test database (tests/conftest.py); strict IAM mode for the API checks.
"""

from __future__ import annotations

import os

import pytest
from starlette.exceptions import HTTPException
from starlette.requests import Request
from starlette.testclient import TestClient

from iam_test_support import TEST_IAM_USERS
from soc_dashboard.iam_guard import check_csrf_protection, extract_bearer_token
from soc_dashboard.server import app


@pytest.fixture(scope="module")
def strict_client(test_iam_accounts):
    old = os.environ.get("SOC_IAM_STRICT")
    os.environ["SOC_IAM_STRICT"] = "true"
    with TestClient(app, raise_server_exceptions=False) as client:
        yield client
    if old is None:
        os.environ.pop("SOC_IAM_STRICT", None)
    else:
        os.environ["SOC_IAM_STRICT"] = old


def _token(client, user="analyst1"):
    r = client.post("/api/v1/auth/login", json={"username": TEST_IAM_USERS[user]["username"],
                                                "password": TEST_IAM_USERS[user]["password"]})
    assert r.status_code == 200, r.text
    return r.json()["token"]


def _request(method="GET", path="/", query=b"", headers=None):
    raw = [(k.lower().encode(), v.encode()) for k, v in (headers or {}).items()]
    return Request({"type": "http", "method": method, "path": path, "query_string": query, "headers": raw,
                    "scheme": "http", "server": ("testserver", 80), "client": ("127.0.0.1", 5000)})


# ── SEC-02 ────────────────────────────────────────────────────────────────────
class TestQueryTokenOnlyOnSso:
    def test_api_rejects_query_string_token(self, strict_client):
        token = _token(strict_client)
        fresh = TestClient(app, raise_server_exceptions=False)  # no cookie jar
        assert fresh.get("/api/v1/auth/me", params={"token": token}).status_code == 401
        assert fresh.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {token}"}).status_code == 200

    def test_ui_sso_link_still_exchanges_token_for_cookie(self, strict_client):
        token = _token(strict_client, "analyst2")
        fresh = TestClient(app, raise_server_exceptions=False)
        r = fresh.get(f"/soc1?token={token}", follow_redirects=False)
        assert r.status_code == 303 and "token=" not in r.headers["location"]
        assert "soc_session_token=" in r.headers.get("set-cookie", "")

    def test_sso_exchange_endpoint_unchanged(self, strict_client):
        token = _token(strict_client)
        fresh = TestClient(app, raise_server_exceptions=False)
        r = fresh.get("/api/v1/auth/sso-exchange", params={"token": token, "next": "/soc1"}, follow_redirects=False)
        assert r.status_code in (302, 303) and "soc_session_token=" in r.headers.get("set-cookie", "")

    def test_extractor_default_ignores_query(self):
        req = _request(query=b"token=abc")
        assert extract_bearer_token(req) is None
        assert extract_bearer_token(req, allow_query=True) == "abc"


# ── SEC-03 ────────────────────────────────────────────────────────────────────
class TestCsrfOriginExactMatch:
    COOKIE = {"cookie": "soc_session_token=t"}

    @pytest.mark.parametrize("origin,host", [
        ("http://localhost.evil.tld", "soc.example.org"),
        ("http://evil-localhost", "soc.example.org"),
        ("http://127.0.0.1.evil.tld", "soc.example.org"),
        ("http://attacker.example", "soc.example.org"),
        ("http://localhost:8765", "soc.example.org"),   # dev origin against a non-dev host
    ])
    def test_foreign_origin_rejected(self, origin, host):
        with pytest.raises(HTTPException) as e:
            check_csrf_protection(_request("POST", headers={**self.COOKIE, "origin": origin, "host": host}))
        assert e.value.status_code == 403

    @pytest.mark.parametrize("origin,host", [
        ("https://soc.example.org", "soc.example.org"),
        ("http://localhost:3000", "localhost:8765"),     # local dev, different ports
        ("http://127.0.0.1:8765", "localhost:8765"),
    ])
    def test_same_or_local_dev_origin_allowed(self, origin, host):
        check_csrf_protection(_request("POST", headers={**self.COOKIE, "origin": origin, "host": host}))

    def test_cross_site_fetch_rejected_and_bearer_requests_exempt(self):
        with pytest.raises(HTTPException):
            check_csrf_protection(_request("POST", headers={**self.COOKIE, "sec-fetch-site": "cross-site"}))
        check_csrf_protection(_request("POST", headers={**self.COOKIE, "authorization": "Bearer x",
                                                        "origin": "http://attacker.example", "host": "soc.example.org"}))


# ── SEC-04 ────────────────────────────────────────────────────────────────────
class TestLoginNextRedirect:
    @pytest.mark.parametrize("nxt", ["//evil.example", "https://evil.example/x", "/\\evil.example", "javascript:alert(1)"])
    def test_logged_in_user_not_redirected_off_site(self, strict_client, nxt):
        token = _token(strict_client)
        c = TestClient(app, raise_server_exceptions=False, cookies={"soc_session_token": token})
        r = c.get("/login", params={"next": nxt}, follow_redirects=False)
        assert r.status_code == 303 and r.headers["location"] == "/"

    def test_safe_relative_next_kept(self, strict_client):
        token = _token(strict_client)
        c = TestClient(app, raise_server_exceptions=False, cookies={"soc_session_token": token})
        r = c.get("/login", params={"next": "/soc1?tab=alerts"}, follow_redirects=False)
        assert r.status_code == 303 and r.headers["location"] == "/soc1?tab=alerts"
