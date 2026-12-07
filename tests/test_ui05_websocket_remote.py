"""
UI-05: the console WebSocket behind Nginx (uvicorn --proxy-headers => client = browser's real IP).
Before: loopback-only rule closed every remote socket (1008) while HTTP worked => console stuck on RECONNECTING.
Now: same rule as HTTP — remote peers only with SOC_ALLOW_REMOTE=true, and then a valid session token is required.
"""

from __future__ import annotations

import pytest
from starlette.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from iam_test_support import TEST_IAM_USERS
from soc_dashboard.server import app

REMOTE = ("203.0.113.9", 51000)


def _token():
    with TestClient(app, raise_server_exceptions=False) as c:
        r = c.post("/api/v1/auth/login", json={"username": TEST_IAM_USERS["analyst1"]["username"],
                                               "password": TEST_IAM_USERS["analyst1"]["password"]})
        assert r.status_code == 200, r.text
        return r.json()["token"]


def _connect(client, path):
    with client.websocket_connect(path) as ws:
        return ws.receive_json()


def test_remote_websocket_refused_without_allow_remote(test_iam_accounts, monkeypatch):
    monkeypatch.delenv("SOC_ALLOW_REMOTE", raising=False)
    token = _token()
    with TestClient(app, client=REMOTE) as c, pytest.raises(WebSocketDisconnect):
        _connect(c, f"/ws/events?since=0&token={token}")


def test_remote_websocket_requires_token_when_allowed(test_iam_accounts, monkeypatch):
    monkeypatch.setenv("SOC_ALLOW_REMOTE", "true")
    monkeypatch.setenv("SOC_IAM_STRICT", "false")  # even without strict mode a remote socket needs a session
    with TestClient(app, client=REMOTE) as c, pytest.raises(WebSocketDisconnect):
        _connect(c, "/ws/events?since=0")
    with TestClient(app, client=REMOTE) as c, pytest.raises(WebSocketDisconnect):
        _connect(c, "/ws/events?since=0&token=not-a-session")


def test_remote_websocket_accepted_with_session_behind_proxy(test_iam_accounts, monkeypatch):
    monkeypatch.setenv("SOC_ALLOW_REMOTE", "true")
    token = _token()
    with TestClient(app, client=REMOTE) as c:
        first = _connect(c, f"/ws/events?since=0&token={token}")
    assert isinstance(first, dict)
