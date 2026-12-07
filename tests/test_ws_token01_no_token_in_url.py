"""
WS-TOKEN-01 (2026-12-07, owner VM journal): the console opened /ws/events?since=0&token=<session token>; uvicorn (and the
nginx /ws/events location) log request URLs, so bearer tokens landed in journald. The console now sends the token as
the WebSocket subprotocol "soc.token.<token>" and the server selects "soc.v1"; the URL carries no credential.
"""
from __future__ import annotations

import pytest
from starlette.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from iam_test_support import TEST_IAM_USERS
from soc_dashboard.server import app
from tests.console_source import console_script

REMOTE = ("203.0.113.9", 51000)


def _token():
    with TestClient(app, raise_server_exceptions=False) as c:
        r = c.post("/api/v1/auth/login", json={"username": TEST_IAM_USERS["analyst1"]["username"],
                                               "password": TEST_IAM_USERS["analyst1"]["password"]})
        assert r.status_code == 200, r.text
        return r.json()["token"]


def test_remote_socket_authenticates_with_subprotocol_token(test_iam_accounts, monkeypatch):
    monkeypatch.setenv("SOC_ALLOW_REMOTE", "true")
    token = _token()
    with TestClient(app, client=REMOTE) as c:
        with c.websocket_connect("/ws/events?since=0", subprotocols=["soc.v1", f"soc.token.{token}"]) as ws:
            assert ws.accepted_subprotocol == "soc.v1"
            assert isinstance(ws.receive_json(), dict)


def test_invalid_subprotocol_token_is_refused(test_iam_accounts, monkeypatch):
    monkeypatch.setenv("SOC_ALLOW_REMOTE", "true")
    with TestClient(app, client=REMOTE) as c, pytest.raises(WebSocketDisconnect):
        with c.websocket_connect("/ws/events?since=0", subprotocols=["soc.v1", "soc.token.not-a-session"]) as ws:
            ws.receive_json()


def test_console_never_puts_the_token_in_the_websocket_url():
    js = console_script()
    fn = js.split("function connectWebSocket()")[1].split("appState.ws = ws;")[0]
    assert "token=" not in fn and "tokenQs" not in fn
    assert "'soc.token.' + token" in fn and "new WebSocket(`${protocol}//${location.host}/ws/events?since=${appState.wsCursor}`, protocols)" in fn
