"""LIVE-01 (ADR-46): on the operational host the console shows live data only and refuses the lab simulator.
Owner request 2026-11-30: "không giữ lại lab test, chỉ chạy live thật". Hermetic tests default to false (conftest)."""

from __future__ import annotations

import os
import uuid

import pytest
from starlette.testclient import TestClient

from iam_test_support import TEST_IAM_USERS
from soc_dashboard.server import app, service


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


def _auth(client, key):
    client.cookies.clear()
    cred = TEST_IAM_USERS[key]
    r = client.post("/api/v1/auth/login", json={"username": cred["username"], "password": cred["password"]})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['token']}"}


def _alert(tag):
    uid = uuid.uuid4().hex[:10]
    return {"id": f"live01-{tag}-{uid}", "timestamp": "2026-11-30T08:00:00Z",
            "rule": {"id": "31101", "level": 11, "description": "Web path traversal attempt"},
            "agent": {"name": "web-01", "ip": "10.0.0.12"},
            "data": {"srcip": f"198.51.100.{int(uid[:2], 16) % 200 + 20}", "url": "/a/../../etc/passwd", "method": "GET"}}


@pytest.fixture(scope="module")
def mixed_records():
    live = service.orchestrator.process_raw_alert({**_alert("live"), "source_mode": "live"}, source="wazuh", is_mock=False)
    sim = service.orchestrator.process_raw_alert(_alert("sim"), source="wazuh", is_mock=True)
    store = service.orchestrator.recommendation_store
    live_rec, sim_rec = store.get_by_alert_id(live.event_id), store.get_by_alert_id(sim.event_id)
    assert live_rec["source_mode"] == "live" and sim_rec["source_mode"] != "live"
    return live_rec, sim_rec


def _ids(client, headers):
    items = client.get("/api/v1/recommendations?limit=1000", headers=headers).json()["recommendations"]
    return {r["alert_id"] for r in items}


def test_live_only_hides_non_live_records_everywhere(client, mixed_records, monkeypatch):
    live_rec, sim_rec = mixed_records
    l2 = _auth(client, "soc_l2")
    monkeypatch.setenv("SOAR_CONSOLE_LIVE_ONLY", "false")
    every = _ids(client, l2)
    assert {live_rec["alert_id"], sim_rec["alert_id"]} <= every
    total_all = client.get("/api/v1/overview/metrics", headers=l2).json()

    monkeypatch.setenv("SOAR_CONSOLE_LIVE_ONLY", "true")
    shown = _ids(client, l2)
    assert live_rec["alert_id"] in shown and sim_rec["alert_id"] not in shown
    summary = client.get("/api/v1/recommendations?view=summary&limit=1000", headers=l2).json()
    assert all(r.get("source_mode") == "live" for r in summary["recommendations"])
    m = client.get("/api/v1/overview/metrics", headers=l2).json()
    assert m["live_only"] is True
    assert sum(int(v) for v in m["severity_counts"].values()) < sum(int(v) for v in total_all["severity_counts"].values())
    approvals = client.get("/api/v1/approvals?limit=1000", headers=l2).json()["approvals"]
    assert sim_rec["alert_id"] not in {a.get("event_id") for a in approvals}
    inc = client.get("/api/v1/incidents?hours=720", headers=l2)
    assert inc.status_code == 200


def test_lab_simulator_refused_when_live_only(client, monkeypatch):
    monkeypatch.setenv("SOAR_CONSOLE_LIVE_ONLY", "true")
    admin = _auth(client, "soar_admin")
    r = client.post("/api/v1/alerts/simulate", headers=admin, json={"attack_type": "sqli"})
    assert r.status_code in (403,), r.text  # 403 by permission or by the live-only guard; never a synthetic alert


def test_default_is_live_only_outside_tests(monkeypatch):
    from soc_dashboard.server import console_live_only
    monkeypatch.delenv("SOAR_CONSOLE_LIVE_ONLY", raising=False)
    assert console_live_only() is True
    monkeypatch.setenv("SOAR_CONSOLE_LIVE_ONLY", "false")
    assert console_live_only() is False
