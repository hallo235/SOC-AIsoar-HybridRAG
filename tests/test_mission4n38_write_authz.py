"""
tests/test_mission4n38_write_authz.py
Mission 4N.38 — AUTHZ-01: state-changing endpoints must not be reachable with a read-only permission.

Before 4N.38:
  * POST /api/v1/alerts/simulate   required only ``alert.view`` (alias of ``alert.read``) yet it pushes a
    synthetic alert through the real orchestrator (alert + case + pending approval + audit rows).
    AUDITOR_READONLY could therefore create cases/approvals.
  * PUT  /api/knowledge/config     required only ``rag.view`` (alias of ``knowledge.read``) yet it mutates
    the server-wide knowledge/indexing configuration (sources, embedding model, chunking).

These tests run in IAM strict mode with real Bearer tokens (no dev bypass).
"""

import os

import pytest
from starlette.testclient import TestClient

from soc_dashboard.server import app
from iam_test_support import TEST_IAM_USERS

pytestmark = pytest.mark.security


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


def _auth(client, key):
    client.cookies.clear()
    account = TEST_IAM_USERS[key]
    resp = client.post("/api/v1/auth/login", json={"username": account["username"], "password": account["password"]})
    assert resp.status_code == 200, resp.text
    client.cookies.clear()
    return {"Authorization": f"Bearer {resp.json()['token']}"}


# ---------------------------------------------------------------- simulate


def test_read_only_auditor_cannot_inject_simulated_alert(strict_client):
    headers = _auth(strict_client, "auditor")
    resp = strict_client.post("/api/v1/alerts/simulate", json={"scenario": "sqli"}, headers=headers)
    assert resp.status_code == 403, resp.text


def test_unauthenticated_simulate_rejected_in_strict_mode(strict_client):
    strict_client.cookies.clear()
    resp = strict_client.post("/api/v1/alerts/simulate", json={"scenario": "sqli"})
    assert resp.status_code == 401, resp.text


@pytest.mark.parametrize("key", ["soc_l1", "soc_l2"])
def test_analysts_cannot_inject_simulated_alerts(strict_client, key):
    """RBAC-LP-01: simulation injects synthetic telemetry into the queue; analysts (who may create cases) cannot."""
    headers = _auth(strict_client, key)
    assert strict_client.post("/api/v1/alerts/simulate", json={"scenario": "sqli"}, headers=headers).status_code == 403


@pytest.mark.parametrize("key", ["admin", "developer"])
def test_case_creating_analyst_can_still_simulate(strict_client, key):
    """Simulation stays available to the roles holding telemetry.replay (administration / engineering)."""
    headers = _auth(strict_client, key)
    resp = strict_client.post("/api/v1/alerts/simulate", json={"scenario": "sqli"}, headers=headers)
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["status"] == "SIMULATED"
    # Provenance: a simulator event must never be presented as live telemetry (AGENTS.md §2.3).
    assert (body.get("recommendation") or {}).get("source_mode", "simulation") != "live"


# ---------------------------------------------------------------- knowledge config


def test_l1_analyst_cannot_even_read_knowledge_config(strict_client):
    """RBAC-LP-01: no L1 screen reads the RAG configuration, so the L1 role has no rag.view."""
    headers = _auth(strict_client, "soc_l1")
    assert strict_client.get("/api/knowledge/config", headers=headers).status_code == 403
    assert strict_client.put("/api/knowledge/config", json={"chunk_size": 900, "chunk_overlap": 100},
                             headers=headers).status_code == 403


@pytest.mark.parametrize("key", ["auditor", "analyst1"])
def test_read_only_roles_cannot_change_knowledge_config(strict_client, key):
    headers = _auth(strict_client, key)
    before = strict_client.get("/api/knowledge/config", headers=headers)
    assert before.status_code == 200, before.text  # reading stays allowed
    resp = strict_client.put("/api/knowledge/config", json={"chunk_size": 900, "chunk_overlap": 100}, headers=headers)
    assert resp.status_code == 403, resp.text
    after = strict_client.get("/api/knowledge/config", headers=headers).json()
    assert after.get("chunk_size") == before.json().get("chunk_size")


def test_knowledge_engineer_can_change_knowledge_config(strict_client):
    headers = _auth(strict_client, "developer")
    current = strict_client.get("/api/knowledge/config", headers=headers).json()
    resp = strict_client.put(
        "/api/knowledge/config",
        json={"chunk_size": current["chunk_size"], "chunk_overlap": current["chunk_overlap"]},
        headers=headers,
    )
    assert resp.status_code == 200, resp.text
