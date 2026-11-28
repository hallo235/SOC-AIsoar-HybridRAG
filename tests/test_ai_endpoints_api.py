"""
tests/test_ai_endpoints_api.py
Verification suite for AI Token Budget, Model Routing, and Cache Management APIs:
- IAM Authentication & RBAC protection (401 on unauthenticated, 403 on missing permissions)
- Schema validation for /api/ai/token-budget
- Schema validation for /api/ai/cache-stats
- Schema validation for /api/ai/model-routing
- Cache clear RBAC gate (requires system.configure)
"""

from __future__ import annotations

import os
import pytest
from starlette.testclient import TestClient

from soc_dashboard.server import app
from iam_test_support import TEST_IAM_USERS


@pytest.fixture(scope="module")
def api_client(test_iam_accounts):
    old = os.environ.get("SOC_IAM_STRICT")
    os.environ["SOC_IAM_STRICT"] = "true"
    with TestClient(app, raise_server_exceptions=False) as client:
        yield client
    if old is None:
        os.environ.pop("SOC_IAM_STRICT", None)
    else:
        os.environ["SOC_IAM_STRICT"] = old


def test_ai_endpoints_reject_unauthenticated_requests(api_client):
    assert api_client.get("/api/ai/token-budget").status_code == 401
    assert api_client.get("/api/ai/cache-stats").status_code == 401
    assert api_client.get("/api/ai/model-routing").status_code == 401
    assert api_client.post("/api/ai/cache/clear").status_code == 401


def test_ai_token_budget_api_returns_metrics_and_config(api_client):
    login = api_client.post("/api/v1/auth/login", json={
        "username": TEST_IAM_USERS["admin"]["username"],
        "password": TEST_IAM_USERS["admin"]["password"],
    })
    assert login.status_code == 200, login.text
    token = login.json()["token"]
    headers = {"Authorization": f"Bearer {token}"}

    resp = api_client.get("/api/ai/token-budget", headers=headers)
    assert resp.status_code == 200
    data = resp.json()
    assert "metrics" in data
    assert "config" in data
    assert "circuit_breaker_active" in data
    assert data["config"]["max_input_tokens_per_request"] > 0
    assert "total_requests" in data["metrics"]


def test_ai_cache_stats_api(api_client):
    login = api_client.post("/api/v1/auth/login", json={
        "username": TEST_IAM_USERS["admin"]["username"],
        "password": TEST_IAM_USERS["admin"]["password"],
    })
    assert login.status_code == 200, login.text
    token = login.json()["token"]
    headers = {"Authorization": f"Bearer {token}"}

    resp = api_client.get("/api/ai/cache-stats", headers=headers)
    assert resp.status_code == 200
    data = resp.json()
    assert "cache_metrics" in data
    assert "schema_version" in data
    assert "prompt_version" in data
    assert data["schema_version"] == "1.0.0"


def test_ai_model_routing_api(api_client):
    login = api_client.post("/api/v1/auth/login", json={
        "username": TEST_IAM_USERS["admin"]["username"],
        "password": TEST_IAM_USERS["admin"]["password"],
    })
    assert login.status_code == 200, login.text
    token = login.json()["token"]
    headers = {"Authorization": f"Bearer {token}"}

    resp = api_client.get("/api/ai/model-routing", headers=headers)
    assert resp.status_code == 200
    data = resp.json()
    assert "primary_provider" in data
    assert "task_policies" in data
    assert len(data["task_policies"]) == 14
    assert "simple_triage" in data["task_policies"]
    assert "complex_investigation" in data["task_policies"]


def test_ai_cache_clear_rbac_enforcement(api_client):
    # Analyst1 lacks system.configure -> 403 Forbidden
    analyst_login = api_client.post("/api/v1/auth/login", json={
        "username": TEST_IAM_USERS["analyst1"]["username"],
        "password": TEST_IAM_USERS["analyst1"]["password"],
    })
    assert analyst_login.status_code == 200, analyst_login.text
    analyst_token = analyst_login.json()["token"]
    analyst_resp = api_client.post("/api/ai/cache/clear", headers={"Authorization": f"Bearer {analyst_token}"})
    assert analyst_resp.status_code == 403

    # Admin possesses system.configure -> 200 OK
    admin_login = api_client.post("/api/v1/auth/login", json={
        "username": TEST_IAM_USERS["admin"]["username"],
        "password": TEST_IAM_USERS["admin"]["password"],
    })
    assert admin_login.status_code == 200, admin_login.text
    admin_token = admin_login.json()["token"]
    admin_resp = api_client.post("/api/ai/cache/clear", headers={"Authorization": f"Bearer {admin_token}"})
    assert admin_resp.status_code == 200
    assert admin_resp.json()["status"] == "SUCCESS"


def test_ai_update_token_budget_api(api_client):
    admin_login = api_client.post("/api/v1/auth/login", json={
        "username": TEST_IAM_USERS["admin"]["username"],
        "password": TEST_IAM_USERS["admin"]["password"],
    })
    token = admin_login.json()["token"]
    headers = {"Authorization": f"Bearer {token}"}

    update_resp = api_client.put("/api/ai/token-budget", headers=headers, json={
        "max_input_tokens_per_request": 3500,
        "max_output_tokens_per_request": 1200,
    })
    assert update_resp.status_code == 200
    data = update_resp.json()
    assert data["status"] == "SUCCESS"
    assert data["config"]["max_input_tokens_per_request"] == 3500
    assert data["config"]["max_output_tokens_per_request"] == 1200


def test_ai_update_model_routing_api(api_client):
    admin_login = api_client.post("/api/v1/auth/login", json={
        "username": TEST_IAM_USERS["admin"]["username"],
        "password": TEST_IAM_USERS["admin"]["password"],
    })
    token = admin_login.json()["token"]
    headers = {"Authorization": f"Bearer {token}"}

    update_resp = api_client.put("/api/ai/model-routing", headers=headers, json={
        "primary_provider": "gemini",
        "enable_fallback": True,
    })
    assert update_resp.status_code == 200
    data = update_resp.json()
    assert data["status"] == "SUCCESS"
    assert data["primary_provider"] == "gemini"
    assert data["enable_fallback"] is True

    # Test that setting primary_provider to openai is strictly rejected with HTTP 400
    bad_resp = api_client.put("/api/ai/model-routing", headers=headers, json={
        "primary_provider": "openai",
    })
    assert bad_resp.status_code == 400
    assert "OpenAI GPT is disabled" in bad_resp.json()["error"]


def test_ai_providers_health_api(api_client):
    admin_login = api_client.post("/api/v1/auth/login", json={
        "username": TEST_IAM_USERS["admin"]["username"],
        "password": TEST_IAM_USERS["admin"]["password"],
    })
    token = admin_login.json()["token"]
    headers = {"Authorization": f"Bearer {token}"}

    resp = api_client.get("/api/ai/providers/health", headers=headers)
    assert resp.status_code == 200
    data = resp.json()
    assert "providers" in data
    assert "gemini" in data["providers"]
    assert "mock" in data["providers"]
    assert "openai" in data["providers"]
    assert data["providers"]["openai"]["is_healthy"] is False
    assert "disabled" in data["providers"]["openai"]["status_detail"].lower()


def test_ai_cache_invalidate_api(api_client):
    admin_login = api_client.post("/api/v1/auth/login", json={
        "username": TEST_IAM_USERS["admin"]["username"],
        "password": TEST_IAM_USERS["admin"]["password"],
    })
    token = admin_login.json()["token"]
    headers = {"Authorization": f"Bearer {token}"}

    resp = api_client.post("/api/ai/cache/invalidate", headers=headers, json={"alert_id": "test-alert-99"})
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "SUCCESS"
    assert "invalidated_count" in data


def test_system_health_and_liveness_endpoints(api_client):
    res_live = api_client.get("/api/v1/system/liveness")
    assert res_live.status_code == 200
    assert res_live.json()["status"] == "alive"

    res_ready = api_client.get("/api/v1/system/readiness")
    assert res_ready.status_code == 200
    assert "status" in res_ready.json()

    res_health = api_client.get("/api/v1/system/health")
    assert res_health.status_code == 200
    data = res_health.json()
    assert data["service"] == "SOC-AIsoar-HybridRAG"
    assert "database" in data
    assert "ai_engine" in data
    assert data["ai_engine"]["provider"] == "google_gemini"
    assert data["ai_engine"]["exclusive"] is True

    res_legacy = api_client.get("/api/health")
    assert res_legacy.status_code == 200
    assert res_legacy.json()["status"] == "ready"

