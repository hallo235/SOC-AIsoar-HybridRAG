"""
OPS-01 (2026-11-29): /api/v1/system/readiness and /health measured nothing (constant "ready" / "connected" /
"OPERATIONAL"), so deploy.sh, apply_patch.sh and rollback.sh could not detect a broken database.
OPS-02: responses were never compressed (console page ~290 KB, 500-alert summary on every realtime reload); gzip is now
on for reads and deliberately off for authentication and webhook responses (BREACH).
"""

from __future__ import annotations

from unittest.mock import patch

from starlette.testclient import TestClient

from iam_test_support import login_client
from soc_dashboard.server import app, service


def test_readiness_is_200_with_real_checks():
    with TestClient(app) as client:
        resp = client.get("/api/v1/system/readiness")
    assert resp.status_code == 200
    assert resp.json() == {"status": "ready", "checks": {"iam_db": "ok", "recommendation_store": "ok"}}


def test_readiness_is_503_when_the_store_fails_and_leaks_no_detail():
    with TestClient(app) as client:
        with patch.object(service.orchestrator.recommendation_store, "list_recommendations",
                          side_effect=RuntimeError("password=hunter2 host=db.internal")):
            resp = client.get("/api/v1/system/readiness")
            health = client.get("/api/v1/system/health")
    assert resp.status_code == 503
    assert resp.json()["status"] == "not_ready" and resp.json()["checks"]["recommendation_store"] == "error"
    assert "hunter2" not in resp.text and "db.internal" not in resp.text
    assert health.json()["database"]["status"] == "error"
    assert "hunter2" not in health.text


def test_health_never_claims_ai_operational_without_a_probe():
    with TestClient(app) as client:
        body = client.get("/api/v1/system/health").json()
    assert body["ai_engine"]["status"] in ("CONFIGURED", "NOT_CONFIGURED")
    assert body["ai_engine"]["probed"] is False
    assert body["ai_engine"]["provider"] == "google_gemini" and body["ai_engine"]["exclusive"] is True


def test_console_and_api_reads_are_gzipped():
    with TestClient(app) as client:
        login_client(client, "soc_l1")
        page = client.get("/soc1.html", headers={"Accept-Encoding": "gzip"})
        api = client.get("/api/v1/recommendations?view=summary&limit=500", headers={"Accept-Encoding": "gzip"})
    assert page.status_code == 200 and page.headers.get("content-encoding") == "gzip"
    assert "<!doctype html>" in page.text.lower()                 # client transparently decodes
    assert api.status_code == 200
    if len(api.content) >= 1024:
        assert api.headers.get("content-encoding") == "gzip"


def test_auth_and_webhook_responses_are_never_compressed():
    """Exercise the middleware directly with a large body: real auth/webhook error bodies are below the size threshold,
    so an end-to-end request could not tell whether the exclusion exists."""
    from starlette.applications import Starlette
    from starlette.responses import PlainTextResponse
    from starlette.routing import Route

    from soc_dashboard.server import SelectiveGZipMiddleware

    big = PlainTextResponse("token=secret " + "A" * 5000)
    inner = Starlette(routes=[Route("/{p:path}", lambda r: big, methods=["GET", "POST"])])
    client = TestClient(SelectiveGZipMiddleware(inner))
    for path in ("/api/v1/auth/login", "/api/v1/auth/me", "/api/webhook/wazuh", "/login", "/logout"):
        assert "content-encoding" not in client.get(path, headers={"Accept-Encoding": "gzip"}).headers, path
    assert client.get("/api/v1/recommendations", headers={"Accept-Encoding": "gzip"}).headers.get("content-encoding") == "gzip"


def test_health_reports_queue_backlog_and_stalled_worker(monkeypatch):
    """A backlog is reported by /health (never by readiness, so it cannot trigger a deploy rollback)."""
    from soar.durable_queue import durable_queue
    cases = [({"queued_count": 0, "oldest_pending_age_seconds": 0, "in_flight_count": 0}, "ok"),
             ({"queued_count": 4, "oldest_pending_age_seconds": 300, "in_flight_count": 1}, "backlog"),
             ({"queued_count": 9, "oldest_pending_age_seconds": 900, "in_flight_count": 0}, "stalled_suspected")]
    with TestClient(app) as client:
        for metrics, expected in cases:
            monkeypatch.setattr(durable_queue, "get_metrics", lambda m=metrics: {**m, "dead_letter_count": 2, "backend": "sqlite"})
            body = client.get("/api/v1/system/health").json()
            assert body["queue"]["status"] == expected, metrics
            assert body["queue"]["dead_letter"] == 2
            assert client.get("/api/v1/system/readiness").status_code == 200
