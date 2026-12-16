"""
Mission 4N.40 — webhook Wazuh: xác thực bắt buộc sau proxy, giới hạn kích thước, replay window, xử lý reverse proxy,
không 202 khi chưa lưu bền vững, provenance source_mode (envelope vs alert trần), không log secret.
Tất cả là test cục bộ (TestClient) — KHÔNG phải test hạ tầng thật.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import time
import uuid

import pytest
from starlette.testclient import TestClient
from uvicorn.middleware.proxy_headers import ProxyHeadersMiddleware

import soar.durable_queue as dq
from soc_dashboard import webhook_guard as wg
from soc_dashboard.server import app

TOKEN = "t0ken-4n40-" + "x" * 24
URL = "/api/webhook/wazuh"
ASYNC = {"X-SOC-Delivery": "async"}


@pytest.fixture(autouse=True)
def _env(monkeypatch):
    for var in ("SOAR_WEBHOOK_TOKEN", "SOAR_WEBHOOK_SECRET", "SOAR_WEBHOOK_KEY", "SOAR_WEBHOOK_REQUIRE_AUTH",
                "SOAR_WEBHOOK_REQUIRE_TIMESTAMP", "SOC_ALLOW_REMOTE", "SOAR_ASYNC_INGESTION", "SOAR_WEBHOOK_MAX_BYTES"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setattr(wg, "rate_limiter", wg.RateLimiter(10_000, 60))
    from soar.iam.db import SessionFactory, engine
    from soar.iam.models import Base
    from soar.persistence.models import SoarIngestQueue
    Base.metadata.create_all(bind=engine)
    yield
    with SessionFactory() as s:  # không để lại hàng QUEUED cho các test khác (worker test claim mọi hàng)
        s.query(SoarIngestQueue).filter(SoarIngestQueue.ingress_id.isnot(None)).delete()
        s.commit()


def _alert(**extra):
    a = {"id": f"wh40-{uuid.uuid4().hex[:10]}", "rule": {"id": "100201", "level": 5, "description": "4N.40"}}
    a.update(extra)
    return a


def _client(**kw):
    return TestClient(app, raise_server_exceptions=False, **kw)


# ── authentication ────────────────────────────────────────────────────────────
class TestAuthentication:
    def test_missing_invalid_valid_token(self, monkeypatch):
        monkeypatch.setenv("SOAR_WEBHOOK_TOKEN", TOKEN)
        c = _client()
        assert c.post(URL, json=_alert(), headers=ASYNC).status_code == 401
        assert c.post(URL, json=_alert(), headers={**ASYNC, "X-SOAR-Webhook-Token": "wrong"}).status_code == 401
        r = c.post(URL, json=_alert(), headers={**ASYNC, "Authorization": f"Bearer {TOKEN}"})
        assert r.status_code == 202 and r.json()["durable"] is True

    @pytest.mark.parametrize("env,headers", [
        ({"SOC_ALLOW_REMOTE": "true"}, {}),
        ({"SOAR_WEBHOOK_REQUIRE_AUTH": "true"}, {}),
        ({}, {"X-Forwarded-For": "127.0.0.1"}),          # đi qua proxy (kể cả giá trị "local") -> cần credential
        ({}, {"X-Real-IP": "203.0.113.9"}),
        ({}, {"Forwarded": "for=203.0.113.9"}),
    ])
    def test_credential_required_but_not_configured_fails_closed(self, monkeypatch, env, headers):
        for k, v in env.items():
            monkeypatch.setenv(k, v)
        r = _client().post(URL, json=_alert(), headers={**ASYNC, **headers})
        assert r.status_code == 503 and "not configured" in r.json()["detail"]

    def test_direct_loopback_dev_mode_stays_compatible(self):
        r = _client().post(URL, json=_alert(), headers=ASYNC)
        assert r.status_code == 202

    def test_hmac_signature(self, monkeypatch):
        monkeypatch.setenv("SOAR_WEBHOOK_SECRET", TOKEN)
        body = json.dumps(_alert()).encode()
        sig = hmac.new(TOKEN.encode(), body, hashlib.sha256).hexdigest()
        c = _client()
        assert c.post(URL, content=body, headers={**ASYNC, "Content-Type": "application/json"}).status_code == 401
        assert c.post(URL, content=body, headers={**ASYNC, "X-SOC-Signature": "sha256=" + "0" * 64}).status_code == 401
        assert c.post(URL, content=body, headers={**ASYNC, "X-SOC-Signature": f"sha256={sig}"}).status_code == 202

    def test_secrets_never_logged(self, monkeypatch, caplog):
        monkeypatch.setenv("SOAR_WEBHOOK_TOKEN", TOKEN)
        caplog.set_level(logging.DEBUG)
        c = _client()
        c.post(URL, json=_alert(), headers={**ASYNC, "X-SOAR-Webhook-Token": TOKEN})
        c.post(URL, json=_alert(), headers={**ASYNC, "X-SOAR-Webhook-Token": TOKEN + "-bad"})
        assert TOKEN not in caplog.text


# ── replay window ─────────────────────────────────────────────────────────────
class TestReplayWindow:
    def test_timestamp_required_and_window(self, monkeypatch):
        monkeypatch.setenv("SOAR_WEBHOOK_TOKEN", TOKEN)
        monkeypatch.setenv("SOAR_WEBHOOK_REQUIRE_TIMESTAMP", "true")
        h = {**ASYNC, "X-SOAR-Webhook-Token": TOKEN}
        c = _client()
        assert c.post(URL, json=_alert(), headers=h).status_code == 401  # thiếu timestamp
        assert c.post(URL, json=_alert(), headers={**h, "X-SOC-Timestamp": str(time.time() - 3600)}).status_code == 401
        assert c.post(URL, json=_alert(), headers={**h, "X-SOC-Timestamp": "not-a-time"}).status_code == 401
        assert c.post(URL, json=_alert(), headers={**h, "X-SOC-Timestamp": str(time.time())}).status_code == 202

    def test_replayed_body_is_idempotent_duplicate(self, monkeypatch):
        monkeypatch.setenv("SOAR_WEBHOOK_TOKEN", TOKEN)
        h = {**ASYNC, "X-SOAR-Webhook-Token": TOKEN}
        body = _alert()
        c = _client()
        first = c.post(URL, json=body, headers={**h, "X-Correlation-ID": "c-1"})
        again = c.post(URL, json=body, headers={**h, "X-Correlation-ID": "c-2"})
        assert first.status_code == 202 and again.status_code == 200
        assert again.json()["status"] == "DUPLICATE" and again.json()["ingress_id"] == first.json()["ingress_id"]


# ── input validation & size ───────────────────────────────────────────────────
class TestInputValidation:
    def test_invalid_json_and_schema(self):
        c = _client()
        assert c.post(URL, content=b"{not json", headers={**ASYNC, "Content-Type": "application/json"}).status_code == 400
        assert c.post(URL, json=[1, 2], headers=ASYNC).status_code == 400
        assert c.post(URL, json={"rule": "nope"}, headers=ASYNC).status_code == 400
        assert c.post(URL, json={"rule": {"id": "bad id!"}}, headers=ASYNC).status_code == 400

    def test_oversized_declared_and_chunked(self, monkeypatch):
        monkeypatch.setenv("SOAR_WEBHOOK_MAX_BYTES", "2048")
        c = _client()
        big = _alert(data={"junk": "X" * 5000})
        assert c.post(URL, json=big, headers=ASYNC).status_code == 413

        def gen():  # Transfer-Encoding: chunked, không có Content-Length
            raw = json.dumps(big).encode()
            for i in range(0, len(raw), 512):
                yield raw[i:i + 512]
        r = c.post(URL, content=gen(), headers={**ASYNC, "Content-Type": "application/json"})
        assert r.status_code == 413


# ── reverse proxy ─────────────────────────────────────────────────────────────
class TestReverseProxy:
    def _proxied_app(self):
        return ProxyHeadersMiddleware(app, trusted_hosts="127.0.0.1")  # như Uvicorn --forwarded-allow-ips 127.0.0.1

    def test_remote_client_behind_trusted_nginx(self, monkeypatch):
        c = TestClient(self._proxied_app(), client=("127.0.0.1", 40000), raise_server_exceptions=False)
        hdr = {**ASYNC, "X-Forwarded-For": "203.0.113.7"}
        # localhost-only (SOC_ALLOW_REMOTE=false): client thật là remote -> 403
        assert c.post(URL, json=_alert(), headers=hdr).status_code == 403
        monkeypatch.setenv("SOC_ALLOW_REMOTE", "true")
        assert c.post(URL, json=_alert(), headers=hdr).status_code == 503  # chưa cấu hình credential
        monkeypatch.setenv("SOAR_WEBHOOK_TOKEN", TOKEN)
        assert c.post(URL, json=_alert(), headers=hdr).status_code == 401
        assert c.post(URL, json=_alert(), headers={**hdr, "X-SOAR-Webhook-Token": TOKEN}).status_code == 202

    def test_untrusted_peer_cannot_spoof_loopback(self):
        c = TestClient(self._proxied_app(), client=("198.51.100.20", 40000), raise_server_exceptions=False)
        r = c.post(URL, json=_alert(), headers={**ASYNC, "X-Forwarded-For": "127.0.0.1"})
        assert r.status_code == 403


# ── durability of the acknowledgement ─────────────────────────────────────────
class TestDurableAcknowledgement:
    @pytest.mark.parametrize("headers", [ASYNC, {}])
    def test_persistence_failure_returns_503_and_skips_processing(self, monkeypatch, headers):
        calls = []
        monkeypatch.setattr(dq.DurableEventQueue, "enqueue",
                            lambda *a, **k: (_ for _ in ()).throw(dq.QueuePersistenceError("pg down")))
        from soc_dashboard import server
        monkeypatch.setattr(server.service.orchestrator, "process_raw_alert", lambda *a, **k: calls.append(1))
        r = _client().post(URL, json=_alert(), headers=headers)
        assert r.status_code == 503 and r.json()["durable"] is False and calls == []

    def test_non_durable_in_memory_is_never_202(self, monkeypatch):
        class _Broken:
            def __call__(self, *a, **k):
                raise dq.OperationalError("x", {}, Exception("down"))
        monkeypatch.delenv("SOAR_QUEUE_REQUIRE_DB", raising=False)
        monkeypatch.setattr(dq, "SessionFactory", _Broken())
        c = _client()
        r_async = c.post(URL, json=_alert(), headers=ASYNC)
        assert r_async.status_code == 503 and r_async.json()["durable"] is False
        r_sync = c.post(URL, json=_alert())
        assert r_sync.status_code != 202
        if r_sync.status_code == 200:
            assert r_sync.json()["durable"] is False


# ── provenance ────────────────────────────────────────────────────────────────
class TestProvenance:
    def _post(self, body, token=True):
        h = {**ASYNC, **({"X-SOAR-Webhook-Token": TOKEN} if token else {})}
        r = _client().post(URL, json=body, headers=h)
        assert r.status_code == 202, r.text
        return dq.durable_queue.get_item(r.json()["ingress_id"])

    def test_wazuh_sender_envelope_live_is_live(self, monkeypatch):
        monkeypatch.setenv("SOAR_WEBHOOK_TOKEN", TOKEN)
        item = self._post({"source": "wazuh", "source_mode": "live", "alert": _alert()})
        assert item.source_mode == "live"
        prov = item.payload["_ingest_provenance"]
        assert prov["declared_source_mode_envelope"] == "live" and prov["reason"] == "declared_live_authenticated"

    def test_nested_live_is_live(self, monkeypatch):
        monkeypatch.setenv("SOAR_WEBHOOK_TOKEN", TOKEN)
        assert self._post(_alert(source_mode="live")).source_mode == "live"

    @pytest.mark.parametrize("body,expected,reason", [
        ({"source_mode": "simulation", "alert": _alert()}, "simulation", "declared_non_live"),
        ({"source_mode": "live", "alert": _alert(source_mode="synthetic")}, "synthetic", "conflict"),
        ({"source_mode": "live", "is_mock": True, "alert": _alert()}, "simulation", "conflict"),
        ({"source_mode": "LIVE-ish", "alert": _alert()}, "simulation", "unknown_value"),
        ({"source_mode": "live", "is_mock": "false", "alert": _alert()}, "simulation", "invalid_is_mock"),
        ({"alert": _alert()}, "simulation", "undeclared"),
    ])
    def test_non_live_or_ambiguous_never_live(self, monkeypatch, body, expected, reason):
        monkeypatch.setenv("SOAR_WEBHOOK_TOKEN", TOKEN)
        item = self._post(body)
        assert item.source_mode == expected
        assert item.payload["_ingest_provenance"]["reason"] == reason

    def test_live_claim_without_authentication_is_downgraded(self):
        item = self._post({"source_mode": "live", "alert": _alert()}, token=False)
        assert item.source_mode == "simulation"
        assert item.payload["_ingest_provenance"]["reason"] == "live_claim_unauthenticated"

    def test_original_alert_content_preserved(self, monkeypatch):
        monkeypatch.setenv("SOAR_WEBHOOK_TOKEN", TOKEN)
        alert = _alert(data={"srcip": "10.10.40.66"}, timestamp="2026-11-27T10:00:00.000+0000")
        body ={"source": "wazuh", "source_mode": "live", "alert": alert}
        item = self._post(body)
        # ADR-29: payload là envelope; thứ nhận được nằm nguyên vẹn trong `raw` (không còn gắn correlation_id/
        # trace_id hay _ingest_provenance vào alert gốc).
        assert item.payload["raw"] == body and item.payload["raw_alert_key"] == "alert"
        assert item.payload["normalized"]["source_mode"] == "live"
