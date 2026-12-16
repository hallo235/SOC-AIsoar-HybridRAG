"""W-05 (ADR-44): timestamp-bound webhook signature closes the v1 replay-with-fresh-timestamp gap."""

from __future__ import annotations

import hashlib
import hmac
import importlib.util
import json
import time
from pathlib import Path

import pytest
from starlette.testclient import TestClient

import soc_dashboard.webhook_guard as wg

SECRET = "w05-test-secret-not-real"


def _v1(body: bytes) -> str:
    return hmac.new(SECRET.encode(), body, hashlib.sha256).hexdigest()


def _v2(ts: str, body: bytes) -> str:
    return "v2=" + hmac.new(SECRET.encode(), ts.encode() + b"." + body, hashlib.sha256).hexdigest()


@pytest.fixture()
def secret_env(monkeypatch):
    monkeypatch.setenv("SOAR_WEBHOOK_SECRET", SECRET)
    monkeypatch.delenv("SOAR_WEBHOOK_TOKEN", raising=False)
    monkeypatch.delenv("SOAR_WEBHOOK_KEY", raising=False)
    monkeypatch.delenv("SOAR_WEBHOOK_HMAC_V2_REQUIRED", raising=False)
    monkeypatch.delenv("SOAR_WEBHOOK_REQUIRE_TIMESTAMP", raising=False)


BODY = json.dumps({"rule": {"id": "5710", "level": 5}, "id": "w05-1"}).encode()


def test_valid_v2_accepted(secret_env):
    ts = str(time.time())
    assert wg.check_hmac_signature({"x-soc-timestamp": ts, "x-soc-signature-v2": _v2(ts, BODY)}, BODY) is None


def test_v2_with_swapped_timestamp_rejected(secret_env):
    """Replay: captured v2 signature reused with a fresh timestamp header ⇒ rejected."""
    old_ts = str(time.time() - 3600)
    sig = _v2(old_ts, BODY)
    fresh = str(time.time())
    err = wg.check_hmac_signature({"x-soc-timestamp": fresh, "x-soc-signature-v2": sig}, BODY)
    assert err == "invalid webhook HMAC v2 signature"


def test_v2_with_tampered_body_rejected(secret_env):
    ts = str(time.time())
    err = wg.check_hmac_signature({"x-soc-timestamp": ts, "x-soc-signature-v2": _v2(ts, BODY)}, BODY + b" ")
    assert err == "invalid webhook HMAC v2 signature"


def test_v2_without_timestamp_rejected(secret_env):
    ts = str(time.time())
    assert wg.check_hmac_signature({"x-soc-signature-v2": _v2(ts, BODY)}, BODY) == \
        "HMAC v2 signature requires X-SOC-Timestamp"


def test_v1_still_accepted_during_migration(secret_env):
    assert wg.check_hmac_signature({"x-soc-signature": _v1(BODY)}, BODY) is None


def test_v1_only_rejected_when_v2_required(secret_env, monkeypatch):
    """The v1 gap: a captured body signature stays valid with any fresh timestamp. Required v2 closes it."""
    monkeypatch.setenv("SOAR_WEBHOOK_HMAC_V2_REQUIRED", "true")
    headers = {"x-soc-timestamp": str(time.time()), "x-soc-signature": _v1(BODY)}
    assert wg.check_hmac_signature(headers, BODY) == "missing webhook HMAC v2 signature (X-SOC-Signature-V2)"
    assert wg.check_timestamp_replay({}) == "missing required X-SOC-Timestamp header"


def test_sender_emits_verifiable_v2(secret_env):
    path = Path(__file__).resolve().parents[1] / "integrations" / "wazuh" / "custom-soar-integration.py"
    spec = importlib.util.spec_from_file_location("w05_sender", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    headers = {k.lower(): v for k, v in mod.generate_headers(BODY, SECRET).items()}
    assert headers["x-soc-signature-v2"].startswith("v2=")
    assert wg.check_hmac_v2(headers, BODY) is None


def test_endpoint_enforces_v2(secret_env, monkeypatch):
    monkeypatch.setenv("SOAR_WEBHOOK_HMAC_V2_REQUIRED", "true")
    from soc_dashboard.server import app
    client = TestClient(app)
    payload = json.dumps({"rule": {"id": "5710", "level": 5, "description": "w05"}, "id": "w05-e2e-1",
                          "timestamp": "2026-11-29T10:00:00Z"}).encode()
    ts = str(time.time())
    base = {"Content-Type": "application/json", "X-SOC-Timestamp": ts}
    r_v1 = client.post("/api/webhook/wazuh", content=payload, headers={**base, "X-SOC-Signature": _v1(payload)})
    assert r_v1.status_code == 401
    r_replay = client.post("/api/webhook/wazuh", content=payload,
                           headers={**base, "X-SOC-Signature-V2": _v2(str(time.time() - 4000), payload)})
    assert r_replay.status_code == 401
    r_ok = client.post("/api/webhook/wazuh", content=payload, headers={**base, "X-SOC-Signature-V2": _v2(ts, payload)})
    assert r_ok.status_code in (200, 202), r_ok.text
