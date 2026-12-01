"""
Raw Wazuh webhook ingestion (ADR-29): native Wazuh alert JSON is accepted, stored unchanged inside a queue envelope
together with its normalized form, and processed by the existing Orchestrator — through both the synchronous path and
the background worker. Local TestClient + hermetic DB only (tests/conftest.py); no live Wazuh, Gemini or Neo4j.
"""

from __future__ import annotations

import copy
import hashlib
import hmac
import json
import logging
import random
import time
from datetime import datetime, timedelta, timezone

import pytest
from starlette.testclient import TestClient

import soar.durable_queue as dq
import soar.orchestrator as orch_mod
from soar.ingest_envelope import WAZUH_RAW_V1, event_id_of, is_envelope, raw_alert_of
from soar.iam.db import SessionFactory, engine
from soar.iam.models import Base
from soar.persistence.models import SoarIngestQueue
from soar.worker import SoarEventWorker
from soc_dashboard import webhook_guard as wg
from soc_dashboard.server import app

URL = "/api/webhook/wazuh"
ASYNC = {"X-SOC-Delivery": "async"}
SECRET = "raw-webhook-secret-" + "y" * 24


@pytest.fixture(autouse=True)
def _env(monkeypatch):
    for var in ("SOAR_WEBHOOK_TOKEN", "SOAR_WEBHOOK_SECRET", "SOAR_WEBHOOK_KEY", "SOAR_WEBHOOK_REQUIRE_AUTH",
                "SOAR_WEBHOOK_REQUIRE_TIMESTAMP", "SOC_ALLOW_REMOTE", "SOAR_ASYNC_INGESTION", "SOAR_WEBHOOK_MAX_BYTES"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setattr(wg, "rate_limiter", wg.RateLimiter(10_000, 60))
    Base.metadata.create_all(bind=engine)
    dq.durable_queue.clear()
    _wipe()
    yield
    dq.durable_queue.clear()
    _wipe()


def _wipe():
    with SessionFactory() as s:
        s.query(SoarIngestQueue).delete()
        s.commit()


def _wazuh_id() -> str:
    """Native Wazuh alert id format: <epoch seconds>.<offset>."""
    return f"{int(time.time())}.{random.randint(1, 10**9)}"


def native_sshd_alert(**overrides):
    """An alert as written by wazuh-analysisd to alerts.json (rule 5712, sshd brute force)."""
    alert = {
        "timestamp": "2026-11-27T10:15:42.123+0000",
        "rule": {
            "level": 10,
            "description": "sshd: brute force trying to get access to the system. Authentication failed.",
            "id": "5712",
            "mitre": {"id": ["T1110"], "tactic": ["Credential Access"], "technique": ["Brute Force"]},
            "frequency": 8,
            "firedtimes": 1,
            "mail": False,
            "groups": ["syslog", "sshd", "authentication_failures"],
            "pci_dss": ["11.4", "10.2.4"],
        },
        "agent": {"id": "001", "name": "web01", "ip": "10.0.0.5"},
        "manager": {"name": "wazuh01"},
        "id": _wazuh_id(),
        "cluster": {"name": "wazuh", "node": "node01"},
        "full_log": "Nov 27 10:15:41 web01 sshd[1234]: Failed password for invalid user admin from 203.0.113.7 "
                    "port 51234 ssh2",
        "predecoder": {"program_name": "sshd", "timestamp": "Nov 27 10:15:41", "hostname": "web01"},
        "decoder": {"parent": "sshd", "name": "sshd"},
        "data": {"srcip": "203.0.113.7", "srcport": "51234", "srcuser": "admin"},
        "location": "/var/log/auth.log",
    }
    alert.update(overrides)
    return alert


def native_aws_alert():
    """JSON-decoder alert (AWS CloudTrail) nested deeper than the former 8-level limit."""
    return {
        "timestamp": "2026-11-27T10:20:00.000+0000",
        "rule": {"level": 5, "description": "AWS CloudTrail: iam - PutRolePolicy", "id": "80202"},
        "agent": {"id": "000", "name": "wazuh01"},
        "manager": {"name": "wazuh01"},
        "id": _wazuh_id(),
        "decoder": {"name": "json"},
        "data": {"aws": {"eventName": "PutRolePolicy", "requestParameters": {"policyDocument": {"Statement": [
            {"Effect": "Allow", "Condition": {"StringEquals": {"aws:SourceVpc": "vpc-0abc"}}}]}}}},
        "location": "Wazuh-AWS",
    }


def _client():
    return TestClient(app, raise_server_exceptions=False)


def _post_bytes(body: bytes, headers=None):
    return _client().post(URL, content=body, headers={"Content-Type": "application/json", **(headers or {})})


def _stored(ingress_id):
    item = dq.durable_queue.get_item(ingress_id)
    assert item is not None
    return item


# ── acceptance of native payloads ─────────────────────────────────────────────
class TestNativeAccepted:
    @pytest.mark.parametrize("factory", [native_sshd_alert, native_aws_alert])
    def test_native_alert_accepted_async(self, factory):
        alert = factory()
        r = _client().post(URL, json=alert, headers=ASYNC)
        assert r.status_code == 202, r.text
        body = r.json()
        assert body["durable"] is True and body["event_id"] == alert["id"]

    def test_deep_json_decoder_alert_no_longer_rejected(self):
        # Regression for the former HTTP 400 "payload nesting exceeds 8 levels"
        assert wg.validate_alert_payload(native_aws_alert()) == []

    def test_long_json_decoder_key_accepted(self):
        alert = native_sshd_alert(data={"k" * 300: "v"})
        assert wg.validate_alert_payload(alert) == []

    def test_native_alert_processed_synchronously(self):
        alert = native_sshd_alert()
        r = _client().post(URL, json=alert)
        assert r.status_code == 202, r.text
        body = r.json()
        assert body["status"] == "ACCEPTED" and body["alert_id"] == alert["id"] and body["durable"] is True

    def test_limits_still_bounded(self):
        deep = native_sshd_alert()
        node = deep["data"]
        for _ in range(wg.MAX_DEPTH + 2):
            node["n"] = {}
            node = node["n"]
        assert any("nesting" in p for p in wg.validate_alert_payload(deep))


# ── rejection with useful detail ──────────────────────────────────────────────
class TestRejected:
    def test_invalid_json(self):
        r = _post_bytes(b'{"rule": {"id": "5712"', ASYNC)
        assert r.status_code == 400 and "valid JSON" in r.json()["detail"]

    def test_non_object_json(self):
        r = _post_bytes(b"[1, 2, 3]", ASYNC)
        assert r.status_code == 400 and "JSON object" in r.json()["detail"]

    @pytest.mark.parametrize("mutate,expected", [
        (lambda a: a.pop("rule"), "alert.rule is missing"),
        (lambda a: a["rule"].pop("id"), "alert.rule.id is missing"),
        (lambda a: a["rule"].__setitem__("id", ""), "alert.rule.id is missing"),
        (lambda a: a["rule"].__setitem__("id", {"x": 1}), "must be a string or integer"),
        (lambda a: a["rule"].__setitem__("id", "57 12; DROP"), "must match"),
        (lambda a: a.__setitem__("rule", "5712"), "alert.rule must be an object"),
    ])
    def test_missing_or_invalid_rule_id(self, mutate, expected):
        alert = native_sshd_alert()
        mutate(alert)
        r = _client().post(URL, json=alert, headers=ASYNC)
        assert r.status_code == 400
        assert expected in r.json()["detail"]
        with SessionFactory() as s:  # rejected before persistence
            assert s.query(SoarIngestQueue).count() == 0


# ── raw evidence and normalized form ──────────────────────────────────────────
class TestEnvelope:
    def test_raw_payload_preserved_exactly(self):
        alert = native_sshd_alert()
        raw_bytes = json.dumps(alert).encode()
        received_copy = copy.deepcopy(alert)
        r = _post_bytes(raw_bytes, {**ASYNC, "X-Correlation-ID": "corr-raw-1"})
        assert r.status_code == 202, r.text
        payload = _stored(r.json()["ingress_id"]).payload
        assert is_envelope(payload) and payload["_soar_envelope"] == WAZUH_RAW_V1
        assert payload["raw"] == received_copy          # nothing added, removed or rewritten
        assert payload["raw_alert_key"] is None
        assert payload["raw_body_sha256"] == hashlib.sha256(raw_bytes).hexdigest()
        assert "correlation_id" not in payload["raw"] and "_ingest_provenance" not in payload["raw"]
        assert payload["ingest"]["correlation_id"] == "corr-raw-1"
        assert payload["_ingest_provenance"]["resolved_source_mode"] == "simulation"

    def test_normalized_form_from_existing_adapter(self):
        alert = native_sshd_alert()
        r = _client().post(URL, json=alert, headers={**ASYNC, "X-Correlation-ID": "corr-norm-1"})
        norm = _stored(r.json()["ingress_id"]).payload["normalized"]
        assert norm["alert_id"] == alert["id"] and norm["rule_id"] == "5712" and norm["rule_level"] == "10"
        assert norm["severity"] == "10" and norm["timestamp"] == alert["timestamp"]
        assert norm["ip"] == "203.0.113.7" and norm["agent"] == "web01" and norm["host"] == "web01"
        assert norm["correlation_id"] == "corr-norm-1" and norm["source_mode"] == "simulation"
        assert "original_source" not in norm and "raw_event" not in norm  # raw lives once, in `raw`

    def test_missing_optional_agent_and_data_do_not_turn_log_location_into_host(self):
        alert = native_sshd_alert()
        alert.pop("agent")
        alert.pop("data")
        response = _client().post(URL, json=alert, headers=ASYNC)
        assert response.status_code == 202
        payload = _stored(response.json()["ingress_id"]).payload
        assert payload["raw"] == alert
        assert payload["normalized"]["agent"] == "unknown"
        assert payload["normalized"]["host"] == "unknown"
        assert payload["normalized"]["ip"] == "unknown"

    def test_sender_envelope_keeps_outer_object(self, monkeypatch):
        monkeypatch.setenv("SOAR_WEBHOOK_SECRET", SECRET)
        alert = native_sshd_alert()
        outer = {"source": "wazuh", "source_mode": "live", "alert": alert}
        raw = json.dumps(outer).encode()
        sig = hmac.new(SECRET.encode(), raw, hashlib.sha256).hexdigest()
        r = _post_bytes(raw, {**ASYNC, "X-SOC-Signature": f"sha256={sig}"})
        assert r.status_code == 202, r.text
        item = _stored(r.json()["ingress_id"])
        assert item.source_mode == "live"
        assert item.payload["raw"] == outer and item.payload["raw_alert_key"] == "alert"
        assert raw_alert_of(item.payload) == alert
        assert item.payload["normalized"]["source_mode"] == "live"

    def test_unnormalizable_alert_is_still_persisted_with_reason(self):
        alert = native_sshd_alert()
        alert.pop("timestamp")
        r = _client().post(URL, json=alert, headers=ASYNC)
        assert r.status_code == 202  # unchanged behaviour: accepted durably, worker decides (retry/DLQ)
        payload = _stored(r.json()["ingress_id"]).payload
        assert payload["normalized"] is None and "timestamp" in payload["normalization_error"]

    def test_bad_correlation_header_ignored(self):
        r = _client().post(URL, json=native_sshd_alert(), headers={**ASYNC, "X-Correlation-ID": "a b\nc" + "x" * 200})
        assert _stored(r.json()["ingress_id"]).payload["ingest"]["correlation_id"] is None


# ── orchestrator / worker consumption ─────────────────────────────────────────
class TestConsumption:
    def test_sync_path_hands_unmodified_alert_to_ingestion(self, monkeypatch):
        seen = []
        real = orch_mod.ingest_wazuh_alert

        def spy(raw_alert, **kw):
            seen.append((copy.deepcopy(raw_alert), kw))
            return real(raw_alert, **kw)

        monkeypatch.setattr(orch_mod, "ingest_wazuh_alert", spy)
        alert = native_sshd_alert()
        r = _client().post(URL, json=alert, headers={"X-Correlation-ID": "corr-sync-1"})
        assert r.status_code == 202, r.text
        assert seen and seen[0][0] == alert
        assert seen[0][1]["default_correlation_id"] == "corr-sync-1" and seen[0][1]["source_mode"] == "simulation"
        assert r.json()["trace_id"] == "corr-sync-1"

    def test_worker_processes_envelope(self):
        alert = native_sshd_alert()
        r = _client().post(URL, json=alert, headers=ASYNC)
        ingress_id = r.json()["ingress_id"]
        worker = SoarEventWorker(worker_id="raw-envelope-worker", lease_seconds=30)
        assert worker.run_once() is True
        item = _stored(ingress_id)
        assert item.status == "PROCESSED", item.error
        assert item.result_summary["event_id"] == alert["id"]
        from soar.recommendation import recommendation_store
        recommendation = recommendation_store.get_by_alert_id(alert["id"])
        assert recommendation is not None
        assert recommendation["source_alert"]["ip"] == "203.0.113.7"
        assert recommendation["source_alert"]["rule_id"] == "5712"
        assert recommendation["analyst_review"]["case_file"]["case_id"] == f"CASE-{alert['id']}"
        assert all(action["executed"] is False for action in recommendation["proposed_actions"])

    def test_worker_dead_letters_unnormalizable_envelope(self):
        alert = native_sshd_alert()
        alert.pop("timestamp")
        r = _client().post(URL, json=alert, headers=ASYNC)
        ingress_id = r.json()["ingress_id"]
        with SessionFactory() as s:
            s.get(SoarIngestQueue, ingress_id).max_attempts = 1
            s.commit()
        worker = SoarEventWorker(worker_id="raw-envelope-dlq", lease_seconds=5)
        assert worker.run_once() is True
        item = _stored(ingress_id)
        assert item.status == "DEAD_LETTER" and "timestamp" in (item.error or "")
        assert any(d["ingress_id"] == ingress_id for d in dq.durable_queue.list_dead_letter_items())

    def test_legacy_plain_payload_still_processed(self):
        alert = native_sshd_alert()
        item, dup = dq.durable_queue.enqueue(alert, source="wazuh", source_mode="simulation")
        assert not dup
        worker = SoarEventWorker(worker_id="raw-legacy-worker", lease_seconds=30)
        assert worker.run_once() is True
        assert _stored(item.ingress_id).status == "PROCESSED"


# ── authentication ────────────────────────────────────────────────────────────
class TestHmac:
    def test_missing_and_invalid_signature_rejected(self, monkeypatch):
        monkeypatch.setenv("SOAR_WEBHOOK_SECRET", SECRET)
        raw = json.dumps(native_sshd_alert()).encode()
        assert _post_bytes(raw, ASYNC).status_code == 401
        assert _post_bytes(raw, {**ASYNC, "X-SOC-Signature": "sha256=" + "0" * 64}).status_code == 401
        tampered_sig = hmac.new(SECRET.encode(), raw + b" ", hashlib.sha256).hexdigest()
        assert _post_bytes(raw, {**ASYNC, "X-SOC-Signature": f"sha256={tampered_sig}"}).status_code == 401
        good = hmac.new(SECRET.encode(), raw, hashlib.sha256).hexdigest()
        assert _post_bytes(raw, {**ASYNC, "X-SOC-Signature": f"sha256={good}"}).status_code == 202
        with SessionFactory() as s:
            assert s.query(SoarIngestQueue).count() == 1

    def test_proxied_request_without_configured_credential_fails_closed(self):
        r = _client().post(URL, json=native_sshd_alert(), headers={**ASYNC, "X-Forwarded-For": "100.64.0.9"})
        assert r.status_code == 503


# ── idempotency ───────────────────────────────────────────────────────────────
class TestIdempotency:
    def test_same_wazuh_alert_id_is_duplicate(self):
        alert = native_sshd_alert()
        c = _client()
        first = c.post(URL, json=alert, headers={**ASYNC, "X-Correlation-ID": "first"})
        again = c.post(URL, json=alert, headers={**ASYNC, "X-Correlation-ID": "second"})
        assert first.status_code == 202 and again.status_code == 200
        assert again.json()["status"] == "DUPLICATE" and again.json()["ingress_id"] == first.json()["ingress_id"]

    def test_push_and_sender_envelope_of_same_alert_dedupe(self):
        alert = native_sshd_alert()
        c = _client()
        first = c.post(URL, json=alert, headers=ASYNC)
        again = c.post(URL, json={"source": "wazuh", "alert": alert}, headers=ASYNC)
        assert again.status_code == 200 and again.json()["ingress_id"] == first.json()["ingress_id"]

    def test_distinct_alert_ids_with_identical_content_are_not_merged(self):
        a = native_sshd_alert()
        b = dict(copy.deepcopy(a), id=_wazuh_id())
        c = _client()
        ra, rb = c.post(URL, json=a, headers=ASYNC), c.post(URL, json=b, headers=ASYNC)
        assert ra.status_code == 202 and rb.status_code == 202
        assert ra.json()["ingress_id"] != rb.json()["ingress_id"]

    def test_envelope_fingerprint_equals_plain_alert_fingerprint(self):
        alert = native_sshd_alert()
        r = _client().post(URL, json=alert, headers=ASYNC)
        stored = _stored(r.json()["ingress_id"])
        assert stored.fingerprint == dq.compute_payload_fingerprint(alert)
        assert dq.fingerprint_candidates(stored.payload) == dq.fingerprint_candidates(alert)
        assert event_id_of(stored.payload) == alert["id"]


# ── persistence failure ───────────────────────────────────────────────────────
class TestPersistenceFailure:
    @pytest.mark.parametrize("headers", [ASYNC, {}])
    def test_enqueue_failure_returns_503_and_nothing_processed(self, monkeypatch, headers):
        calls = []
        monkeypatch.setattr(dq.DurableEventQueue, "enqueue",
                            lambda *a, **k: (_ for _ in ()).throw(dq.QueuePersistenceError("pg down")))
        from soc_dashboard import server
        monkeypatch.setattr(server.service.orchestrator, "process_raw_alert", lambda *a, **k: calls.append(1))
        r = _client().post(URL, json=native_sshd_alert(), headers=headers)
        assert r.status_code == 503 and r.json()["durable"] is False and calls == []


# ── logging ───────────────────────────────────────────────────────────────────
class TestLogging:
    def test_structured_log_without_secret_or_payload(self, monkeypatch, caplog):
        monkeypatch.setenv("SOAR_WEBHOOK_SECRET", SECRET)
        alert = native_sshd_alert()
        raw = json.dumps(alert).encode()
        sig = hmac.new(SECRET.encode(), raw, hashlib.sha256).hexdigest()
        with caplog.at_level(logging.INFO):
            ok = _post_bytes(raw, {**ASYNC, "X-SOC-Signature": f"sha256={sig}"})
            _post_bytes(raw, {**ASYNC, "X-SOC-Signature": "sha256=" + "1" * 64})
        text = "\n".join(rec.getMessage() for rec in caplog.records)
        ingress_id = ok.json()["ingress_id"]
        assert f"ingress_id={ingress_id}" in text and f"event_id={alert['id']}" in text
        assert "status=202" in text and "reason=queued" in text and "reason=hmac" in text
        assert SECRET not in text and sig not in text
        assert "Failed password" not in text and "203.0.113.7" not in text  # no payload content

    def test_log_values_cannot_inject_lines(self):
        assert "\n" not in wg.safe_log_value("evil\nstatus=202")
