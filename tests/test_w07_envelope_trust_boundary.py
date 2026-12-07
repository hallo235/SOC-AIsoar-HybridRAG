"""
W-07 (fix for review finding M1): the ingest envelope is untrusted content. Only the queue record decides liveness:
`is_mock = item.source_mode != "live"` (soar/worker.py). A replayed, dead-lettered or simulated record must never
produce a `live` normalized alert / recommendation just because its envelope says `ingest.source_mode = "live"` or
the alert claims `source_mode: "live"`. Raw event, fingerprint and stored queue metadata stay untouched.
Hermetic: tests/conftest.py database; no live Wazuh, Gemini or Neo4j.
"""

from __future__ import annotations

import copy
import random
import time
from unittest.mock import MagicMock

import pytest

import soar.durable_queue as dq
from soar.ingest_envelope import NON_LIVE_FALLBACK, build_wazuh_raw_envelope, effective_source_mode
from soar.iam.db import SessionFactory, engine
from soar.iam.models import Base
from soar.persistence.models import SoarIngestQueue
from soar.schemas import NormalizedAlert
from soar.worker import SoarEventWorker
from soc_dashboard.server import service


@pytest.fixture(autouse=True)
def _clean():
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


def _alert(**extra):
    a = {
        "timestamp": "2026-11-27T17:59:28.760+0000",
        "id": f"{int(time.time())}.{random.randint(1, 10**9)}",
        "rule": {"id": "5712", "level": 10, "description": "sshd: brute force"},
        "agent": {"id": "001", "name": "web01"},
        "manager": {"name": "wazuh01"},
        "data": {"srcip": "203.0.113.7"},
        "location": "/var/log/auth.log",
    }
    a.update(extra)
    return a


def _live_envelope(alert, *, wrapped=False):
    """An envelope whose metadata claims live — e.g. exported from a live row and fed back through replay/DLQ."""
    received = {"source": "wazuh", "source_mode": "live", "alert": alert} if wrapped else alert
    return build_wazuh_raw_envelope(
        received, alert_key="alert" if wrapped else None, body_sha256="0" * 64, normalized={"source_mode": "live"},
        normalization_error=None,
        provenance={"resolved_source_mode": "live", "reason": "declared_live_authenticated"},
        source="wazuh", source_mode="live", correlation_id="corr-w07",
    )


def _worker():
    return SoarEventWorker(worker_id=f"w07-{random.randint(1, 10**6)}", lease_seconds=30,
                           orchestrator=service.orchestrator)


def _process(payload, queue_mode, **enqueue_kw):
    """Enqueue as the given queue mode, run the real worker once, return (stored item, recommendation)."""
    before = copy.deepcopy(payload)
    item, dup = dq.durable_queue.enqueue(payload, source="wazuh", source_mode=queue_mode, **enqueue_kw)
    assert not dup
    assert _worker().run_once() is True
    stored = dq.durable_queue.get_item(item.ingress_id)
    assert stored.status == "PROCESSED", stored.error
    rec = service.orchestrator.recommendation_store.get_recommendation(stored.result_summary["recommendation_id"])
    assert rec is not None
    # stored queue metadata and raw evidence are never rewritten by processing
    assert stored.payload == before and stored.source_mode == queue_mode
    return stored, rec


# ── 1. live queue + live envelope ─────────────────────────────────────────────
def test_live_queue_with_live_envelope_is_live():
    alert = _alert()
    stored, rec = _process(_live_envelope(alert, wrapped=True), "live")
    assert rec["source_mode"] == "live"
    assert stored.fingerprint == dq.compute_payload_fingerprint(alert)


# ── 2. replay queue + live envelope ───────────────────────────────────────────
@pytest.mark.parametrize("wrapped", [False, True])
def test_replay_queue_with_live_envelope_is_not_live(wrapped):
    alert = _alert()
    stored, rec = _process(_live_envelope(alert, wrapped=wrapped), "replay")
    assert rec["source_mode"] != "live" and rec["source_mode"] == NON_LIVE_FALLBACK
    assert stored.payload["ingest"]["source_mode"] == "live"  # untrusted metadata kept verbatim as evidence
    assert stored.fingerprint == dq.compute_payload_fingerprint(alert)  # fingerprint unchanged by wrapping


# ── 3. DLQ queue + live envelope ──────────────────────────────────────────────
def test_dead_letter_replay_with_live_envelope_is_not_live():
    alert = _alert()
    envelope = _live_envelope(alert, wrapped=True)
    before = copy.deepcopy(envelope)
    item, _ = dq.durable_queue.enqueue(envelope, source="wazuh", source_mode="simulation", max_attempts=1)
    failing = MagicMock()
    failing.process_raw_alert.side_effect = RuntimeError("simulated failure")
    assert SoarEventWorker(worker_id="w07-dlq-fail", lease_seconds=5, orchestrator=failing).run_once() is True
    assert dq.durable_queue.get_item(item.ingress_id).status == "DEAD_LETTER"

    ok, _res, err = dq.durable_queue.replay_dead_letter(item.ingress_id)
    assert ok, err
    assert _worker().run_once() is True
    stored = dq.durable_queue.get_item(item.ingress_id)
    assert stored.status == "PROCESSED", stored.error
    rec = service.orchestrator.recommendation_store.get_recommendation(stored.result_summary["recommendation_id"])
    assert rec["source_mode"] != "live"
    assert stored.source_mode == "simulation" and stored.payload == before


# ── 4. simulator queue ────────────────────────────────────────────────────────
def test_simulator_queue_plain_alert_stays_simulation():
    _, rec = _process(_alert(), "simulation")
    assert rec["source_mode"] == "simulation"


def test_simulator_queue_alert_claiming_live_is_not_live():
    _, rec = _process(_alert(source_mode="live"), "simulation")
    assert rec["source_mode"] == NON_LIVE_FALLBACK


# ── 5. legacy (non-envelope) payloads keep pre-W-07 labels ────────────────────
def test_legacy_payload_on_live_queue_unchanged():
    alert = _alert()
    expected = NormalizedAlert.from_raw_alert(copy.deepcopy(alert), source="wazuh", is_mock=False,
                                              trace_id="t").source_mode
    stored, rec = _process(alert, "live")
    assert rec["source_mode"] == expected
    assert stored.fingerprint == dq.compute_payload_fingerprint(alert)


def test_legacy_payload_specific_non_live_label_kept():
    _, rec = _process(_alert(source_mode="dataset_replay"), "replay")
    assert rec["source_mode"] == "dataset_replay"


# ── decision table of the shared helper ───────────────────────────────────────
@pytest.mark.parametrize("declared,resolved,is_mock,expected", [
    (None, "live", False, "live"),
    (None, "live", True, NON_LIVE_FALLBACK),          # M1: envelope claim on a mock record
    ("live", None, True, NON_LIVE_FALLBACK),          # alert claim on a mock record (legacy payload)
    ("live", "simulation", True, "simulation"),
    ("live", "simulation", False, "simulation"),      # unauthenticated live claim downgraded by the channel
    ("dataset_replay", "simulation", True, None),     # keep the specific non-live label
    ("dataset_replay", None, True, None),
    (None, None, True, None),
    (None, None, False, None),                        # legacy live record: alert's own/default label
    (None, "replay", True, "replay"),
])
def test_effective_source_mode_decision_table(declared, resolved, is_mock, expected):
    raw = {"rule": {"id": "1"}} if declared is None else {"rule": {"id": "1"}, "source_mode": declared}
    assert effective_source_mode(raw, resolved, is_mock=is_mock) == expected
    assert effective_source_mode(raw, resolved, is_mock=True) != "live"
