"""KPI-01: MTTA / MTTI measured from persisted timestamps (no more permanent "not measured")."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from soar.soc_metrics import compute_response_metrics, human_duration
from tests.test_agent_core import _auth, _ingest, client, service  # noqa: F401 (fixture)

NOW = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)


def _r(status, created_min_ago, ack_min_ago=None, closed_min_ago=None, reviewed_min_ago=None):
    tl = {}
    if ack_min_ago is not None:
        tl["acknowledged_at"] = (NOW - timedelta(minutes=ack_min_ago)).isoformat()
    if closed_min_ago is not None:
        tl["closed_at"] = (NOW - timedelta(minutes=closed_min_ago)).isoformat()
    review = {"timeline": tl} if tl else {}
    if reviewed_min_ago is not None:
        review["reviewed_at"] = (NOW - timedelta(minutes=reviewed_min_ago)).isoformat()
    return {"status": status, "created_at": (NOW - timedelta(minutes=created_min_ago)).isoformat(), "analyst_review": review}


def test_mtta_mtti_sla_and_waiting_are_computed():
    recs = [_r("ACKNOWLEDGED", 60, ack_min_ago=50),            # 10 min to ack (within SLA)
            _r("RESOLVED", 120, ack_min_ago=90, closed_min_ago=30),  # 30 min to ack, 60 min ack -> close
            _r("NEW", 300), _r("NEW", 20)]
    m = compute_response_metrics(recs, NOW)
    assert m["mtta_seconds"] == 20 * 60 and m["mtta_samples"] == 2 and m["sla_ack_met"] == 1
    assert m["mtti_seconds"] == 60 * 60 and m["mtti_samples"] == 1
    assert m["waiting_new"] == 2 and m["oldest_waiting_seconds"] == 300 * 60 and m["status"] == "MEASURED"
    assert human_duration(m["mtta_seconds"]) == "20m 0s" and human_duration(90000) == "1d 1h"


def test_legacy_records_are_counted_as_approximate_and_no_sample_is_honest():
    m = compute_response_metrics([_r("IN_REVIEW", 100, reviewed_min_ago=40)], NOW)
    assert m["mtta_samples"] == 1 and m["mtta_approximate_samples"] == 1
    w = compute_response_metrics([_r("NEW", 45), _r("NEW", 5)], NOW)
    assert w["mtta_seconds"] is None and w["status"] == "WAITING_ONLY" and w["waiting_new"] == 2
    assert w["oldest_waiting_seconds"] == 45 * 60


def test_store_stamps_first_ack_and_close_once(client):
    aid = _ingest(src="198.51.100.211", level=5)
    store = service.orchestrator.recommendation_store
    rid = store.get_by_alert_id(aid)["recommendation_id"]
    store.update_status(rid, "ACKNOWLEDGED", reviewed_by="soc1")
    first = store.get_recommendation(rid)["analyst_review"]["timeline"]["acknowledged_at"]
    store.update_status(rid, "IN_REVIEW", reviewed_by="soc1")
    store.update_status(rid, "RESOLVED", reviewed_by="soc1", decision_note="đã xử lý xong")
    tl = store.get_recommendation(rid)["analyst_review"]["timeline"]
    assert tl["acknowledged_at"] == first and tl["closed_at"]
    store.update_status(rid, "IN_REVIEW", reviewed_by="soc1")  # reopen keeps the first close
    assert store.get_recommendation(rid)["analyst_review"]["timeline"]["closed_at"] == tl["closed_at"]


def test_overview_metrics_returns_measured_values(client):
    aid = _ingest(src="198.51.100.212", level=5)
    h1 = _auth(client, "soc_l1")
    rid = service.orchestrator.recommendation_store.get_by_alert_id(aid)["recommendation_id"]
    assert client.patch(f"/api/v1/recommendations/{rid}/status", headers=h1,
                        json={"status": "ACKNOWLEDGED"}).status_code == 200
    m = client.get("/api/v1/overview/metrics", headers=h1).json()
    r = m["response_metrics"]
    assert m["mtta_mtti_status"] == "MEASURED" and m["mtta"] is not None and r["mtta_samples"] >= 1
    assert r["sla_ack_seconds"] == 900 and "waiting_new" in r
