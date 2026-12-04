"""
COR-01: deterministic, evidence-based incident correlation (soar/incident_correlation.py). Synthetic fixtures only.
"""

from __future__ import annotations

import random
import time
from datetime import datetime, timedelta, timezone

import pytest

from soar.incident_correlation import CorrelationConfig, correlate_alerts, extract_alert
from soc_dashboard.server import app  # module-level import: the IAM test fixture needs the app's tables

T0 = datetime(2026, 11, 28, 1, 0, tzinfo=timezone.utc)


def _a(aid, minutes, ip=None, user=None, host=None, tactics=(), sev="MEDIUM", mode="live", techniques=()):
    return {"alert_id": aid, "timestamp": (T0 + timedelta(minutes=minutes)).isoformat(), "ip": ip, "user": user,
            "host": host, "severity": sev, "source_mode": mode, "rule_id": "100", "description": f"d-{aid}",
            "raw_event": {"rule": {"mitre": {"tactic": list(tactics), "id": list(techniques)}}}}


def _by_alert(out):
    return {aid: inc for inc in out["incidents"] for aid in inc["alert_ids"]}


def test_shared_entity_within_window_links_with_a_reason():
    out = correlate_alerts([_a("a1", 0, ip="203.0.113.5"), _a("a2", 10, ip="203.0.113.5")])
    inc = _by_alert(out)["a1"]
    assert inc["alert_ids"] == ["a1", "a2"] and inc is _by_alert(out)["a2"]
    assert inc["links"] == [{"from": "a1", "to": "a2", "entity_type": "src_ip", "value": "203.0.113.5",
                             "delta_seconds": 600.0}]
    assert inc["advisory_only"] is True


def test_outside_window_stays_separate():
    out = correlate_alerts([_a("a1", 0, ip="203.0.113.5"), _a("a2", 31, ip="203.0.113.5")])
    assert out["summary"]["incidents"] == 2
    assert all("single alert" in " ".join(i["limitations"]) for i in out["incidents"])


def test_sessionised_chaining_through_different_entities():
    out = correlate_alerts([_a("a1", 0, ip="198.51.100.7"), _a("a2", 20, ip="198.51.100.7", user="alice"),
                            _a("a3", 40, user="alice", host="db-01")])
    inc = _by_alert(out)["a1"]
    assert inc["alert_ids"] == ["a1", "a2", "a3"]
    assert {(l["from"], l["to"], l["entity_type"]) for l in inc["links"]} == {("a1", "a2", "src_ip"),
                                                                               ("a2", "a3", "user")}


def test_live_and_synthetic_are_never_correlated():
    out = correlate_alerts([_a("live1", 0, ip="203.0.113.9", mode="live"),
                            _a("demo1", 1, ip="203.0.113.9", mode="synthetic")])
    assert out["summary"]["incidents"] == 2
    assert {i["source_mode"] for i in out["incidents"]} == {"live", "synthetic"}


def test_hub_entity_does_not_glue_unrelated_alerts():
    alerts = [_a(f"h{i}", i * 0.1, ip="10.0.0.1", host=f"srv-{i}") for i in range(6)]  # one IP → 6 hosts: gateway
    out = correlate_alerts(alerts, CorrelationConfig(hub_threshold=5))
    assert out["summary"]["incidents"] == 6
    assert out["summary"]["hub_entities"] == ["live:src_ip=10.0.0.1"]
    assert "hub entities not used" in " ".join(out["incidents"][0]["limitations"])


def test_attacker_focused_on_one_host_is_one_incident_not_a_hub():
    """VM 2026-12-04: 156 alerts kali 10.10.10.66 → web01 gave 156 single-alert incidents (IP and host both hubs)."""
    alerts = [_a(f"k{i}", i * 0.1, ip="10.10.10.66", host="web01", tactics=("Initial Access",)) for i in range(60)]
    out = correlate_alerts(alerts, CorrelationConfig(hub_threshold=50))
    assert out["summary"]["incidents"] == 1 and len(out["incidents"][0]["alert_ids"]) == 60
    assert out["summary"]["hub_entities"] == ["live:host=web01"]


def test_placeholder_entities_never_link():
    out = correlate_alerts([_a("a1", 0, ip="unknown", user="N/A", host="127.0.0.1"),
                            _a("a2", 1, ip="unknown", user="N/A", host="127.0.0.1")])
    assert out["summary"]["incidents"] == 2


def test_forward_attack_chain_from_reported_tactics():
    out = correlate_alerts([
        _a("c1", 0, ip="203.0.113.20", tactics=["Initial Access"], techniques=["T1190"], sev="HIGH"),
        _a("c2", 5, ip="203.0.113.20", host="web-01", tactics=["Execution"], techniques=["T1059"]),
        _a("c3", 9, host="web-01", tactics=["Credential Access", "Discovery"], sev="CRITICAL"),
    ])
    inc = _by_alert(out)["c1"]
    chain = inc["attack_chain"]
    assert [s["tactic"] for s in chain["stages"]] == ["Initial Access", "Execution", "Credential Access", "Discovery"]
    assert chain["progression"] == "FORWARD" and chain["unmapped_alerts"] == []
    assert [s["first_alert_id"] for s in chain["stages"]] == ["c1", "c2", "c3", "c3"]


def test_non_monotonic_and_unmapped_chains():
    out = correlate_alerts([_a("n1", 0, ip="203.0.113.30", tactics=["Impact"]),
                            _a("n2", 1, ip="203.0.113.30", tactics=["Initial Access"]),
                            _a("u1", 0, ip="203.0.113.31"), _a("u2", 1, ip="203.0.113.31")])
    assert _by_alert(out)["n1"]["attack_chain"]["progression"] == "NON_MONOTONIC"
    unmapped = _by_alert(out)["u1"]
    assert unmapped["attack_chain"]["progression"] == "UNMAPPED"
    assert "carry no MITRE tactic" in " ".join(unmapped["limitations"])


def test_risk_is_a_transparent_sum_with_evidence():
    out = correlate_alerts([
        _a("r1", 0, ip="203.0.113.40", host="web-01", tactics=["Initial Access"], sev="HIGH"),
        _a("r2", 3, ip="203.0.113.40", host="web-02", tactics=["Lateral Movement"], sev="CRITICAL"),
    ])
    inc = out["incidents"][0]
    risk = inc["risk"]
    assert risk["score"] == sum(f["points"] for f in risk["factors"])
    pts = {f["factor"]: f["points"] for f in risk["factors"]}
    assert pts == {"max_severity": 40, "alert_volume": 3, "host_breadth": 5, "tactic_coverage": 10,
                   "forward_progression": 10}
    ids = set(inc["alert_ids"])
    for f in risk["factors"]:
        if f["factor"] != "host_breadth":
            assert set(f["evidence"]) <= ids
    assert "not a probability" in risk["method"]


def test_output_is_deterministic_and_order_independent():
    alerts = [_a(f"d{i}", i * 3, ip=f"203.0.113.{i % 4}", user=f"u{i % 3}") for i in range(40)]
    first = correlate_alerts(alerts)
    shuffled = alerts[:]
    random.Random(7).shuffle(shuffled)
    assert correlate_alerts(shuffled) == first


def test_wazuh_timestamp_and_recommendation_shape():
    rec = {"alert_id": "w1", "severity": "HIGH", "source_mode": "live",
           "source_alert": {"timestamp": "2026-11-28T01:00:00.123+0000", "ip": "203.0.113.50",
                            "raw_event": {"rule": {"id": "31103", "mitre": {"tactic": ["initial access"]}}}},
           "hybrid_rag": {"classification": {"alert_mitre_ids": ["T1190"]}}}
    a = extract_alert(rec)
    assert a.ts == pytest.approx(T0.timestamp() + 0.123)
    assert a.tactics == ["Initial Access"] and a.techniques == ["T1190"] and a.rule_id == "31103"


def test_missing_timestamp_is_reported_not_guessed():
    out = correlate_alerts([{"alert_id": "x", "ip": "203.0.113.60"}, _a("y", 0, ip="203.0.113.60")])
    inc = _by_alert(out)["x"]
    assert inc["alert_ids"] == ["x"] and "timestamp" in " ".join(inc["limitations"])


def test_duplicate_alert_ids_are_counted_once():
    out = correlate_alerts([_a("dup", 0, ip="203.0.113.70"), _a("dup", 0, ip="203.0.113.70")])
    assert out["summary"]["alerts_considered"] == 1


def test_5000_alerts_correlate_quickly():
    alerts = [_a(f"p{i}", i * 0.05, ip=f"198.51.100.{i % 200}", user=f"user{i % 50}", host=f"h{i % 20}")
              for i in range(5000)]
    t = time.perf_counter()
    out = correlate_alerts(alerts)
    elapsed = time.perf_counter() - t
    assert out["summary"]["alerts_considered"] == 5000 and elapsed < 5.0, elapsed


# ── API ───────────────────────────────────────────────────────────────────────
@pytest.fixture(scope="module")
def strict_client(test_iam_accounts):
    import os
    from starlette.testclient import TestClient
    old = os.environ.get("SOC_IAM_STRICT")
    os.environ["SOC_IAM_STRICT"] = "true"
    with TestClient(app, raise_server_exceptions=False) as client:
        yield client
    if old is None:
        os.environ.pop("SOC_IAM_STRICT", None)
    else:
        os.environ["SOC_IAM_STRICT"] = old


def _login(client, user):
    from iam_test_support import TEST_IAM_USERS
    r = client.post("/api/v1/auth/login", json={"username": TEST_IAM_USERS[user]["username"],
                                                "password": TEST_IAM_USERS[user]["password"]})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['token']}"}


def test_incidents_api(strict_client, monkeypatch):
    from soc_dashboard import server
    now = datetime.now(timezone.utc)
    recs = [{"alert_id": f"api{i}", "severity": "HIGH", "source_mode": "live",
             "source_alert": {"timestamp": (now - timedelta(minutes=10 - i)).isoformat(), "ip": "203.0.113.80"}}
            for i in range(3)]
    recs.append({"alert_id": "old", "source_mode": "live",
                 "source_alert": {"timestamp": (now - timedelta(days=3)).isoformat(), "ip": "203.0.113.80"}})
    monkeypatch.setattr(server.service.orchestrator.recommendation_store, "list_recommendations",
                        lambda limit=100, **k: recs[:limit])
    assert strict_client.get("/api/v1/incidents", headers={}).status_code == 401
    h = _login(strict_client, "analyst1")
    for bad in ({"hours": "0"}, {"hours": "721"}, {"window_minutes": "x"}, {"limit": "5000"}):
        assert strict_client.get("/api/v1/incidents", params=bad, headers=h).status_code == 400
    r = strict_client.get("/api/v1/incidents", params={"hours": "24"}, headers=h)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["summary"]["outside_window"] == 1 and body["summary"]["alerts_considered"] == 3
    assert body["incidents"][0]["alert_ids"] == ["api0", "api1", "api2"]
    assert "no-store" in r.headers["cache-control"]
    r = strict_client.get("/api/v1/incidents", params={"source_mode": "synthetic"}, headers=h)
    assert r.json()["summary"]["incidents"] == 0
