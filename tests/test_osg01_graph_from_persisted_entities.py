"""
OSG-01 (2026-11-29): the Operational Security Graph view was empty in every deployment — the overview called a
non-existent `export_graph()` and the per-alert path read `nodes`/`edges` from a result that only has `relationships`
(both errors swallowed). The graph is now built from the entities persisted with each recommendation.
"""

from __future__ import annotations

import uuid

from starlette.testclient import TestClient

from iam_test_support import login_client
from soc_dashboard.osg_builder import build_osg
from soc_dashboard.server import app, service


def _alert(src_ip: str, host: str) -> dict:
    uid = uuid.uuid4().hex[:10]
    return {"id": f"osg01-{uid}", "timestamp": "2026-11-29T08:00:00Z",
            "rule": {"id": "31101", "level": 11, "description": "Web path traversal attempt"},
            "agent": {"name": host, "ip": "10.0.0.12"},
            "data": {"srcip": src_ip, "url": "/a/../../etc/passwd", "method": "GET"}}


def test_overview_and_alert_graph_show_shared_entities(test_iam_accounts):
    ip = f"198.51.100.{uuid.uuid4().int % 200 + 20}"
    a1 = service.orchestrator.process_raw_alert(_alert(ip, "web-01"), source="wazuh", is_mock=True)
    a2 = service.orchestrator.process_raw_alert(_alert(ip, "web-02"), source="wazuh", is_mock=True)
    ids = [a1.alert_id, a2.alert_id] if hasattr(a1, "alert_id") else None

    with TestClient(app) as client:
        login_client(client, "soc_l1")
        body = client.get("/api/v1/graph/osg?limit=500").json()
        assert body["backend"] == "recommendation_store" and body["total_nodes"] > 0
        ip_node = next(n for n in body["nodes"] if n["id"] == f"ip:{ip}")
        assert ip_node["type"] == "IPAddress" and ip_node["properties"]["alert_count"] >= 2
        linked = {e["source"] for e in body["edges"] if e["target"] == f"ip:{ip}"}
        assert len(linked) >= 2, "two alerts from the same IP must both link to that IP node"
        assert body["shared_entities"] >= 1

        alert_id = next(iter(linked)).split(":", 1)[1]
        one = client.get(f"/api/v1/graph/osg/{alert_id}").json()
        assert one["alerts_in_graph"] == 1
        assert {n["type"] for n in one["nodes"]} >= {"Alert", "IPAddress", "Host"}
        assert all(e["source"] == f"alert:{alert_id}" for e in one["edges"])
        missing = client.get("/api/v1/graph/osg/does-not-exist")
        assert missing.status_code == 200 and missing.json()["status"] == "NOT_FOUND" and missing.json()["nodes"] == []
    assert ids is None or all(ids)


def test_builder_reports_alerts_without_entities_and_caps_size():
    recs = [{"alert_id": "a1", "extracted_entities": None},
            {"alert_id": "a2", "extracted_entities": {"ip": [{"canonical_value": "192.0.2.1", "source_field": "ip"}]}},
            {"alert_id": "a3", "extracted_entities": {"ip": [{"canonical_value": "192.0.2.2"}],
                                                      "host": [{"canonical_value": "h"}]}}]
    g = build_osg(recs)
    assert g["alerts_without_entities"] == 1 and g["alerts_in_graph"] == 2 and g["total_edges"] == 3
    assert g["shared_entities"] == 0
    capped = build_osg(recs, max_nodes=2)
    assert capped["truncated"] is True and capped["total_nodes"] <= 2
