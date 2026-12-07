import json
import hashlib
from pathlib import Path
from unittest.mock import patch

from starlette.testclient import TestClient

from soc_dashboard.server import service
from iam_test_support import login_client  # strict IAM (production mode) needs a session


def _reset_service():
    service.__init__()


def test_health_and_graph_status_are_mock_by_default():
    _reset_service()
    with TestClient(__import__("soc_dashboard.server", fromlist=["app"]).app) as client:
        login_client(client, "admin")  # dataset/knowledge dry-runs are admin/engineering (RBAC-LP-01)
        health = client.get("/api/health").json()
        graph = client.get("/api/graph/status").json()

    assert health["repository"] == "mock"
    assert health["analysis_provider"] == "mock"
    assert health["neo4j_writes_enabled"] is False
    assert health["live_gemini_enabled"] is False
    assert graph["mode"] == "MOCK_ONLY"


def test_mock_demo_and_websocket_history_reconnect():
    _reset_service()
    app = __import__("soc_dashboard.server", fromlist=["app"]).app
    record = {
        "EventID": 5156,
        "TimeCreated": "2026-10-11T12:00:00Z",
        "Hostname": "dashboard-fixture-host",
        "ProcessID": "42",
        "Application": r"C:\Windows\System32\demo.exe",
        "Protocol": "6",
        "SourceAddress": "192.0.2.44",
        "DestAddress": "198.51.100.44",
        "DestPort": "443",
        "Direction": "%%14593",
    }
    with TestClient(app) as client:
        login_client(client, "admin")  # dataset/knowledge dry-runs are admin/engineering (RBAC-LP-01)
        dry_run = client.post("/api/dry-runs", json={"file_name": "demo.json", "content": json.dumps([record])})
        assert dry_run.status_code == 200
        run_id = dry_run.json()["run_id"]
        ingested = client.post(f"/api/ingest/{run_id}", json={"confirm_mock_ingestion": True})
        assert ingested.status_code == 200
        assert ingested.json()["mode"] == "MOCK_ONLY"
        events = client.get("/api/history?after=0").json()["events"]
        assert [event["type"] for event in events] == ["new-alert", "analysis-completed"]
        assert events[-1]["analysis"]["provider"] == "mock"

        with client.websocket_connect("/ws/events?since=0") as websocket:
            replayed = [websocket.receive_json(), websocket.receive_json()]
        assert [event["type"] for event in replayed] == ["new-alert", "analysis-completed"]

        latest = events[-1]["event_id"]
        assert client.get(f"/api/history?after={latest}").json()["events"] == []


def test_multipart_upload_custom_mapping_reaches_mock_analysis():
    _reset_service()
    app = __import__("soc_dashboard.server", fromlist=["app"]).app
    record = {
        "event": {"code": 5156},
        "time": "2026-10-11T12:00:00Z",
        "computer": {"name": "mapped-upload-host"},
        "process": {"pid": "44", "image": r"C:\Windows\System32\mapped.exe"},
        "network": {"protocol": "6", "source_ip": "192.0.2.46", "destination_ip": "198.51.100.46", "destination_port": "443", "direction": "Outbound"},
    }
    mapping = {
        "event_id": "event.code",
        "timestamp": "time",
        "hostname": "computer.name",
        "pid": "process.pid",
        "path": "process.image",
        "protocol": "network.protocol",
        "src_ip": "network.source_ip",
        "dst_ip": "network.destination_ip",
        "dst_port": "network.destination_port",
        "direction": "network.direction",
    }
    with TestClient(app) as client:
        login_client(client, "admin")  # dataset/knowledge dry-runs are admin/engineering (RBAC-LP-01)
        dry_run = client.post(
            "/api/dry-runs",
            files={
                "file": ("mapped-upload.json", json.dumps([record]), "application/json"),
                "mapping": (None, json.dumps(mapping)),
            },
        )
        assert dry_run.status_code == 200
        result = dry_run.json()
        assert result["valid_records"] == 1
        assert result["expected_nodes"] == 6
        assert result["expected_relationships"] == 5
        ingested = client.post(f"/api/ingest/{result['run_id']}", json={"confirm_mock_ingestion": True})
        events = client.get("/api/history?after=0").json()["events"]

    assert ingested.json()["accepted_alerts"] == 1
    assert [event["type"] for event in events] == ["new-alert", "analysis-completed"]
    assert events[-1]["alert"]["host"] == "mapped-upload-host"
    assert events[-1]["alert"]["source_type"] == "windows_wfa"
    assert events[-1]["analysis"]["provider"] == "mock"


def test_selected_repository_fixture_completes_mock_graph_context_analysis_and_events():
    _reset_service()
    app = __import__("soc_dashboard.server", fromlist=["app"]).app
    with TestClient(app) as client:
        login_client(client, "admin")  # dataset/knowledge dry-runs are admin/engineering (RBAC-LP-01)
        dry_run = client.post("/api/dry-runs", json={"source_path": "data/extracted_logs/cmd_lsass_memory_dumpert_syscalls_2020-10-1822561997.json"})
        assert dry_run.status_code == 200
        preview = dry_run.json()
        assert preview["valid_records"] == 4
        assert preview["expected_nodes"] == 13
        assert preview["expected_relationships"] == 16
        ingested = client.post(f"/api/ingest/{preview['run_id']}", json={"confirm_mock_ingestion": True})
        assert ingested.status_code == 200
        assert ingested.json()["graph"]["total_nodes"] == 13
        assert ingested.json()["graph"]["total_relationships"] == 16
        events = client.get("/api/history?after=0").json()["events"]

    assert len(events) == 8
    assert sum(event["type"] == "new-alert" for event in events) == 4
    analyses = [event["analysis"] for event in events if event["type"] == "analysis-completed"]
    assert len(analyses) == 4
    assert all(analysis["provider"] == "mock" for analysis in analyses)
    assert all(analysis["evidence"] for analysis in analyses)
    alerts = [event["alert"] for event in events if event["type"] == "new-alert"]
    assert all(alert["source_type"] == "windows_wfa" for alert in alerts)
    assert all(alert["rule_id"].startswith("WFA-") for alert in alerts)


def test_analysis_failure_is_published_without_exposing_exception_details():
    _reset_service()
    app = __import__("soc_dashboard.server", fromlist=["app"]).app
    record = {
        "EventID": 5158,
        "TimeCreated": "2026-10-11T12:00:00Z",
        "Hostname": "failure-fixture-host",
        "ProcessId": "43",
        "Application": r"C:\Windows\System32\demo.exe",
        "Protocol": "6",
        "SourceAddress": "192.0.2.45",
        "SourcePort": "4444",
    }
    with TestClient(app) as client:
        login_client(client, "admin")  # dataset/knowledge dry-runs are admin/engineering (RBAC-LP-01)
        dry_run = client.post("/api/dry-runs", json={"file_name": "failure.json", "content": json.dumps([record])}).json()
        with patch("soc_dashboard.core.analyze_mock", side_effect=RuntimeError("private failure detail")):
            response = client.post(f"/api/ingest/{dry_run['run_id']}", json={"confirm_mock_ingestion": True})
        events = client.get("/api/history?after=0").json()["events"]

    assert response.status_code == 200
    assert [event["type"] for event in events] == ["new-alert", "analysis-failed"]
    assert events[-1]["error"] == "RuntimeError"
    assert "private failure detail" not in response.text


def test_webhook_validation_and_knowledge_config_guard():
    _reset_service()
    app = __import__("soc_dashboard.server", fromlist=["app"]).app
    with TestClient(app) as client:
        login_client(client, "developer")
        rejected = client.post("/api/webhook/wazuh", json={"alert": {"id": "bad"}})
        config = client.put("/api/knowledge/config", json={"vector_store": "./another-db"})
        accepted = client.put("/api/knowledge/config", json={"chunk_size": 800, "chunk_overlap": 100})

    assert rejected.status_code == 400
    assert config.status_code == 400
    assert accepted.status_code == 200
    assert accepted.json()["chunk_size"] == 800


def test_curated_knowledge_dry_run_is_allowlisted_and_does_not_scan_existing_dataset_tree():
    _reset_service()
    app = __import__("soc_dashboard.server", fromlist=["app"]).app
    with TestClient(app) as client:
        login_client(client, "admin")  # dataset/knowledge dry-runs are admin/engineering (RBAC-LP-01)
        catalog = client.get("/api/knowledge/sources")
        rejected = client.post("/api/knowledge/dry-run", json={
            "source_id": "sigma_rules",
            "source_path": "data/Security-Datasets/scripts/misc/sigma-event-logs-otr.yml",
        })
        page = client.get("/").text

    source_ids = {item["source_id"] for item in catalog.json()["sources"]}
    assert source_ids == {"mitre_attack_enterprise", "sigma_rules", "nvd_cve_2", "cisa_kev"}
    assert catalog.json()["automatic_dataset_ingestion"] is False
    assert rejected.status_code == 400
    assert "inside data/knowledge_sources" in rejected.text
    assert "Structured source dry-run" in page


def test_knowledge_dry_run_api_reports_synthetic_kev_scope_without_writes(monkeypatch, tmp_path):
    from soc_knowledge import catalog, dry_run

    root = tmp_path / "knowledge_sources"
    root.mkdir()
    monkeypatch.setattr(catalog, "KNOWLEDGE_ROOT", root)
    monkeypatch.setattr(dry_run, "KNOWLEDGE_ROOT", root)
    snapshot = root / "kev.json"
    snapshot.write_text(json.dumps({
        "catalogVersion": "fixture-v1",
        "dateReleased": "2026-10-11T00:00:00Z",
        "count": 1,
        "vulnerabilities": [{"cveID": "CVE-2026-12345", "dateAdded": "2026-10-10", "requiredAction": "Apply vendor update"}],
    }), encoding="utf-8")
    digest = hashlib.sha256(snapshot.read_bytes()).hexdigest()
    snapshot.with_name(snapshot.name + ".provenance.json").write_text(json.dumps({
        "source_version": "fixture-v1",
        "retrieved_at": "2026-10-11T12:00:00Z",
        "source_url": "https://github.com/cisagov/kev-data/blob/develop/known_exploited_vulnerabilities.json",
        "license_id": "CC0-1.0",
        "sha256": digest,
    }), encoding="utf-8")
    app = __import__("soc_dashboard.server", fromlist=["app"]).app

    with TestClient(app) as client:
        login_client(client, "admin")  # dataset/knowledge dry-runs are admin/engineering (RBAC-LP-01)
        response = client.post("/api/knowledge/dry-run", json={"source_id": "cisa_kev", "source_path": str(snapshot)})

    result = response.json()
    assert response.status_code == 200
    assert result["status"] == "READY_FOR_REVIEW"
    assert result["accepted_records"] == 1
    assert result["estimated_entities_by_label"] == {"KnowledgeSource": 1, "Vulnerability": 1}
    assert result["estimated_relationships_by_type"] == {"SOURCED_FROM": 1}
    assert result["db_writes"] == result["vector_writes"] == result["network_calls"] == result["gemini_calls"] == 0
    assert result["write_eligible"] is False