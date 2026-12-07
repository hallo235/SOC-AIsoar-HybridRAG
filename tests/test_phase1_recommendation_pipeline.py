"""
tests/test_phase1_recommendation_pipeline.py
Bộ kiểm thử tích hợp toàn diện cho Phase 1:
Wazuh Alert Simulator -> Webhook Ingestion -> Normalization & Idempotency
-> Rule Engine & Context Fallback -> Recommendation Service (SQLite) -> Query API
"""

import json
import os
import pytest
from pathlib import Path
from unittest.mock import patch, MagicMock
from starlette.testclient import TestClient

from soar.recommendation.store import RecommendationStore
from soar.orchestrator import SOAROrchestrator
from soar.simulator.wazuh_simulator import build_wazuh_alert
from soc_dashboard.server import DashboardService, app, service as global_service
from iam_test_support import login_client  # strict IAM (production mode) needs a session


@pytest.fixture
def isolated_env(tmp_path):
    """Tạo môi trường test cách ly với file SQLite tạm thời."""
    db_file = tmp_path / "test_phase1_recs.db"
    store = RecommendationStore(db_path=db_file)
    original_orch = global_service.orchestrator
    global_service.orchestrator = SOAROrchestrator(recommendation_store=store)
    yield global_service, store, db_file
    global_service.orchestrator = original_orch


# -------------------------------------------------------------------------
# Test Case 1: Valid SQLi alert accepted via webhook
# -------------------------------------------------------------------------
def test_valid_sqli_alert_accepted(isolated_env):
    service, store, _ = isolated_env
    alert_payload = build_wazuh_alert("sqli", event_id="sqli-test-evt-001")

    with patch("soc_dashboard.server.service", service), \
         patch("soar.context_engine.query_graph_rag", return_value=("mock context", "MATCH ...", [])), \
         patch("soar.ai_analyst.AIAnalyst.analyze", return_value=MagicMock(
             status="SUCCESS",
             confidence=0.95,
             alert_summary="Phát hiện dấu hiệu tấn công SQL Injection trên endpoint đăng nhập.",
             attack_type="SQL_INJECTION",
             risk_score=90,
             mitre_techniques=["T1190"],
             to_dict=lambda: {"status": "SUCCESS", "confidence": 0.95, "alert_summary": "Phát hiện SQL Injection"}
         )):
        with TestClient(app) as client:
            resp = client.post("/api/webhook/wazuh", json=alert_payload)

    assert resp.status_code == 202
    data = resp.json()
    assert data["status"] == "ACCEPTED"
    assert data["alert_id"] == "sqli-test-evt-001"
    assert "recommendation" in data
    assert data["recommendation"] is not None
    assert data["recommendation"]["alert_id"] == "sqli-test-evt-001"


# -------------------------------------------------------------------------
# Test Case 2: Recommendation created with expected fields & structure
# -------------------------------------------------------------------------
def test_recommendation_created_with_expected_fields(isolated_env):
    service, store, _ = isolated_env
    alert_payload = build_wazuh_alert("sqli", event_id="sqli-test-fields-002")

    with patch("soc_dashboard.server.service", service), \
         patch("soar.context_engine.query_graph_rag", return_value=("mock context", "MATCH ...", [])), \
         patch("soar.ai_analyst.AIAnalyst.analyze", return_value=MagicMock(
             status="SUCCESS",
             confidence=0.90,
             alert_summary="SQLi attack signature matched.",
             attack_type="SQL_INJECTION",
             risk_score=90,
             mitre_techniques=["T1190"],
             to_dict=lambda: {"status": "SUCCESS", "confidence": 0.90}
         )):
        with TestClient(app) as client:
            resp = client.post("/api/webhook/wazuh", json=alert_payload)

    assert resp.status_code == 202
    rec = resp.json()["recommendation"]

    # Kiểm tra các trường bắt buộc theo đặc tả MVP
    assert rec["recommendation_id"].startswith("rec-")
    assert rec["correlation_id"] is not None
    assert rec["alert_id"] == "sqli-test-fields-002"
    assert rec["source"] == "wazuh"
    assert rec["source_mode"] == "simulation"
    assert rec["domain"] == "web_waf"
    assert rec["severity"] in ("CRITICAL", "HIGH")
    assert isinstance(rec["confidence"], (int, float)) and rec["confidence"] > 0
    assert isinstance(rec["risk_score"], int) and rec["risk_score"] >= 50
    assert rec["summary"] != ""
    assert isinstance(rec["evidence"], list)
    assert isinstance(rec["knowledge_references"], list)
    assert isinstance(rec["recommended_playbook"], dict)
    assert isinstance(rec["proposed_actions"], list)
    assert len(rec["proposed_actions"]) > 0
    assert rec["execution_mode"] in ("advisory_only", "recommendation_only")
    assert rec["status"] == "NEW"
    assert "source_alert" in rec


# -------------------------------------------------------------------------
# Test Case 3: Recommendation queried via API (list, detail, filters)
# -------------------------------------------------------------------------
def test_recommendation_queried_via_api(isolated_env):
    service, store, _ = isolated_env
    alert_payload = build_wazuh_alert("sqli", event_id="sqli-query-003")

    with patch("soc_dashboard.server.service", service), \
         patch("soar.context_engine.query_graph_rag", return_value=("", "", [])), \
         patch("soar.ai_analyst.AIAnalyst.analyze", return_value=MagicMock(
             status="SUCCESS", confidence=0.88, alert_summary="Query test summary", attack_type="SQLI",
             to_dict=lambda: {"status": "SUCCESS"}
         )):
        with TestClient(app) as client:
            login_client(client, "soc_l2")
            # 1. Ingest
            create_resp = client.post("/api/webhook/wazuh", json=alert_payload)
            assert create_resp.status_code == 202
            rec_id = create_resp.json()["recommendation"]["recommendation_id"]

            # 2. Query list
            list_resp = client.get("/api/v1/recommendations")
            assert list_resp.status_code == 200
            list_data = list_resp.json()
            assert list_data["total"] >= 1
            found = [r for r in list_data["recommendations"] if r["recommendation_id"] == rec_id]
            assert len(found) == 1

            # 3. Query detail by recommendation_id
            detail_resp = client.get(f"/api/v1/recommendations/{rec_id}")
            assert detail_resp.status_code == 200
            assert detail_resp.json()["recommendation_id"] == rec_id
            assert detail_resp.json()["alert_id"] == "sqli-query-003"

            # 4. Query with filter
            filter_resp = client.get("/api/v1/recommendations?status=NEW")
            assert filter_resp.status_code == 200
            assert any(r["recommendation_id"] == rec_id for r in filter_resp.json()["recommendations"])

            # 5. Query non-existent ID -> 404
            missing_resp = client.get("/api/v1/recommendations/rec-nonexistent-999")
            assert missing_resp.status_code == 404


# -------------------------------------------------------------------------
# Test Case 4: Malformed payload rejected (HTTP 400)
# -------------------------------------------------------------------------
def test_malformed_payload_rejected(isolated_env):
    service, _, _ = isolated_env

    with patch("soc_dashboard.server.service", service):
        with TestClient(app) as client:
            # Thiếu rule metadata
            resp1 = client.post("/api/webhook/wazuh", json={"alert": {"id": "bad-alert"}})
            assert resp1.status_code == 400

            # Payload rỗng
            resp2 = client.post("/api/webhook/wazuh", json={})
            assert resp2.status_code == 400

            # Payload không phải dict
            resp3 = client.post("/api/webhook/wazuh", content="not a json object", headers={"Content-Type": "application/json"})
            assert resp3.status_code == 400


# -------------------------------------------------------------------------
# Test Case 5: Duplicate alert check enforces idempotency
# -------------------------------------------------------------------------
def test_duplicate_alert_enforces_idempotency(isolated_env):
    service, store, _ = isolated_env
    alert_payload = build_wazuh_alert("sqli", event_id="sqli-idempotent-005")

    with patch("soc_dashboard.server.service", service), \
         patch("soar.context_engine.query_graph_rag", return_value=("", "", [])), \
         patch("soar.ai_analyst.AIAnalyst.analyze", return_value=MagicMock(
             status="SUCCESS", confidence=0.85, alert_summary="Idempotency test", attack_type="SQLI",
             to_dict=lambda: {"status": "SUCCESS"}
         )):
        with TestClient(app) as client:
            # Lần 1: Tiếp nhận bình thường (HTTP 202)
            first_resp = client.post("/api/webhook/wazuh", json=alert_payload)
            assert first_resp.status_code == 202
            first_rec_id = first_resp.json()["recommendation"]["recommendation_id"]

            # Lần 2: Gửi lại alert y hệt -> Phải phát hiện trùng (HTTP 200)
            second_resp = client.post("/api/webhook/wazuh", json=alert_payload)
            assert second_resp.status_code == 200
            second_data = second_resp.json()
            assert second_data["status"] == "DUPLICATE"
            assert second_data["recommendation"]["recommendation_id"] == first_rec_id

            # Kiểm tra cơ sở dữ liệu: Chỉ tồn tại DUY NHẤT 1 bản ghi
            recs = store.list_recommendations()
            matching = [r for r in recs if r["alert_id"] == "sqli-idempotent-005"]
            assert len(matching) == 1


# -------------------------------------------------------------------------
# Test Case 6: Recommendation survives restarting RecommendationStore
# -------------------------------------------------------------------------
def test_recommendation_survives_restarting_store(isolated_env):
    service, store, db_file = isolated_env
    alert_payload = build_wazuh_alert("sqli", event_id="sqli-persistence-006")

    with patch("soc_dashboard.server.service", service), \
         patch("soar.context_engine.query_graph_rag", return_value=("", "", [])), \
         patch("soar.ai_analyst.AIAnalyst.analyze", return_value=MagicMock(
             status="SUCCESS", confidence=0.88, alert_summary="Persistence test", attack_type="SQLI",
             to_dict=lambda: {"status": "SUCCESS"}
         )):
        with TestClient(app) as client:
            resp = client.post("/api/webhook/wazuh", json=alert_payload)
            assert resp.status_code == 202
            rec_id = resp.json()["recommendation"]["recommendation_id"]

    # Giả lập restart: Hủy store cũ, tạo mới một RecommendationStore trỏ vào cùng file SQLite
    del store
    new_store = RecommendationStore(db_path=db_file)

    persisted_rec = new_store.get_recommendation(rec_id)
    assert persisted_rec is not None
    assert persisted_rec["recommendation_id"] == rec_id
    assert persisted_rec["alert_id"] == "sqli-persistence-006"
    assert persisted_rec["source_mode"] == "simulation"


# -------------------------------------------------------------------------
# Test Case 7: Controlled fallback when Neo4j and Gemini fail / offline
# -------------------------------------------------------------------------
def test_controlled_fallback_when_live_enrichment_fails(isolated_env, mock_neo4j_driver):
    service, _, _ = isolated_env
    # Neo4j "unreachable" được mô phỏng bằng driver giả (trước đây test này tạo driver thật tới Neo4j cloud).
    from neo4j.exceptions import ServiceUnavailable
    mock_neo4j_driver(error=ServiceUnavailable("mock: Neo4j Aura unreachable"))
    alert_payload = build_wazuh_alert("sqli", event_id="sqli-fallback-007")
    alert_payload["source_mode"] = "live"
    service.orchestrator.live_enrichment_enabled = True

    # Giả lập Neo4j ném lỗi kết nối mạng và Gemini timeout cho một alert live.
    with patch("soc_dashboard.server.service", service), \
         patch("soar.orchestrator.config_manager.get_config") as get_config, \
         patch("soar.context_engine.ContextEngine.enrich", side_effect=ConnectionError("Neo4j Aura unreachable")), \
         patch("soar.ai_analyst.AIAnalyst.analyze", side_effect=TimeoutError("Gemini API call timed out")):
        get_config.return_value.neo4j_kb.live_traversal_enabled = True
        # 4N.40: "live" chỉ được chấp nhận từ request đã xác thực (provenance) -> test cấu hình token webhook.
        with patch.dict(os.environ, {"SOAR_WEBHOOK_TOKEN": "phase1-live-token"}), TestClient(app) as client:
            resp = client.post("/api/webhook/wazuh", json=alert_payload,
                               headers={"X-SOAR-Webhook-Token": "phase1-live-token"})

    # Hệ thống KHÔNG được làm mất alert, vẫn phải phản hồi và tạo recommendation dựa trên Rule Engine
    assert resp.status_code == 202
    data = resp.json()
    assert data["status"] == "ACCEPTED"
    rec = data["recommendation"]
    assert rec is not None
    assert rec["alert_id"] == "sqli-fallback-007"
    assert rec["severity"] in ("CRITICAL", "HIGH")
    assert len(rec["proposed_actions"]) > 0

    # Kiểm tra log lỗi trong orchestration stages
    orch = data["orchestration"]
    assert any("error" in err.lower() for err in orch.get("errors", []))


# -------------------------------------------------------------------------
# Test Case 8: Advisory Mode: All proposed actions have executed=False
# -------------------------------------------------------------------------
def test_advisory_mode_enforces_unexecuted_actions(isolated_env):
    service, _, _ = isolated_env
    # Kịch bản LFI với IP ngoài -> thường gợi ý BLOCK
    lfi_payload = build_wazuh_alert("lfi", event_id="lfi-advisory-008")
    # Kịch bản Command Injection -> thường gợi ý KILL hoặc BLOCK
    cmd_payload = build_wazuh_alert("command_injection", event_id="cmd-advisory-008")

    with patch("soc_dashboard.server.service", service), \
         patch("soar.context_engine.query_graph_rag", return_value=("", "", [])), \
         patch("soar.ai_analyst.AIAnalyst.analyze", return_value=MagicMock(
             status="SUCCESS", confidence=0.9, alert_summary="Advisory test", attack_type="WEB_ATTACK",
             to_dict=lambda: {"status": "SUCCESS"}
         )):
        with TestClient(app) as client:
            resp_lfi = client.post("/api/webhook/wazuh", json=lfi_payload)
            resp_cmd = client.post("/api/webhook/wazuh", json=cmd_payload)

    assert resp_lfi.status_code == 202
    assert resp_cmd.status_code == 202

    for resp in (resp_lfi, resp_cmd):
        rec = resp.json()["recommendation"]
        assert len(rec["proposed_actions"]) > 0
        for act in rec["proposed_actions"]:
            assert act["executed"] is False, f"Action {act['action']} must not be executed in Advisory mode!"
            assert act["status"] == "RECOMMENDED_ONLY"


# -------------------------------------------------------------------------
# Test Case 9: Recommendation status updates (SOC1 Analyst review)
# -------------------------------------------------------------------------
def test_recommendation_status_lifecycle(isolated_env):
    service, store, _ = isolated_env
    alert_payload = build_wazuh_alert("sqli", event_id="sqli-status-009")

    with patch("soc_dashboard.server.service", service), \
         patch("soar.context_engine.query_graph_rag", return_value=("", "", [])), \
         patch("soar.ai_analyst.AIAnalyst.analyze", return_value=MagicMock(
             status="SUCCESS", confidence=0.88, alert_summary="Status test", attack_type="SQLI",
             to_dict=lambda: {"status": "SUCCESS"}
         )):
        with TestClient(app) as client:
            login_client(client, "soc_l2")
            resp = client.post("/api/webhook/wazuh", json=alert_payload)
            rec_id = resp.json()["recommendation"]["recommendation_id"]

            # Cập nhật thành ACKNOWLEDGED
            patch_resp = client.patch(
                f"/api/v1/recommendations/{rec_id}/status",
                json={"status": "ACKNOWLEDGED", "reviewed_by": "analyst_alice", "decision_note": "Bắt đầu điều tra"}
            )
            assert patch_resp.status_code == 200
            updated = patch_resp.json()
            assert updated["status"] == "ACKNOWLEDGED"
            assert updated["analyst_review"]["reviewed_by"] == "soc_l2"  # F-04: authenticated identity, not the body value
            assert updated["analyst_review"]["decision_note"] == "Bắt đầu điều tra"

            # Cập nhật thành RESOLVED
            patch_resp2 = client.patch(
                f"/api/v1/recommendations/{rec_id}/status",
                json={"status": "RESOLVED", "reviewed_by": "analyst_bob", "decision_note": "Đã xử lý thủ công tại firewall"}
            )
            assert patch_resp2.status_code == 200
            assert patch_resp2.json()["status"] == "RESOLVED"

            # Cập nhật với trạng thái không hợp lệ -> 400
            bad_patch = client.patch(f"/api/v1/recommendations/{rec_id}/status", json={"status": "INVALID_STATE"})
            assert bad_patch.status_code == 400
