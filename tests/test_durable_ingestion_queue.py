"""
tests/test_durable_ingestion_queue.py
Kiểm thử hàng đợi sự kiện bền vững (Durable Event Queue), cơ chế chống trùng lặp (Idempotency),
quản lý lần thử lại (Bounded Retries), Dead-Letter Queue (DLQ) và API giám sát (Phase 4).
"""

import pytest
from starlette.testclient import TestClient

from soar.durable_queue import DurableEventQueue, durable_queue
from soc_dashboard.server import app


@pytest.fixture(autouse=True)
def clean_queue():
    """Làm sạch hàng đợi trước và sau mỗi test."""
    durable_queue.clear()
    yield
    durable_queue.clear()


class TestDurableQueueCore:
    def test_enqueue_and_duplicate_detection(self):
        queue = DurableEventQueue(capacity=100)
        payload = {
            "id": "alert-test-001",
            "rule": {"id": "100201", "description": "SQL Injection attempt"},
            "timestamp": "2026-11-09T01:00:00Z",
        }

        # 1. Enqueue lần đầu
        item1, is_dup1 = queue.enqueue(payload, source="wazuh")
        assert is_dup1 is False
        assert item1.status == "QUEUED"
        assert item1.attempts == 0
        assert len(item1.fingerprint) == 64

        # 2. Enqueue lần 2 cùng nội dung -> Phát hiện duplicate
        item2, is_dup2 = queue.enqueue(payload, source="wazuh")
        assert is_dup2 is True
        assert item2.ingress_id == item1.ingress_id

    def test_processing_success(self):
        queue = DurableEventQueue(capacity=100)
        payload = {"id": "alert-ok-1", "rule": {"id": "100202"}}
        item, _ = queue.enqueue(payload)

        def mock_handler(data):
            return {"status": "SUCCESS", "event_id": data["id"]}

        ok, res, err = queue.process_sync(item.ingress_id, mock_handler)
        assert ok is True
        assert err is None
        assert res["status"] == "SUCCESS"
        assert item.status == "PROCESSED"
        assert item.attempts == 1

    def test_retries_and_dead_letter_transition(self):
        queue = DurableEventQueue(capacity=100)
        payload = {"id": "alert-fail-1", "rule": {"id": "100203"}}
        item, _ = queue.enqueue(payload, max_attempts=2)

        def failing_handler(data):
            raise RuntimeError("Backend connection timed out")

        # Lần 1: Thất bại, chuyển FAILED (chưa vượt quá max_attempts=2)
        ok1, res1, err1 = queue.process_sync(item.ingress_id, failing_handler)
        assert ok1 is False
        assert item.status == "FAILED"
        assert item.attempts == 1

        # Lần 2: Thất bại lần 2 -> Đạt max_attempts=2 -> Chuyển DEAD_LETTER
        ok2, res2, err2 = queue.process_sync(item.ingress_id, failing_handler)
        assert ok2 is False
        assert item.status == "DEAD_LETTER"
        assert item.attempts == 2
        assert "RuntimeError" in item.error

        # Kiểm tra xuất hiện trong danh sách DLQ
        dlq_list = queue.list_dead_letter_items()
        assert len(dlq_list) == 1
        assert dlq_list[0]["ingress_id"] == item.ingress_id

        # Kiểm tra replay thành công khi lỗi được khắc phục
        def fixed_handler(data):
            return {"status": "RECOVERED"}

        ok3, res3, err3 = queue.replay_dead_letter(item.ingress_id, fixed_handler)
        assert ok3 is True
        assert item.status == "PROCESSED"
        assert len(queue.list_dead_letter_items()) == 0


class TestIngestionAPIIntegration:
    def test_webhook_with_durable_queue_and_metrics(self):
        client = TestClient(app, raise_server_exceptions=False)
        login_client(client, "soc_l2")

        alert_payload = {
            "id": "wh-durable-001",
            "rule": {"id": "100201", "description": "WAF: SQL Injection detected in request uri"},
            "decoder": {"name": "web-accesslog"},
            "location": "/var/log/nginx/access.log",
            "data": {"srcip": "192.168.1.100", "url": "/search?q=' OR 1=1--"},
            "timestamp": "2026-11-09T01:30:00.000+0000",
        }

        # 1. Gửi alert qua webhook
        resp = client.post("/api/webhook/wazuh", json=alert_payload)
        assert resp.status_code == 202
        body = resp.json()
        assert body["status"] == "ACCEPTED"
        assert "ingress_id" in body

        # 2. Kiểm tra chỉ số giám sát hàng đợi
        metrics_resp = client.get("/api/v1/ingest/queue/metrics")
        assert metrics_resp.status_code == 200
        metrics = metrics_resp.json()
        assert metrics["total_items"] >= 1
        assert metrics["breakdown"]["PROCESSED"] >= 1

        # 3. Gửi lại cùng alert -> Idempotent DUPLICATE
        dup_resp = client.post("/api/webhook/wazuh", json=alert_payload)
        assert dup_resp.status_code == 200
        dup_body = dup_resp.json()
        assert dup_body["status"] == "DUPLICATE"


import os
from iam_test_support import TEST_IAM_USERS
from iam_test_support import login_client  # strict IAM (production mode) needs a session


class TestDLQSecurityAndReplayAuthorization:
    def test_dlq_endpoints_require_authentication(self, test_iam_accounts):
        old_strict = os.environ.get("SOC_IAM_STRICT")
        os.environ["SOC_IAM_STRICT"] = "true"
        try:
            client = TestClient(app, raise_server_exceptions=False)
            # Unauthenticated DLQ list
            r_list = client.get("/api/v1/ingest/queue/dlq")
            assert r_list.status_code == 401

            # Unauthenticated DLQ replay
            r_replay = client.post("/api/v1/ingest/queue/dlq/fake-ingress-id/replay")
            assert r_replay.status_code == 401
        finally:
            if old_strict is None:
                os.environ.pop("SOC_IAM_STRICT", None)
            else:
                os.environ["SOC_IAM_STRICT"] = old_strict

    def test_dlq_replay_junior_analyst_forbidden(self, test_iam_accounts):
        old_strict = os.environ.get("SOC_IAM_STRICT")
        os.environ["SOC_IAM_STRICT"] = "true"
        try:
            client = TestClient(app, raise_server_exceptions=False)
            cred = TEST_IAM_USERS["analyst1"]
            resp = client.post("/api/v1/auth/login", json={"username": cred["username"], "password": cred["password"]})
            assert resp.status_code == 200
            token = resp.json()["token"]

            # Analyst has alert.view, so DLQ list succeeds
            r_list = client.get("/api/v1/ingest/queue/dlq", headers={"Authorization": f"Bearer {token}"})
            assert r_list.status_code == 200

            # Analyst lacks ingest.dlq.replay, so replay is forbidden (HTTP 403)
            r_replay = client.post("/api/v1/ingest/queue/dlq/fake-ingress-id/replay", headers={"Authorization": f"Bearer {token}"})
            assert r_replay.status_code == 403
        finally:
            if old_strict is None:
                os.environ.pop("SOC_IAM_STRICT", None)
            else:
                os.environ["SOC_IAM_STRICT"] = old_strict

    def test_dlq_replay_admin_authorized_and_audited(self, test_iam_accounts):
        old_strict = os.environ.get("SOC_IAM_STRICT")
        os.environ["SOC_IAM_STRICT"] = "true"
        try:
            client = TestClient(app, raise_server_exceptions=False)
            # 1. Enqueue a failing item that transitions to DEAD_LETTER
            item, _ = durable_queue.enqueue({"id": "dlq-target-001", "rule": {"id": "100999"}}, max_attempts=1)
            def failing_handler(data):
                raise RuntimeError("Unrecoverable parser failure")
            durable_queue.process_sync(item.ingress_id, failing_handler)
            assert item.status == "DEAD_LETTER"

            # 2. Login as admin (has ingest.dlq.replay)
            cred = TEST_IAM_USERS["admin"]
            resp = client.post("/api/v1/auth/login", json={"username": cred["username"], "password": cred["password"]})
            assert resp.status_code == 200
            token = resp.json()["token"]

            # 3. Admin replays DLQ item
            r_replay = client.post(f"/api/v1/ingest/queue/dlq/{item.ingress_id}/replay", headers={"Authorization": f"Bearer {token}"})
            assert r_replay.status_code == 200
            assert r_replay.json()["status"] == "REPLAYED"

            # 4. Verify item moved out of DLQ
            assert durable_queue.get_item(item.ingress_id).status == "QUEUED"
        finally:
            if old_strict is None:
                os.environ.pop("SOC_IAM_STRICT", None)
            else:
                os.environ["SOC_IAM_STRICT"] = old_strict
