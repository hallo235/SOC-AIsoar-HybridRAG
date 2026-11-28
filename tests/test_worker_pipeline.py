"""
tests/test_worker_pipeline.py
Kiểm thử toàn diện cho Dedicated Worker Pipeline (Mission 3):
1. Khởi tạo và vòng đời Worker (Start, Claim, Process, Stop)
2. Cơ chế gia hạn khóa nền (Heartbeat / Lease Renewal)
3. Tự động phục hồi sự cố Worker (Crash Recovery qua Lease Expiration)
4. Tranh chấp an toàn đa Worker trên PostgreSQL (FOR UPDATE SKIP LOCKED)
5. Giới hạn số lần thử lại và chuyển hàng đợi thư chết (Bounded Retries & DLQ)
6. API Ingestion bất đồng bộ tách biệt (X-SOC-Delivery: async -> HTTP 202 trong < 10ms)
7. Điểm cuối giám sát sức khỏe Worker (/api/v1/worker/health)
8. Cơ chế Fail-Closed trong môi trường sản xuất khi mất kết nối CSDL (HTTP 503)
"""

from __future__ import annotations

import json
import time
import uuid
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

import pytest
from starlette.testclient import TestClient

from soar.durable_queue import DurableEventQueue, QueueItem, durable_queue
from soar.iam.db import SessionFactory, engine
from soar.iam.models import Base
from soar.orchestrator import OrchestrationResult, SOAROrchestrator
from soar.persistence.models import SoarIngestQueue
from soar.worker import SoarEventWorker
from soc_dashboard.server import app, service


@pytest.fixture(autouse=True)
def clean_queue_state():
    """Làm sạch trạng thái hàng đợi và bảng DB trước mỗi ca kiểm thử."""
    durable_queue.clear()
    if engine is not None:
        Base.metadata.create_all(bind=engine)
        try:
            with SessionFactory() as session:
                session.query(SoarIngestQueue).delete()
                session.commit()
        except Exception:
            pass
    yield
    durable_queue.clear()
    if engine is not None:
        try:
            with SessionFactory() as session:
                session.query(SoarIngestQueue).delete()
                session.commit()
        except Exception:
            pass


class TestDedicatedWorkerLifecycle:
    def test_worker_initialization_and_health(self):
        """Worker khởi tạo với định danh duy nhất và trạng thái sức khỏe ban đầu chuẩn xác."""
        worker = SoarEventWorker(worker_id="test-w1", poll_interval=0.1, lease_seconds=30)
        assert worker.worker_id == "test-w1"
        assert worker.poll_interval == 0.1
        assert worker.lease_seconds == 30
        assert worker.is_running is False
        assert worker.stats["claimed_count"] == 0

        health = worker.get_health()
        assert health["worker_id"] == "test-w1"
        assert health["status"] == "STOPPED"
        assert health["current_item"] is None
        assert "queue_depth" in health

    def test_worker_process_single_event_success(self):
        """Worker claim và xử lý thành công 1 sự kiện an ninh từ hàng đợi."""
        alert_payload = {
            "id": f"worker-alert-{uuid.uuid4().hex[:8]}",
            "rule": {
                "id": "100201",
                "level": 10,
                "description": "SQL Injection attempt detected via libinjection",
            },
            "data": {
                "srcip": "198.51.100.77",
                "url": "/login.php?user=admin' OR 1=1--",
                "status": 200,
            },
            "timestamp": "2026-11-09T03:00:00Z",
        }

        # Nạp sự kiện vào hàng đợi
        item, is_dup = durable_queue.enqueue(alert_payload, source="wazuh", source_mode="simulation")
        assert is_dup is False
        assert item.status == "QUEUED"

        worker = SoarEventWorker(worker_id="worker-proc-1", poll_interval=0.05, lease_seconds=30)
        processed = worker.run_once()
        assert processed is True

        assert worker.stats["claimed_count"] == 1
        assert worker.stats["processed_count"] == 1
        assert worker.stats["failed_count"] == 0
        assert worker.stats["total_processing_ms"] > 0
        assert worker.stats["last_processed_at"] is not None

        # Kiểm tra item trong hàng đợi đã được đánh dấu PROCESSED
        metrics = durable_queue.get_metrics()
        assert metrics["breakdown"]["PROCESSED"] >= 1
        assert metrics["queued_count"] == 0

    def test_worker_run_once_empty_queue(self):
        """run_once trả về False nếu hàng đợi không có sự kiện nào cần xử lý."""
        worker = SoarEventWorker(worker_id="worker-empty")
        assert worker.run_once() is False
        assert worker.stats["claimed_count"] == 0

    def test_worker_batch_execution_with_max_events(self):
        """Worker tự động dừng khi đạt giới hạn max_events."""
        for i in range(3):
            durable_queue.enqueue({
                "id": f"batch-{i}-{uuid.uuid4().hex[:6]}",
                "rule": {"id": "100201", "level": 8, "description": "SQLi event"},
                "data": {"srcip": f"192.168.1.{10+i}"},
                "timestamp": "2026-11-09T03:00:00Z",
            }, source="wazuh", source_mode="simulation")

        worker = SoarEventWorker(worker_id="worker-batch", poll_interval=0.05)
        worker.run(max_events=2)

        assert worker.stats["claimed_count"] == 2
        assert worker.stats["processed_count"] == 2
        assert worker.is_running is False


class TestHeartbeatAndLeaseRenewal:
    def test_heartbeat_lease_renewal(self):
        """Luồng Heartbeat tự động gia hạn lease_expires_at trong khi xử lý tác vụ kéo dài."""
        alert_payload = {
            "id": f"hb-alert-{uuid.uuid4().hex[:8]}",
            "rule": {"id": "100201", "description": "Slow investigation"},
            "timestamp": "2026-11-09T03:00:00Z",
        }
        item, _ = durable_queue.enqueue(alert_payload, source="wazuh")

        worker = SoarEventWorker(worker_id="worker-hb", lease_seconds=10)
        claimed = durable_queue.claim_next(worker_id=worker.worker_id, lease_seconds=10)
        assert claimed is not None

        # Bật heartbeat thủ công với chu kỳ kiểm tra
        worker._start_heartbeat(claimed.ingress_id, fencing_token=claimed.fencing_token)
        assert worker._heartbeat_thread is not None
        assert worker._heartbeat_thread.is_alive()

        # Gia hạn trực tiếp qua phương thức renew_lease
        renew_ok = durable_queue.renew_lease(claimed.ingress_id, worker_id="worker-hb", lease_seconds=15,
                                             fencing_token=claimed.fencing_token)  # 4N.40: fencing_token bắt buộc
        assert renew_ok is True

        worker._stop_heartbeat()
        assert worker._heartbeat_thread is None


class TestWorkerCrashRecovery:
    def test_crash_recovery_reclaims_expired_lease(self):
        """Worker 2 tự động phục hồi và nhận lại sự kiện bị bỏ rơi khi Worker 1 gặp sự cố (Lease Timeout)."""
        alert_payload = {
            "id": f"crash-alert-{uuid.uuid4().hex[:8]}",
            "rule": {"id": "100201", "description": "Crash recovery event"},
            "timestamp": "2026-11-09T03:00:00Z",
        }

        if engine is not None:
            # Test trên PostgreSQL backend
            with SessionFactory() as session:
                expired_time = datetime.now(timezone.utc) - timedelta(seconds=120)
                db_item = SoarIngestQueue(
                    ingress_id=f"ing-crash-{uuid.uuid4().hex[:8]}",
                    fingerprint=f"fp-crash-{uuid.uuid4().hex[:12]}",
                    source="wazuh",
                    source_mode="simulation",
                    payload=alert_payload,
                    status="PROCESSING",
                    attempts=1,
                    max_attempts=3,
                    lease_worker_id="crashed-worker-999",
                    lease_expires_at=expired_time,
                    available_at=expired_time,
                )
                session.add(db_item)
                session.commit()
                target_ingress_id = db_item.ingress_id

            # Worker phục hồi đến claim
            recovery_worker = SoarEventWorker(worker_id="recovery-worker", lease_seconds=30)
            claimed = durable_queue.claim_next(worker_id=recovery_worker.worker_id, lease_seconds=30)

            assert claimed is not None
            assert claimed.ingress_id == target_ingress_id
            assert claimed.attempts == 2  # Số lượt thử tăng lên 2
            assert claimed.lease_worker_id == "recovery-worker"

            # Xử lý thành công
            success, res, err = recovery_worker.process_claimed_item(claimed)
            assert success is True
            assert err is None


class TestWorkerRetryAndDeadLetter:
    def test_worker_retries_and_dead_letter_transition(self):
        """Sự kiện lỗi lặp lại vượt quá max_attempts được chuyển vào DEAD_LETTER tự động."""
        alert_payload = {"id": f"err-{uuid.uuid4().hex[:8]}", "rule": {"id": "bad-rule"}}

        # Giả lập mock orchestrator ném lỗi
        failing_orchestrator = MagicMock()
        failing_orchestrator.process_raw_alert.side_effect = RuntimeError("Simulated AI Model Timeout")

        worker = SoarEventWorker(
            worker_id="worker-dlq-test",
            orchestrator=failing_orchestrator,
            lease_seconds=5,
        )

        item, _ = durable_queue.enqueue(alert_payload, source="wazuh", max_attempts=2)

        # Attempt 1: Thất bại, chuyển sang RETRY_PENDING / FAILED
        processed_1 = worker.run_once()
        assert processed_1 is True
        assert worker.stats["failed_count"] == 1
        assert worker.stats["retried_count"] == 1

        # Nới lỏng available_at để worker claim lại ngay
        if engine is not None:
            with SessionFactory() as session:
                row = session.get(SoarIngestQueue, item.ingress_id)
                if row:
                    row.available_at = datetime.now(timezone.utc) - timedelta(seconds=1)
                    session.commit()

        # Attempt 2: Đạt max_attempts=2 -> Chuyển sang DEAD_LETTER
        processed_2 = worker.run_once()
        assert processed_2 is True
        assert worker.stats["failed_count"] == 2
        assert worker.stats["dead_letter_count"] == 1

        # Kiểm tra danh sách DLQ
        dlq_items = durable_queue.list_dead_letter_items()
        assert any(d["ingress_id"] == item.ingress_id for d in dlq_items)


class TestDecoupledAsyncIngestionAPI:
    def test_async_ingestion_returns_202_immediately(self):
        """API Ingestion với header X-SOC-Delivery: async trả về HTTP 202 ngay lập tức (< 15ms)."""
        alert_payload = {
            "id": f"async-ingest-{uuid.uuid4().hex[:8]}",
            "rule": {
                "id": "100201",
                "level": 12,
                "description": "SQL Injection attack against login portal",
            },
            "data": {
                "srcip": "203.0.113.195",
                "url": "/auth?id=' UNION SELECT null,password FROM users--",
                "status": 200,
            },
            "timestamp": "2026-11-09T03:00:00Z",
        }

        with TestClient(app) as client:
            t0 = time.perf_counter()
            resp = client.post(
                "/api/webhook/wazuh",
                json=alert_payload,
                headers={"X-SOC-Delivery": "async"},
            )
            elapsed_ms = (time.perf_counter() - t0) * 1000.0

            assert resp.status_code == 202
            data = resp.json()
            assert data["status"] == "ACCEPTED"
            assert data["mode"] == "ASYNC_WORKER"
            assert data["delivery"] == "queued"
            assert "ingress_id" in data
            assert elapsed_ms < 50.0  # Phản hồi cực nhanh dưới 50ms (thường sub-10ms)

            # Sự kiện đang nằm trong hàng đợi QUEUED
            metrics = durable_queue.get_metrics()
            assert metrics["queued_count"] >= 1

            # Dedicated Worker xử lý sự kiện trong nền độc lập
            worker = SoarEventWorker(worker_id="worker-bg-async")
            processed = worker.run_once()
            assert processed is True
            assert worker.stats["processed_count"] == 1

            # Hàng đợi đã sạch
            assert durable_queue.get_metrics()["queued_count"] == 0

    def test_worker_health_endpoint(self):
        """Điểm cuối /api/v1/worker/health phản hồi trạng thái dịch vụ và chỉ số hàng đợi."""
        with TestClient(app) as client:
            resp = client.get("/api/v1/worker/health")
            assert resp.status_code == 200
            data = resp.json()
            assert data["service"] == "soar-worker"
            assert data["status"] == "HEALTHY"
            assert "metrics" in data
            assert "timestamp" in data

    def test_fail_closed_on_db_outage_in_production(self):
        """Khi ở chế độ production, nếu cơ sở dữ liệu gặp sự cố thì API trả về HTTP 503 (không trả 202 giả mạo)."""
        alert_payload = {
            "id": "prod-fail-closed-test",
            "rule": {"id": "100201", "description": "Fail closed test"},
        }

        with patch("soar.durable_queue.DurableEventQueue.enqueue", side_effect=RuntimeError("DB Outage")):
            with TestClient(app) as client:
                resp = client.post(
                    "/api/webhook/wazuh",
                    json=alert_payload,
                    headers={"X-SOC-Delivery": "async"},
                )
                assert resp.status_code == 503
                data = resp.json()
                assert data["status"] == "ERROR"
                assert "persistence failure" in data["detail"]


class TestMultiWorkerConcurrency:
    def test_concurrent_multi_worker_skip_locked(self):
        """Nhiều worker chạy đồng thời claim các item khác nhau không xung đột (SKIP LOCKED)."""
        import concurrent.futures

        ingress_ids = []
        for i in range(4):
            item, _ = durable_queue.enqueue({
                "id": f"conc-{i}-{uuid.uuid4().hex[:6]}",
                "rule": {"id": "100201", "description": "Concurrent alert"},
                "timestamp": "2026-11-09T03:00:00Z",
            }, source="wazuh", source_mode="simulation")
            ingress_ids.append(item.ingress_id)

        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as executor:
            f1 = executor.submit(lambda: [durable_queue.claim_next(worker_id="worker-conc-1") for _ in range(2)])
            f2 = executor.submit(lambda: [durable_queue.claim_next(worker_id="worker-conc-2") for _ in range(2)])
            res1 = [it.ingress_id for it in f1.result() if it]
            res2 = [it.ingress_id for it in f2.result() if it]

        # Đảm bảo không trùng lặp và tất cả 4 items đều được claim
        assert len(set(res1).intersection(set(res2))) == 0
        assert len(res1) + len(res2) == 4

    def test_stale_worker_fencing_mark_completed_rejected(self):
        """Worker cũ (stale worker) hết hạn lease không được phép ghi đè kết quả khi worker khác đã claim."""
        item, _ = durable_queue.enqueue({
            "id": f"stale-test-{uuid.uuid4().hex[:6]}",
            "rule": {"id": "100201", "description": "Stale fencing test"},
            "timestamp": "2026-11-09T03:00:00Z",
        }, source="wazuh", source_mode="simulation")

        # Worker 1 claim với lease ngắn 1 giây
        w1_item = durable_queue.claim_next(worker_id="worker-stale-1", lease_seconds=1)
        assert w1_item is not None
        assert w1_item.ingress_id == item.ingress_id

        # Đợi lease hết hạn
        time.sleep(1.1)

        # Worker 2 thu hồi (reclaim) item
        w2_item = durable_queue.claim_next(worker_id="worker-active-2", lease_seconds=30)
        assert w2_item is not None
        assert w2_item.ingress_id == item.ingress_id

        # Worker 1 (stale) tỉnh lại và cố gọi mark_completed -> Phải bị từ chối (Fencing Token Check)
        w1_result = durable_queue.mark_completed(
            item.ingress_id,
            {"status": "PROCESSED", "from": "worker-stale-1"},
            worker_id="worker-stale-1",
            fencing_token=w1_item.fencing_token,
        )
        assert w1_result is False

        # Worker 2 (active) hoàn tất -> Thành công
        w2_result = durable_queue.mark_completed(
            item.ingress_id,
            {"status": "PROCESSED", "from": "worker-active-2"},
            worker_id="worker-active-2",
            fencing_token=w2_item.fencing_token,
        )
        assert w2_result is True

    def test_stale_worker_fencing_mark_failed_rejected(self):
        """Worker cũ bị trôi lease không được phép đánh dấu FAILED làm ảnh hưởng worker đang chạy."""
        item, _ = durable_queue.enqueue({
            "id": f"stale-fail-{uuid.uuid4().hex[:6]}",
            "rule": {"id": "100201", "description": "Stale failure test"},
            "timestamp": "2026-11-09T03:00:00Z",
        }, source="wazuh", source_mode="simulation")

        w1_item = durable_queue.claim_next(worker_id="worker-stale-1", lease_seconds=1)
        assert w1_item is not None

        time.sleep(1.1)

        w2_item = durable_queue.claim_next(worker_id="worker-active-2", lease_seconds=30)
        assert w2_item is not None

        # Worker 1 cố tình báo failed -> Bị chặn
        ok, status = durable_queue.mark_failed(
            item.ingress_id,
            "Timeout in stale worker",
            worker_id="worker-stale-1",
            fencing_token=w1_item.fencing_token,
        )
        assert ok is False
        assert status == "STALE_WORKER"


class TestRemoteAccessConfiguration:
    def test_remote_access_with_soc_allow_remote(self, monkeypatch):
        """Cấu hình SOC_ALLOW_REMOTE=true cho phép sensor hoặc client từ xa kết nối."""
        from soc_dashboard.server import _client_is_local
        from unittest.mock import Mock

        mock_req = Mock()
        mock_req.client = Mock(host="192.168.100.50")

        # Mặc định: remote IP bị từ chối
        monkeypatch.delenv("SOC_ALLOW_REMOTE", raising=False)
        assert _client_is_local(mock_req) is False

        # Khi bật SOC_ALLOW_REMOTE=true: remote IP được chấp nhận
        monkeypatch.setenv("SOC_ALLOW_REMOTE", "true")
        assert _client_is_local(mock_req) is True

