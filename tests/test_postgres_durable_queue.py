"""
tests/test_postgres_durable_queue.py
Kiểm thử nâng cao cho Hàng đợi sự kiện bền vững PostgreSQL (PostgreSQL-backed Durable Queue):
- Tính bền vững qua khởi động lại ứng dụng (Persistence across restarts)
- Khóa hàng an toàn phân tán (FOR UPDATE SKIP LOCKED)
- Phục hồi khi worker bị sự cố (Worker Lease Timeout & Crash Recovery)
- Khả năng xử lý cạnh tranh và chống trùng lặp (Concurrency & Idempotency)
- Hợp đồng HTTP 202 và chỉ số giám sát hàng đợi (HTTP 202 Contract & Observability)
"""

from __future__ import annotations

import time
import uuid
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import select

from soar.durable_queue import DurableEventQueue, compute_payload_fingerprint
from soar.iam.db import SessionFactory, engine
from soar.iam.models import Base
from soar.persistence.models import SoarIngestQueue


@pytest.fixture
def clean_postgres_queue():
    """Tạo bảng và làm sạch bảng soar_ingest_queue trước và sau test."""
    Base.metadata.create_all(bind=engine)
    try:
        with SessionFactory() as session:
            session.query(SoarIngestQueue).delete()
            session.commit()
    except Exception:
        pass
    yield
    try:
        with SessionFactory() as session:
            session.query(SoarIngestQueue).delete()
            session.commit()
    except Exception:
        pass


@pytest.mark.skipif(engine is None, reason="Database engine not configured")
class TestPostgresDurableQueue:
    def test_persistence_across_simulated_restart(self, clean_postgres_queue):
        """Kiểm tra: Sự kiện được nạp ở phiên A vẫn tồn tại và xử lý được ở phiên B sau restart."""
        queue_instance_a = DurableEventQueue(prefer_db=True)
        payload = {
            "id": f"event-restart-{uuid.uuid4().hex[:8]}",
            "source_type": "wazuh",
            "rule": {"id": "100210", "description": "ModSecurity anomaly score exceeded"},
            "timestamp": "2026-11-09T02:00:00Z",
        }

        # Nạp sự kiện ở instance A
        item_a, is_dup_a = queue_instance_a.enqueue(payload, source="wazuh")
        assert is_dup_a is False
        assert item_a.status == "QUEUED"

        # Mô phỏng khởi động lại hoàn toàn ứng dụng (Instance B mới hoàn toàn, bộ nhớ RAM rỗng)
        queue_instance_b = DurableEventQueue(prefer_db=True)
        assert len(queue_instance_b._items) == 0  # RAM instance B rỗng

        # Instance B nhận và xử lý sự kiện trực tiếp từ PostgreSQL
        claimed_item = queue_instance_b.claim_next(worker_id="worker-restart-b")
        assert claimed_item is not None
        assert claimed_item.ingress_id == item_a.ingress_id
        assert claimed_item.status == "PROCESSING"

        # Xử lý thành công
        def dummy_handler(p):
            return {"status": "SUCCESS", "event_id": p["id"]}

        # 4N.40: item đang được worker-restart-b giữ lease -> process_sync KHÔNG được chiếm lease (trước đây ghi đè).
        ok_sync, _res, err_sync = queue_instance_b.process_sync(claimed_item.ingress_id, dummy_handler)
        assert ok_sync is False and err_sync == "LEASE_HELD_BY_OTHER_WORKER"
        # Chủ lease hoàn tất bằng fencing token của mình
        ok = queue_instance_b.mark_completed(
            claimed_item.ingress_id, dummy_handler(claimed_item.payload),
            worker_id="worker-restart-b", fencing_token=claimed_item.fencing_token,
        )
        assert ok is True

        # Kiểm tra trạng thái đã cập nhật bền vững trong PostgreSQL
        with SessionFactory() as session:
            db_row = session.get(SoarIngestQueue, item_a.ingress_id)
            assert db_row is not None
            assert db_row.status == "PROCESSED"
            assert db_row.result_summary["status"] == "SUCCESS"

    def test_worker_lease_timeout_crash_recovery(self, clean_postgres_queue):
        """Kiểm tra: Khi worker 1 nhận item rồi bị crash (quá hạn lease), worker 2 tự động thu hồi và xử lý."""
        queue = DurableEventQueue(prefer_db=True)
        payload = {
            "id": f"event-crash-{uuid.uuid4().hex[:8]}",
            "rule": {"id": "100201", "description": "SQL injection detected"},
        }
        item, _ = queue.enqueue(payload)

        # Worker 1 claim item
        w1_item = queue.claim_next(worker_id="worker-crashed", lease_seconds=10)
        assert w1_item is not None
        assert w1_item.ingress_id == item.ingress_id
        assert w1_item.status == "PROCESSING"

        # Hiện tại lease chưa hết hạn -> Worker 2 không thể claim
        w2_item_early = queue.claim_next(worker_id="worker-survivor")
        assert w2_item_early is None

        # Mô phỏng thời gian trôi qua, lease của worker-crashed hết hạn (giả lập cập nhật DB lease_expires_at)
        expired_time = datetime.now(timezone.utc) - timedelta(seconds=1)
        with SessionFactory() as session:
            row = session.get(SoarIngestQueue, item.ingress_id)
            row.lease_expires_at = expired_time
            session.commit()

        # Worker 2 bây giờ tự động thu hồi item bị bỏ rơi (Crash Recovery)
        w2_item = queue.claim_next(worker_id="worker-survivor", lease_seconds=30)
        assert w2_item is not None
        assert w2_item.ingress_id == item.ingress_id
        assert w2_item.status == "PROCESSING"
        assert w2_item.attempts == 2  # Số lần thử đã tăng lên 2

    def test_idempotent_duplicate_suppression(self, clean_postgres_queue):
        """Kiểm tra: Nạp lặp lại payload cùng fingerprint trả về đúng item cũ và cờ duplicate."""
        queue = DurableEventQueue(prefer_db=True)
        payload = {
            "id": "event-unique-999",
            "rule": {"id": "100204", "description": "XSS attack payload"},
            "client_ip": "192.168.1.100",
        }

        item1, dup1 = queue.enqueue(payload)
        assert dup1 is False

        # Lần nạp thứ 2 với cùng nội dung
        item2, dup2 = queue.enqueue(payload)
        assert dup2 is True
        assert item2.ingress_id == item1.ingress_id

        # Chỉ có đúng 1 bản ghi duy nhất trong PostgreSQL
        with SessionFactory() as session:
            rows = session.scalars(
                select(SoarIngestQueue).where(
                    SoarIngestQueue.fingerprint == compute_payload_fingerprint(payload)
                )
            ).all()
            assert len(rows) == 1

    def test_queue_metrics_and_oldest_age(self, clean_postgres_queue):
        """Kiểm tra chỉ số vận hành queue và tính tuổi của sự kiện chờ lâu nhất."""
        queue = DurableEventQueue(prefer_db=True)
        p1 = {"id": "event-metric-1", "val": 1}
        p2 = {"id": "event-metric-2", "val": 2}

        i1, _ = queue.enqueue(p1)
        time.sleep(0.05)
        i2, _ = queue.enqueue(p2)

        metrics = queue.get_metrics()
        assert metrics["total_items"] >= 2
        assert metrics["queued_count"] >= 2
        assert metrics["oldest_pending_age_seconds"] >= 0.05
