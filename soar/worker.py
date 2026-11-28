"""
soar/worker.py
Tiến trình Worker chuyên biệt xử lý hàng đợi sự kiện an ninh SOAR (Dedicated Event Worker).
Chạy độc lập với API Server để tách biệt quy trình nạp telemetry (Ingestion) khỏi quy trình
điều tra nặng (Rule Engine, Playbook Engine, Hybrid RAG, AI Analyst).

Hỗ trợ:
- Tranh chấp khóa phân tán an toàn nhiều worker (SELECT ... FOR UPDATE SKIP LOCKED)
- Tự động thu hồi sự cố (Crash Recovery qua Lease Timeout)
- Gia hạn khóa nền (Heartbeat / Lease Renewal) cho các tác vụ phân tích kéo dài
- Thử lại có kiểm soát (Bounded Retries & Exponential Backoff)
- Cách ly lỗi (Dead-Letter Queue - DLQ)
- Tắt an toàn (Graceful Shutdown khi nhận SIGINT / SIGTERM)
- Khởi chạy dòng lệnh độc lập: python -m soar.worker
"""

from __future__ import annotations

import argparse
import logging
import os
import signal
import sys
import threading
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from soar.durable_queue import QueueItem, durable_queue, is_production_mode
from soar.iam.db import check_database_connection, engine
from soar.orchestrator import OrchestrationResult, SOAROrchestrator

logger = logging.getLogger("soar.worker")


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


class SoarEventWorker:
    """
    Worker xử lý sự kiện an ninh SOAR độc lập.
    Đọc từ PostgreSQL soar_ingest_queue và thực thi điều tra Hybrid RAG + AI Analyst.
    """

    def __init__(
        self,
        worker_id: Optional[str] = None,
        poll_interval: float = 0.5,
        lease_seconds: int = 60,
        orchestrator: Optional[SOAROrchestrator] = None,
        require_db: bool = False,
        force_process: bool = False,
    ) -> None:
        self.worker_id = worker_id or f"worker-{uuid.uuid4().hex[:8]}"
        self.poll_interval = max(0.05, poll_interval)
        self.lease_seconds = max(10, lease_seconds)
        self.orchestrator = orchestrator or SOAROrchestrator()
        self.require_db = require_db or is_production_mode()
        self.force_process = force_process

        self.is_running = False
        self.current_item: Optional[QueueItem] = None
        self._heartbeat_stop_event = threading.Event()
        self._heartbeat_thread: Optional[threading.Thread] = None

        # Chỉ số vận hành của worker
        self.stats: Dict[str, Any] = {
            "worker_id": self.worker_id,
            "started_at": utc_now_iso(),
            "claimed_count": 0,
            "processed_count": 0,
            "duplicate_count": 0,
            "failed_count": 0,
            "retried_count": 0,
            "dead_letter_count": 0,
            "last_heartbeat_at": None,
            "last_processed_at": None,
            "total_processing_ms": 0.0,
        }

    def validate_connection(self) -> bool:
        """Kiểm tra kết nối tới cơ sở dữ liệu quan hệ."""
        try:
            status = check_database_connection()
            logger.info("Worker %s connected to database: %s", self.worker_id, status)
            return True
        except Exception as exc:
            if self.require_db:
                logger.critical(
                    "Worker %s: Database connection failed in production mode: %s",
                    self.worker_id,
                    exc,
                )
                raise RuntimeError(f"Worker database connection failed: {exc}") from exc
            logger.warning("Worker %s: Database connection unavailable (%s); using fallback mode", self.worker_id, exc)
            return False

    def _start_heartbeat(self, ingress_id: str, fencing_token: Optional[int] = None) -> None:
        """Khởi động luồng gia hạn khóa (Lease Renewal Heartbeat) trong khi phân tích."""
        self._heartbeat_stop_event.clear()
        interval = max(5.0, self.lease_seconds / 3.0)

        def _heartbeat_loop():
            while not self._heartbeat_stop_event.wait(interval):
                try:
                    renewed = durable_queue.renew_lease(
                        ingress_id=ingress_id,
                        worker_id=self.worker_id,
                        lease_seconds=self.lease_seconds,
                        fencing_token=fencing_token,
                    )
                    if renewed:
                        self.stats["last_heartbeat_at"] = utc_now_iso()
                        logger.debug("Worker %s renewed lease for %s (fence=%s)", self.worker_id, ingress_id, fencing_token)
                except Exception as exc:
                    logger.warning("Worker %s heartbeat error for %s: %s", self.worker_id, ingress_id, exc)

        self._heartbeat_thread = threading.Thread(target=_heartbeat_loop, daemon=True, name=f"hb-{ingress_id}")
        self._heartbeat_thread.start()

    def _stop_heartbeat(self) -> None:
        """Dừng luồng gia hạn khóa."""
        self._heartbeat_stop_event.set()
        if self._heartbeat_thread and self._heartbeat_thread.is_alive():
            self._heartbeat_thread.join(timeout=1.0)
        self._heartbeat_thread = None

    def process_claimed_item(self, item: QueueItem) -> Tuple[bool, Optional[OrchestrationResult], Optional[str]]:
        """
        Thực thi quy trình điều tra an ninh cho sự kiện đã claim được:
        1. Bật heartbeat gia hạn khóa.
        2. Chạy pipeline Orchestrator (Rule Match, RAG, AI Analyst, Cases).
        3. Cập nhật trạng thái kết quả (PROCESSED, FAILED, DEAD_LETTER).
        """
        self.current_item = item
        self.stats["claimed_count"] += 1
        t_start = time.perf_counter()

        logger.info(
            "Worker %s: Processing ingress_id=%s (attempt %d/%d, source=%s)",
            self.worker_id,
            item.ingress_id,
            item.attempts,
            item.max_attempts,
            item.source,
        )

        fence_tok = getattr(item, "fencing_token", None)
        self._start_heartbeat(item.ingress_id, fencing_token=fence_tok)
        try:
            is_mock_flag = item.source_mode != "live"
            res: OrchestrationResult = self.orchestrator.process_raw_alert(
                item.payload,
                source=item.source,
                is_mock=is_mock_flag,
                force=self.force_process,
            )

            res_summary = {
                "status": res.status,
                "event_id": res.event_id,
                "trace_id": res.trace_id,
                "rule_decision": res.rule_decision.get("rule_id") if res.rule_decision else None,
                "recommendation_id": res.recommendation.get("recommendation_id") if res.recommendation else None,
            }

            if res.status == "ERROR":
                err_text = "; ".join(res.errors) if res.errors else "Orchestrator returned ERROR"
                ok_failed, final_st = durable_queue.mark_failed(
                    item.ingress_id,
                    err_text,
                    worker_id=self.worker_id,
                    fencing_token=fence_tok,
                )
                if not ok_failed:
                    logger.warning("Worker %s: Stale worker lease lost for %s during error handling", self.worker_id, item.ingress_id)
                    self.stats["stale_fence_count"] = self.stats.get("stale_fence_count", 0) + 1
                    return False, res, "LEASE_LOST_STALE_WORKER"
                self.stats["failed_count"] += 1
                if final_st == "DEAD_LETTER":
                    self.stats["dead_letter_count"] += 1
                else:
                    self.stats["retried_count"] += 1
                logger.warning("Worker %s: Event %s failed (%s)", self.worker_id, item.ingress_id, final_st)
                return False, res, err_text

            ok_completed = durable_queue.mark_completed(
                item.ingress_id,
                res_summary,
                worker_id=self.worker_id,
                fencing_token=fence_tok,
            )
            if not ok_completed:
                logger.warning(
                    "Worker %s: Lease expired during execution for ingress_id=%s (claimed by another worker); discard finalization.",
                    self.worker_id,
                    item.ingress_id,
                )
                self.stats["stale_fence_count"] = self.stats.get("stale_fence_count", 0) + 1
                return False, res, "LEASE_EXPIRED_STALE_WORKER"

            if res.status == "DUPLICATE":
                self.stats["duplicate_count"] += 1
            self.stats["processed_count"] += 1

            duration_ms = (time.perf_counter() - t_start) * 1000.0
            self.stats["total_processing_ms"] += duration_ms
            self.stats["last_processed_at"] = utc_now_iso()

            logger.info(
                "Worker %s: Successfully processed ingress_id=%s in %.1fms (status=%s)",
                self.worker_id,
                item.ingress_id,
                duration_ms,
                res.status,
            )
            return True, res, None

        except Exception as exc:
            duration_ms = (time.perf_counter() - t_start) * 1000.0
            err_text = f"{type(exc).__name__}: {str(exc)}"
            logger.error(
                "Worker %s: Exception processing ingress_id=%s after %.1fms: %s",
                self.worker_id,
                item.ingress_id,
                duration_ms,
                err_text,
                exc_info=True,
            )
            ok_failed, final_st = durable_queue.mark_failed(
                item.ingress_id,
                err_text,
                worker_id=self.worker_id,
                fencing_token=fence_tok,
            )
            if not ok_failed:
                logger.warning("Worker %s: Stale worker lease lost for %s during exception handling", self.worker_id, item.ingress_id)
                self.stats["stale_fence_count"] = self.stats.get("stale_fence_count", 0) + 1
                return False, None, "LEASE_LOST_STALE_WORKER"
            self.stats["failed_count"] += 1
            if final_st == "DEAD_LETTER":
                self.stats["dead_letter_count"] += 1
            else:
                self.stats["retried_count"] += 1
            return False, None, err_text

        finally:
            self._stop_heartbeat()
            self.current_item = None

    def run_once(self) -> bool:
        """
        Thực hiện một chu kỳ kiểm tra và xử lý 1 sự kiện.
        Returns True nếu có sự kiện được xử lý, False nếu hàng đợi rỗng.
        """
        item = durable_queue.claim_next(worker_id=self.worker_id, lease_seconds=self.lease_seconds)
        if not item:
            return False

        self.process_claimed_item(item)
        return True

    def run(self, max_events: Optional[int] = None) -> None:
        """
        Vòng lặp chính của Dedicated Worker.
        Liên tục claim và xử lý sự kiện cho đến khi nhận tín hiệu dừng hoặc đạt max_events.
        """
        self.validate_connection()
        self.is_running = True
        logger.info(
            "Worker %s started (poll_interval=%.2fs, lease=%ds)",
            self.worker_id,
            self.poll_interval,
            self.lease_seconds,
        )

        events_processed = 0
        try:
            while self.is_running:
                processed = self.run_once()
                if processed:
                    events_processed += 1
                    if max_events is not None and events_processed >= max_events:
                        logger.info("Worker %s reached max_events (%d), stopping.", self.worker_id, max_events)
                        break
                else:
                    time.sleep(self.poll_interval)
        except KeyboardInterrupt:
            logger.info("Worker %s received KeyboardInterrupt", self.worker_id)
        finally:
            self.stop()

    def stop(self) -> None:
        """Tắt an toàn worker (Graceful Shutdown)."""
        if not self.is_running:
            return
        logger.info("Worker %s shutting down gracefully...", self.worker_id)
        self.is_running = False
        self._stop_heartbeat()
        logger.info("Worker %s stopped. Final stats: %s", self.worker_id, self.stats)

    def get_health(self) -> Dict[str, Any]:
        """Báo cáo chỉ số sức khỏe của worker (Worker Health Observability)."""
        metrics = durable_queue.get_metrics()
        return {
            "worker_id": self.worker_id,
            "status": "RUNNING" if self.is_running else "STOPPED",
            "current_item": self.current_item.ingress_id if self.current_item else None,
            "stats": dict(self.stats),
            "queue_depth": metrics.get("queued_count", 0),
            "dead_letter_count": metrics.get("dead_letter_count", 0),
            "in_flight_count": metrics.get("in_flight_count", 0),
            "backend": metrics.get("backend", "unknown"),
        }


def run_worker_cli():
    """Hàm khởi chạy qua giao diện dòng lệnh: python -m soar.worker"""
    parser = argparse.ArgumentParser(description="SOAR Dedicated Background Event Worker")
    parser.add_argument("--worker-id", type=str, default=None, help="Custom Worker ID")
    parser.add_argument("--poll-interval", type=float, default=0.5, help="Queue polling interval in seconds")
    parser.add_argument("--lease-seconds", type=int, default=60, help="Worker lease timeout in seconds")
    parser.add_argument("--max-events", type=int, default=None, help="Stop after processing N events")
    parser.add_argument("--once", action="store_true", help="Process available items and exit immediately")
    parser.add_argument("--require-db", action="store_true", help="Fail closed if database is unavailable")

    args = parser.parse_args()

    # Cấu hình logging
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] [%(name)s] %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )

    worker = SoarEventWorker(
        worker_id=args.worker_id,
        poll_interval=args.poll_interval,
        lease_seconds=args.lease_seconds,
        require_db=args.require_db,
    )

    # Đăng ký xử lý tín hiệu hệ thống
    def _sig_handler(signum, frame):
        logger.info("Signal %d received, stopping worker...", signum)
        worker.stop()

    signal.signal(signal.SIGINT, _sig_handler)
    signal.signal(signal.SIGTERM, _sig_handler)

    if args.once:
        worker.validate_connection()
        logger.info("Executing worker in --once batch mode")
        while worker.run_once():
            pass
        worker.stop()
    else:
        worker.run(max_events=args.max_events)


if __name__ == "__main__":
    run_worker_cli()
