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
from typing import Any, Callable, Dict, List, Optional, Tuple

from soar.durable_queue import QueueItem, durable_queue, is_production_mode
from soar.iam.db import check_database_connection, engine  # noqa: F401  (re-exported)
from soar.orchestrator import OrchestrationResult, SOAROrchestrator

logger = logging.getLogger("soar.worker")

# WQ-01 (2026-12-07, ADR-68): the heartbeat renews the lease for as long as the handler runs, so one hung outbound call
# (Neo4j, Gemini, Wazuh API...) held the queue head forever and every later alert waited (VM: 11+ min behind one item).
# A handler that runs longer than this is abandoned: the item is marked FAILED (retried later, DEAD_LETTER after
# max_attempts) and the worker moves on. The abandoned thread is a daemon; its late result is discarded (fenced).
DEFAULT_MAX_PROCESSING_SECONDS = 300
MIN_MAX_PROCESSING_SECONDS = 10


class ProcessingTimeout(RuntimeError):
    """The orchestrator did not return within the worker's processing deadline."""


def max_processing_seconds() -> float:
    raw = os.getenv("SOAR_WORKER_MAX_PROCESSING_SECONDS", "")
    try:
        value = float(raw) if raw.strip() else DEFAULT_MAX_PROCESSING_SECONDS
    except ValueError:
        value = DEFAULT_MAX_PROCESSING_SECONDS
    return max(MIN_MAX_PROCESSING_SECONDS, value)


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
        max_processing_s: Optional[float] = None,
    ) -> None:
        self.worker_id = worker_id or f"worker-{uuid.uuid4().hex[:8]}"
        self.poll_interval = max(0.05, poll_interval)
        self.lease_seconds = max(10, lease_seconds)
        self.orchestrator = orchestrator or SOAROrchestrator()
        self.require_db = require_db or is_production_mode()
        self.force_process = force_process
        # explicit value (tests, embedding code) is taken as given; the env setting is floored at 10 s
        self.max_processing_s = (max(0.05, float(max_processing_s)) if max_processing_s is not None
                                 else max_processing_seconds())
        self._abandoned: List[threading.Thread] = []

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
            "timeout_count": 0,
            "abandoned_threads_alive": 0,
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

    def warm_up(self) -> Dict[str, Any]:
        """WARM-01: one-time loading before the first claim (SOAR_WORKER_WARMUP=0 disables). Never fails the worker."""
        if os.getenv("SOAR_WORKER_WARMUP", "1").strip().lower() in {"0", "false", "no", "off"}:
            return {}
        fn: Optional[Callable[[], Dict[str, Any]]] = getattr(self.orchestrator, "warm_up", None)
        if not callable(fn):
            return {}
        t0 = time.perf_counter()
        try:
            report = fn() or {}
        except Exception as exc:  # warm-up is an optimisation; the first alert then pays the cost as before
            logger.warning("Worker %s: warm-up failed (%s); continuing", self.worker_id, type(exc).__name__)
            return {}
        self.stats["warmup_ms"] = round((time.perf_counter() - t0) * 1000, 1)
        logger.info("Worker %s warm-up %.0f ms: %s", self.worker_id, self.stats["warmup_ms"],
                    ", ".join(f"{k}={'ok' if v.get('ok') else 'skip'}/{v.get('ms')}ms" for k, v in report.items()))
        return report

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

    def _run_with_deadline(self, item: QueueItem) -> OrchestrationResult:
        """Run the orchestrator in a daemon thread and wait at most `max_processing_s` (WQ-01)."""
        box: Dict[str, Any] = {}

        def _target() -> None:
            try:
                box["result"] = self.orchestrator.process_raw_alert(
                    item.payload, source=item.source, is_mock=item.source_mode != "live", force=self.force_process)
            except BaseException as exc:  # handed to the caller; a late exception of an abandoned run is dropped
                box["error"] = exc

        t = threading.Thread(target=_target, daemon=True, name=f"proc-{item.ingress_id}")
        t.start()
        t.join(self.max_processing_s)
        if t.is_alive():
            self._abandoned = [x for x in self._abandoned if x.is_alive()] + [t]
            self.stats["abandoned_threads_alive"] = len(self._abandoned)
            raise ProcessingTimeout(f"processing exceeded {self.max_processing_s:.0f}s")
        if "error" in box:
            raise box["error"]
        return box["result"]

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
            res: OrchestrationResult = self._run_with_deadline(item)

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

        except ProcessingTimeout as exc:
            # Stop renewing first so the lease cannot outlive the abandoned run; retry only after another full
            # deadline, so a late-finishing abandoned run is not racing a retry of the same alert.
            self._stop_heartbeat()
            err_text = f"PROCESSING_TIMEOUT: {exc}"
            self.stats["timeout_count"] += 1
            logger.error("Worker %s: ingress_id=%s abandoned after %.0fs (attempt %d/%d); queue continues",
                         self.worker_id, item.ingress_id, self.max_processing_s, item.attempts, item.max_attempts)
            ok_failed, final_st = durable_queue.mark_failed(
                item.ingress_id, err_text, worker_id=self.worker_id, fencing_token=fence_tok,
                backoff_seconds=max(1, int(self.max_processing_s)))
            if not ok_failed:
                self.stats["stale_fence_count"] = self.stats.get("stale_fence_count", 0) + 1
                return False, None, "LEASE_LOST_STALE_WORKER"
            self.stats["failed_count"] += 1
            if final_st == "DEAD_LETTER":
                self.stats["dead_letter_count"] += 1
            else:
                self.stats["retried_count"] += 1
            return False, None, err_text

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
        self.warm_up()
        self.is_running = True
        logger.info(
            "Worker %s started (poll_interval=%.2fs, lease=%ds, max_processing=%.0fs)",
            self.worker_id,
            self.poll_interval,
            self.lease_seconds,
            self.max_processing_s,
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


MAX_WORKER_PROCESSES = 8


def worker_processes() -> int:
    """QW-02 (ADR-69): number of worker processes the CLI runs (SOAR_WORKER_PROCESSES, 1..8, default 1).
    Processes, not threads: the orchestrator keeps per-process state, and N independent workers are the model the
    queue was built for (SELECT ... FOR UPDATE SKIP LOCKED + fencing tokens)."""
    try:
        n = int(os.getenv("SOAR_WORKER_PROCESSES", "1") or 1)
    except ValueError:
        n = 1
    return max(1, min(MAX_WORKER_PROCESSES, n))


class WorkerSupervisor:
    """Runs `count` child workers (`python -m soar.worker ... --worker-id <base>-<i>`), restarts a child that exits
    while the supervisor runs (5 s pause, so a crash loop does not spin), and stops them all on SIGTERM/SIGINT."""

    RESTART_DELAY_S = 5.0

    def __init__(self, argv: List[str], count: int, base_id: str, popen: Any = None) -> None:
        import subprocess
        self.argv, self.count, self.base_id = list(argv), count, base_id
        self._popen = popen or subprocess.Popen
        self.children: Dict[int, Any] = {}
        self.restarts = 0
        self._stop = threading.Event()

    def _child_cmd(self, i: int) -> List[str]:
        args = [a for a in self.argv]
        if "--worker-id" in args:  # replaced by the per-child id
            k = args.index("--worker-id")
            del args[k:k + 2]
        return [sys.executable, "-m", "soar.worker", *args, "--worker-id", f"{self.base_id}-{i}"]

    def _spawn(self, i: int) -> None:
        env = dict(os.environ, SOAR_WORKER_PROCESSES="1")  # a child never supervises
        self.children[i] = self._popen(self._child_cmd(i), env=env)
        logger.info("Supervisor: started worker %s-%d (pid %s)", self.base_id, i, getattr(self.children[i], "pid", "?"))

    def start(self) -> None:
        for i in range(1, self.count + 1):
            self._spawn(i)

    def check_once(self) -> int:
        """Restart children that exited; returns how many were restarted."""
        restarted = 0
        for i, proc in list(self.children.items()):
            code = proc.poll()
            if code is not None and not self._stop.is_set():
                logger.error("Supervisor: worker %s-%d exited with %s; restarting", self.base_id, i, code)
                self._spawn(i)
                self.restarts += 1
                restarted += 1
        return restarted

    def run(self) -> None:
        self.start()
        while not self._stop.wait(self.RESTART_DELAY_S):
            self.check_once()

    def stop(self) -> None:
        self._stop.set()
        for proc in self.children.values():
            if proc.poll() is None:
                proc.terminate()
        for proc in self.children.values():
            try:
                proc.wait(timeout=30)
            except Exception:
                proc.kill()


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

    processes = worker_processes()
    if processes > 1 and not args.once and args.max_events is None:
        base = args.worker_id or f"worker-{uuid.uuid4().hex[:6]}"
        sup = WorkerSupervisor(sys.argv[1:], processes, base)

        def _sup_sig(signum, frame):
            logger.info("Signal %d received, stopping %d worker processes...", signum, processes)
            sup.stop()

        signal.signal(signal.SIGINT, _sup_sig)
        signal.signal(signal.SIGTERM, _sup_sig)
        logger.info("Supervisor %s: running %d worker processes (SOAR_WORKER_PROCESSES)", base, processes)
        try:
            sup.run()
        finally:
            sup.stop()
        return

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
