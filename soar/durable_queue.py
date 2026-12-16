"""
soar/durable_queue.py
Hàng đợi nạp telemetry và xử lý sự kiện bền vững (Durable Event Queue).
Hỗ trợ lưu trữ trực tiếp vào PostgreSQL (bảng soar_ingest_queue) với:
- Chống trùng lặp (Idempotency) theo hợp đồng fingerprint có phân biệt nguồn (xem bên dưới)
- Cơ chế khóa hàng cạnh tranh an toàn luồng/tiến trình (SELECT ... FOR UPDATE SKIP LOCKED)
- Phục hồi khi worker gặp sự cố (Lease Timeout / Crash Recovery)
- Thử lại có giới hạn (Bounded Retries) và Dead-Letter Queue (DLQ) + Replay
- Khả năng quan sát chỉ số vận hành (Queue Observability Metrics)
- Dự phòng bộ nhớ trong (In-Memory Fallback) CHỈ cho kiểm thử / dev — không bao giờ được coi là bền vững

HỢP ĐỒNG LEASE (Mission 4N.40) — một hợp đồng duy nhất cho mọi đường xử lý (worker nền, process_sync, replay):
  * Claim (claim_next / _claim_specific) là một UPDATE có điều kiện (compare-and-swap) trên chính hàng đó, đặt
    nguyên tử: status=PROCESSING, lease_worker_id, lease_expires_at, fencing_token = fencing_token + 1, attempts + 1.
    Trên PostgreSQL hàng ứng viên được chọn bằng FOR UPDATE SKIP LOCKED.
  * Bằng chứng sở hữu lease = (ingress_id, worker_id, fencing_token) do claim trả về.
  * renew_lease / mark_completed / mark_failed (FAILED | DEAD_LETTER) là MỘT câu
        UPDATE ... WHERE ingress_id=? AND status='PROCESSING' AND lease_worker_id=? AND fencing_token=?
    Ở READ COMMITTED, PostgreSQL chờ khóa hàng của giao dịch đồng thời rồi đánh giá lại WHERE trên phiên bản
    mới nhất, nên worker cũ (token thấp hơn) KHÔNG BAO GIỜ ghi đè được trạng thái của worker mới.
    Thiếu worker_id hoặc fencing_token -> từ chối (OWNERSHIP_PROOF_REQUIRED).
  * Không giữ giao dịch/khóa trong khi chạy handler (AI, Graph RAG, mạng): claim commit trước, handler chạy ngoài
    giao dịch, kết thúc bằng một UPDATE có điều kiện ngắn.
  * Ở chế độ DB, lỗi CSDL khi claim/renew/hoàn tất KHÔNG fallback sang bộ nhớ: trả None/False và ghi log lỗi.
    `_items` chỉ là bản sao phản chiếu (mirror) để giữ tương thích với code đọc QueueItem trả về, không phải nguồn sự thật.

HỢP ĐỒNG FINGERPRINT / IDEMPOTENCY — xem compute_payload_fingerprint() và docs/engineering/mission_4n40/.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import threading
import uuid
from dataclasses import asdict, dataclass, field, replace as _dc_replace
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, List, Optional, Tuple, cast

from sqlalchemy import and_, case, func, or_, select, update
from sqlalchemy.engine import CursorResult
from sqlalchemy.exc import IntegrityError, OperationalError  # noqa: F401  (OperationalError: public re-export)

from soar.iam.db import SessionFactory, engine
from soar.persistence.models import SoarIngestQueue
from soar.ingest_envelope import raw_alert_of
from soar.timestamps import parse_timestamp_utc
from .typing_utils import dict_or

logger = logging.getLogger("soar.durable_queue")

_QT = SoarIngestQueue.__table__
CLAIMABLE_STATUSES = ("QUEUED", "RETRY_PENDING", "FAILED")

# Lý do (reason codes) cho các chuyển trạng thái bị từ chối
OWNERSHIP_PROOF_REQUIRED = "OWNERSHIP_PROOF_REQUIRED"
STALE_WORKER = "STALE_WORKER"
NOT_FOUND = "NOT_FOUND"
QUEUE_DB_ERROR = "QUEUE_DB_ERROR"

# QH-01 (2026-12-07, ADR-69): one queue-health definition for /api/v1/system/health, the CLI and the agents.
QUEUE_BACKLOG_SECONDS = 120        # oldest pending item older than this: backlog
QUEUE_STALLED_SECONDS = 600        # ... and nothing in flight: the worker is probably not consuming
QUEUE_HEAD_BLOCKED_SECONDS = 300   # ... items in flight but nothing finished in the last window: one item holds the head
THROUGHPUT_WINDOW_SECONDS = 300
_DONE_STATUSES = ("PROCESSED", "DUPLICATE")


def assess_queue_health(m: Dict[str, Any]) -> Dict[str, Any]:
    """Classify queue metrics. `head_blocked` (VM 2026-12-07, F-091) needs the throughput figure; metrics without it
    (older callers, tests) are classified exactly as before."""
    pending = int(m.get("queued_count") or 0)
    age = float(m.get("oldest_pending_age_seconds") or 0.0)
    in_flight = int(m.get("in_flight_count") or 0)
    done = m.get("processed_last_window")
    reasons: List[str] = []
    if pending and age >= QUEUE_STALLED_SECONDS and not in_flight:
        status = "stalled_suspected"
        reasons.append(f"{pending} pending, oldest {age:.0f}s, nothing in flight: the worker is not consuming")
    elif pending and in_flight and done is not None and int(done) == 0 and age >= QUEUE_HEAD_BLOCKED_SECONDS:
        status = "head_blocked"
        reasons.append(f"{pending} pending behind {in_flight} in-flight item(s); nothing finished in "
                       f"{THROUGHPUT_WINDOW_SECONDS}s, oldest pending {age:.0f}s")
    elif pending and age >= QUEUE_BACKLOG_SECONDS:
        status = "backlog"
        reasons.append(f"{pending} pending, oldest {age:.0f}s")
    else:
        status = "ok"
    return {"status": status, "reasons": reasons, "pending": pending, "in_flight": in_flight,
            "oldest_pending_age_seconds": round(age, 1), "processed_last_window": done,
            "window_seconds": THROUGHPUT_WINDOW_SECONDS}
LEASE_HELD = "LEASE_HELD_BY_OTHER_WORKER"


class QueuePersistenceError(RuntimeError):
    """Không lưu bền vững được sự kiện vào hàng đợi (production fail-closed)."""


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _parse_iso(value: Optional[str]) -> Optional[datetime]:
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


# ── Fingerprint / idempotency ───────────────────────────────────────────────────
# Thứ tự ưu tiên (deterministic):
#   1. Khóa idempotency tường minh (tham số idempotency_key hoặc thuộc tính .idempotency_key của
#      CanonicalSecurityEvent). <= 64 ký tự: dùng nguyên văn (tương thích dữ liệu cũ); dài hơn: SHA-256.
#   2. Định danh nguồn Wazuh ổn định ("wazuh-alert-v2"): chỉ khi alert có `id` dạng "<epoch>.<offset>" của
#      Wazuh, có `timestamp` và có phạm vi (manager.name và/hoặc agent.id). `id` của Wazuh chỉ duy nhất trong
#      luồng alerts của MỘT manager, nên khóa gồm (manager, agent_id, alert_id, rule_id, timestamp UTC chuẩn hóa).
#      Siêu dữ liệu thay đổi giữa Push (integratord) và Pull (indexer `_source`) không ảnh hưởng khóa.
#   3. Fallback nội dung ("legacy"): SHA-256 của JSON canonical toàn payload, bỏ correlation_id/trace_id.
#      Đây CHÍNH LÀ thuật toán trước 4N.40 -> các fingerprint đã lưu vẫn khớp. Hệ quả có chủ đích: hai alert
#      không có định danh nguồn mà nội dung giống hệt nhau được coi là một.
# Khi enqueue, hàng đợi tra cứu cả fingerprint v2 và fingerprint legacy của cùng payload, nên một alert đã nạp
# trước khi nâng cấp (lưu bằng legacy) không bị coi là mới khi được giao lại sau nâng cấp.
# `_ingest_provenance` (4N.40) là bản ghi audit kênh nạp do SOAR thêm vào; payload không có khóa này băm y hệt
# thuật toán cũ, nên loại nó không làm thay đổi fingerprint lịch sử.
TRANSIENT_FINGERPRINT_KEYS = ("correlation_id", "trace_id", "_ingest_provenance")
_WAZUH_ALERT_ID_RE = re.compile(r"^\d{9,11}\.\d{1,20}$")


def _sha256_json(obj: Any) -> str:
    canonical = json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str, ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def legacy_content_fingerprint(payload: Any) -> str:
    """Thuật toán fingerprint trước 4N.40 (giữ nguyên từng byte để tương thích bản ghi lịch sử)."""
    if isinstance(payload, dict):
        content_dict = {k: v for k, v in payload.items() if k not in TRANSIENT_FINGERPRINT_KEYS}
        canonical = json.dumps(content_dict, sort_keys=True, separators=(",", ":"), default=str)
    else:
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _normalize_timestamp(value: Any) -> Optional[str]:
    if value is None or isinstance(value, (bool, dict, list)):
        return None
    raw = str(value).strip()
    if not raw:
        return None
    try:
        dt = parse_timestamp_utc(raw)  # độc lập phiên bản Python (Wazuh "+0000" hỏng fromisoformat trên 3.10)
    except ValueError:
        return raw  # định dạng lạ: vẫn deterministic, dùng nguyên văn
    return dt.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def wazuh_source_identity(payload: Any) -> Optional[Dict[str, str]]:
    """Định danh nguồn ổn định của một alert Wazuh, hoặc None nếu không đủ tin cậy."""
    if not isinstance(payload, dict):
        return None
    if isinstance(payload.get("_source"), dict):  # tài liệu Wazuh indexer (Pull)
        payload = payload["_source"]
    rule = payload.get("rule")
    alert_id = payload.get("id")
    if not isinstance(rule, dict) or isinstance(alert_id, (bool, dict, list)) or alert_id is None:
        return None
    alert_id = str(alert_id).strip()
    if not _WAZUH_ALERT_ID_RE.match(alert_id):
        return None
    agent = dict_or(payload.get("agent"))
    manager = dict_or(payload.get("manager"))
    agent_id = str(agent.get("id") or "").strip()
    manager_name = str(manager.get("name") or "").strip().lower()
    if not agent_id and not manager_name:
        return None
    ts = _normalize_timestamp(payload.get("timestamp"))
    if not ts:
        return None
    return {
        "scheme": "wazuh-alert-v2",
        "manager": manager_name,
        "agent_id": agent_id,
        "alert_id": alert_id,
        "rule_id": str(rule.get("id") or "").strip(),
        "timestamp": ts,
    }


def _explicit_key(payload: Any, idempotency_key: Optional[str]) -> Optional[str]:
    key = idempotency_key or getattr(payload, "idempotency_key", None)
    if not key:
        return None
    key = str(key)
    return key if len(key) <= 64 else hashlib.sha256(key.encode("utf-8")).hexdigest()


def compute_payload_fingerprint(payload: Any, idempotency_key: Optional[str] = None) -> str:
    """Fingerprint idempotency (<= 64 ký tự) theo hợp đồng ở trên."""
    explicit = _explicit_key(payload, idempotency_key)
    if explicit:
        return explicit
    if hasattr(payload, "to_dict"):
        payload = payload.to_dict()
    payload = raw_alert_of(payload)  # ADR-29: envelope -> fingerprint của alert gốc (khóa không đổi khi bọc)
    identity = wazuh_source_identity(payload)
    if identity:
        return _sha256_json(identity)
    return legacy_content_fingerprint(payload)


def fingerprint_candidates(payload: Any, idempotency_key: Optional[str] = None) -> List[str]:
    """Fingerprint chính + fingerprint legacy (nếu khác) dùng để tra trùng lặp tương thích ngược."""
    primary = compute_payload_fingerprint(payload, idempotency_key)
    data = payload.to_dict() if hasattr(payload, "to_dict") else payload
    legacy = legacy_content_fingerprint(raw_alert_of(data))
    return [primary] if legacy == primary else [primary, legacy]


@dataclass
class QueueItem:
    ingress_id: str
    fingerprint: str
    source: str
    source_mode: str
    payload: Dict[str, Any]
    status: str = "QUEUED"  # QUEUED, PROCESSING, PROCESSED, DUPLICATE, FAILED, RETRY_PENDING, DEAD_LETTER
    attempts: int = 0
    max_attempts: int = 3
    error: Optional[str] = None
    lease_worker_id: Optional[str] = None
    lease_expires_at: Optional[str] = None
    fencing_token: int = 0
    enqueued_at: str = field(default_factory=utc_now_iso)
    updated_at: str = field(default_factory=utc_now_iso)
    result_summary: Optional[Dict[str, Any]] = None
    # Nơi lưu bản ghi: "postgresql" / "sqlite" (bền vững) hoặc "in_memory" (KHÔNG bền vững, chỉ test/dev)
    storage: str = "in_memory"

    @property
    def is_durable(self) -> bool:
        return self.storage != "in_memory"

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def _dialect_name() -> str:
    try:
        return str(getattr(engine.dialect, "name", "")) if engine is not None else ""
    except Exception:
        return ""


def row_to_queue_item(row: Any) -> QueueItem:
    """Chuyển ORM row hoặc Core Row (RETURNING) thành QueueItem."""
    lease_exp = row.lease_expires_at
    enq = row.enqueued_at
    upd = row.updated_at
    return QueueItem(
        ingress_id=row.ingress_id,
        fingerprint=row.fingerprint,
        source=row.source,
        source_mode=row.source_mode,
        payload=dict(row.payload) if row.payload else {},
        status=row.status,
        attempts=int(row.attempts or 0),
        max_attempts=int(row.max_attempts or 0),
        error=row.last_error,
        lease_worker_id=row.lease_worker_id,
        lease_expires_at=lease_exp.isoformat() if hasattr(lease_exp, "isoformat") else lease_exp,
        fencing_token=int(getattr(row, "fencing_token", 0) or 0),
        enqueued_at=enq.isoformat() if hasattr(enq, "isoformat") else (enq or utc_now_iso()),
        updated_at=upd.isoformat() if hasattr(upd, "isoformat") else (upd or utc_now_iso()),
        result_summary=dict(row.result_summary) if row.result_summary else None,
        storage=_dialect_name() or "database",
    )


def is_production_mode() -> bool:
    """
    Xác định xem có bắt buộc dùng PostgreSQL không (fail-closed trong production).
    Ở chế độ production, nếu cơ sở dữ liệu lỗi thì tuyệt đối không âm thầm fallback sang RAM.
    """
    if os.getenv("SOAR_QUEUE_REQUIRE_DB", "").lower() in ("1", "true", "yes"):
        return True
    if os.getenv("PYTEST_CURRENT_TEST"):
        return False
    return os.getenv("SOAR_QUEUE_ALLOW_IN_MEMORY", "false").lower() not in ("1", "true", "yes")


def _summarize_result(result: Any) -> Optional[Dict[str, Any]]:
    if hasattr(result, "status"):
        return {
            "status": getattr(result, "status", "UNKNOWN"),
            "event_id": getattr(result, "event_id", None),
            "trace_id": getattr(result, "trace_id", None),
        }
    if isinstance(result, dict):
        return {
            "status": result.get("status", "UNKNOWN"),
            "event_id": result.get("event_id"),
            "trace_id": result.get("trace_id"),
        }
    return None


def _result_status(result: Any) -> Optional[str]:
    if hasattr(result, "status"):
        return str(getattr(result, "status", "") or "")
    if isinstance(result, dict):
        return str(result.get("status") or "")
    return None


def _result_errors(result: Any) -> str:
    errs = getattr(result, "errors", None)
    if errs is None and isinstance(result, dict):
        errs = result.get("errors")
    if isinstance(errs, (list, tuple)) and errs:
        return "; ".join(str(e) for e in errs)
    return "Handler returned ERROR"


class _LeaseHeartbeat:
    """Gia hạn lease nền cho process_sync; dừng khi mất lease (renew trả False)."""

    def __init__(self, queue: "DurableEventQueue", ingress_id: str, worker_id: str, token: int, lease_seconds: int):
        self.lost = False
        self._stop = threading.Event()
        interval = max(1.0, lease_seconds / 3.0)

        def _loop() -> None:
            while not self._stop.wait(interval):
                if not queue.renew_lease(ingress_id, worker_id, lease_seconds, fencing_token=token):
                    self.lost = True
                    logger.warning("DurableQueue: lease lost for %s (worker=%s, fence=%s)", ingress_id, worker_id, token)
                    return

        self._thread = threading.Thread(target=_loop, daemon=True, name=f"qhb-{ingress_id}")
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread.is_alive():
            self._thread.join(timeout=1.0)


class DurableEventQueue:
    """
    Hàng đợi sự kiện bền vững với PostgreSQL outbox pattern và in-memory fallback (chỉ test/dev).
    Đảm bảo ngữ nghĩa phân phối At-least-once với xử lý Idempotent.
    """

    def __init__(self, capacity: int = 10000, prefer_db: bool = True) -> None:
        self.capacity = capacity
        self.prefer_db = prefer_db
        self._items: Dict[str, QueueItem] = {}  # ingress_id -> QueueItem (in-memory backend / DB mirror)
        self._fingerprints: Dict[str, str] = {}  # fingerprint -> ingress_id (in-memory)
        self._lock = threading.RLock()

    @property
    def is_db_active(self) -> bool:
        if not self.prefer_db:
            return False
        try:
            return engine is not None
        except Exception:
            return False

    # ── mirror helpers (DB mode) ────────────────────────────────────────────────
    def _mirror(self, item: QueueItem) -> QueueItem:
        """Cập nhật bản phản chiếu tại chỗ (giữ identity object đã trả cho caller)."""
        with self._lock:
            cached = self._items.get(item.ingress_id)
            if cached is not None:
                cached.__dict__.update(item.__dict__)
                return cached
            if len(self._items) >= self.capacity:
                oldest = next(iter(self._items))
                old = self._items.pop(oldest)
                self._fingerprints.pop(old.fingerprint, None)
            self._items[item.ingress_id] = item
            self._fingerprints[item.fingerprint] = item.ingress_id
            return item

    def _db_state(self, ingress_id: str) -> Optional[QueueItem]:
        try:
            with SessionFactory() as session:
                row = session.get(SoarIngestQueue, ingress_id)
                return row_to_queue_item(row) if row else None
        except Exception:
            return None

    def _reject_reason(self, ingress_id: str, worker_id: Optional[str], fencing_token: Optional[int]) -> str:
        current = self._db_state(ingress_id) if self.is_db_active else self._items.get(ingress_id)
        if current is None:
            return NOT_FOUND
        if current.status != "PROCESSING":
            return current.status
        return STALE_WORKER

    # ── enqueue ────────────────────────────────────────────────────────────────
    def enqueue(
        self,
        payload: Any,
        source: str = "wazuh",
        source_mode: str = "synthetic",
        max_attempts: int = 3,
        idempotency_key: Optional[str] = None,
    ) -> Tuple[QueueItem, bool]:
        """
        Nạp sự kiện vào hàng đợi, trả (item, is_duplicate).
        - DB mode: chỉ trả về sau khi COMMIT thành công (item.storage = dialect, item.is_durable = True).
        - Hai yêu cầu đồng thời cùng fingerprint: ràng buộc UNIQUE của CSDL quyết định; bên thua nhận
          IntegrityError -> rollback -> đọc lại bản ghi đã tồn tại -> (item, True).
        - Lỗi CSDL: production -> QueuePersistenceError; dev/test -> fallback bộ nhớ (item.is_durable = False).
        """
        key_source = payload
        if hasattr(payload, "to_dict"):
            payload = payload.to_dict()

        candidates = fingerprint_candidates(key_source, idempotency_key)
        fp = candidates[0]

        if self.is_db_active:
            try:
                with SessionFactory() as session:
                    lookup = select(SoarIngestQueue).where(SoarIngestQueue.fingerprint.in_(candidates)).limit(1)
                    existing = session.scalar(lookup)
                    if existing is not None:
                        logger.info(
                            "DurableQueue (DB): Duplicate event detected (fp=%s, ingress_id=%s)",
                            existing.fingerprint[:16],
                            existing.ingress_id,
                        )
                        return self._mirror(row_to_queue_item(existing)), True

                    now = datetime.now(timezone.utc)
                    ingress_id = f"ing-{uuid.uuid4().hex[:16]}"
                    new_row = SoarIngestQueue(
                        ingress_id=ingress_id,
                        fingerprint=fp,
                        source=source,
                        source_mode=source_mode,
                        status="QUEUED",
                        payload=payload,
                        attempts=0,
                        max_attempts=max(1, max_attempts),
                        fencing_token=0,
                        enqueued_at=now,
                        updated_at=now,
                        available_at=now,
                    )
                    session.add(new_row)
                    try:
                        session.commit()
                    except IntegrityError:
                        # Xung đột UNIQUE(fingerprint) với một enqueue đồng thời đã commit trước
                        session.rollback()
                        existing = session.scalar(lookup)
                        if existing is None:
                            raise
                        logger.info(
                            "DurableQueue (DB): Concurrent duplicate resolved by unique constraint (fp=%s, ingress_id=%s)",
                            fp[:16], existing.ingress_id,
                        )
                        return self._mirror(row_to_queue_item(existing)), True
                    logger.debug("DurableQueue (DB): Persisted ingress_id=%s (fp=%s)", ingress_id, fp[:16])
                    return self._mirror(row_to_queue_item(new_row)), False
            except Exception as exc:
                if is_production_mode():
                    logger.error("DurableQueue: PostgreSQL write failed in production mode: %s", type(exc).__name__)
                    raise QueuePersistenceError(f"PostgreSQL queue persistence failed in production: {exc}") from exc
                logger.warning(
                    "DurableQueue: DB error during enqueue (%s: %s); falling back to NON-DURABLE in-memory storage",
                    type(exc).__name__,
                    exc,
                )
        elif is_production_mode():
            logger.error("DurableQueue: PostgreSQL connection required but unavailable in production mode.")
            raise QueuePersistenceError("PostgreSQL connection required but unavailable in production mode")

        # In-memory fallback (chỉ được phép trong isolated unit tests hoặc môi trường dev cho phép)
        with self._lock:
            for cand in candidates:
                existing_id = self._fingerprints.get(cand)
                existing_item = self._items.get(existing_id) if existing_id else None
                if existing_item and existing_item.storage == "in_memory":
                    logger.info(
                        "DurableQueue (Mem): Duplicate event detected (fp=%s, existing_id=%s)",
                        cand[:16],
                        existing_id,
                    )
                    return existing_item, True

            if len(self._items) >= self.capacity:
                for old_id, old_item in list(self._items.items()):
                    if old_item.status in ("PROCESSED", "DUPLICATE"):
                        self._fingerprints.pop(old_item.fingerprint, None)
                        del self._items[old_id]
                        break

            ingress_id = f"ing-{uuid.uuid4().hex[:16]}"
            item = QueueItem(
                ingress_id=ingress_id,
                fingerprint=fp,
                source=source,
                source_mode=source_mode,
                payload=payload,
                status="QUEUED",
                attempts=0,
                max_attempts=max(1, max_attempts),
                enqueued_at=utc_now_iso(),
                updated_at=utc_now_iso(),
                storage="in_memory",
            )
            self._items[ingress_id] = item
            self._fingerprints[fp] = ingress_id
            return item, False

    # ── claim ──────────────────────────────────────────────────────────────────
    @staticmethod
    def _claim_values(worker_id: str, now: datetime, lease_seconds: int) -> Dict[str, Any]:
        return {
            "status": "PROCESSING",
            "attempts": _QT.c.attempts + 1,
            "lease_worker_id": worker_id,
            "lease_expires_at": now + timedelta(seconds=lease_seconds),
            "fencing_token": _QT.c.fencing_token + 1,
            "updated_at": now,
        }

    @staticmethod
    def _expired_processing(now: datetime):
        return and_(
            _QT.c.status == "PROCESSING",
            _QT.c.lease_expires_at.is_not(None),
            _QT.c.lease_expires_at < now,
        )

    def _db_claim_once(self, worker_id: str, lease_seconds: int, now: datetime) -> Tuple[Optional[QueueItem], bool]:
        """Một lượt claim. Trả (item, retry): retry=True khi thua CAS với worker khác và nên thử ứng viên kế."""
        claimable = or_(
            and_(_QT.c.status.in_(CLAIMABLE_STATUSES), _QT.c.available_at <= now),
            self._expired_processing(now),
        )
        with SessionFactory() as session:
            pick = select(_QT.c.ingress_id, _QT.c.fencing_token).where(claimable).order_by(_QT.c.available_at.asc()).limit(1)
            dialect = _dialect_name()
            if dialect == "postgresql":
                pick = pick.with_for_update(skip_locked=True)
            elif dialect not in ("sqlite", ""):
                pick = pick.with_for_update()
            cand = session.execute(pick).first()
            if cand is None:
                return None, False
            stmt = (
                update(_QT)
                .where(_QT.c.ingress_id == cand.ingress_id, _QT.c.fencing_token == cand.fencing_token, claimable)
                .values(**self._claim_values(worker_id, now, lease_seconds))
                .returning(*_QT.c)
            )
            row = session.execute(stmt).first()
            session.commit()
            if row is None:
                return None, True
            # Snapshot: lease (worker_id, fencing_token) của caller không được bị lần claim sau ghi đè qua mirror
            return _dc_replace(self._mirror(row_to_queue_item(row))), False

    def claim_next(
        self,
        worker_id: str = "worker-1",
        lease_seconds: int = 60,
    ) -> Optional[QueueItem]:
        """
        Khóa và nhận sự kiện tiếp theo cần xử lý (Atomic Claim, compare-and-swap trên fencing_token).
        Thu hồi item PROCESSING có lease đã hết hạn (Worker Crash Recovery) với fencing_token mới lớn hơn.
        """
        now = datetime.now(timezone.utc)
        if self.is_db_active:
            try:
                for _ in range(5):
                    if _dialect_name() == "sqlite":
                        with self._lock:  # SQLite: giảm tranh chấp ghi trong cùng tiến trình
                            item, retry = self._db_claim_once(worker_id, lease_seconds, now)
                    else:
                        item, retry = self._db_claim_once(worker_id, lease_seconds, now)
                    if item is not None or not retry:
                        return item
                return None
            except Exception as exc:
                # Không fallback sang bộ nhớ: bản mirror có thể lệch trạng thái thật -> xử lý trùng.
                logger.error("DurableQueue: DB error in claim_next (%s: %s); no item claimed", type(exc).__name__, exc)
                return None

        with self._lock:
            for item in self._items.values():
                if self._mem_claimable(item, now, respect_available_at=False):
                    self._mem_claim(item, worker_id, lease_seconds)
                    return _dc_replace(item)
            return None

    def _claim_specific(
        self, ingress_id: str, worker_id: str, lease_seconds: int
    ) -> Tuple[Optional[QueueItem], str]:
        """Claim một ingress_id cụ thể (process_sync/replay) theo cùng hợp đồng lease. Bỏ qua lịch backoff."""
        now = datetime.now(timezone.utc)
        if self.is_db_active:
            try:
                claimable = or_(_QT.c.status.in_(CLAIMABLE_STATUSES), self._expired_processing(now))
                with SessionFactory() as session:
                    stmt = (
                        update(_QT)
                        .where(_QT.c.ingress_id == ingress_id, claimable)
                        .values(**self._claim_values(worker_id, now, lease_seconds))
                        .returning(*_QT.c)
                    )
                    row = session.execute(stmt).first()
                    session.commit()
                if row is not None:
                    return _dc_replace(self._mirror(row_to_queue_item(row))), "CLAIMED"
                current = self._db_state(ingress_id)
                if current is None:
                    return None, NOT_FOUND
                if current.status == "PROCESSING":
                    return None, LEASE_HELD
                return None, f"NOT_CLAIMABLE:{current.status}"
            except Exception as exc:
                logger.error("DurableQueue: DB error claiming %s (%s: %s)", ingress_id, type(exc).__name__, exc)
                return None, QUEUE_DB_ERROR

        with self._lock:
            item = self._items.get(ingress_id)
            if item is None:
                return None, NOT_FOUND
            if not self._mem_claimable(item, now, respect_available_at=False):
                return None, LEASE_HELD if item.status == "PROCESSING" else f"NOT_CLAIMABLE:{item.status}"
            self._mem_claim(item, worker_id, lease_seconds)
            return _dc_replace(item), "CLAIMED"

    @staticmethod
    def _mem_claimable(item: QueueItem, now: datetime, respect_available_at: bool) -> bool:
        if item.status in CLAIMABLE_STATUSES:
            return True
        if item.status == "PROCESSING":
            exp = _parse_iso(item.lease_expires_at)
            return exp is not None and exp < now
        return False

    @staticmethod
    def _mem_claim(item: QueueItem, worker_id: str, lease_seconds: int) -> None:
        now = datetime.now(timezone.utc)
        item.status = "PROCESSING"
        item.attempts += 1
        item.lease_worker_id = worker_id
        item.fencing_token = int(item.fencing_token or 0) + 1
        item.lease_expires_at = (now + timedelta(seconds=lease_seconds)).isoformat()
        item.updated_at = utc_now_iso()

    # ── owned transitions ──────────────────────────────────────────────────────
    @staticmethod
    def _owned(ingress_id: str, worker_id: str, fencing_token: int):
        return and_(
            _QT.c.ingress_id == ingress_id,
            _QT.c.status == "PROCESSING",
            _QT.c.lease_worker_id == worker_id,
            _QT.c.fencing_token == int(fencing_token),
        )

    def _mem_owned(self, ingress_id: str, worker_id: str, fencing_token: int) -> Tuple[Optional[QueueItem], str]:
        item = self._items.get(ingress_id)
        if item is None:
            return None, NOT_FOUND
        if item.status != "PROCESSING":
            return None, item.status
        if item.lease_worker_id != worker_id or int(item.fencing_token or 0) != int(fencing_token):
            return None, STALE_WORKER
        return item, "OK"

    def renew_lease(
        self,
        ingress_id: str,
        worker_id: str = "worker-1",
        lease_seconds: int = 60,
        fencing_token: Optional[int] = None,
    ) -> bool:
        """Gia hạn lease. Chỉ thành công khi status=PROCESSING, đúng worker_id VÀ đúng fencing_token."""
        if not worker_id or fencing_token is None:
            logger.warning("DurableQueue: renew_lease for %s rejected: %s", ingress_id, OWNERSHIP_PROOF_REQUIRED)
            return False
        now = datetime.now(timezone.utc)
        if self.is_db_active:
            try:
                with SessionFactory() as session:
                    res = session.execute(
                        update(_QT)
                        .where(self._owned(ingress_id, worker_id, fencing_token))
                        .values(lease_expires_at=now + timedelta(seconds=lease_seconds), updated_at=now)
                    )
                    session.commit()
                    ok = cast("CursorResult[Any]", res).rowcount == 1
                if ok:
                    with self._lock:
                        cached = self._items.get(ingress_id)
                        if cached:
                            cached.lease_expires_at = (now + timedelta(seconds=lease_seconds)).isoformat()
                    logger.debug("DurableQueue: Lease renewed for ingress_id=%s (+%ds)", ingress_id, lease_seconds)
                return ok
            except Exception as exc:
                logger.error("DurableQueue: DB error renewing lease for %s: %s", ingress_id, type(exc).__name__)
                return False

        with self._lock:
            item, _reason = self._mem_owned(ingress_id, worker_id, fencing_token)
            if item is None:
                return False
            item.lease_expires_at = (now + timedelta(seconds=lease_seconds)).isoformat()
            item.updated_at = utc_now_iso()
            return True

    def complete_owned(
        self,
        ingress_id: str,
        worker_id: Optional[str],
        fencing_token: Optional[int],
        result_summary: Optional[Dict[str, Any]] = None,
    ) -> Tuple[bool, str]:
        """PROCESSING -> PROCESSED cho đúng chủ lease. Trả (ok, reason)."""
        if not worker_id or fencing_token is None:
            return False, OWNERSHIP_PROOF_REQUIRED
        now = datetime.now(timezone.utc)
        if self.is_db_active:
            try:
                with SessionFactory() as session:
                    row = session.execute(
                        update(_QT)
                        .where(self._owned(ingress_id, worker_id, fencing_token))
                        .values(
                            status="PROCESSED",
                            lease_worker_id=None,
                            lease_expires_at=None,
                            last_error=None,
                            result_summary=result_summary,
                            updated_at=now,
                        )
                        .returning(*_QT.c)
                    ).first()
                    session.commit()
            except Exception as exc:
                logger.error("DurableQueue: DB error in mark_completed for %s: %s", ingress_id, type(exc).__name__)
                return False, QUEUE_DB_ERROR
            if row is None:
                reason = self._reject_reason(ingress_id, worker_id, fencing_token)
                logger.warning(
                    "DurableQueue: completion rejected for ingress_id=%s (worker=%s, fence=%s): %s",
                    ingress_id, worker_id, fencing_token, reason,
                )
                return False, reason
            self._mirror(row_to_queue_item(row))
            return True, "PROCESSED"

        with self._lock:
            item, reason = self._mem_owned(ingress_id, worker_id, fencing_token)
            if item is None:
                logger.warning("DurableQueue (mem): completion rejected for %s: %s", ingress_id, reason)
                return False, reason
            item.status = "PROCESSED"
            item.lease_worker_id = None
            item.lease_expires_at = None
            item.error = None
            item.updated_at = utc_now_iso()
            item.result_summary = result_summary
            return True, "PROCESSED"

    def mark_completed(
        self,
        ingress_id: str,
        result_summary: Optional[Dict[str, Any]] = None,
        worker_id: Optional[str] = None,
        fencing_token: Optional[int] = None,
    ) -> bool:
        """
        Đánh dấu PROCESSED. BẮT BUỘC worker_id và fencing_token của lease hiện hành (thiếu -> False).
        Kiểm tra và ghi là một UPDATE có điều kiện duy nhất (không có cửa sổ đọc-rồi-ghi).
        """
        ok, _reason = self.complete_owned(ingress_id, worker_id, fencing_token, result_summary)
        return ok

    def mark_failed(
        self,
        ingress_id: str,
        error_message: str,
        backoff_seconds: int = 5,
        worker_id: Optional[str] = None,
        fencing_token: Optional[int] = None,
    ) -> Tuple[bool, str]:
        """
        PROCESSING -> FAILED (thử lại sau backoff) hoặc DEAD_LETTER (attempts >= max_attempts), chỉ cho đúng chủ lease.
        Quyết định DEAD_LETTER được tính trong cùng câu UPDATE (CASE) nên không lệch với attempts thật.
        Returns: (success, final_status | reason)
        """
        if not worker_id or fencing_token is None:
            return False, OWNERSHIP_PROOF_REQUIRED
        now = datetime.now(timezone.utc)
        if self.is_db_active:
            try:
                with SessionFactory() as session:
                    row = session.execute(
                        update(_QT)
                        .where(self._owned(ingress_id, worker_id, fencing_token))
                        .values(
                            status=case((_QT.c.attempts >= _QT.c.max_attempts, "DEAD_LETTER"), else_="FAILED"),
                            last_error=error_message,
                            lease_worker_id=None,
                            lease_expires_at=None,
                            available_at=now + timedelta(seconds=max(0, backoff_seconds)),
                            updated_at=now,
                        )
                        .returning(*_QT.c)
                    ).first()
                    session.commit()
            except Exception as exc:
                logger.error("DurableQueue: DB error in mark_failed for %s: %s", ingress_id, type(exc).__name__)
                return False, "ERROR"
            if row is None:
                reason = self._reject_reason(ingress_id, worker_id, fencing_token)
                logger.warning(
                    "DurableQueue: mark_failed rejected for ingress_id=%s (worker=%s, fence=%s): %s",
                    ingress_id, worker_id, fencing_token, reason,
                )
                if reason == NOT_FOUND:
                    return False, "UNKNOWN"
                return False, reason
            item = self._mirror(row_to_queue_item(row))
            return True, item.status

        with self._lock:
            item, reason = self._mem_owned(ingress_id, worker_id, fencing_token)
            if item is None:
                logger.warning("DurableQueue (mem): mark_failed rejected for %s: %s", ingress_id, reason)
                return False, "UNKNOWN" if reason == NOT_FOUND else reason
            final_status = "DEAD_LETTER" if item.attempts >= item.max_attempts else "FAILED"
            item.status = final_status
            item.error = error_message
            item.lease_worker_id = None
            item.lease_expires_at = None
            item.updated_at = utc_now_iso()
            return True, final_status

    def process_sync(
        self,
        ingress_id: str,
        handler: Callable[[Dict[str, Any]], Any],
        worker_id: str = "sync-worker",
        lease_seconds: int = 60,
    ) -> Tuple[bool, Any, Optional[str]]:
        """
        Xử lý đồng bộ một ingress_id bằng ĐÚNG hợp đồng lease của worker nền:
        claim có điều kiện -> handler ngoài giao dịch (có heartbeat) -> complete/fail kèm fencing token.
        Nếu item đang được worker khác giữ lease, KHÔNG chạy handler; trả (False, None, LEASE_HELD_BY_OTHER_WORKER).
        Handler trả status "ERROR" được xử lý như worker nền (mark_failed -> retry/DLQ).
        """
        claimed, reason = self._claim_specific(ingress_id, worker_id, lease_seconds)
        if claimed is None:
            if reason == NOT_FOUND:
                return False, None, f"Item '{ingress_id}' not found in queue."
            return False, None, reason

        token = claimed.fencing_token
        payload_to_process = dict(claimed.payload or {})
        heartbeat = _LeaseHeartbeat(self, ingress_id, worker_id, token, lease_seconds)
        try:
            result = handler(payload_to_process)
        except Exception as exc:
            heartbeat.stop()
            err_text = f"{type(exc).__name__}: {str(exc)}"
            logger.error(
                "DurableQueue: Error processing ingress_id=%s (attempt %d/%d): %s",
                ingress_id, claimed.attempts, claimed.max_attempts, err_text,
            )
            ok, st = self.mark_failed(ingress_id, err_text, backoff_seconds=5 * max(1, claimed.attempts),
                                      worker_id=worker_id, fencing_token=token)
            if not ok:
                err_text = f"{err_text} [queue state not updated: {st}]"
            return False, None, err_text
        finally:
            heartbeat.stop()

        if _result_status(result) == "ERROR":
            err_text = _result_errors(result)
            ok, st = self.mark_failed(ingress_id, err_text, backoff_seconds=5 * max(1, claimed.attempts),
                                      worker_id=worker_id, fencing_token=token)
            return False, result, err_text if ok else f"{err_text} [queue state not updated: {st}]"

        ok, reason = self.complete_owned(ingress_id, worker_id, token, _summarize_result(result))
        if not ok:
            return False, result, f"QUEUE_FINALIZE_FAILED:{reason}"
        return True, result, None

    def get_metrics(self) -> Dict[str, Any]:
        """Thống kê chỉ số vận hành hàng đợi (Queue Observability)."""
        counts = {
            "QUEUED": 0,
            "PROCESSING": 0,
            "PROCESSED": 0,
            "DUPLICATE": 0,
            "FAILED": 0,
            "RETRY_PENDING": 0,
            "DEAD_LETTER": 0,
        }

        if self.is_db_active:
            try:
                with SessionFactory() as session:
                    res = session.execute(
                        select(SoarIngestQueue.status, func.count(SoarIngestQueue.ingress_id))
                        .group_by(SoarIngestQueue.status)
                    ).all()
                    for st, cnt in res:
                        counts[st] = cnt

                    total = sum(counts.values())
                    oldest_pending: Any = session.scalar(  # SQLite may return ISO text
                        select(func.min(SoarIngestQueue.enqueued_at)).where(
                            SoarIngestQueue.status.in_(["QUEUED", "RETRY_PENDING", "FAILED"])
                        )
                    )
                    now = datetime.now(timezone.utc)
                    oldest_age_s = 0.0
                    if oldest_pending is not None:
                        if isinstance(oldest_pending, str):
                            try:
                                oldest_pending = datetime.fromisoformat(oldest_pending.replace("Z", "+00:00"))
                            except Exception:
                                oldest_pending = None
                        if isinstance(oldest_pending, datetime):
                            if oldest_pending.tzinfo is None:
                                oldest_pending = oldest_pending.replace(tzinfo=timezone.utc)
                            oldest_age_s = (now - oldest_pending).total_seconds()
                    done_recent = int(session.scalar(
                        select(func.count(SoarIngestQueue.ingress_id)).where(
                            SoarIngestQueue.status.in_(_DONE_STATUSES),
                            SoarIngestQueue.updated_at >= now - timedelta(seconds=THROUGHPUT_WINDOW_SECONDS))) or 0)

                    return {
                        "backend": "postgresql" if engine.dialect.name == "postgresql" else engine.dialect.name,
                        "total_items": total,
                        "capacity": self.capacity,
                        "breakdown": counts,
                        "dead_letter_count": counts.get("DEAD_LETTER", 0),
                        "in_flight_count": counts.get("PROCESSING", 0),
                        "queued_count": counts.get("QUEUED", 0) + counts.get("RETRY_PENDING", 0) + counts.get("FAILED", 0),
                        "oldest_pending_age_seconds": round(max(0.0, oldest_age_s), 2),
                        "processed_last_window": done_recent,
                    }
            except Exception as exc:
                logger.warning("DurableQueue: DB error fetching metrics (%s); using in-memory", exc)

        with self._lock:
            for item in self._items.values():
                counts[item.status] = counts.get(item.status, 0) + 1

            oldest_age_s = 0.0
            pending_items = [
                i for i in self._items.values()
                if i.status in ("QUEUED", "RETRY_PENDING", "FAILED")
            ]
            if pending_items:
                now = datetime.now(timezone.utc)
                min_enqueued = min(
                    datetime.fromisoformat(i.enqueued_at.replace("Z", "+00:00"))
                    for i in pending_items
                )
                oldest_age_s = (now - min_enqueued).total_seconds()
            cutoff = datetime.now(timezone.utc) - timedelta(seconds=THROUGHPUT_WINDOW_SECONDS)
            done_recent = 0
            for i in self._items.values():
                if i.status in _DONE_STATUSES:
                    try:
                        if datetime.fromisoformat(str(i.updated_at).replace("Z", "+00:00")) >= cutoff:
                            done_recent += 1
                    except ValueError:
                        pass

            return {
                "backend": "in_memory",
                "total_items": len(self._items),
                "capacity": self.capacity,
                "breakdown": counts,
                "dead_letter_count": counts.get("DEAD_LETTER", 0),
                "in_flight_count": counts.get("PROCESSING", 0),
                "queued_count": counts.get("QUEUED", 0) + counts.get("FAILED", 0),
                "oldest_pending_age_seconds": round(max(0.0, oldest_age_s), 2),
                "processed_last_window": done_recent,
            }

    def list_dead_letter_items(self, limit: int = 50) -> List[Dict[str, Any]]:
        """Lấy danh sách các sự kiện trong Dead-Letter Queue."""
        if self.is_db_active:
            try:
                with SessionFactory() as session:
                    rows = session.scalars(
                        select(SoarIngestQueue)
                        .where(SoarIngestQueue.status == "DEAD_LETTER")
                        .order_by(SoarIngestQueue.updated_at.desc())
                        .limit(limit)
                    ).all()
                    return [row_to_queue_item(r).to_dict() for r in rows]
            except Exception as exc:
                logger.warning("DurableQueue: DB error listing DLQ (%s)", exc)

        with self._lock:
            dlq = [
                item.to_dict()
                for item in self._items.values()
                if item.status == "DEAD_LETTER"
            ]
            return dlq[:limit]

    def replay_dead_letter(
        self,
        ingress_id: str,
        handler: Optional[Callable[[Dict[str, Any]], Any]] = None,
    ) -> Tuple[bool, Any, Optional[str]]:
        """
        Phát lại (Replay) sự kiện từ Dead-Letter Queue: DEAD_LETTER -> QUEUED bằng UPDATE có điều kiện.
        fencing_token KHÔNG bị đặt lại, nên mọi lease cũ vẫn là stale; lần claim kế tiếp nhận token lớn hơn.
        """
        now = datetime.now(timezone.utc)

        if self.is_db_active:
            try:
                with SessionFactory() as session:
                    row = session.execute(
                        update(_QT)
                        .where(_QT.c.ingress_id == ingress_id, _QT.c.status == "DEAD_LETTER")
                        .values(
                            attempts=0,
                            status="QUEUED",
                            last_error=None,
                            lease_worker_id=None,
                            lease_expires_at=None,
                            available_at=now,
                            updated_at=now,
                        )
                        .returning(*_QT.c)
                    ).first()
                    session.commit()
            except Exception as exc:
                logger.error("DurableQueue: DB error in replay_dead_letter for %s: %s", ingress_id, type(exc).__name__)
                return False, None, QUEUE_DB_ERROR
            if row is None:
                current = self._db_state(ingress_id)
                if current is None:
                    return False, None, f"DLQ item '{ingress_id}' not found."
                return False, None, f"Item '{ingress_id}' is not in DEAD_LETTER status (currently {current.status})."
            item = self._mirror(row_to_queue_item(row))
            if handler is not None:
                return self.process_sync(ingress_id, handler)
            return True, {"ingress_id": ingress_id, "status": "QUEUED"}, None

        with self._lock:
            item = self._items.get(ingress_id)
            if not item:
                return False, None, f"DLQ item '{ingress_id}' not found."
            if item.status != "DEAD_LETTER":
                return False, None, f"Item '{ingress_id}' is not in DEAD_LETTER status (currently {item.status})."
            item.attempts = 0
            item.status = "QUEUED"
            item.error = None
            item.lease_worker_id = None
            item.lease_expires_at = None

        if handler is not None:
            return self.process_sync(ingress_id, handler)
        return True, item.to_dict(), None

    def get_item(self, ingress_id: str) -> Optional[QueueItem]:
        """Truy vấn bản ghi hàng đợi theo ingress_id (hỗ trợ kiểm tra trạng thái và truy vết vòng đời)."""
        if self.is_db_active:
            try:
                with SessionFactory() as session:
                    row = session.get(SoarIngestQueue, ingress_id)
                    if row:
                        return row_to_queue_item(row)
                    return None
            except Exception as exc:
                logger.warning("DurableQueue: DB error in get_item (%s)", exc)

        with self._lock:
            return self._items.get(ingress_id)

    def clear(self) -> None:
        """Xóa sạch hàng đợi (dành cho fixture kiểm thử)."""
        if self.is_db_active:
            try:
                with SessionFactory() as session:
                    session.query(SoarIngestQueue).delete()
                    session.commit()
            except Exception as exc:
                logger.debug("DurableQueue: DB clear failed (%s)", exc)

        with self._lock:
            self._items.clear()
            self._fingerprints.clear()

    # Convenience aliases for standard queue API
    claim = claim_next
    complete = mark_completed
    fail = mark_failed
    get = get_item
    get_dead_letter_items = list_dead_letter_items


# Singleton toàn cục của hệ thống
durable_queue = DurableEventQueue()
