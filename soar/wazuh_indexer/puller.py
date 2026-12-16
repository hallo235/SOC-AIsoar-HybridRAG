"""
soar/wazuh_indexer/puller.py — vòng pull gia tăng Wazuh Indexer -> durable queue (Mission 4N.40).

Một chu kỳ (run_once):
  1. Lấy lease checkpoint độc quyền (CheckpointStore.acquire). Không lấy được -> LEASE_HELD (puller khác đang chạy).
  2. Cửa sổ: [last_event_ts - overlap, now] (chưa có checkpoint: [now - lookback, now]); sắp xếp
     (time_field asc, tiebreak_field asc), phân trang bằng search_after.
  3. Mỗi hit: kiểm tra hình dạng (_source là object, rule.id hợp lệ) -> durable_queue.enqueue(_source,
     source="wazuh", source_mode="live") với `_ingest_provenance` (kênh indexer_pull, index, doc id). Hit hỏng
     được đếm và bỏ qua (không chặn checkpoint), chỉ log doc id.
  4. Chỉ khi MỌI alert của trang đã được commit bền vững (item.is_durable) mới advance checkpoint tới thời điểm
     của hit cuối trang. Lỗi lưu / item không bền vững -> dừng chu kỳ, KHÔNG advance (chu kỳ sau đọc lại).
  5. Trùng lặp (cửa sổ chồng lấn, Push+Pull cùng alert, retry) bị loại bởi fingerprint v2 của queue.
Không có hành động phản ứng nào: chỉ đọc Indexer và nạp vào pipeline advisory-only.

CLI:  python -m soar.wazuh_indexer.puller --once     |     python -m soar.wazuh_indexer.puller   (vòng lặp)
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import re
import signal
import socket
import threading
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, List, Optional

from soar.timestamps import parse_timestamp_utc

from .client import BAD_RESPONSE, IndexerError, WazuhIndexerClient
from .config import IndexerConfig, load_config
from ..typing_utils import dict_or

logger = logging.getLogger("soar.wazuh_indexer.puller")

_RULE_ID_RE = re.compile(r"^[A-Za-z0-9_.\-]{1,32}$")


@dataclass
class PullResult:
    status: str = "OK"  # OK | NOT_CONFIGURED | LEASE_HELD | LEASE_LOST | ERROR
    fetched: int = 0
    enqueued: int = 0
    duplicates: int = 0
    invalid: int = 0
    pages: int = 0
    checkpoint_before: Optional[str] = None
    checkpoint_after: Optional[str] = None
    error_category: Optional[str] = None
    error: Optional[str] = None
    window: Dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class IngestNotDurableError(RuntimeError):
    """Queue không xác nhận lưu bền vững -> không được advance checkpoint."""


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _hit_time(hit: Dict[str, Any], time_field: str) -> Optional[datetime]:
    sort = hit.get("sort")
    if isinstance(sort, list) and sort and isinstance(sort[0], (int, float)) and not isinstance(sort[0], bool):
        return datetime.fromtimestamp(sort[0] / 1000.0, tz=timezone.utc)
    src = dict_or(hit.get("_source"))
    raw = src.get(time_field)
    if isinstance(raw, str):
        try:
            return parse_timestamp_utc(raw)  # Wazuh "+0000": fromisoformat fails on Python 3.10
        except ValueError:
            return None
    return None


def validate_hit(hit: Any) -> Optional[str]:
    """None nếu hợp lệ; ngược lại lý do ngắn (không chứa nội dung alert)."""
    if not isinstance(hit, dict):
        return "hit is not an object"
    src = hit.get("_source")
    if not isinstance(src, dict):
        return "hit has no _source object"
    rule = src.get("rule")
    if not isinstance(rule, dict):
        return "alert.rule must be an object"
    rid = rule.get("id")
    if isinstance(rid, bool) or not isinstance(rid, (str, int)) or not _RULE_ID_RE.match(str(rid)):
        return "alert.rule.id invalid"
    sort = hit.get("sort")
    if not isinstance(sort, list) or len(sort) < 1:
        return "hit has no sort values (search_after impossible)"
    return None


class IndexerPuller:
    def __init__(
        self,
        config: Optional[IndexerConfig] = None,
        *,
        client: Optional[WazuhIndexerClient] = None,
        queue: Any = None,
        checkpoints: Any = None,
        owner: Optional[str] = None,
        clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
    ) -> None:
        self.config = config or load_config()
        self._client = client
        if queue is None:
            from soar.durable_queue import durable_queue as queue  # noqa: N813
        self.queue = queue
        if checkpoints is None:
            from .checkpoint import CheckpointStore
            checkpoints = CheckpointStore()
        self.checkpoints = checkpoints
        self.owner = owner or f"pull-{socket.gethostname()[:40]}-{os.getpid()}-{uuid.uuid4().hex[:6]}"
        self.clock = clock

    @property
    def client(self) -> WazuhIndexerClient:
        if self._client is None:
            self._client = WazuhIndexerClient(self.config)
        return self._client

    def _lease_ttl(self) -> int:
        cfg = self.config
        return max(120, cfg.interval_s * 4, cfg.read_timeout_s * (cfg.max_retries + 1) * 3)

    def _ingest_hit(self, hit: Dict[str, Any]) -> bool:
        """Trả True nếu là trùng lặp. Ném IngestNotDurableError nếu không lưu bền vững được."""
        payload = dict(hit["_source"])
        payload["_ingest_provenance"] = {
            "channel": "indexer_pull",
            "source_name": self.config.source_name,
            "index": str(hit.get("_index", ""))[:255],
            "doc_id": str(hit.get("_id", ""))[:255],
            "resolved_source_mode": "live",
            "reason": "authenticated_tls_indexer_pull",
        }
        try:
            item, duplicate = self.queue.enqueue(payload, source="wazuh", source_mode="live")
        except Exception as exc:  # QueuePersistenceError hoặc lỗi DB
            raise IngestNotDurableError(f"queue persistence failed ({type(exc).__name__})") from None
        if not duplicate and not getattr(item, "is_durable", False):
            raise IngestNotDurableError("queue returned a non-durable (in-memory) item")
        return bool(duplicate)

    def run_once(self) -> PullResult:
        result = PullResult()
        cfg = self.config
        if not cfg.enabled:
            result.status, result.error = "NOT_CONFIGURED", "WAZUH_PULL_ENABLED is not true"
            return result
        if cfg.errors:
            result.status, result.error_category, result.error = "ERROR", "CONFIG", "; ".join(cfg.errors)
            return result

        ttl = self._lease_ttl()
        lease = self.checkpoints.acquire(cfg.source_name, cfg.index_pattern, self.owner, ttl)
        if lease is None:
            result.status = "LEASE_HELD"
            return result

        error_text: Optional[str] = None
        try:
            now = self.clock()
            start = (lease.last_event_ts - timedelta(seconds=cfg.overlap_s)) if lease.last_event_ts \
                else now - timedelta(seconds=cfg.lookback_s)
            result.checkpoint_before = _iso(lease.last_event_ts) if lease.last_event_ts else None
            result.window = {"since": _iso(start), "until": _iso(now)}
            search_after: Optional[List[Any]] = None
            for _page in range(cfg.max_pages):
                hits = self.client.search_alerts(since_iso=result.window["since"], until_iso=result.window["until"],
                                                 size=cfg.batch_size, search_after=search_after)
                if not hits:
                    break
                result.pages += 1
                page_new = 0
                last_good: Optional[Dict[str, Any]] = None
                for hit in hits:
                    result.fetched += 1
                    problem = validate_hit(hit)
                    if problem:
                        result.invalid += 1
                        logger.warning("Indexer hit skipped (doc_id=%s): %s",
                                       str(hit.get("_id", "?"))[:64] if isinstance(hit, dict) else "?", problem)
                        continue
                    if self._ingest_hit(hit):
                        result.duplicates += 1
                    else:
                        page_new += 1
                    last_good = hit
                result.enqueued += page_new

                tail = hits[-1] if isinstance(hits[-1], dict) else None
                ref = last_good or tail
                ts = _hit_time(ref, cfg.time_field) if ref else None
                if ref is not None and ts is not None:
                    sort_vals = ref.get("sort")
                    sort_vals = sort_vals if isinstance(sort_vals, list) else None
                    if not self.checkpoints.advance(lease, ts, sort_vals, page_new, ttl):
                        result.status = "LEASE_LOST"
                        return result
                    result.checkpoint_after = _iso(max(ts, lease.last_event_ts) if lease.last_event_ts else ts)
                if not isinstance(tail, dict) or not isinstance(tail.get("sort"), list):
                    raise IndexerError(BAD_RESPONSE, "last hit has no sort values; cannot paginate safely")
                search_after = tail["sort"]
                if len(hits) < cfg.batch_size:
                    break
            return result
        except IndexerError as err:
            result.status, result.error_category, error_text = "ERROR", err.category, str(err)
            result.error = error_text
            return result
        except IngestNotDurableError as err:
            result.status, result.error_category, error_text = "ERROR", "INGESTION", str(err)
            result.error = error_text
            return result
        finally:
            if result.status != "LEASE_LOST":
                self.checkpoints.release(lease, error=error_text)


def run_forever(puller: IndexerPuller, stop: threading.Event) -> None:
    while not stop.is_set():
        res = puller.run_once()
        logger.info("wazuh indexer pull: %s", json.dumps(res.to_dict(), default=str))
        if res.status == "NOT_CONFIGURED" or (res.status == "ERROR" and res.error_category == "CONFIG"):
            logger.error("Wazuh Indexer pull stopped: %s", res.error)
            return
        stop.wait(puller.config.interval_s)


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Wazuh Indexer pull -> SOAR durable queue (read-only)")
    parser.add_argument("--once", action="store_true", help="run a single pull cycle and exit")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    cfg = load_config()
    if not cfg.enabled:
        print(json.dumps({"status": "NOT_CONFIGURED", "detail": "WAZUH_PULL_ENABLED is not true"}))
        return 2
    if cfg.errors:
        print(json.dumps({"status": "ERROR", "error_category": "CONFIG", "errors": list(cfg.errors)}))
        return 2
    puller = IndexerPuller(cfg)
    if args.once:
        res = puller.run_once()
        print(json.dumps(res.to_dict(), default=str))
        return 0 if res.status in ("OK", "LEASE_HELD") else 1
    stop = threading.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            signal.signal(sig, lambda *_: stop.set())
        except (ValueError, OSError):
            pass
    run_forever(puller, stop)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
