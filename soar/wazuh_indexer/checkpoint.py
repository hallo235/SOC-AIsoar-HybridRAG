"""
soar/wazuh_indexer/checkpoint.py — checkpoint pull bền vững trong PostgreSQL (bảng soar_ingest_checkpoints, 4N.40).

Hợp đồng:
  * Một hàng duy nhất cho mỗi nguồn logic (UNIQUE(source, index_pattern)); tạo bằng INSERT, xung đột UNIQUE
    (hai puller khởi động cùng lúc) -> rollback rồi dùng hàng đã có.
  * Lease độc quyền (lease_owner, lease_expires_at, lease_token tăng đơn điệu) lấy bằng một UPDATE có điều kiện:
    chỉ một puller xử lý một nguồn tại một thời điểm; puller chết -> lease hết hạn -> puller khác tiếp quản với
    lease_token lớn hơn; puller cũ không ghi được checkpoint nữa.
  * advance() chỉ được gọi SAU KHI mọi alert của trang đã được durable_queue.enqueue commit; nó yêu cầu đúng
    (owner, lease_token) và không bao giờ lùi checkpoint (CASE ... last_event_ts < :ts).
  * Crash giữa chừng -> checkpoint giữ giá trị cũ -> chu kỳ sau đọc lại (cửa sổ chồng lấn) -> trùng lặp bị
    fingerprint của queue loại bỏ. Ngữ nghĩa: at-least-once + idempotent.
"""

from __future__ import annotations

import logging
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, List, Optional, cast, overload

from sqlalchemy import case, literal, or_, select, update
from sqlalchemy.engine import CursorResult
from sqlalchemy.exc import IntegrityError

from soar.iam.db import SessionFactory
from soar.persistence.models import SoarIngestCheckpoint

logger = logging.getLogger("soar.wazuh_indexer.checkpoint")
_T = SoarIngestCheckpoint.__table__


@dataclass(frozen=True)
class CheckpointLease:
    id: str
    source: str
    index_pattern: str
    owner: str
    lease_token: int
    last_event_ts: Optional[datetime]
    last_sort: Optional[List[Any]]
    events_ingested: int


@overload
def _aware(dt: datetime) -> datetime: ...
@overload
def _aware(dt: Optional[datetime]) -> Optional[datetime]: ...
def _aware(dt: Optional[datetime]) -> Optional[datetime]:
    if dt is None:
        return None
    # PostgreSQL trả timestamptz theo TimeZone của phiên (vd. +07:00) -> luôn chuẩn hóa về UTC
    return (dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)).astimezone(timezone.utc)


def _iso(dt: Optional[datetime]) -> Optional[str]:
    return _aware(dt).isoformat() if dt else None


def _lease_from_row(row: Any) -> CheckpointLease:
    return CheckpointLease(
        id=row.id, source=row.source, index_pattern=row.index_pattern, owner=row.lease_owner,
        lease_token=int(row.lease_token or 0), last_event_ts=_aware(row.last_event_ts),
        last_sort=list(row.last_sort) if row.last_sort else None, events_ingested=int(row.events_ingested or 0),
    )


class CheckpointStore:
    def _ensure_row(self, source: str, index_pattern: str) -> None:
        with SessionFactory() as session:
            exists = session.execute(
                select(_T.c.id).where(_T.c.source == source, _T.c.index_pattern == index_pattern)
            ).first()
            if exists:
                return
            now = datetime.now(timezone.utc)
            session.add(SoarIngestCheckpoint(
                id=f"ckp-{uuid.uuid4().hex[:20]}", source=source, index_pattern=index_pattern,
                events_ingested=0, lease_token=0, created_at=now, updated_at=now,
            ))
            try:
                session.commit()
            except IntegrityError:
                session.rollback()  # một puller khác vừa tạo hàng cùng (source, index_pattern)

    def acquire(self, source: str, index_pattern: str, owner: str, ttl_s: int) -> Optional[CheckpointLease]:
        """Lấy lease độc quyền; None nếu puller khác đang giữ lease còn hạn."""
        self._ensure_row(source, index_pattern)
        now = datetime.now(timezone.utc)
        with SessionFactory() as session:
            row = session.execute(
                update(_T)
                .where(
                    _T.c.source == source,
                    _T.c.index_pattern == index_pattern,
                    or_(_T.c.lease_owner.is_(None), _T.c.lease_expires_at.is_(None),
                        _T.c.lease_expires_at < now, _T.c.lease_owner == owner),
                )
                .values(lease_owner=owner, lease_expires_at=now + timedelta(seconds=ttl_s),
                        lease_token=_T.c.lease_token + 1, updated_at=now)
                .returning(*_T.c)
            ).first()
            session.commit()
        return _lease_from_row(row) if row is not None else None

    def advance(self, lease: CheckpointLease, last_event_ts: datetime, last_sort: Optional[List[Any]],
                ingested: int, ttl_s: int) -> bool:
        """Ghi checkpoint (không lùi) + gia hạn lease. False nếu đã mất lease (không ghi gì)."""
        now = datetime.now(timezone.utc)
        ts = _aware(last_event_ts)
        newer = or_(_T.c.last_event_ts.is_(None), _T.c.last_event_ts < ts)
        with SessionFactory() as session:
            res = session.execute(
                update(_T)
                .where(_T.c.id == lease.id, _T.c.lease_owner == lease.owner, _T.c.lease_token == lease.lease_token)
                .values(
                    last_event_ts=case((newer, literal(ts, type_=_T.c.last_event_ts.type)), else_=_T.c.last_event_ts),
                    last_sort=(case((newer, literal(list(last_sort), type_=_T.c.last_sort.type)), else_=_T.c.last_sort)
                               if last_sort is not None else _T.c.last_sort),
                    events_ingested=_T.c.events_ingested + max(0, int(ingested)),
                    last_success_at=now,
                    last_error=None,
                    lease_expires_at=now + timedelta(seconds=ttl_s),
                    updated_at=now,
                )
            )
            session.commit()
            return cast("CursorResult[Any]", res).rowcount == 1

    def release(self, lease: CheckpointLease, error: Optional[str] = None) -> bool:
        now = datetime.now(timezone.utc)
        values = {"lease_owner": None, "lease_expires_at": None, "updated_at": now}
        if error is not None:
            values["last_error"] = error[:2000]
        with SessionFactory() as session:
            res = session.execute(
                update(_T)
                .where(_T.c.id == lease.id, _T.c.lease_owner == lease.owner, _T.c.lease_token == lease.lease_token)
                .values(**values)
            )
            session.commit()
            return cast("CursorResult[Any]", res).rowcount == 1

    def get(self, source: str, index_pattern: str) -> Optional[dict]:
        with SessionFactory() as session:
            row = session.execute(
                select(_T).where(_T.c.source == source, _T.c.index_pattern == index_pattern)
            ).first()
        if row is None:
            return None
        return {
            "source": row.source, "index_pattern": row.index_pattern,
            "last_event_ts": _iso(row.last_event_ts),
            "events_ingested": int(row.events_ingested or 0),
            "last_success_at": _iso(row.last_success_at),
            "last_error": row.last_error, "lease_owner": row.lease_owner,
            "lease_expires_at": _iso(row.lease_expires_at),
        }
