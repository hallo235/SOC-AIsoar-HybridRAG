"""
soar/correlation.py
Stateful Sliding-Window Threat Correlation Engine for SOC-AIsoar-HybridRAG.
Supports:
- PostgreSQL-backed distributed sliding-window threshold correlation for brute-force attacks (Rule 100200 / 100201).
- Multi-process worker consistency: concurrent worker processes query single source of truth in PostgreSQL.
- Crash and restart survival: correlation state persists across worker process restarts.
- Idempotent tracking per source IP and target user (deduplicating events by event_id).
- Distinct tracking per source IP and target user.
- Automatic window expiration and state pruning.
- Thread-safe concurrent execution across workers with seamless in-memory fallback.
- Explainable correlation evidence without label leakage.
"""

from __future__ import annotations

import logging
import threading
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple

from .timestamps import parse_timestamp_utc

logger = logging.getLogger("soar.correlation")

# Try to import PostgreSQL persistence models and session factory
try:
    from soar.iam.db import SessionFactory, engine
    from soar.persistence.models import SoarAuthFailureEvent
    _HAS_POSTGRES = True
except Exception as _e:
    SessionFactory = None
    engine = None
    SoarAuthFailureEvent = None
    _HAS_POSTGRES = False
    logger.warning("PostgreSQL persistence not available for correlation: %s", _e)


def parse_timestamp_epoch(ts: Any) -> float:
    """Parses various timestamp representations (ISO, epoch float/str) into epoch seconds."""
    if ts is None:
        return datetime.now(timezone.utc).timestamp()
    if isinstance(ts, (int, float)):
        return float(ts)
    ts_str = str(ts).strip()
    try:
        # Check if epoch string (e.g. "1794330765.131032")
        return float(ts_str)
    except ValueError:
        pass

    # Try ISO formats
    try:
        return parse_timestamp_utc(ts_str).timestamp()  # Wazuh "+0000" (Python 3.10-safe)
    except Exception:
        return datetime.now(timezone.utc).timestamp()


@dataclass
class FailedAttempt:
    epoch: float
    iso_time: str
    user: str


@dataclass
class BruteForceCorrelationResult:
    is_brute_force: bool
    failure_count: int
    threshold: int
    window_seconds: float
    source_ip: str
    target_user: str
    explanation: str
    attempts_in_window: int

    def to_dict(self) -> Dict[str, Any]:
        return {
            "is_brute_force": self.is_brute_force,
            "failure_count": self.failure_count,
            "threshold": self.threshold,
            "window_seconds": self.window_seconds,
            "source_ip": self.source_ip,
            "target_user": self.target_user,
            "explanation": self.explanation,
            "attempts_in_window": self.attempts_in_window,
        }


class BruteForceCorrelator:
    """
    Distributed sliding-window correlation engine for authentication failure telemetry.
    Backing storage: PostgreSQL (table `soar_auth_failure_events`) with in-memory fallback.
    Correlates multiple failed logons from the same source IP within a configurable time window.
    Survives worker process crashes and coordinates across concurrent worker processes.
    """

    def __init__(self, threshold: int = 5, window_seconds: float = 60.0, use_db: bool = True):
        self.threshold = threshold
        self.window_seconds = window_seconds
        self.use_db = use_db and _HAS_POSTGRES
        self._lock = threading.Lock()
        # In-memory fallback caches
        # Key: (source_ip, target_user) -> List[FailedAttempt]
        self._user_attempts: Dict[Tuple[str, str], List[FailedAttempt]] = {}
        # Key: source_ip -> List[FailedAttempt] (aggregated across users for password spraying detection)
        self._ip_attempts: Dict[str, List[FailedAttempt]] = {}
        self._seen_event_ids: set[str] = set()

    def record_failed_attempt(
        self,
        source_ip: str,
        target_user: str,
        timestamp: Any,
        is_external_confirmed: bool = False,
        event_id: Optional[str] = None,
    ) -> BruteForceCorrelationResult:
        """
        Records an authentication failure event and evaluates if the sliding-window threshold is breached.
        is_external_confirmed: Set True if an external SIEM rule (e.g. Wazuh Rule 100201) confirmed brute-force.
        event_id: Unique event identifier for idempotent tracking.
        """
        ip = str(source_ip or "unknown").strip()
        user = str(target_user or "unknown").strip()
        epoch = parse_timestamp_epoch(timestamp)
        iso_str = datetime.fromtimestamp(epoch, tz=timezone.utc).isoformat().replace("+00:00", "Z")

        # 1. Try PostgreSQL distributed correlation first if enabled
        if self.use_db and SessionFactory is not None and SoarAuthFailureEvent is not None:
            try:
                db_result = self._record_db(
                    ip=ip,
                    user=user,
                    epoch=epoch,
                    event_id=event_id,
                    is_external_confirmed=is_external_confirmed,
                )
                if db_result is not None:
                    return db_result
            except Exception as exc:
                logger.warning("PostgreSQL correlation failed, falling back to in-memory: %s", exc)

        # 2. In-memory fallback sliding window
        return self._record_in_memory(
            ip=ip,
            user=user,
            epoch=epoch,
            iso_str=iso_str,
            event_id=event_id,
            is_external_confirmed=is_external_confirmed,
        )

    def _record_db(
        self,
        ip: str,
        user: str,
        epoch: float,
        event_id: Optional[str],
        is_external_confirmed: bool,
    ) -> Optional[BruteForceCorrelationResult]:
        """PostgreSQL-backed atomic insertion and sliding-window query."""
        from sqlalchemy import func

        if SessionFactory is None or SoarAuthFailureEvent is None:
            return None
        dt = datetime.fromtimestamp(epoch, tz=timezone.utc)
        record_id = str(uuid.uuid4())
        ev_id = str(event_id).strip() if event_id else f"ev-{uuid.uuid4().hex[:16]}"

        with SessionFactory() as session:
            # Idempotency check: avoid double counting duplicate deliveries of same event_id
            existing = None
            if ev_id:
                existing = session.query(SoarAuthFailureEvent.id).filter(
                    SoarAuthFailureEvent.event_id == ev_id
                ).first()

            if not existing:
                entry = SoarAuthFailureEvent(
                    id=record_id,
                    event_id=ev_id,
                    source_ip=ip,
                    target_user=user,
                    occurred_at=dt,
                    created_at=datetime.now(timezone.utc),
                )
                session.add(entry)
                session.commit()

            # Sliding window count [dt - window_seconds, dt]
            cutoff = dt - timedelta(seconds=self.window_seconds)

            user_count = (
                session.query(func.count(SoarAuthFailureEvent.id))
                .filter(
                    SoarAuthFailureEvent.source_ip == ip,
                    SoarAuthFailureEvent.target_user == user,
                    SoarAuthFailureEvent.occurred_at >= cutoff,
                    SoarAuthFailureEvent.occurred_at <= dt,
                )
                .scalar()
                or 0
            )

            total_ip_count = (
                session.query(func.count(SoarAuthFailureEvent.id))
                .filter(
                    SoarAuthFailureEvent.source_ip == ip,
                    SoarAuthFailureEvent.occurred_at >= cutoff,
                    SoarAuthFailureEvent.occurred_at <= dt,
                )
                .scalar()
                or 0
            )

            is_breached = (
                is_external_confirmed
                or user_count >= self.threshold
                or total_ip_count >= (self.threshold * 2)
            )

            if is_breached:
                if is_external_confirmed:
                    explanation = (
                        f"Wazuh Rule 100201 confirmed brute-force campaign from {ip} "
                        f"({user_count} failures observed in {self.window_seconds:.0f}s window)."
                    )
                else:
                    explanation = (
                        f"Brute-force threshold breached: {user_count} failed logins observed from {ip} "
                        f"targeting account '{user}' within {self.window_seconds:.0f}s (Threshold: {self.threshold})."
                    )
            else:
                explanation = (
                    f"Authentication failure recorded ({user_count}/{self.threshold} in {self.window_seconds:.0f}s). "
                    f"Below brute-force threshold."
                )

            return BruteForceCorrelationResult(
                is_brute_force=is_breached,
                failure_count=user_count,
                threshold=self.threshold,
                window_seconds=self.window_seconds,
                source_ip=ip,
                target_user=user,
                explanation=explanation,
                attempts_in_window=user_count,
            )

    def _record_in_memory(
        self,
        ip: str,
        user: str,
        epoch: float,
        iso_str: str,
        event_id: Optional[str],
        is_external_confirmed: bool,
    ) -> BruteForceCorrelationResult:
        with self._lock:
            # Prevent duplicate event counting in-memory
            if event_id:
                if event_id in self._seen_event_ids:
                    return self.check_status(ip, user, epoch)
                self._seen_event_ids.add(event_id)

            key = (ip, user)
            attempts = self._user_attempts.setdefault(key, [])
            attempts.append(FailedAttempt(epoch=epoch, iso_time=iso_str, user=user))

            ip_list = self._ip_attempts.setdefault(ip, [])
            ip_list.append(FailedAttempt(epoch=epoch, iso_time=iso_str, user=user))

            cutoff = epoch - self.window_seconds
            valid_user_attempts = [a for a in attempts if a.epoch >= cutoff]
            self._user_attempts[key] = valid_user_attempts

            valid_ip_attempts = [a for a in ip_list if a.epoch >= cutoff]
            self._ip_attempts[ip] = valid_ip_attempts

            user_count = len(valid_user_attempts)
            total_ip_count = len(valid_ip_attempts)

            is_breached = (
                is_external_confirmed
                or user_count >= self.threshold
                or total_ip_count >= (self.threshold * 2)
            )

            if is_breached:
                if is_external_confirmed:
                    explanation = (
                        f"Wazuh Rule 100201 confirmed brute-force campaign from {ip} "
                        f"({user_count} failures observed in {self.window_seconds:.0f}s window)."
                    )
                else:
                    explanation = (
                        f"Brute-force threshold breached: {user_count} failed logins observed from {ip} "
                        f"targeting account '{user}' within {self.window_seconds:.0f}s (Threshold: {self.threshold})."
                    )
            else:
                explanation = (
                    f"Authentication failure recorded ({user_count}/{self.threshold} in {self.window_seconds:.0f}s). "
                    f"Below brute-force threshold."
                )

            return BruteForceCorrelationResult(
                is_brute_force=is_breached,
                failure_count=user_count,
                threshold=self.threshold,
                window_seconds=self.window_seconds,
                source_ip=ip,
                target_user=user,
                explanation=explanation,
                attempts_in_window=user_count,
            )

    def check_status(
        self,
        source_ip: str,
        target_user: Optional[str] = None,
        timestamp: Optional[Any] = None,
    ) -> BruteForceCorrelationResult:
        ip = str(source_ip or "unknown").strip()
        user = str(target_user or "unknown").strip()
        epoch = parse_timestamp_epoch(timestamp)

        if self.use_db and SessionFactory is not None and SoarAuthFailureEvent is not None:
            try:
                from sqlalchemy import func
                dt = datetime.fromtimestamp(epoch, tz=timezone.utc)
                cutoff = dt - timedelta(seconds=self.window_seconds)
                with SessionFactory() as session:
                    count = (
                        session.query(func.count(SoarAuthFailureEvent.id))
                        .filter(
                            SoarAuthFailureEvent.source_ip == ip,
                            SoarAuthFailureEvent.target_user == user,
                            SoarAuthFailureEvent.occurred_at >= cutoff,
                            SoarAuthFailureEvent.occurred_at <= dt,
                        )
                        .scalar()
                        or 0
                    )
                    is_breached = count >= self.threshold
                    explanation = (
                        f"{count} attempts in {self.window_seconds:.0f}s window"
                        + (" (Threshold breached)" if is_breached else " (Below threshold)")
                    )
                    return BruteForceCorrelationResult(
                        is_brute_force=is_breached,
                        failure_count=count,
                        threshold=self.threshold,
                        window_seconds=self.window_seconds,
                        source_ip=ip,
                        target_user=user,
                        explanation=explanation,
                        attempts_in_window=count,
                    )
            except Exception as exc:
                logger.debug("DB check_status failed, using memory: %s", exc)

        cutoff = epoch - self.window_seconds
        with self._lock:
            key = (ip, user)
            attempts = [a for a in self._user_attempts.get(key, []) if a.epoch >= cutoff]
            self._user_attempts[key] = attempts
            count = len(attempts)
            is_breached = count >= self.threshold

            explanation = (
                f"{count} attempts in {self.window_seconds:.0f}s window"
                + (" (Threshold breached)" if is_breached else " (Below threshold)")
            )

            return BruteForceCorrelationResult(
                is_brute_force=is_breached,
                failure_count=count,
                threshold=self.threshold,
                window_seconds=self.window_seconds,
                source_ip=ip,
                target_user=user,
                explanation=explanation,
                attempts_in_window=count,
            )

    def prune_old_events(self, older_than_hours: int = 24) -> int:
        """Prunes authentication failure records older than specified hours."""
        if not self.use_db or SessionFactory is None or SoarAuthFailureEvent is None:
            return 0
        try:
            cutoff = datetime.now(timezone.utc) - timedelta(hours=older_than_hours)
            with SessionFactory() as session:
                deleted = (
                    session.query(SoarAuthFailureEvent)
                    .filter(SoarAuthFailureEvent.occurred_at < cutoff)
                    .delete()
                )
                session.commit()
                return int(deleted)
        except Exception as exc:
            logger.warning("Prune old events failed: %s", exc)
            return 0

    def reset(self) -> None:
        """Resets both in-memory state and database state for test fixtures."""
        with self._lock:
            self._user_attempts.clear()
            self._ip_attempts.clear()
            self._seen_event_ids.clear()
        if self.use_db and SessionFactory is not None and SoarAuthFailureEvent is not None:
            try:
                with SessionFactory() as session:
                    session.query(SoarAuthFailureEvent).delete()
                    session.commit()
            except Exception as exc:
                logger.debug("DB reset failed: %s", exc)


# Alias for explicit distributed naming
DistributedBruteForceCorrelator = BruteForceCorrelator

# Global Correlator Singleton
brute_force_correlator = BruteForceCorrelator(threshold=5, window_seconds=60.0)
