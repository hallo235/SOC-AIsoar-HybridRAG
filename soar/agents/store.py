"""
soar/agents/store.py — persistence of agent sessions, messages, tool calls and handoffs (ADR-48).

PostgreSQL in production (migration f6b2c8d4e0a1), the hermetic SQLite IAM database in tests — the same SQLAlchemy
models. Ownership is enforced here: a session is read only by its owner; a handoff is decided only by someone else
(also a database CHECK constraint).
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, cast

from sqlalchemy import select, update
from sqlalchemy.engine import CursorResult
from sqlalchemy.exc import IntegrityError

from soar.iam.db import SessionFactory
from soar.persistence.models import SoarAgentHandoff, SoarAgentMessage, SoarAgentSession, SoarAgentToolCall

MAX_SESSIONS_LISTED = 50
HISTORY_TURNS = 6


class HandoffError(ValueError):
    """Refused handoff operation (wrong role, own handoff, already decided)."""


def _id(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex[:20]}"


def _iso(d: Optional[datetime]) -> Optional[str]:
    if d is None:
        return None
    return (d if d.tzinfo else d.replace(tzinfo=timezone.utc)).isoformat()


def _now() -> datetime:
    return datetime.now(timezone.utc)


class AgentStore:
    def __init__(self, session_factory: Any = None) -> None:
        self._sf = session_factory or SessionFactory

    # ── sessions ────────────────────────────────────────────────────────────────────────────────────────────────
    def open_session(self, *, session_id: Optional[str], user_id: str, username: str, profile: str,
                     title: str, alert_id: Optional[str]) -> Dict[str, Any]:
        with self._sf() as db:
            row = db.get(SoarAgentSession, session_id) if session_id else None
            if row is not None and (row.user_id != user_id or row.profile != profile):
                row = None  # never continue another user's (or another agent's) session
            if row is None:
                row = SoarAgentSession(id=_id("ags"), user_id=user_id, username=username, profile=profile,
                                       title=(title or "")[:200], context_alert_id=alert_id,
                                       created_at=_now(), updated_at=_now())
                db.add(row)
            else:
                if alert_id:
                    row.context_alert_id = alert_id
                row.updated_at = _now()
            db.commit()
            return self._session_dict(row)

    @staticmethod
    def _session_dict(row: SoarAgentSession) -> Dict[str, Any]:
        return {"session_id": row.id, "profile": row.profile, "title": row.title, "alert_id": row.context_alert_id,
                "created_at": _iso(row.created_at), "updated_at": _iso(row.updated_at)}

    def list_sessions(self, user_id: str, limit: int = MAX_SESSIONS_LISTED) -> List[Dict[str, Any]]:
        with self._sf() as db:
            rows = db.scalars(select(SoarAgentSession).where(SoarAgentSession.user_id == user_id)
                              .order_by(SoarAgentSession.updated_at.desc()).limit(limit)).all()
            return [self._session_dict(r) for r in rows]

    def get_session(self, session_id: str, user_id: str) -> Optional[Dict[str, Any]]:
        with self._sf() as db:
            row = db.get(SoarAgentSession, session_id)
            if row is None or row.user_id != user_id:
                return None
            msgs = db.scalars(select(SoarAgentMessage).where(SoarAgentMessage.session_id == session_id)
                              .order_by(SoarAgentMessage.created_at.asc())).all()
            out = self._session_dict(row)
            out["messages"] = [{"message_id": m.id, "role": m.role, "content": m.content, "result": m.result,
                                "task": m.task, "status": m.status, "created_at": _iso(m.created_at)} for m in msgs]
            return out

    def history(self, session_id: str, turns: int = HISTORY_TURNS) -> List[Dict[str, Any]]:
        with self._sf() as db:
            msgs = db.scalars(select(SoarAgentMessage).where(SoarAgentMessage.session_id == session_id)
                              .order_by(SoarAgentMessage.created_at.desc()).limit(turns * 2)).all()
            return [{"role": m.role, "content": (m.content or "")[:600], "task": m.task} for m in reversed(msgs)]

    # ── messages and tool calls ─────────────────────────────────────────────────────────────────────────────────
    def add_message(self, session_id: str, role: str, content: str, *, result: Optional[Dict[str, Any]] = None,
                    task: Optional[str] = None, status: str = "OK", model: Optional[str] = None,
                    input_tokens: int = 0, output_tokens: int = 0, latency_ms: float = 0.0) -> str:
        mid = _id("agm")
        with self._sf() as db:
            db.add(SoarAgentMessage(id=mid, session_id=session_id, role=role, content=content or "", result=result,
                                    task=task, status=status, model=model, input_tokens=max(0, int(input_tokens or 0)),
                                    output_tokens=max(0, int(output_tokens or 0)), latency_ms=float(latency_ms or 0),
                                    created_at=_now()))
            db.commit()
        return mid

    def add_tool_calls(self, session_id: str, message_id: Optional[str], user_id: str, profile: str,
                       calls: List[Dict[str, Any]]) -> None:
        if not calls:
            return
        with self._sf() as db:
            for c in calls:
                db.add(SoarAgentToolCall(id=_id("agt"), session_id=session_id, message_id=message_id, user_id=user_id,
                                         profile=profile, tool=c["tool"], arguments=c.get("arguments") or {},
                                         status=c["status"], error=(c.get("error") or None) and str(c["error"])[:500],
                                         duration_ms=float(c.get("duration_ms") or 0), created_at=_now()))
            db.commit()

    def tool_calls(self, session_id: str, user_id: str) -> List[Dict[str, Any]]:
        with self._sf() as db:
            rows = db.scalars(select(SoarAgentToolCall).where(SoarAgentToolCall.session_id == session_id,
                                                              SoarAgentToolCall.user_id == user_id)
                              .order_by(SoarAgentToolCall.created_at.asc())).all()
            return [{"tool": r.tool, "status": r.status, "error": r.error, "duration_ms": r.duration_ms,
                     "message_id": r.message_id, "created_at": _iso(r.created_at)} for r in rows]

    # ── handoffs ────────────────────────────────────────────────────────────────────────────────────────────────
    @staticmethod
    def _handoff_dict(h: SoarAgentHandoff) -> Dict[str, Any]:
        return {"id": h.id, "kind": h.kind, "from_profile": h.from_profile, "to_profile": h.to_profile,
                "created_by": h.created_by, "session_id": h.session_id, "message_id": h.message_id,
                "alert_id": h.alert_id, "title": h.title, "payload": h.payload, "status": h.status,
                "decided_by": h.decided_by, "decision_note": h.decision_note, "created_at": _iso(h.created_at),
                "decided_at": _iso(h.decided_at)}

    def handoff_for_message(self, message_id: str) -> Optional[Dict[str, Any]]:
        with self._sf() as db:
            h = db.scalars(select(SoarAgentHandoff).where(SoarAgentHandoff.message_id == message_id)).first()
            return self._handoff_dict(h) if h else None

    @staticmethod
    def _audit_handoff(db: Any, *, action: str, actor_user_id: str, actor_username: str,
                       resource_id: str, metadata: Dict[str, Any]) -> None:
        from soar.iam.audit_logger import IAMAuditLogger

        IAMAuditLogger.log(
            session=db,
            action=action,
            resource_type="agent_handoff",
            result="SUCCESS",
            actor_user_id=actor_user_id,
            actor_username=actor_username,
            resource_id=resource_id,
            metadata=metadata,
        )

    @staticmethod
    def _is_duplicate_message_error(exc: IntegrityError) -> bool:
        constraint = getattr(getattr(exc.orig, "diag", None), "constraint_name", None)
        if constraint is not None:
            return constraint == "uq_soar_agent_handoffs_message"
        message = str(exc.orig).lower()
        return "unique constraint failed: soar_agent_handoffs.message_id" in message

    def create_handoff(self, *, kind: str, from_profile: str, to_profile: str, created_by: str,
                       created_by_user_id: str, session_id: Optional[str], message_id: Optional[str],
                       alert_id: Optional[str], title: str, payload: Dict[str, Any]) -> Dict[str, Any]:
        with self._sf() as db:
            h = SoarAgentHandoff(id=_id("agh"), kind=kind, from_profile=from_profile, to_profile=to_profile,
                                 created_by=created_by, created_by_user_id=created_by_user_id, session_id=session_id,
                                 message_id=message_id, alert_id=alert_id, title=title[:200], payload=payload,
                                 status="OPEN", created_at=_now())
            db.add(h)
            try:
                self._audit_handoff(db, action="AGENT_HANDOFF_CREATE", actor_user_id=created_by_user_id,
                                    actor_username=created_by, resource_id=h.id,
                                    metadata={"kind": kind, "to": to_profile})
                db.commit()
            except IntegrityError as exc:  # uq_soar_agent_handoffs_message: one handoff per agent answer (QA-ADM-2)
                db.rollback()
                if self._is_duplicate_message_error(exc):
                    raise HandoffError("this answer was already sent as a handoff") from None
                raise
            except BaseException:
                db.rollback()
                raise
            return self._handoff_dict(h)

    def list_handoffs(self, *, to_profile: Optional[str] = None, created_by_user_id: Optional[str] = None,
                      status: Optional[str] = None, limit: int = 50) -> List[Dict[str, Any]]:
        with self._sf() as db:
            q = select(SoarAgentHandoff)
            if to_profile:
                q = q.where(SoarAgentHandoff.to_profile == to_profile)
            if created_by_user_id:
                q = q.where(SoarAgentHandoff.created_by_user_id == created_by_user_id)
            if status:
                q = q.where(SoarAgentHandoff.status == status)
            rows = db.scalars(q.order_by(SoarAgentHandoff.created_at.desc()).limit(limit)).all()
            return [self._handoff_dict(h) for h in rows]

    def handoffs_for_alert(self, alert_id: str, limit: int = 20) -> List[Dict[str, Any]]:
        """HF-05: escalation handoffs of one alert, oldest first (case reconciliation)."""
        with self._sf() as db:
            rows = db.scalars(select(SoarAgentHandoff).where(SoarAgentHandoff.alert_id == alert_id,
                                                             SoarAgentHandoff.kind == "escalation_package")
                              .order_by(SoarAgentHandoff.created_at).limit(limit)).all()
            return [self._handoff_dict(h) for h in rows]

    def get_handoff(self, handoff_id: str) -> Optional[Dict[str, Any]]:
        with self._sf() as db:
            h = db.get(SoarAgentHandoff, handoff_id)
            return self._handoff_dict(h) if h else None

    def decide_handoff(self, handoff_id: str, *, decision: str, decided_by: str, decided_by_user_id: str,
                       note: str, allowed_profiles: List[str]) -> Dict[str, Any]:
        if decision not in ("ACCEPTED", "RETURNED"):
            raise HandoffError("decision must be ACCEPTED or RETURNED")
        with self._sf() as db:
            h = db.get(SoarAgentHandoff, handoff_id, with_for_update=True)
            if h is None:
                raise LookupError(handoff_id)
            if h.to_profile not in allowed_profiles:
                raise PermissionError("this handoff is addressed to another role")
            if h.created_by_user_id == decided_by_user_id:
                raise HandoffError("Four-Eyes: the creator of a handoff cannot decide it")
            if h.status != "OPEN":
                raise HandoffError(f"handoff already {h.status}")
            # compare-and-set: the first decision wins on every backend (SQLite ignores FOR UPDATE; QA-ADM-1)
            res = db.execute(update(SoarAgentHandoff)
                             .where(SoarAgentHandoff.id == handoff_id, SoarAgentHandoff.status == "OPEN")
                             .values(status=decision, decided_by=decided_by, decided_by_user_id=decided_by_user_id,
                                     decision_note=note[:2000], decided_at=_now()))
            if cast("CursorResult[Any]", res).rowcount != 1:
                db.rollback()
                current = db.get(SoarAgentHandoff, handoff_id)
                raise HandoffError(f"handoff already {current.status if current else 'decided'}")
            try:
                self._audit_handoff(db, action="AGENT_HANDOFF_DECIDE", actor_user_id=decided_by_user_id,
                                    actor_username=decided_by, resource_id=handoff_id,
                                    metadata={"decision": decision})
                db.commit()
            except BaseException:
                db.rollback()
                raise
            db.expire_all()
            return self._handoff_dict(db.get(SoarAgentHandoff, handoff_id))
