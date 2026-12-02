from __future__ import annotations

import threading
import uuid
from dataclasses import asdict, dataclass, field, fields
from datetime import datetime, timezone, timedelta
from typing import Any, Dict, Iterable, List, Optional

# Định danh người yêu cầu cho các approval do pipeline tự sinh (không phải con người).
SYSTEM_REQUESTER = "system:orchestrator"

# APR-01: a persisted decision is final; shared by the SQLite and PostgreSQL recommendation stores.
TERMINAL_APPROVAL_STATES = frozenset({"APPROVED", "REJECTED", "EXPIRED"})


def effective_approval_status(approval: Any, now: Optional[datetime] = None) -> str:
    """APR-02: the status a reader must see. A stored PENDING approval past its expires_at is EXPIRED (deciding it is
    already refused by ApprovalStore); listing, KPIs and the case workflow guard use this instead of the stored word."""
    if not isinstance(approval, dict):
        return "PENDING"
    status = str(approval.get("status") or "PENDING").upper()
    if status != "PENDING":
        return status
    raw = approval.get("expires_at")
    if not raw:
        return status
    try:
        exp = datetime.fromisoformat(str(raw).replace("Z", "+00:00"))
    except ValueError:
        return status
    if exp.tzinfo is None:
        exp = exp.replace(tzinfo=timezone.utc)
    return "EXPIRED" if (now or utc_now()) > exp else status


def escalation_ttl_minutes() -> int:
    """ADR-59: how long L2 has to decide a request that a human (L1) sent. Default one shift (480 min), 5..1440."""
    import os
    try:
        value = int(os.getenv("SOAR_ESCALATION_APPROVAL_TTL_MINUTES", "480"))
    except ValueError:
        value = 480
    return max(5, min(value, 1440))


def _iso(dt: datetime) -> str:
    return dt.replace(microsecond=0).isoformat().replace("+00:00", "Z")


def open_for_human_request(approval: Dict[str, Any], requester: str, requester_id: Optional[str], *,
                           now: Optional[datetime] = None, ttl_minutes: Optional[int] = None,
                           new_id: Optional[str] = None) -> tuple:
    """ADR-59: the decision window of an escalated proposal starts when a human asks for it, not when the pipeline
    proposed it (30 min). Returns ``(approval, expired_copy, action)``:

      * ``("stamped")``  PENDING and still open: the first human requester is recorded, expiry extended to now + TTL;
      * ``("renewed")``  past expires_at (or stored EXPIRED): a NEW approval id is issued for the same proposal with this
        requester; the expired one is returned for the history (a terminal record is never reopened, APR-01);
      * ``("unchanged")`` APPROVED / REJECTED (final), no approval, or a human requester is already recorded.
    """
    if not isinstance(approval, dict) or not approval.get("approval_id"):
        return approval, None, "unchanged"
    stored = str(approval.get("status") or "PENDING").upper()
    if stored in ("APPROVED", "REJECTED"):
        return approval, None, "unchanged"
    now = now or utc_now()
    expires = _iso(now + timedelta(minutes=ttl_minutes or escalation_ttl_minutes()))
    if effective_approval_status(approval, now) == "EXPIRED":
        expired = {**approval, "status": "EXPIRED", "executed": False}
        fresh = {k: approval.get(k) for k in ("event_id", "trace_id", "action", "target", "reason", "risk_score")
                 if approval.get(k) is not None}
        fresh.update(approval_id=new_id or f"appr-{uuid.uuid4().hex[:10]}", status="PENDING", created_at=_iso(now),
                     expires_at=expires, requested_by=requester, requested_by_user_id=requester_id,
                     renewed_from=approval.get("approval_id"), executed=False)
        return fresh, expired, "renewed"
    if approval.get("requested_by") not in (None, "", SYSTEM_REQUESTER):
        return approval, None, "unchanged"  # the first human requester is kept; a later one never overwrites it
    out = {**approval, "requested_by": requester, "requested_by_user_id": requester_id, "executed": False}
    try:
        current = datetime.fromisoformat(str(out.get("expires_at")).replace("Z", "+00:00"))
        current = current if current.tzinfo else current.replace(tzinfo=timezone.utc)
    except ValueError:
        current = None
    if current is None or current < now + timedelta(minutes=ttl_minutes or escalation_ttl_minutes()):
        out["expires_at"] = expires
    return out, None, "stamped"


class ApprovalAlreadyDecidedError(ValueError):
    """A different decision was already persisted for this approval (first decision wins)."""


def guard_decision_transition(approval_id: str, current_status: Any, current_decider: Any,
                              incoming_status: Any, incoming_decider: Any) -> bool:
    """Return True when the persisted decision must be kept unchanged (it is terminal). Raise
    ApprovalAlreadyDecidedError when the incoming write tries to replace it with another decision or decider.
    Returns False when the persisted state is not terminal and the write may proceed."""
    cur = str(current_status or "").upper()
    if cur not in TERMINAL_APPROVAL_STATES:
        return False
    inc = str(incoming_status or "PENDING").upper()
    inc_decider = str(incoming_decider or "") or None
    if inc in TERMINAL_APPROVAL_STATES and (
            inc != cur or (inc_decider and current_decider and inc_decider != str(current_decider))):
        raise ApprovalAlreadyDecidedError(f"Approval {approval_id} was already decided ({cur}); decision not changed.")
    return True


def _norm(value: Any) -> str:
    return str(value or "").strip().lower()


def is_self_approval(record: "ApprovalRecord", approver_identities: Iterable[Any]) -> bool:
    """Four-Eyes: True nếu bất kỳ định danh nào của approver trùng với người yêu cầu (username hoặc user id)."""
    requester = {_norm(record.requested_by), _norm(record.requested_by_user_id)} - {""}
    approver = {_norm(v) for v in approver_identities} - {""}
    return bool(requester & approver)


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def utc_now_iso() -> str:
    return utc_now().replace(microsecond=0).isoformat().replace("+00:00", "Z")


@dataclass
class ApprovalRecord:
    approval_id: str
    event_id: str
    trace_id: str
    action: str  # "KILL", "BLOCK", "ESCALATE"
    target: str  # Target IP or Process
    reason: str
    risk_score: int
    status: str = "PENDING"  # "PENDING", "APPROVED", "REJECTED", "EXPIRED"
    created_at: str = field(default_factory=utc_now_iso)
    expires_at: str = field(default_factory=lambda: (utc_now() + timedelta(minutes=30)).replace(microsecond=0).isoformat().replace("+00:00", "Z"))
    decided_at: Optional[str] = None
    approver: Optional[str] = None
    decision_note: Optional[str] = None
    requested_by: Optional[str] = None
    requested_by_user_id: Optional[str] = None
    approver_user_id: Optional[str] = None
    executed: bool = False

    def is_expired(self) -> bool:
        if self.status != "PENDING":
            return False
        try:
            exp = datetime.fromisoformat(self.expires_at.replace("Z", "+00:00"))
            return utc_now() > exp
        except ValueError:
            return False

    def to_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        data["executed"] = False  # advisory-only invariant
        return data

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ApprovalRecord":
        allowed = {f.name for f in fields(cls)}
        kwargs = {k: v for k, v in data.items() if k in allowed and v is not None}
        kwargs.setdefault("event_id", data.get("event_id") or "unknown")
        kwargs.setdefault("trace_id", data.get("trace_id") or kwargs["event_id"])
        kwargs.setdefault("action", "BLOCK")
        kwargs.setdefault("target", "unknown")
        kwargs.setdefault("reason", "")
        kwargs.setdefault("risk_score", 50)
        kwargs["executed"] = False
        return cls(**kwargs)


class ApprovalStore:
    """
    Cache approval trong tiến trình cho luồng Human-In-The-Loop.

    Nguồn dữ liệu bền vững (source of truth) là recommendation store (SQLite/PostgreSQL); lớp API phải
    gọi `hydrate()` từ bản ghi đã lưu trước khi ra quyết định để không mất `requested_by`/trạng thái sau restart.
    Mọi thao tác ghi được tuần tự hóa bằng lock để tránh hai approver cùng quyết định một yêu cầu.
    """

    def __init__(self) -> None:
        self.approvals: Dict[str, ApprovalRecord] = {}
        self._lock = threading.RLock()

    def hydrate(self, persisted: Dict[str, Any]) -> ApprovalRecord:
        """Đồng bộ bản ghi trong bộ nhớ với bản ghi đã lưu bền vững (bản lưu bền vững được ưu tiên)."""
        with self._lock:
            approval_id = str(persisted["approval_id"])
            current = self.approvals.get(approval_id)
            if current is None:
                current = ApprovalRecord.from_dict({**persisted, "approval_id": approval_id})
                self.approvals[approval_id] = current
                return current
            for key in ("requested_by", "requested_by_user_id", "approver", "approver_user_id",
                        "decided_at", "decision_note", "expires_at"):
                if persisted.get(key):
                    setattr(current, key, persisted[key])
            persisted_status = str(persisted.get("status") or "").upper()
            # Trạng thái kết thúc đã lưu không bao giờ bị bản trong bộ nhớ "mở lại".
            if persisted_status and persisted_status != "PENDING":
                current.status = persisted_status
            return current

    def set_requester(self, approval_id: str, requested_by: str, requested_by_user_id: Optional[str] = None) -> Optional[ApprovalRecord]:
        with self._lock:
            record = self.approvals.get(approval_id)
            if record is not None:
                record.requested_by = requested_by
                record.requested_by_user_id = requested_by_user_id
            return record

    def create_request(
        self,
        event_id: str,
        trace_id: str,
        action: str,
        target: str,
        reason: str,
        risk_score: int = 50,
        expires_minutes: int = 30,
        requested_by: Optional[str] = None,
    ) -> ApprovalRecord:
        approval_id = f"appr-{uuid.uuid4().hex[:10]}"
        now = utc_now()
        exp_iso = (now + timedelta(minutes=expires_minutes)).replace(microsecond=0).isoformat().replace("+00:00", "Z")

        record = ApprovalRecord(
            approval_id=approval_id,
            event_id=event_id,
            trace_id=trace_id,
            action=action,
            target=target,
            reason=reason,
            risk_score=risk_score,
            status="PENDING",
            created_at=now.replace(microsecond=0).isoformat().replace("+00:00", "Z"),
            expires_at=exp_iso,
            requested_by=requested_by,
        )
        self.approvals[approval_id] = record
        return record

    def record_decision(
        self,
        approval_id: str,
        decision: str,  # "APPROVED" or "REJECTED"
        approver: str = "soc1_analyst",
        note: Optional[str] = None,
        approver_user_id: Optional[str] = None,
    ) -> ApprovalRecord:
        with self._lock:
            record = self.approvals.get(approval_id)
            if not record:
                raise KeyError(f"Approval ID {approval_id} not found")

            if record.is_expired():
                record.status = "EXPIRED"
                raise TimeoutError(f"Approval ID {approval_id} has expired")

            if record.status != "PENDING":
                raise ValueError(f"Approval ID {approval_id} is already in state {record.status}")

            if is_self_approval(record, (approver, approver_user_id)):
                raise ValueError(
                    f"Four-Eyes Violation: Approver '{approver}' cannot approve own request (requested by '{record.requested_by}')"
                )

            valid_decisions = {"APPROVED", "REJECTED"}
            clean_decision = decision.upper().strip()
            if clean_decision not in valid_decisions:
                raise ValueError(f"Decision must be one of {valid_decisions}")

            record.status = clean_decision
            record.decided_at = utc_now_iso()
            record.approver = approver
            record.approver_user_id = approver_user_id
            record.decision_note = note or f"Decided as {clean_decision} by {approver}"
            record.executed = False
            return record

    def approve_request(self, approval_id: str, approver: str, note: Optional[str] = None, approver_user_id: Optional[str] = None) -> ApprovalRecord:
        """Convenience method to approve a pending request with Four-Eyes enforcement."""
        return self.record_decision(approval_id, decision="APPROVED", approver=approver, note=note, approver_user_id=approver_user_id)

    def reject_request(self, approval_id: str, approver: str, note: Optional[str] = None, approver_user_id: Optional[str] = None) -> ApprovalRecord:
        """Convenience method to reject a pending request."""
        return self.record_decision(approval_id, decision="REJECTED", approver=approver, note=note, approver_user_id=approver_user_id)

    def get(self, approval_id: str) -> Optional[ApprovalRecord]:
        record = self.approvals.get(approval_id)
        if record and record.is_expired():
            record.status = "EXPIRED"
        return record

    def list_pending(self) -> List[ApprovalRecord]:
        pending = []
        for r in self.approvals.values():
            if r.is_expired():
                r.status = "EXPIRED"
            elif r.status == "PENDING":
                pending.append(r)
        return pending

    def list_all(self) -> List[ApprovalRecord]:
        for r in self.approvals.values():
            if r.is_expired():
                r.status = "EXPIRED"
        return list(self.approvals.values())
