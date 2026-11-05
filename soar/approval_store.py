from __future__ import annotations

import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone, timedelta
from typing import Any, Dict, List, Optional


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
        return asdict(self)


class ApprovalStore:
    """In-memory thread-safe approval store for Human-In-The-Loop actions."""

    def __init__(self) -> None:
        self.approvals: Dict[str, ApprovalRecord] = {}

    def create_request(
        self,
        event_id: str,
        trace_id: str,
        action: str,
        target: str,
        reason: str,
        risk_score: int = 50,
        expires_minutes: int = 30,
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
        )
        self.approvals[approval_id] = record
        return record

    def record_decision(
        self,
        approval_id: str,
        decision: str,  # "APPROVED" or "REJECTED"
        approver: str = "soc1_analyst",
        note: Optional[str] = None,
    ) -> ApprovalRecord:
        record = self.approvals.get(approval_id)
        if not record:
            raise KeyError(f"Approval ID {approval_id} not found")

        if record.is_expired():
            record.status = "EXPIRED"
            raise TimeoutError(f"Approval ID {approval_id} has expired")

        if record.status != "PENDING":
            raise ValueError(f"Approval ID {approval_id} is already in state {record.status}")

        valid_decisions = {"APPROVED", "REJECTED"}
        clean_decision = decision.upper().strip()
        if clean_decision not in valid_decisions:
            raise ValueError(f"Decision must be one of {valid_decisions}")

        record.status = clean_decision
        record.decided_at = utc_now_iso()
        record.approver = approver
        record.decision_note = note or f"Decided as {clean_decision} by {approver}"
        if clean_decision == "APPROVED":
            record.executed = True

        return record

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
