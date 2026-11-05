from __future__ import annotations

from typing import Any, Dict, List, Optional

from .schemas import AuditRecord, utc_now_iso


class AuditTrail:
    def __init__(self, source: str = "soar"):
        self.source = source
        self.records: List[AuditRecord] = []

    def add_record(
        self,
        *,
        trace_id: str,
        event_id: str,
        actor: str,
        action: str,
        result: str,
        details: Optional[Dict[str, Any]] = None,
        is_mock: bool = False,
    ) -> AuditRecord:
        audit = AuditRecord(
            audit_id=f"audit-{trace_id}-{len(self.records) + 1}",
            trace_id=trace_id,
            event_id=event_id,
            timestamp=utc_now_iso(),
            actor=actor,
            action=action,
            result=result,
            source=self.source,
            details=details or {},
            is_mock=is_mock,
        )
        audit.validate()
        self.records.append(audit)
        return audit

    def to_dict(self) -> List[Dict[str, Any]]:
        return [record.to_dict() for record in self.records]


def create_audit_record(
    *,
    trace_id: str,
    event_id: str,
    actor: str,
    action: str,
    result: str,
    source: str = "soar",
    details: Optional[Dict[str, Any]] = None,
    is_mock: bool = False,
) -> AuditRecord:
    trail = AuditTrail(source=source)
    return trail.add_record(
        trace_id=trace_id,
        event_id=event_id,
        actor=actor,
        action=action,
        result=result,
        details=details,
        is_mock=is_mock,
    )
