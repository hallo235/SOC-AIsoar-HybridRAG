from __future__ import annotations

from typing import Any, Dict, List, Optional

from .schemas import WorkflowEvent, utc_now_iso

WORKFLOW_STATES = (
    "RECEIVED",
    "NORMALIZED",
    "ENRICHED",
    "RETRIEVED",
    "INVESTIGATING",
    "ANALYZING",
    "ANALYZED",
    "RECOMMENDED",
    "RECOMMENDATION_CREATED",
    "PENDING_APPROVAL",
    "PENDING_HUMAN_APPROVAL",
    "APPROVED",
    "REJECTED",
    "EXECUTION_PENDING",
    "NOT_EXECUTED",
    "EXECUTING",
    "SUCCEEDED",
    "COMPLETED",
    "FAILED",
    "ESCALATED",
    "IN_PROGRESS",
    "RESOLVED",
    "CASE_INITIALIZED",
)


class WorkflowStateMachine:
    def __init__(self, trace_id: str, event_id: str, source: str = "wazuh", is_mock: bool = False):
        self.trace_id = trace_id
        self.event_id = event_id
        self.source = source
        self.is_mock = is_mock
        self.current_state = "RECEIVED"
        self.events: List[WorkflowEvent] = []

    def add_event(self, phase: str, status: str, details: Optional[Dict[str, Any]] = None) -> WorkflowEvent:
        if phase not in WORKFLOW_STATES:
            raise ValueError(f"Unsupported workflow phase: {phase}")

        event = WorkflowEvent(
            event_id=self.event_id,
            trace_id=self.trace_id,
            correlation_id=self.trace_id,
            timestamp=utc_now_iso(),
            source=self.source,
            phase=phase,
            status=status,
            details=details or {},
            is_mock=self.is_mock,
        )
        event.validate()

        self.events.append(event)
        self.current_state = phase
        return event

    def mark_received(self, details: Optional[Dict[str, Any]] = None) -> WorkflowEvent:
        return self.add_event("RECEIVED", "RECEIVED", details)

    def mark_normalized(self, details: Optional[Dict[str, Any]] = None) -> WorkflowEvent:
        return self.add_event("NORMALIZED", "SUCCESS", details)

    def mark_enriched(self, details: Optional[Dict[str, Any]] = None) -> WorkflowEvent:
        return self.add_event("ENRICHED", "SUCCESS", details)

    def mark_retrieved(self, details: Optional[Dict[str, Any]] = None) -> WorkflowEvent:
        return self.add_event("RETRIEVED", "SUCCESS", details)

    def mark_investigating(self, details: Optional[Dict[str, Any]] = None) -> WorkflowEvent:
        return self.add_event("INVESTIGATING", "IN_PROGRESS", details)

    def mark_analyzing(self, details: Optional[Dict[str, Any]] = None) -> WorkflowEvent:
        return self.add_event("ANALYZING", "IN_PROGRESS", details)

    def mark_analyzed(self, details: Optional[Dict[str, Any]] = None) -> WorkflowEvent:
        return self.add_event("ANALYZED", "SUCCESS", details)

    def mark_recommended(self, details: Optional[Dict[str, Any]] = None) -> WorkflowEvent:
        return self.add_event("RECOMMENDED", "SUCCESS", details)

    def mark_recommendation_created(self, details: Optional[Dict[str, Any]] = None) -> WorkflowEvent:
        return self.add_event("RECOMMENDATION_CREATED", "SUCCESS", details)

    def mark_pending_human_approval(self, details: Optional[Dict[str, Any]] = None) -> WorkflowEvent:
        return self.add_event("PENDING_HUMAN_APPROVAL", "PENDING", details)

    def mark_approved(self, details: Optional[Dict[str, Any]] = None) -> WorkflowEvent:
        return self.add_event("APPROVED", "APPROVED", details)

    def mark_rejected(self, details: Optional[Dict[str, Any]] = None) -> WorkflowEvent:
        return self.add_event("REJECTED", "REJECTED", details)

    def mark_execution_pending(self, details: Optional[Dict[str, Any]] = None) -> WorkflowEvent:
        return self.add_event("EXECUTION_PENDING", "PENDING", details)

    def mark_not_executed(self, details: Optional[Dict[str, Any]] = None) -> WorkflowEvent:
        return self.add_event("NOT_EXECUTED", "NOT_EXECUTED", details)

    def mark_completed(self, details: Optional[Dict[str, Any]] = None) -> WorkflowEvent:
        return self.add_event("COMPLETED", "SUCCESS", details)

    def mark_in_progress(self, details: Optional[Dict[str, Any]] = None) -> WorkflowEvent:
        return self.add_event("IN_PROGRESS", "IN_PROGRESS", details)

    def mark_resolved(self, details: Optional[Dict[str, Any]] = None) -> WorkflowEvent:
        return self.add_event("RESOLVED", "RESOLVED", details)

    def mark_failed(self, details: Optional[Dict[str, Any]] = None) -> WorkflowEvent:
        return self.add_event("FAILED", "FAILED", details)

    def to_dict(self) -> List[Dict[str, Any]]:
        return [event.to_dict() for event in self.events]


def create_workflow(trace_id: str, event_id: str, source: str = "wazuh", is_mock: bool = False) -> WorkflowStateMachine:
    return WorkflowStateMachine(trace_id=trace_id, event_id=event_id, source=source, is_mock=is_mock)
