from __future__ import annotations

import json
import logging
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, overload

from soar.timestamps import parse_timestamp_utc

from sqlalchemy import delete, func, select, or_
from sqlalchemy.orm import Session

from soar.iam.db import SessionFactory

logger = logging.getLogger(__name__)

from soar.approval_store import (ApprovalAlreadyDecidedError, TERMINAL_APPROVAL_STATES,  # noqa: E402,F401 (APR-01)
                                 guard_decision_transition)
from soar.persistence.models import (
    SoarAlert,
    SoarApproval,
    SoarAuditLog,
    SoarCase,
    SoarCaseTask,
    SoarRecommendation,
    SoarWorkflowEvent,
    SoarWorkflowExecution,
)
from soar.recommendation.store import (
    InvestigationReportConflict,
    TriageReviewConflict,
    _append_l2_report,
    _apply_handoff_event,
    _merge_escalations,
    _stamp_timeline,
    _ensure_l2_report_audit,
    _ensure_triage_review_audit,
    _triage_case_file,
    _triage_review_matches,
)
from ..typing_utils import dict_or


def _utc_datetime(value: Any) -> Optional[datetime]:
    if value is None or value == "":
        return None
    # Python-version-independent (Wazuh "+0000" offsets fail datetime.fromisoformat on Python 3.10).
    # Invalid input still raises ValueError, as before.
    return parse_timestamp_utc(value if isinstance(value, datetime) else str(value))


def _alert_occurred_at(value: Any, alert_id: str) -> Optional[datetime]:
    """occurred_at of an alert row: NULL (logged) when the source timestamp is invalid — never "now", never a crash.
    The original string stays in sanitized_payload / the raw queue envelope."""
    try:
        return _utc_datetime(value)
    except ValueError as exc:
        logger.warning("alert %s: unparseable source timestamp (%s); occurred_at left NULL", alert_id, exc)
        return None


@overload
def _timestamp(value: datetime) -> str: ...
@overload
def _timestamp(value: Optional[datetime]) -> Optional[str]: ...
def _timestamp(value: Optional[datetime]) -> Optional[str]:
    return value.isoformat().replace("+00:00", "Z") if value else None


def _json_value(value: Any, default: Any) -> Any:
    if value is None:
        return default
    return json.loads(json.dumps(value, ensure_ascii=False, default=str))


class PostgresRecommendationStore:
    """PostgreSQL-backed recommendation and SOAR operational repository."""

    def __init__(self) -> None:
        pass

    @staticmethod
    def _row_to_dict(row: SoarRecommendation) -> Dict[str, Any]:
        playbook = row.playbook_json or {}
        source_alert = row.source_alert_json or {}
        dataset_id = row.dataset_id or source_alert.get("dataset_id")
        return {
            "recommendation_id": row.recommendation_id,
            "correlation_id": row.correlation_id,
            "alert_id": row.alert_id,
            "fingerprint": row.fingerprint,
            "source": row.source,
            "source_mode": row.source_mode,
            "dataset_id": dataset_id,
            "domain": row.domain,
            "attack_type": row.attack_type,
            "severity": row.severity,
            "confidence": row.confidence,
            "risk_score": row.risk_score,
            "summary": row.summary,
            "evidence": row.evidence_json or [],
            "knowledge_references": row.knowledge_refs_json or [],
            "recommended_playbook": playbook,
            "rag_mode": playbook.get("rag_mode") if isinstance(playbook, dict) else None,
            "ai_mode": playbook.get("ai_mode") if isinstance(playbook, dict) else None,
            "hybrid_rag": playbook.get("hybrid_rag"),
            "playbook_recommendation": playbook.get("playbook_recommendation"),
            "analysis": playbook.get("analysis"),
            "operational_graph": playbook.get("operational_graph") if isinstance(playbook, dict) else None,
            "extracted_entities": playbook.get("extracted_entities") if isinstance(playbook, dict) else None,
            "pipeline_stages": playbook.get("pipeline_stages"),
            "audit_trail": playbook.get("audit_trail"),
            "proposed_actions": row.proposed_actions_json or [],
            "execution_mode": row.execution_mode,
            "status": row.status,
            "analyst_review": row.analyst_review_json or {},
            "source_alert": source_alert,
            "created_at": _timestamp(row.created_at),
            "updated_at": _timestamp(row.updated_at),
        }

    @staticmethod
    def _find_existing(session: Session, rec: Dict[str, Any]) -> Optional[SoarRecommendation]:
        rec_id = str(rec.get("recommendation_id") or rec.get("correlation_id") or "rec-unknown")
        fingerprint = rec.get("fingerprint")
        alert_id = rec.get("alert_id")
        clauses = [SoarRecommendation.recommendation_id == rec_id]
        if fingerprint:
            clauses.append(SoarRecommendation.fingerprint == str(fingerprint))
        if alert_id and alert_id != "unknown":
            clauses.append(SoarRecommendation.alert_id == str(alert_id))
        return session.scalar(select(SoarRecommendation).where(or_(*clauses)).limit(1))

    @staticmethod
    def _save_alert(
        session: Session,
        rec: Dict[str, Any],
        workflow_status: str = "RECOMMENDED",
    ) -> SoarAlert:
        source_alert = rec.get("source_alert") or {}
        alert_id = str(rec.get("alert_id") or "unknown")
        fingerprint = rec.get("fingerprint")
        row = session.get(SoarAlert, alert_id)
        if row is None and fingerprint:
            row = session.scalar(select(SoarAlert).where(SoarAlert.fingerprint == str(fingerprint)))
            if row and row.alert_id != alert_id:
                logger.info(
                    "Reusing existing SoarAlert (id=%s) matching fingerprint=%s for incoming alert_id=%s",
                    row.alert_id,
                    fingerprint,
                    alert_id,
                )

        if row is None:
            row = SoarAlert(alert_id=alert_id)
            session.add(row)

        row.source = str(rec.get("source") or "wazuh")
        row.source_alert_id = str(source_alert.get("source_alert_id") or source_alert.get("alert_id") or alert_id)
        row.fingerprint = str(fingerprint) if fingerprint else None
        row.event_id = str(source_alert.get("event_id") or alert_id)
        row.lifecycle_status = workflow_status
        row.severity = str(rec.get("severity") or "UNKNOWN")
        row.source_mode = str(rec.get("source_mode") or "synthetic")
        row.sanitized_payload = _json_value(source_alert, {})
        row.occurred_at = _alert_occurred_at(source_alert.get("timestamp"), alert_id)
        row.updated_at = datetime.now(timezone.utc)
        return row

    @classmethod
    def _save_recommendation(
        cls,
        session: Session,
        rec: Dict[str, Any],
        workflow_status: str = "RECOMMENDED",
        persist_related_records: bool = True,
        check_existing: bool = True,
        force: bool = False,
    ) -> SoarRecommendation:
        existing = cls._find_existing(session, rec) if check_existing else None
        if existing and not force:
            return existing

        alert = cls._save_alert(session, rec, workflow_status)
        rec_id = str(rec.get("recommendation_id") or rec.get("correlation_id") or "rec-unknown")
        actions = _json_value(rec.get("proposed_actions"), [])
        for action in actions:
            action["executed"] = False
            action.setdefault("status", "RECOMMENDED_ONLY")
        review = _json_value(rec.get("analyst_review"), {})
        approval = review.get("approval")
        if isinstance(approval, dict):
            approval["executed"] = False

        if existing and force:
            row = existing
            row.correlation_id = str(rec.get("correlation_id") or rec_id)
            row.alert_id = alert.alert_id
            row.fingerprint = str(rec["fingerprint"]) if rec.get("fingerprint") else row.fingerprint
            row.source = str(rec.get("source") or "wazuh")
            row.source_mode = str(rec.get("source_mode") or "simulation")
            row.dataset_id = str(rec["dataset_id"]) if rec.get("dataset_id") else row.dataset_id
            row.domain = str(rec.get("domain") or "web_waf")
            row.attack_type = str(rec.get("attack_type") or "generic")
            row.severity = str(rec.get("severity") or "LOW")
            row.confidence = float(rec.get("confidence") or 0.5)
            row.risk_score = int(rec.get("risk_score") or 50)
            row.summary = str(rec.get("summary") or "")
            row.evidence_json = _json_value(rec.get("evidence"), [])
            row.knowledge_refs_json = _json_value(rec.get("knowledge_references"), [])
            row.playbook_json = _json_value(rec.get("recommended_playbook"), {})
            row.proposed_actions_json = actions
            row.execution_mode = str(rec.get("execution_mode") or "recommendation_only")
            row.status = str(rec.get("status") or "NEW")
            row.analyst_review_json = review
            row.source_alert_json = _json_value(rec.get("source_alert"), {})
            row.updated_at = datetime.now(timezone.utc)
        else:
            row = SoarRecommendation(
                recommendation_id=rec_id,
                correlation_id=str(rec.get("correlation_id") or rec_id),
                alert_id=alert.alert_id,
                fingerprint=str(rec["fingerprint"]) if rec.get("fingerprint") else None,
                source=str(rec.get("source") or "wazuh"),
                source_mode=str(rec.get("source_mode") or "simulation"),
                dataset_id=str(rec["dataset_id"]) if rec.get("dataset_id") else None,
                domain=str(rec.get("domain") or "web_waf"),
                attack_type=str(rec.get("attack_type") or "generic"),
                severity=str(rec.get("severity") or "LOW"),
                confidence=float(rec.get("confidence") or 0.5),
                risk_score=int(rec.get("risk_score") or 50),
                summary=str(rec.get("summary") or ""),
                evidence_json=_json_value(rec.get("evidence"), []),
                knowledge_refs_json=_json_value(rec.get("knowledge_references"), []),
                playbook_json=_json_value(rec.get("recommended_playbook"), {}),
                proposed_actions_json=actions,
                execution_mode=str(rec.get("execution_mode") or "recommendation_only"),
                status=str(rec.get("status") or "NEW"),
                analyst_review_json=review,
                source_alert_json=_json_value(rec.get("source_alert"), {}),
                created_at=_utc_datetime(rec.get("created_at")) or datetime.now(timezone.utc),
                updated_at=_utc_datetime(rec.get("updated_at")) or datetime.now(timezone.utc),
            )
            session.add(row)
        session.flush()
        if persist_related_records:
            cls._save_case_and_approval(
                session,
                row.alert_id,
                rec.get("analyst_review") or {},
                rec.get("case_file"),
            )
        return row

    @staticmethod
    def _save_case_and_approval(
        session: Session,
        alert_id: str,
        review: Dict[str, Any],
        fallback_case: Optional[Dict[str, Any]] = None,
        actor_user_id: Optional[str] = None,
        execution_id: Optional[str] = None,
    ) -> None:
        case_file = review.get("case_file") or fallback_case or {}
        case_id = case_file.get("case_id")
        if case_id:
            case = session.get(SoarCase, str(case_id))
            is_new_case = False
            if case is None:
                case = SoarCase(case_id=str(case_id), alert_id=alert_id)
                session.add(case)
                is_new_case = True
            case.alert_id = alert_id
            case.title = str(case_file.get("title") or "SOC Case")
            case.status = str(case_file.get("status") or "OPEN")
            case.severity = str(case_file.get("severity") or "UNKNOWN")
            case.owner_label = str(case_file.get("owner")) if case_file.get("owner") else None
            case.details = {
                key: value for key, value in case_file.items()
                if key not in {"case_id", "alert_id", "title", "status", "severity", "owner", "tasks"}
            }
            case.updated_at = datetime.now(timezone.utc)

            existing_tasks = {}
            if not is_new_case:
                existing_tasks = {
                    t.task_code: t
                    for t in session.scalars(
                        select(SoarCaseTask).where(SoarCaseTask.case_id == str(case_id))
                    )
                }

            for task_data in case_file.get("tasks") or []:
                task_code = str(task_data.get("task_id") or task_data.get("task_code") or "")
                if not task_code:
                    continue
                task = existing_tasks.get(task_code)
                if task is None:
                    task = SoarCaseTask(
                        id=f"task-{uuid.uuid4().hex}",
                        case_id=str(case_id),
                        task_code=task_code,
                        title=str(task_data.get("title") or task_code),
                        status=str(task_data.get("status") or "PENDING"),
                    )
                    session.add(task)
                    existing_tasks[task_code] = task
                task.title = str(task_data.get("title") or task_code)
                task.status = str(task_data.get("status") or "PENDING")
                task.completed_by = str(task_data.get("completed_by")) if task_data.get("completed_by") else None
                task.details = _json_value(task_data, {})
                task.updated_at = datetime.now(timezone.utc)

        approval_data = review.get("approval")
        if approval_data and approval_data.get("approval_id"):
            approval_id = str(approval_data["approval_id"])
            # APR-01: row lock (PostgreSQL; SQLite serialises writers anyway) + first decision wins. Each API process
            # keeps its own in-memory approval store, so two approvers can both see PENDING; without this the last
            # writer silently replaced the first decision, and a stale payload could move APPROVED back to PENDING.
            approval = session.get(SoarApproval, approval_id, with_for_update=True)
            if approval is not None and guard_decision_transition(
                    approval_id, approval.status, approval.decided_by,
                    approval_data.get("status"), approval_data.get("approver_user_id")):
                return  # terminal decision is immutable; case/task updates above still apply
            if approval is None:
                approval = SoarApproval(approval_id=approval_id, alert_id=alert_id)
                session.add(approval)
            approval.alert_id = alert_id
            if execution_id:
                approval.execution_id = execution_id
            approval.action = str(approval_data.get("action") or "MONITOR")
            approval.target = str(approval_data.get("target") or "unknown")
            approval.reason = str(approval_data.get("reason") or "")
            approval.risk_score = int(approval_data.get("risk_score") or 0)
            approval.status = str(approval_data.get("status") or "PENDING")
            # requested_by/decided_by là FK tới iam_users.id: chỉ ghi user id thật của con người.
            # Trước đây requested_by luôn bị gán None và decided_by = bất kỳ actor nào cập nhật hồ sơ
            # (kể cả người escalate) -> cơ chế Four-Eyes không có dữ liệu để kiểm tra.
            if approval_data.get("requested_by_user_id"):
                approval.requested_by = str(approval_data["requested_by_user_id"])
            if approval.status in ("APPROVED", "REJECTED") and approval_data.get("approver_user_id"):
                approval.decided_by = str(approval_data["approver_user_id"])
            approval.approver_label = str(approval_data.get("approver")) if approval_data.get("approver") else None
            approval.decision_note = str(approval_data.get("decision_note")) if approval_data.get("decision_note") else None
            approval.executed = False
            approval.created_at = _utc_datetime(approval_data.get("created_at")) or datetime.now(timezone.utc)
            approval.expires_at = _utc_datetime(approval_data.get("expires_at")) or datetime.now(timezone.utc)
            approval.decided_at = _utc_datetime(approval_data.get("decided_at"))

    @staticmethod
    def _save_audit_record(
        session: Session,
        record: Dict[str, Any],
        alert_id: Optional[str],
        execution_id: Optional[str],
        actor_user_id: Optional[str] = None,
    ) -> bool:
        source_id = record.get("audit_id")
        if source_id:
            audit_id = f"audit-{uuid.uuid5(uuid.NAMESPACE_URL, str(source_id)).hex}"
            existing = session.get(SoarAuditLog, audit_id)
            if existing:
                if existing.execution_id is None and execution_id:
                    existing.execution_id = execution_id
                return False
        else:
            audit_id = f"audit-{uuid.uuid4().hex}"
        session.add(
            SoarAuditLog(
                id=audit_id,
                alert_id=alert_id,
                execution_id=execution_id,
                actor_user_id=actor_user_id,
                actor=str(record.get("actor") or "SYSTEM"),
                action=str(record.get("action") or "unknown"),
                result=str(record.get("result") or "UNKNOWN"),
                trace_id=str(record.get("trace_id")) if record.get("trace_id") else None,
                event_id=str(record.get("event_id")) if record.get("event_id") else None,
                details=_json_value(record.get("details"), {}),
                occurred_at=_utc_datetime(record.get("timestamp")) or datetime.now(timezone.utc),
            )
        )
        return True

    @staticmethod
    def _save_legacy_workflow(
        session: Session,
        rec: SoarRecommendation,
        pipeline_stages: Any,
    ) -> Optional[str]:
        if not isinstance(pipeline_stages, list) or not pipeline_stages:
            return None
        execution_id = rec.correlation_id
        execution = session.get(SoarWorkflowExecution, execution_id)
        if execution:
            return execution_id

        created_at = _utc_datetime(rec.created_at) or datetime.now(timezone.utc)
        execution = SoarWorkflowExecution(
            execution_id=execution_id,
            alert_id=rec.alert_id,
            trace_id=execution_id,
            source=rec.source,
            status=rec.status,
            execution_mode=rec.source_mode,
            initiated_by=None,
            started_at=created_at,
            completed_at=_utc_datetime(rec.updated_at) or created_at,
        )
        session.add(execution)
        session.flush()

        for sequence, stage in enumerate(pipeline_stages, start=1):
            if not isinstance(stage, dict):
                continue
            session.add(
                SoarWorkflowEvent(
                    id=f"wf-{uuid.uuid4().hex}",
                    execution_id=execution_id,
                    sequence=sequence,
                    phase=str(stage.get("stage") or "UNKNOWN"),
                    status=str(stage.get("normalized_status") or stage.get("status") or "UNKNOWN"),
                    details=_json_value(stage, {}),
                    occurred_at=created_at,
                )
            )
        for approval in session.scalars(
            select(SoarApproval).where(SoarApproval.alert_id == rec.alert_id)
        ):
            approval.execution_id = execution_id
        return execution_id

    @staticmethod
    def _append_workflow_event(
        session: Session,
        execution_id: str,
        status: str,
        details: Dict[str, Any],
        execution_status: Optional[str] = None,
    ) -> None:
        execution = session.get(SoarWorkflowExecution, execution_id)
        if not execution:
            return
        max_sequence = session.scalar(
            select(func.max(SoarWorkflowEvent.sequence)).where(
                SoarWorkflowEvent.execution_id == execution_id
            )
        )
        session.add(
            SoarWorkflowEvent(
                id=f"wf-{uuid.uuid4().hex}",
                execution_id=execution_id,
                sequence=(max_sequence or 0) + 1,
                phase="IN_REVIEW",
                status=status,
                details=_json_value(details, {}),
                occurred_at=datetime.now(timezone.utc),
            )
        )
        execution.status = execution_status or status
        execution.completed_at = (
            datetime.now(timezone.utc)
            if execution_status in {"PROCESSED", "RESOLVED", "DISMISSED", "FAILED"}
            else None
        )

    def get_by_fingerprint(self, fingerprint: str) -> Optional[Dict[str, Any]]:
        if not fingerprint:
            return None
        with SessionFactory() as session:
            row = session.scalar(
                select(SoarRecommendation).where(SoarRecommendation.fingerprint == fingerprint)
            )
            return self._row_to_dict(row) if row else None

    def get_recommendation(self, recommendation_id: str) -> Optional[Dict[str, Any]]:
        with SessionFactory() as session:
            row = session.get(SoarRecommendation, recommendation_id)
            return self._row_to_dict(row) if row else None

    def get_by_alert_id(self, alert_id: str) -> Optional[Dict[str, Any]]:
        with SessionFactory() as session:
            row = session.scalar(
                select(SoarRecommendation).where(SoarRecommendation.alert_id == alert_id)
            )
            return self._row_to_dict(row) if row else None

    def record_triage_review(
        self, recommendation_id: str, *, alert_id: str, review: Dict[str, Any],
    ) -> Optional[Dict[str, Any]]:
        now = datetime.now(timezone.utc)
        persisted_review = dict(review)
        persisted_review["reviewed_at"] = _timestamp(now)
        with SessionFactory.begin() as session:
            row = session.scalar(
                select(SoarRecommendation)
                .where(SoarRecommendation.recommendation_id == recommendation_id)
                .with_for_update()
            )
            if row is None:
                return None
            recommendation = self._row_to_dict(row)
            if row.alert_id != alert_id:
                raise TriageReviewConflict("recommendation does not belong to this alert")
            analyst_review = dict(recommendation.get("analyst_review") or {})
            existing = analyst_review.get("ai_triage_review")
            if isinstance(existing, dict):
                _ensure_triage_review_audit(session, recommendation_id, alert_id, existing)
                if _triage_review_matches(existing, review):
                    return {"review": existing, "created": False}
                raise TriageReviewConflict("this recommendation already has a different triage review")

            case_file = _triage_case_file(recommendation, alert_id, review)
            case = session.get(SoarCase, case_file["case_id"])
            if case is not None and case.alert_id != alert_id:
                raise TriageReviewConflict("recommendation case does not belong to this alert")
            if case is None:
                session.add(SoarCase(
                    case_id=case_file["case_id"],
                    alert_id=alert_id,
                    title=str(case_file["title"]),
                    status=str(case_file["status"]),
                    severity=str(case_file["severity"]),
                    owner_label=str(case_file["owner"]) if case_file.get("owner") else None,
                    details={
                        key: value for key, value in case_file.items()
                        if key not in {"case_id", "alert_id", "title", "status", "severity", "owner", "tasks"}
                    },
                    created_at=now,
                    updated_at=now,
                ))
            analyst_review["ai_triage_review"] = persisted_review
            analyst_review["case_file"] = case_file
            row.analyst_review_json = analyst_review
            row.updated_at = now
            analyst = review.get("analyst") or {}
            original = review.get("original_ai_result") or {}
            self._save_audit_record(
                session,
                {
                    "actor": analyst.get("username") or "SOC_ANALYST_L1",
                    "action": "record_l1_triage_review",
                    "result": "SUCCESS",
                    "timestamp": _timestamp(now),
                    "trace_id": row.correlation_id,
                    "event_id": row.alert_id,
                    "details": {
                        "decision": review.get("decision"),
                        "message_id": original.get("message_id"),
                    },
                },
                row.alert_id,
                None,
                analyst.get("user_id"),
            )
            _ensure_triage_review_audit(session, recommendation_id, alert_id, persisted_review)
        return {"review": persisted_review, "created": True}

    def record_l2_investigation(
        self, recommendation_id: str, *, alert_id: str, report: Dict[str, Any],
    ) -> Optional[Dict[str, Any]]:
        """Append an L2 investigation report to the case file (G-3, ADR-53). Row lock + case row + both audit trails
        in ONE transaction: the report and its audit commit or roll back together."""
        now = datetime.now(timezone.utc)
        with SessionFactory.begin() as session:
            row = session.scalar(
                select(SoarRecommendation)
                .where(SoarRecommendation.recommendation_id == recommendation_id)
                .with_for_update()
            )
            if row is None:
                return None
            if row.alert_id != alert_id:
                raise InvestigationReportConflict("recommendation does not belong to this alert")
            recommendation = self._row_to_dict(row)
            analyst_review, stored, created = _append_l2_report(recommendation, alert_id, report, _timestamp(now))
            case_file = analyst_review["case_file"]
            case = session.get(SoarCase, case_file["case_id"])
            if case is not None and case.alert_id != alert_id:
                raise InvestigationReportConflict("recommendation case does not belong to this alert")
            if created:
                if case is None:
                    session.add(SoarCase(
                        case_id=case_file["case_id"], alert_id=alert_id, title=str(case_file["title"]),
                        status=str(case_file["status"]), severity=str(case_file["severity"]),
                        owner_label=str(case_file["owner"]) if case_file.get("owner") else None,
                        details={"latest_investigation_id": stored["report_id"]}, created_at=now, updated_at=now))
                else:
                    case.details = {**(case.details or {}), "latest_investigation_id": stored["report_id"]}
                    case.updated_at = now
                row.analyst_review_json = analyst_review
                row.updated_at = now
                author = stored.get("author") or {}
                self._save_audit_record(
                    session,
                    {"actor": author.get("username") or "SENIOR_SOC_ANALYST",
                     "action": "record_l2_investigation_report", "result": "SUCCESS", "timestamp": _timestamp(now),
                     "trace_id": row.correlation_id, "event_id": row.alert_id,
                     "details": {"report_id": stored["report_id"], "conclusion": stored.get("conclusion"),
                                 "handoff_id": stored.get("handoff_id")}},
                    row.alert_id, None, author.get("user_id"),
                )
            _ensure_l2_report_audit(session, recommendation_id, alert_id, stored)
        return {"report": stored, "created": created}

    def record_handoff_event(self, recommendation_id: str, *, alert_id: str,
                             event: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """HF-05: idempotent case-file + soar_cases update for a handoff transition, under the row lock."""
        now = datetime.now(timezone.utc)
        with SessionFactory.begin() as session:
            row = session.scalar(select(SoarRecommendation)
                                 .where(SoarRecommendation.recommendation_id == recommendation_id).with_for_update())
            if row is None:
                return None
            if row.alert_id != alert_id:
                raise InvestigationReportConflict("recommendation does not belong to this alert")
            analyst_review, changed = _apply_handoff_event(self._row_to_dict(row), alert_id, event, _timestamp(now))
            case_file = analyst_review["case_file"]
            if changed:
                case = session.get(SoarCase, case_file["case_id"])
                if case is not None and case.alert_id != alert_id:
                    raise InvestigationReportConflict("recommendation case does not belong to this alert")
                if case is None:
                    session.add(SoarCase(case_id=case_file["case_id"], alert_id=alert_id, title=str(case_file["title"]),
                                         status=str(case_file["status"]), severity=str(case_file["severity"]),
                                         owner_label=str(case_file.get("owner") or "") or None,
                                         details={"escalation": case_file.get("escalation")},
                                         created_at=now, updated_at=now))
                else:
                    case.status = str(case_file["status"])
                    case.owner_label = str(case_file.get("owner") or "") or None
                    case.details = {**(case.details or {}), "escalation": case_file.get("escalation")}
                    case.updated_at = now
                row.analyst_review_json = analyst_review
                row.updated_at = now
        return {"case_file": case_file, "changed": changed}

    def flush_pending_triage_review_audits(self, *, limit: int = 100,
                                           required_audit_id: Optional[str] = None,
                                           raise_on_error: bool = False) -> int:
        # PostgreSQL writes the review and IAM audit in one transaction; it has no outbox.
        return 0

    def save_recommendation(self, rec: Dict[str, Any], force: bool = False) -> Dict[str, Any]:
        with SessionFactory.begin() as session:
            row = self._save_recommendation(session, rec, force=force)
            result = self._row_to_dict(row)
        return result

    def save_execution(
        self,
        rec: Dict[str, Any],
        *,
        workflow_events: List[Dict[str, Any]],
        audit_records: List[Dict[str, Any]],
        workflow_status: str,
        force: bool = False,
    ) -> Dict[str, Any]:
        trace_id = str(rec.get("correlation_id") or rec.get("recommendation_id") or "trace-unknown")
        alert_id = str(rec.get("alert_id") or "unknown")
        with SessionFactory.begin() as session:
            existing = self._find_existing(session, rec)
            if existing and not force:
                return self._row_to_dict(existing)

            recommendation = self._save_recommendation(
                session,
                rec,
                workflow_status,
                persist_related_records=False,
                check_existing=True,
                force=force,
            )
            execution = session.get(SoarWorkflowExecution, trace_id)
            started_at = (
                _utc_datetime(workflow_events[0].get("timestamp"))
                if workflow_events
                else None
            )
            if execution is None:
                execution = SoarWorkflowExecution(
                    execution_id=trace_id,
                    alert_id=alert_id,
                    trace_id=trace_id,
                    source=str(rec.get("source") or "wazuh"),
                    status=workflow_status,
                    execution_mode=str(rec.get("source_mode") or "live"),
                    initiated_by=None,
                    started_at=started_at or datetime.now(timezone.utc),
                    completed_at=(
                        None
                        if workflow_status == "PENDING_APPROVAL"
                        else datetime.now(timezone.utc)
                    ),
                )
                session.add(execution)
            else:
                execution.status = workflow_status
                execution.completed_at = (
                    None
                    if workflow_status == "PENDING_APPROVAL"
                    else datetime.now(timezone.utc)
                )
            session.flush()

            if force:
                session.execute(delete(SoarWorkflowEvent).where(SoarWorkflowEvent.execution_id == trace_id))

            for sequence, event in enumerate(workflow_events, start=1):
                session.add(
                    SoarWorkflowEvent(
                        id=f"wf-{uuid.uuid4().hex}",
                        execution_id=trace_id,
                        sequence=sequence,
                        phase=str(event.get("phase") or "UNKNOWN"),
                        status=str(event.get("status") or "UNKNOWN"),
                        details=_json_value(event.get("details"), {}),
                        occurred_at=_utc_datetime(event.get("timestamp")) or datetime.now(timezone.utc),
                    )
                )

            self._save_case_and_approval(
                session,
                alert_id,
                rec.get("analyst_review") or {},
                rec.get("case_file"),
                execution_id=trace_id,
            )
            for record in audit_records:
                self._save_audit_record(session, record, alert_id, trace_id)
            session.flush()
            result = self._row_to_dict(recommendation)
        return result

    def list_recommendations(
        self,
        limit: int = 100,
        status: Optional[str] = None,
        severity: Optional[str] = None,
        attack_type: Optional[str] = None,
        summary: bool = False,
        source_mode: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        if summary:
            return self._list_summary(limit, status, severity, attack_type, source_mode)
        query = select(SoarRecommendation).order_by(SoarRecommendation.created_at.desc()).limit(limit)
        if source_mode:  # LIVE-01
            query = query.where(SoarRecommendation.source_mode == source_mode)
        if status:
            query = query.where(SoarRecommendation.status == status)
        if severity:
            query = query.where(SoarRecommendation.severity == severity)
        if attack_type:
            query = query.where(SoarRecommendation.attack_type == attack_type)
        with SessionFactory() as session:
            return [self._row_to_dict(row) for row in session.scalars(query)]

    def _list_summary(self, limit, status, severity, attack_type, source_mode=None) -> List[Dict[str, Any]]:
        """PERF-01: list-view columns only; the heavy JSON documents (playbook, evidence, knowledge refs) are not
        transferred — three small JSON paths are extracted by the database."""
        R = SoarRecommendation
        cols = [R.recommendation_id, R.correlation_id, R.alert_id, R.fingerprint, R.source, R.source_mode,
                R.dataset_id, R.domain, R.attack_type, R.severity, R.confidence, R.risk_score, R.summary,
                R.proposed_actions_json, R.execution_mode, R.status, R.analyst_review_json, R.source_alert_json,
                R.created_at, R.updated_at,
                R.playbook_json["rag_mode"].as_string().label("rag_mode"),
                R.playbook_json["ai_mode"].as_string().label("ai_mode"),
                R.playbook_json["mitre_techniques"].label("mitre"),
                R.evidence_json[0].label("first_evidence")]
        query = select(*cols).order_by(R.created_at.desc()).limit(limit)
        if source_mode:  # LIVE-01
            query = query.where(R.source_mode == source_mode)
        if status:
            query = query.where(R.status == status)
        if severity:
            query = query.where(R.severity == severity)
        if attack_type:
            query = query.where(R.attack_type == attack_type)
        out: List[Dict[str, Any]] = []
        with SessionFactory() as session:
            for row in session.execute(query):
                m = row._mapping
                source_alert = m["source_alert_json"] or {}
                mitre = m["mitre"] if isinstance(m["mitre"], list) else []
                out.append({
                    "recommendation_id": m["recommendation_id"], "correlation_id": m["correlation_id"],
                    "alert_id": m["alert_id"], "fingerprint": m["fingerprint"], "source": m["source"],
                    "source_mode": m["source_mode"],
                    "dataset_id": m["dataset_id"] or (source_alert.get("dataset_id") if isinstance(source_alert, dict) else None),
                    "domain": m["domain"], "attack_type": m["attack_type"], "severity": m["severity"],
                    "confidence": m["confidence"], "risk_score": m["risk_score"], "summary": m["summary"],
                    "recommended_playbook": {"mitre_techniques": mitre},
                    "rag_mode": m["rag_mode"], "ai_mode": m["ai_mode"],
                    "enrichment_status": "ENRICHED" if m["first_evidence"] is not None else "NO_CONTEXT",
                    "proposed_actions": m["proposed_actions_json"] or [], "execution_mode": m["execution_mode"],
                    "status": m["status"], "analyst_review": m["analyst_review_json"] or {}, "source_alert": source_alert,
                    "created_at": _timestamp(m["created_at"]), "updated_at": _timestamp(m["updated_at"]),
                })
        return out

    def aggregate_metrics(self, source_mode: Optional[str] = None) -> Dict[str, Any]:
        """Đếm bằng SQL (GROUP BY) trên toàn bảng — Mission 4N.32 (thay cho nạp 1000 bản ghi rồi đếm trong Python).
        LIVE-01: ``source_mode`` restricts every count; approvals through their recommendation's alert."""
        from sqlalchemy import func

        R = SoarRecommendation
        mode_filter = [R.source_mode == source_mode] if source_mode else []
        with SessionFactory() as session:
            total = session.scalar(select(func.count()).select_from(R).where(*mode_filter)) or 0
            sev = {k: n for k, n in session.execute(
                select(func.upper(R.severity), func.count()).where(*mode_filter).group_by(func.upper(R.severity))
            ).all()}
            st = {k: n for k, n in session.execute(
                select(func.upper(R.status), func.count()).where(*mode_filter).group_by(func.upper(R.status))
            ).all()}
            pending_q = select(func.count()).select_from(SoarApproval).where(  # APR-02: past expires_at => EXPIRED
                SoarApproval.status == "PENDING", SoarApproval.expires_at > datetime.now(timezone.utc))
            if source_mode:
                pending_q = pending_q.where(SoarApproval.alert_id.in_(select(R.alert_id).where(R.source_mode == source_mode)))
            pending = session.scalar(pending_q) or 0
        return {"total": int(total), "severity_counts": sev, "status_counts": st, "pending_approvals": int(pending)}

    def update_status(
        self,
        recommendation_id: str,
        status: str,
        reviewed_by: Optional[str] = None,
        decision_note: Optional[str] = None,
        tasks: Optional[List[Dict[str, Any]]] = None,
        verdict: Optional[str] = None,
        case_note: Optional[str] = None,
        actor_user_id: Optional[str] = None,
    ) -> Optional[Dict[str, Any]]:
        current = self.get_recommendation(recommendation_id) or self.get_by_alert_id(recommendation_id)
        if not current:
            return None
        valid_statuses = {
            "NEW", "RECEIVED", "NORMALIZED", "ENRICHED", "ANALYZING", "ANALYZED",
            "RECOMMENDED", "ACKNOWLEDGED", "IN_PROGRESS", "IN_REVIEW", "ESCALATED",
            "RESOLVED", "DISMISSED", "FAILED",
        }
        status = status.upper().strip()
        if status not in valid_statuses:
            raise ValueError(f"Invalid status: {status}. Must be one of {valid_statuses}")

        review = dict(current.get("analyst_review") or {})
        now = datetime.now(timezone.utc)
        if reviewed_by:
            review["reviewed_by"] = reviewed_by
        if decision_note:
            review["decision_note"] = decision_note
        review["reviewed_at"] = _timestamp(now)
        case_file = dict(review.get("case_file") or {})
        if not case_file:
            case_file = {
                "case_id": f"CASE-{current.get('alert_id') or recommendation_id}",
                "title": f"[SOC L1] {current.get('summary', 'Security Incident')}",
                "status": "OPEN",
                "severity": current.get("severity", "MEDIUM"),
                "owner": reviewed_by or "SOC1 Analyst",
                "tasks": [],
                "notes": [],
                "verdict": None,
            }
        case_file["status"] = "CLOSED" if status in ("RESOLVED", "DISMISSED") else (
            "IN_PROGRESS" if status == "IN_REVIEW" else "OPEN"
        )
        if tasks is not None:
            case_file["tasks"] = tasks
        if verdict:
            case_file["verdict"] = verdict
        if case_note:
            notes = list(case_file.get("notes") or [])
            notes.append({"author": reviewed_by or "SOC1 Analyst", "timestamp": _timestamp(now), "text": case_note})
            case_file["notes"] = notes
        review["case_file"] = case_file

        with SessionFactory.begin() as session:
            row = session.get(SoarRecommendation, current["recommendation_id"], with_for_update=True)
            if not row:
                return None
            persisted_review = _json_value(row.analyst_review_json, {})
            _merge_escalations(persisted_review, review, status, row.status, reviewed_by, actor_user_id,
                               decision_note, _timestamp(now))
            _stamp_timeline(persisted_review, review, status, _timestamp(now))
            triage_review = persisted_review.get("ai_triage_review")
            if isinstance(triage_review, dict):
                review["ai_triage_review"] = triage_review
            persisted_case = persisted_review.get("case_file")
            if isinstance(persisted_case, dict):
                incoming_case = dict_or(review.get("case_file"))
                merged_case = dict(persisted_case)
                for key, value in incoming_case.items():
                    if key not in {"case_id", "alert_id", "status", "tasks", "notes", "verdict"}:
                        merged_case[key] = value
                merged_case["status"] = incoming_case.get("status", merged_case.get("status"))
                if tasks is not None:
                    merged_case["tasks"] = tasks
                if verdict:
                    merged_case["verdict"] = verdict
                if case_note:
                    notes = list(persisted_case.get("notes") or [])
                    notes.append({
                        "author": reviewed_by or "SOC1 Analyst",
                        "timestamp": _timestamp(now),
                        "text": case_note,
                    })
                    merged_case["notes"] = notes
                review["case_file"] = merged_case
            row.status = status
            row.analyst_review_json = _json_value(review, {})
            row.updated_at = now
            alert = session.get(SoarAlert, row.alert_id)
            if alert:
                alert.lifecycle_status = status
                alert.updated_at = now
            self._save_case_and_approval(session, row.alert_id, review, actor_user_id=actor_user_id)
            self._append_workflow_event(
                session,
                row.correlation_id,
                status,
                {"action": "update_recommendation", "status": status},
            )
            self._save_audit_record(
                session,
                {
                    "actor": reviewed_by or "SYSTEM",
                    "action": "update_recommendation",
                    "result": "SUCCESS",
                    "timestamp": _timestamp(now),
                    "trace_id": row.correlation_id,
                    "event_id": row.alert_id,
                    "details": {
                        "status": status,
                        "case_note_added": bool(case_note),
                        "tasks_updated": tasks is not None,
                    },
                },
                row.alert_id,
                row.correlation_id,
                actor_user_id,
            )
        return self.get_recommendation(row.recommendation_id)

    def update_review(
        self,
        recommendation_id: str,
        *,
        status: str,
        analyst_review: Dict[str, Any],
        reviewed_by: Optional[str] = None,
        actor_user_id: Optional[str] = None,
        audit_action: str = "record_approval_decision",
    ) -> Optional[Dict[str, Any]]:
        current = self.get_recommendation(recommendation_id) or self.get_by_alert_id(recommendation_id)
        if not current:
            return None
        now = datetime.now(timezone.utc)
        review = _json_value(analyst_review, {})
        approval = review.get("approval")
        if isinstance(approval, dict):
            approval["executed"] = False
        with SessionFactory.begin() as session:
            row = session.get(SoarRecommendation, current["recommendation_id"], with_for_update=True)
            if not row:
                return None
            persisted_review = _json_value(row.analyst_review_json, {})
            triage_review = persisted_review.get("ai_triage_review")
            if isinstance(triage_review, dict):
                review["ai_triage_review"] = triage_review
            persisted_case = persisted_review.get("case_file")
            if isinstance(persisted_case, dict):
                persisted_case = dict(persisted_case)
                if status == "IN_REVIEW" and str(persisted_case.get("status") or "").upper() in {"NEW", "OPEN"}:
                    persisted_case["status"] = "IN_PROGRESS"
                review["case_file"] = persisted_case
            row.status = status
            row.analyst_review_json = review
            row.updated_at = now
            alert = session.get(SoarAlert, row.alert_id)
            if alert:
                alert.lifecycle_status = status
                alert.updated_at = now
            self._save_case_and_approval(
                session,
                row.alert_id,
                review,
                actor_user_id=actor_user_id,
            )
            approval = review.get("approval") or {}
            self._append_workflow_event(
                session,
                row.correlation_id,
                str(approval.get("status") or status),
                {
                    "action": audit_action,
                    "recommendation_status": status,
                    "approval_status": approval.get("status"),
                },
                execution_status=status,
            )
            self._save_audit_record(
                session,
                {
                    "actor": reviewed_by or "SYSTEM",
                    "action": audit_action,
                    "result": "SUCCESS",
                    "timestamp": _timestamp(now),
                    "trace_id": row.correlation_id,
                    "event_id": row.alert_id,
                    "details": {"status": status},
                },
                row.alert_id,
                row.correlation_id,
                actor_user_id,
            )
        return self.get_recommendation(row.recommendation_id)

    def get_approval(self, approval_id: str) -> Optional[Dict[str, Any]]:
        with SessionFactory() as session:
            row = session.get(SoarApproval, approval_id)
            if not row:
                return None
            execution = session.scalar(
                select(SoarWorkflowExecution)
                .where(SoarWorkflowExecution.alert_id == row.alert_id)
                .order_by(SoarWorkflowExecution.started_at.desc())
            )
            return {
                "approval_id": row.approval_id,
                "event_id": row.alert_id,
                "trace_id": execution.trace_id if execution else row.alert_id,
                "action": row.action,
                "target": row.target,
                "reason": row.reason,
                "risk_score": row.risk_score,
                "status": row.status,
                "approver": row.approver_label,
                "requested_by_user_id": row.requested_by,
                "approver_user_id": row.decided_by,
                "decision_note": row.decision_note,
                "executed": False,
                "created_at": _timestamp(row.created_at),
                "expires_at": _timestamp(row.expires_at),
                "decided_at": _timestamp(row.decided_at),
            }

    def import_legacy_recommendations(self, source_path: Path | str) -> Dict[str, int]:
        source = Path(source_path).resolve()
        if not source.is_file():
            raise FileNotFoundError(f"Legacy recommendation database not found: {source}")
        source_uri = f"file:{source.as_posix()}?mode=ro"
        connection = sqlite3.connect(source_uri, uri=True)
        connection.row_factory = sqlite3.Row
        try:
            rows = connection.execute(
                "SELECT * FROM recommendations ORDER BY created_at, recommendation_id"
            ).fetchall()
        finally:
            connection.close()

        imported = 0
        already_present = 0
        imported_audits = 0
        for row in rows:
            keys = set(row.keys())
            source_alert = json.loads(row["source_alert_json"] or "{}")
            playbook = json.loads(row["playbook_json"] or "{}")
            rec = {
                "recommendation_id": row["recommendation_id"],
                "correlation_id": row["correlation_id"],
                "alert_id": row["alert_id"],
                "fingerprint": row["fingerprint"],
                "source": row["source"],
                "source_mode": row["source_mode"],
                "dataset_id": row["dataset_id"] if "dataset_id" in keys else None,
                "domain": row["domain"],
                "attack_type": row["attack_type"],
                "severity": row["severity"],
                "confidence": row["confidence"],
                "risk_score": row["risk_score"],
                "summary": row["summary"],
                "evidence": json.loads(row["evidence_json"] or "[]"),
                "knowledge_references": json.loads(row["knowledge_refs_json"] or "[]"),
                "recommended_playbook": playbook,
                "proposed_actions": json.loads(row["proposed_actions_json"] or "[]"),
                "execution_mode": row["execution_mode"],
                "status": row["status"],
                "analyst_review": json.loads(row["analyst_review_json"] or "{}"),
                "source_alert": source_alert,
                "created_at": row["created_at"],
                "updated_at": row["updated_at"],
            }
            legacy_audit = playbook.get("audit_trail")
            audit_records = list(legacy_audit) if isinstance(legacy_audit, list) else []
            review = rec["analyst_review"]
            if review.get("reviewed_by"):
                audit_records.append(
                    {
                        "audit_id": f"legacy-review-{rec['recommendation_id']}",
                        "trace_id": rec["correlation_id"],
                        "event_id": rec["alert_id"],
                        "timestamp": review.get("reviewed_at") or rec["updated_at"],
                        "actor": review["reviewed_by"],
                        "action": "legacy_analyst_review",
                        "result": str((review.get("approval") or {}).get("status") or rec["status"]),
                        "details": {
                            "status": rec["status"],
                            "decision_note": review.get("decision_note"),
                        },
                    }
                )
            with SessionFactory.begin() as session:
                before = self._find_existing(session, rec)
                if before is None:
                    before = self._save_recommendation(session, rec)
                    imported += 1
                else:
                    already_present += 1
                    stored_review = _json_value(before.analyst_review_json, {})
                    stored_approval = stored_review.get("approval")
                    safety_changed = False
                    if isinstance(stored_approval, dict) and stored_approval.get("executed") is not False:
                        stored_approval["executed"] = False
                        before.analyst_review_json = stored_review
                        safety_changed = True
                    stored_actions = _json_value(before.proposed_actions_json, [])
                    for action in stored_actions:
                        if action.get("executed") is not False:
                            action["executed"] = False
                            action.setdefault("status", "RECOMMENDED_ONLY")
                            safety_changed = True
                    if safety_changed:
                        before.proposed_actions_json = stored_actions
                        audit_records.append(
                            {
                                "audit_id": f"legacy-safety-{before.recommendation_id}",
                                "trace_id": before.correlation_id,
                                "event_id": before.alert_id,
                                "timestamp": _timestamp(datetime.now(timezone.utc)),
                                "actor": "SYSTEM",
                                "action": "legacy_execution_flag_sanitized",
                                "result": "SUCCESS",
                                "details": {
                                    "reason": "Legacy records cannot assert response execution.",
                                },
                            }
                        )
                execution_id = self._save_legacy_workflow(
                    session,
                    before,
                    playbook.get("pipeline_stages"),
                )
                for audit_record in audit_records:
                    if self._save_audit_record(
                        session,
                        audit_record,
                        before.alert_id,
                        execution_id=execution_id,
                    ):
                        imported_audits += 1
        return {
            "source_rows": len(rows),
            "imported": imported,
            "already_present": already_present,
            "audit_records_imported": imported_audits,
        }
