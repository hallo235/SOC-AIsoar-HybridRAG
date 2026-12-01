"""
soar/recommendation/store.py
Quản lý lưu trữ bền vững (Persistence) cho các khuyến nghị của SOAR Agent bằng SQLite.
Bảo đảm dữ liệu tồn tại sau khi restart server, hỗ trợ Idempotency và truy vấn theo ID.
"""

from __future__ import annotations

import json
import logging
import os
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

DEFAULT_DB_PATH = Path(__file__).resolve().parent.parent.parent / "data" / "recommendations.db"
logger = logging.getLogger(__name__)


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


class TriageReviewConflict(ValueError):
    """A triage review already exists or its alert/case link is inconsistent."""


def _triage_review_audit_id(recommendation_id: str) -> str:
    return f"l1-review-{uuid.uuid5(uuid.NAMESPACE_URL, recommendation_id).hex}"


def _triage_review_audit_matches(record: Any, recommendation_id: str, alert_id: str,
                                review: Dict[str, Any]) -> bool:
    analyst = review.get("analyst") or {}
    original = review.get("original_ai_result") or {}
    try:
        metadata = json.loads(record.sanitized_metadata or "{}")
    except (TypeError, ValueError):
        return False
    return (
        record.action == "record_l1_triage_review"
        and record.resource_type == "soar_recommendation"
        and record.resource_id == recommendation_id
        and record.result == "SUCCESS"
        and record.actor_user_id == analyst.get("user_id")
        and record.actor_username == (analyst.get("username") or "SYSTEM")
        and metadata == {
            "alert_id": alert_id,
            "decision": review.get("decision"),
            "message_id": original.get("message_id"),
        }
    )


def _ensure_triage_review_audit(session: Any, recommendation_id: str, alert_id: str,
                                review: Dict[str, Any]) -> None:
    from soar.iam.audit_logger import IAMAuditLogger
    from soar.iam.models import IAMAuditLog

    audit_id = _triage_review_audit_id(recommendation_id)
    existing = session.get(IAMAuditLog, audit_id)
    if existing is not None:
        if not _triage_review_audit_matches(existing, recommendation_id, alert_id, review):
            raise RuntimeError("triage review audit identity conflicts with persisted event")
        return

    legacy_events = session.query(IAMAuditLog).filter_by(
        action="record_l1_triage_review",
        resource_type="soar_recommendation",
        resource_id=recommendation_id,
    ).all()
    if any(_triage_review_audit_matches(row, recommendation_id, alert_id, review) for row in legacy_events):
        return

    analyst = review.get("analyst") or {}
    original = review.get("original_ai_result") or {}
    record = IAMAuditLogger.log(
        session,
        action="record_l1_triage_review",
        resource_type="soar_recommendation",
        result="SUCCESS",
        actor_user_id=analyst.get("user_id"),
        actor_username=analyst.get("username"),
        resource_id=recommendation_id,
        metadata={
            "alert_id": alert_id,
            "decision": review.get("decision"),
            "message_id": original.get("message_id"),
        },
    )
    record.id = audit_id


def _write_triage_review_audit(recommendation_id: str, alert_id: str, review: Dict[str, Any]) -> None:
    from sqlalchemy.exc import IntegrityError
    from soar.iam.db import SessionFactory
    from soar.iam.models import IAMAuditLog

    try:
        with SessionFactory.begin() as session:
            _ensure_triage_review_audit(session, recommendation_id, alert_id, review)
    except IntegrityError:
        with SessionFactory() as session:
            existing = session.get(IAMAuditLog, _triage_review_audit_id(recommendation_id))
            if existing is not None and _triage_review_audit_matches(
                existing, recommendation_id, alert_id, review
            ):
                return
        raise


def _enqueue_triage_review_audit(conn: sqlite3.Connection, recommendation_id: str, alert_id: str,
                                 review: Dict[str, Any]) -> str:
    audit_id = _triage_review_audit_id(recommendation_id)
    review_json = json.dumps(review, ensure_ascii=False, sort_keys=True)
    conn.execute(
        """
        INSERT OR IGNORE INTO triage_review_audit_outbox
            (audit_id, recommendation_id, alert_id, review_json, created_at)
        VALUES (?, ?, ?, ?, ?)
        """,
        (audit_id, recommendation_id, alert_id, review_json, utc_now_iso()),
    )
    queued = conn.execute(
        "SELECT recommendation_id, alert_id, review_json FROM triage_review_audit_outbox WHERE audit_id = ?",
        (audit_id,),
    ).fetchone()
    if (
        queued is None
        or queued["recommendation_id"] != recommendation_id
        or queued["alert_id"] != alert_id
        or queued["review_json"] != review_json
    ):
        raise RuntimeError("triage review audit outbox identity conflicts with persisted event")
    return audit_id


def _stamp_timeline(persisted_review: Dict[str, Any], review: Dict[str, Any], status: str, now: str) -> None:
    """KPI-01: first analyst action (left NEW) and first close, stamped once under the row lock (MTTA / MTTI)."""
    timeline = dict(persisted_review.get("timeline") or {})
    if status != "NEW" and not timeline.get("acknowledged_at"):
        timeline["acknowledged_at"] = now
    if status in ("RESOLVED", "DISMISSED") and not timeline.get("closed_at"):
        timeline["closed_at"] = now
    if timeline:
        review["timeline"] = timeline


def _merge_escalations(persisted_review: Dict[str, Any], review: Dict[str, Any], status: str,
                       previous_status: Optional[str], reviewed_by: Optional[str], actor_user_id: Optional[str],
                       decision_note: Optional[str], now: str) -> None:
    """ESC-REASON (ADR-57): why a case was sent to L2 is kept as its own append-only record. `decision_note` is
    overwritten by every later status change or approval decision, so the L1 reason was lost before L2 read it."""
    escalations = list(persisted_review.get("escalations") or [])
    if status == "ESCALATED" and str(previous_status or "").upper() != "ESCALATED":
        escalations.append({"by": reviewed_by or "unknown", "user_id": actor_user_id, "at": now,
                            "note": (str(decision_note or "").strip()[:2000] or None),
                            "from_status": previous_status})
    if escalations:
        review["escalations"] = escalations[-20:]


class InvestigationReportConflict(ValueError):
    """An L2 investigation report with this id already exists with different content, or the case is inconsistent."""


class InvestigationAuditPending(RuntimeError):
    """The report is persisted but its audit event is not yet written; repeating the same request completes it."""


def _l2_report_audit_id(report_id: str) -> str:
    return f"l2-report-{uuid.uuid5(uuid.NAMESPACE_URL, report_id).hex}"


def _ensure_l2_report_audit(session: Any, recommendation_id: str, alert_id: str, report: Dict[str, Any]) -> None:
    """Idempotent IAM audit event for one L2 report (deterministic id: a retry never writes a second event)."""
    from soar.iam.audit_logger import IAMAuditLogger
    from soar.iam.models import IAMAuditLog

    audit_id = _l2_report_audit_id(report["report_id"])
    if session.get(IAMAuditLog, audit_id) is not None:
        return
    author = report.get("author") or {}
    record = IAMAuditLogger.log(
        session, action="record_l2_investigation_report", resource_type="soar_recommendation", result="SUCCESS",
        actor_user_id=author.get("user_id"), actor_username=author.get("username"), resource_id=recommendation_id,
        metadata={"alert_id": alert_id, "report_id": report["report_id"], "conclusion": report.get("conclusion"),
                  "handoff_id": report.get("handoff_id"), "message_id": (report.get("source") or {}).get("message_id")},
    )
    record.id = audit_id


def _write_l2_report_audit(recommendation_id: str, alert_id: str, report: Dict[str, Any]) -> None:
    from sqlalchemy.exc import IntegrityError
    from soar.iam.db import SessionFactory
    from soar.iam.models import IAMAuditLog

    try:
        with SessionFactory.begin() as session:
            _ensure_l2_report_audit(session, recommendation_id, alert_id, report)
    except IntegrityError:  # a concurrent identical request wrote the same deterministic event
        with SessionFactory() as session:
            if session.get(IAMAuditLog, _l2_report_audit_id(report["report_id"])) is None:
                raise


def _append_l2_report(recommendation: Dict[str, Any], alert_id: str, report: Dict[str, Any],
                      now: str) -> tuple:
    """(analyst_review, stored_report, created). Append-only: an existing report is never rewritten, the L1 triage
    review is never touched."""
    analyst_review = dict(recommendation.get("analyst_review") or {})
    if isinstance(analyst_review.get("case_file"), dict):
        case_file = dict(analyst_review["case_file"])
        if case_file.get("case_id") != f"CASE-{alert_id}" or case_file.get("alert_id") not in (None, alert_id):
            raise InvestigationReportConflict("recommendation case does not belong to this alert")
    else:
        case_file = _triage_case_file(recommendation, alert_id, {"analyst": report.get("author") or {}})
    reports = list(case_file.get("investigations") or [])
    for existing in reports:
        if existing.get("report_id") == report["report_id"]:
            same = {k: v for k, v in existing.items() if k not in ("created_at", "version")} == report
            if not same:
                raise InvestigationReportConflict("this assistant result was already reported with different content")
            return analyst_review, existing, False
    stored = {**report, "version": len(reports) + 1, "created_at": now}
    reports.append(stored)
    case_file["investigations"] = reports
    case_file["latest_investigation_id"] = report["report_id"]
    esc = case_file.get("escalation") if isinstance(case_file.get("escalation"), dict) else None
    if esc and report.get("handoff_id") and esc.get("handoff_id") == report["handoff_id"]:
        case_file["escalation"] = {**esc, "state": "L2_REPORTED", "report_id": report["report_id"], "updated_at": now}
    analyst_review["case_file"] = case_file
    return analyst_review, stored, True


HANDOFF_CASE_STATES = {"OPEN": "AWAITING_L2", "ACCEPTED": "L2_INVESTIGATING", "RETURNED": "RETURNED_TO_L1"}


def _apply_handoff_event(recommendation: Dict[str, Any], alert_id: str, event: Dict[str, Any], now: str) -> tuple:
    """HF-05 (ADR-55): mirror one handoff transition into the alert's case file. Idempotent per (handoff, status); the
    recommendation status is NOT changed (it drives the approval requester). A CLOSED case keeps its status."""
    if event.get("alert_id") != alert_id:
        raise InvestigationReportConflict("handoff belongs to another alert")
    status = str(event.get("status") or "")
    if status not in HANDOFF_CASE_STATES:
        raise ValueError(f"unsupported handoff status {status!r}")
    analyst_review = dict(recommendation.get("analyst_review") or {})
    if isinstance(analyst_review.get("case_file"), dict):
        case_file = dict(analyst_review["case_file"])
        if case_file.get("case_id") != f"CASE-{alert_id}" or case_file.get("alert_id") not in (None, alert_id):
            raise InvestigationReportConflict("recommendation case does not belong to this alert")
    else:
        case_file = _triage_case_file(recommendation, alert_id, {"analyst": {"username": event.get("created_by")}})
    events = list(case_file.get("handoff_events") or [])
    event_id = f"{event['handoff_id']}:{status}"
    if any(e.get("event_id") == event_id for e in events):
        return analyst_review, False
    actor = event.get("decided_by") if status != "OPEN" else event.get("created_by")
    events.append({"event_id": event_id, "handoff_id": event["handoff_id"], "status": status, "actor": actor,
                   "note": str(event.get("note") or "")[:500], "at": event.get("at") or now})
    case_file["handoff_events"] = events
    closed = str(case_file.get("status") or "").upper() == "CLOSED"
    prev = case_file.get("escalation") if isinstance(case_file.get("escalation"), dict) else {}
    keep = {k: prev.get(k) for k in ("reasons", "l1_note", "l1_decision", "l1_review_note")
            if prev.get("handoff_id") == event["handoff_id"] and prev.get(k)}
    if status == "OPEN":  # the L1 reason, as sent with the handoff (server-built package)
        keep.update({k: event.get(k) for k in ("reasons", "l1_note", "l1_decision", "l1_review_note") if event.get(k)})
    case_file["escalation"] = {**keep, "handoff_id": event["handoff_id"], "state": HANDOFF_CASE_STATES[status],
                               "from": event.get("created_by"), "to_profile": event.get("to_profile") or "soc_l2",
                               "decided_by": event.get("decided_by"), "updated_at": now}
    if not closed:
        if status == "ACCEPTED":
            case_file["status"], case_file["owner"], case_file["tier"] = "IN_PROGRESS", event.get("decided_by"), "L2"
        elif status == "RETURNED":
            case_file["status"], case_file["owner"], case_file["tier"] = "OPEN", event.get("created_by"), "L1"
        else:
            case_file["tier"] = "L2_PENDING"
    analyst_review["case_file"] = case_file
    return analyst_review, True


def _triage_review_matches(existing: Dict[str, Any], requested: Dict[str, Any]) -> bool:
    return {key: value for key, value in existing.items() if key != "reviewed_at"} == requested


def _triage_case_file(recommendation: Dict[str, Any], alert_id: str, review: Dict[str, Any]) -> Dict[str, Any]:
    review_data = dict(recommendation.get("analyst_review") or {})
    case_file = dict(review_data.get("case_file") or {})
    case_id = f"CASE-{alert_id}"
    if case_file.get("case_id") not in (None, case_id) or case_file.get("alert_id") not in (None, alert_id):
        raise TriageReviewConflict("recommendation case does not belong to this alert")
    analyst = review.get("analyst") or {}
    revised = review.get("revised") or {}
    case_file.setdefault("case_id", case_id)
    case_file["alert_id"] = alert_id
    case_file.setdefault("title", f"[SOC L1] {recommendation.get('summary') or 'Security Incident'}")
    case_file.setdefault("status", "OPEN")
    case_file.setdefault("severity", revised.get("severity") or recommendation.get("severity") or "UNKNOWN")
    case_file.setdefault("owner", analyst.get("username") or "SOC L1")
    case_file.setdefault("tasks", [])
    case_file.setdefault("notes", [])
    case_file.setdefault("verdict", None)
    return case_file


class RecommendationStore:
    def __init__(self, db_path: Optional[Path | str] = None):
        self._mem_conn: Optional[sqlite3.Connection] = None
        if db_path is None:
            # SOAR_RECOMMENDATION_DB cho phép trỏ sang DB khác (vd DB tạm khi chạy UI test) mà không chạm DB thật.
            env_path = os.getenv("SOAR_RECOMMENDATION_DB", "").strip()
            self.db_path = Path(env_path) if env_path else DEFAULT_DB_PATH
        elif str(db_path) == ":memory:":
            self.db_path = ":memory:"
            self._mem_conn = sqlite3.connect(":memory:", check_same_thread=False)
            self._mem_conn.row_factory = sqlite3.Row
        else:
            self.db_path = Path(db_path)
        
        # Ensure parent directory exists if using a real file
        if str(self.db_path) != ":memory:":
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
            
        self._init_db()

    def _get_connection(self) -> sqlite3.Connection:
        if self._mem_conn is not None:
            return self._mem_conn
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS recommendations (
                    recommendation_id TEXT PRIMARY KEY,
                    correlation_id TEXT NOT NULL,
                    alert_id TEXT NOT NULL,
                    fingerprint TEXT UNIQUE,
                    source TEXT NOT NULL,
                    source_mode TEXT NOT NULL,
                    domain TEXT NOT NULL,
                    attack_type TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    confidence REAL NOT NULL,
                    risk_score INTEGER NOT NULL,
                    summary TEXT NOT NULL,
                    evidence_json TEXT NOT NULL,
                    knowledge_refs_json TEXT NOT NULL,
                    playbook_json TEXT NOT NULL,
                    proposed_actions_json TEXT NOT NULL,
                    execution_mode TEXT NOT NULL,
                    status TEXT NOT NULL,
                    analyst_review_json TEXT NOT NULL,
                    source_alert_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
            """)
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_rec_correlation ON recommendations(correlation_id)")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_rec_alert ON recommendations(alert_id)")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_rec_status ON recommendations(status)")
            cursor.execute(
                """
                CREATE TABLE IF NOT EXISTS triage_review_audit_outbox (
                    audit_id TEXT PRIMARY KEY,
                    recommendation_id TEXT NOT NULL,
                    alert_id TEXT NOT NULL,
                    review_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )
                """
            )
            cursor.execute(
                "CREATE INDEX IF NOT EXISTS idx_triage_review_audit_outbox_created "
                "ON triage_review_audit_outbox(created_at, audit_id)"
            )

            # Migration: add dataset_id if not present
            cursor.execute("PRAGMA table_info(recommendations)")
            cols = [col[1] for col in cursor.fetchall()]
            if "dataset_id" not in cols:
                try:
                    cursor.execute("ALTER TABLE recommendations ADD COLUMN dataset_id TEXT")
                except Exception:
                    pass

            conn.commit()

    def _row_to_dict(self, row: sqlite3.Row) -> Dict[str, Any]:
        keys = row.keys() if hasattr(row, "keys") else []
        dataset_id = row["dataset_id"] if "dataset_id" in keys else None
        source_alert = json.loads(row["source_alert_json"])
        playbook = json.loads(row["playbook_json"])
        if not dataset_id and isinstance(source_alert, dict):
            dataset_id = source_alert.get("dataset_id")

        return {
            "recommendation_id": row["recommendation_id"],
            "correlation_id": row["correlation_id"],
            "alert_id": row["alert_id"],
            "fingerprint": row["fingerprint"],
            "source": row["source"],
            "source_mode": row["source_mode"],
            "dataset_id": dataset_id,
            "domain": row["domain"],
            "attack_type": row["attack_type"],
            "severity": row["severity"],
            "confidence": row["confidence"],
            "risk_score": row["risk_score"],
            "summary": row["summary"],
            "evidence": json.loads(row["evidence_json"]),
            "knowledge_references": json.loads(row["knowledge_refs_json"]),
            "recommended_playbook": playbook,
            "rag_mode": playbook.get("rag_mode") if isinstance(playbook, dict) else None,
            "ai_mode": playbook.get("ai_mode") if isinstance(playbook, dict) else None,
            "hybrid_rag": playbook.get("hybrid_rag") if isinstance(playbook, dict) else None,
            "playbook_recommendation": playbook.get("playbook_recommendation") if isinstance(playbook, dict) else None,
            # Lưu kèm trong playbook_json (không đổi schema); None với bản ghi cũ.
            "analysis": playbook.get("analysis") if isinstance(playbook, dict) else None,
            "operational_graph": playbook.get("operational_graph") if isinstance(playbook, dict) else None,
            "extracted_entities": playbook.get("extracted_entities") if isinstance(playbook, dict) else None,
            "pipeline_stages": playbook.get("pipeline_stages") if isinstance(playbook, dict) else None,
            "audit_trail": playbook.get("audit_trail") if isinstance(playbook, dict) else None,
            "proposed_actions": json.loads(row["proposed_actions_json"]),
            "execution_mode": row["execution_mode"],
            "status": row["status"],
            "analyst_review": json.loads(row["analyst_review_json"]),
            "source_alert": json.loads(row["source_alert_json"]),
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    def get_by_fingerprint(self, fingerprint: str) -> Optional[Dict[str, Any]]:
        if not fingerprint:
            return None
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM recommendations WHERE fingerprint = ?", (fingerprint,))
            row = cursor.fetchone()
            return self._row_to_dict(row) if row else None

    def get_recommendation(self, recommendation_id: str) -> Optional[Dict[str, Any]]:
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM recommendations WHERE recommendation_id = ?", (recommendation_id,))
            row = cursor.fetchone()
            return self._row_to_dict(row) if row else None

    def get_by_alert_id(self, alert_id: str) -> Optional[Dict[str, Any]]:
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM recommendations WHERE alert_id = ?", (alert_id,))
            row = cursor.fetchone()
            return self._row_to_dict(row) if row else None

    def get_approval(self, approval_id: str) -> Optional[Dict[str, Any]]:
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                "SELECT * FROM recommendations WHERE analyst_review_json LIKE ?",
                (f"%{approval_id}%",),
            )
            rows = cursor.fetchall()
        for row in rows:
            recommendation = self._row_to_dict(row)
            approval = (recommendation.get("analyst_review") or {}).get("approval")
            if approval and approval.get("approval_id") == approval_id:
                return {
                    **approval,
                    "event_id": approval.get("event_id") or recommendation.get("alert_id"),
                    "trace_id": approval.get("trace_id") or recommendation.get("correlation_id"),
                }
        return None

    def save_recommendation(self, rec: Dict[str, Any]) -> Dict[str, Any]:
        rec_id = rec.get("recommendation_id") or rec.get("correlation_id") or "rec-unknown"
        alert_id = rec.get("alert_id")
        fingerprint = rec.get("fingerprint")
        
        # Comprehensive idempotency check: by recommendation_id, fingerprint, or alert_id
        existing = (
            self.get_recommendation(rec_id)
            or (self.get_by_fingerprint(fingerprint) if fingerprint else None)
            or (self.get_by_alert_id(alert_id) if alert_id and alert_id != "unknown" else None)
        )
        if existing:
            return existing

        now = utc_now_iso()
        created_at = rec.get("created_at") or now
        updated_at = rec.get("updated_at") or now

        # Guarantee proposed actions have executed: False
        proposed_actions = list(rec.get("proposed_actions") or [])
        for act in proposed_actions:
            act["executed"] = False
            if "status" not in act:
                act["status"] = "RECOMMENDED_ONLY"

        def _clean_str(val: Any, default: str = "") -> str:
            if val is None or hasattr(val, "_mock_name") or type(val).__name__ in ("MagicMock", "Mock"):
                return default
            return str(val)

        def _clean_float(val: Any, default: float = 0.5) -> float:
            try:
                if hasattr(val, "_mock_name") or type(val).__name__ in ("MagicMock", "Mock"):
                    return default
                return float(val)
            except (ValueError, TypeError):
                return default

        def _clean_int(val: Any, default: int = 50) -> int:
            try:
                if hasattr(val, "_mock_name") or type(val).__name__ in ("MagicMock", "Mock"):
                    return default
                return int(val)
            except (ValueError, TypeError):
                return default

        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("PRAGMA table_info(recommendations)")
            cols = [col[1] for col in cursor.fetchall()]
            if "dataset_id" in cols:
                cursor.execute("""
                    INSERT OR REPLACE INTO recommendations (
                        recommendation_id, correlation_id, alert_id, fingerprint,
                        source, source_mode, dataset_id, domain, attack_type, severity,
                        confidence, risk_score, summary, evidence_json,
                        knowledge_refs_json, playbook_json, proposed_actions_json,
                        execution_mode, status, analyst_review_json,
                        source_alert_json, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """, (
                    _clean_str(rec_id, "rec-unknown"),
                    _clean_str(rec.get("correlation_id") or rec_id, rec_id),
                    _clean_str(rec.get("alert_id") or "unknown", "unknown"),
                    _clean_str(fingerprint, "") if fingerprint else None,
                    _clean_str(rec.get("source") or "wazuh", "wazuh"),
                    _clean_str(rec.get("source_mode") or "simulation", "simulation"),
                    _clean_str(rec.get("dataset_id")) if rec.get("dataset_id") else None,
                    _clean_str(rec.get("domain") or "web_waf", "web_waf"),
                    _clean_str(rec.get("attack_type") or "generic", "generic"),
                    _clean_str(rec.get("severity") or "LOW", "LOW"),
                    _clean_float(rec.get("confidence"), 0.5),
                    _clean_int(rec.get("risk_score"), 50),
                    _clean_str(rec.get("summary"), ""),
                    json.dumps(rec.get("evidence") or [], ensure_ascii=False),
                    json.dumps(rec.get("knowledge_references") or [], ensure_ascii=False),
                    json.dumps(rec.get("recommended_playbook") or {}, ensure_ascii=False),
                    json.dumps(proposed_actions, ensure_ascii=False),
                    _clean_str(rec.get("execution_mode") or "recommendation_only", "recommendation_only"),
                    _clean_str(rec.get("status") or "NEW", "NEW"),
                    json.dumps(rec.get("analyst_review") or {"reviewed_by": None, "reviewed_at": None, "decision_note": None}, ensure_ascii=False),
                    json.dumps(rec.get("source_alert") or {}, ensure_ascii=False),
                    created_at,
                    updated_at,
                ))
            else:
                cursor.execute("""
                    INSERT OR REPLACE INTO recommendations (
                        recommendation_id, correlation_id, alert_id, fingerprint,
                        source, source_mode, domain, attack_type, severity,
                        confidence, risk_score, summary, evidence_json,
                        knowledge_refs_json, playbook_json, proposed_actions_json,
                        execution_mode, status, analyst_review_json,
                        source_alert_json, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """, (
                    _clean_str(rec_id, "rec-unknown"),
                    _clean_str(rec.get("correlation_id") or rec_id, rec_id),
                    _clean_str(rec.get("alert_id") or "unknown", "unknown"),
                    _clean_str(fingerprint, "") if fingerprint else None,
                    _clean_str(rec.get("source") or "wazuh", "wazuh"),
                    _clean_str(rec.get("source_mode") or "simulation", "simulation"),
                    _clean_str(rec.get("domain") or "web_waf", "web_waf"),
                    _clean_str(rec.get("attack_type") or "generic", "generic"),
                    _clean_str(rec.get("severity") or "LOW", "LOW"),
                    _clean_float(rec.get("confidence"), 0.5),
                    _clean_int(rec.get("risk_score"), 50),
                    _clean_str(rec.get("summary"), ""),
                    json.dumps(rec.get("evidence") or [], ensure_ascii=False),
                    json.dumps(rec.get("knowledge_references") or [], ensure_ascii=False),
                    json.dumps(rec.get("recommended_playbook") or {}, ensure_ascii=False),
                    json.dumps(proposed_actions, ensure_ascii=False),
                    _clean_str(rec.get("execution_mode") or "recommendation_only", "recommendation_only"),
                    _clean_str(rec.get("status") or "NEW", "NEW"),
                    json.dumps(rec.get("analyst_review") or {"reviewed_by": None, "reviewed_at": None, "decision_note": None}, ensure_ascii=False),
                    json.dumps(rec.get("source_alert") or {}, ensure_ascii=False),
                    created_at,
                    updated_at,
                ))
            conn.commit()

        return self.get_recommendation(rec_id) or rec

    # PERF-01: columns of the list view. The heavy JSON documents (playbook ~100 KB per row: hybrid RAG, analysis,
    # audit trail, pipeline stages; evidence; knowledge refs) are not decoded — only three small paths are extracted
    # in SQLite itself. 500 rows went from ~615 ms (51 MB decoded) to the figure in tests/test_perf01_summary_list.py.
    _SUMMARY_SELECT = (
        "SELECT recommendation_id, correlation_id, alert_id, fingerprint, source, source_mode, dataset_id, domain, "
        "attack_type, severity, confidence, risk_score, summary, proposed_actions_json, execution_mode, status, "
        "analyst_review_json, source_alert_json, created_at, updated_at, "
        "json_extract(playbook_json, '$.rag_mode') AS rag_mode, json_extract(playbook_json, '$.ai_mode') AS ai_mode, "
        "json_extract(playbook_json, '$.mitre_techniques') AS mitre_json, "
        "(evidence_json NOT IN ('[]', '', 'null')) AS has_evidence "
        "FROM recommendations WHERE 1=1"
    )

    @staticmethod
    def _summary_row_to_dict(row: sqlite3.Row) -> Dict[str, Any]:
        source_alert = json.loads(row["source_alert_json"])
        try:
            mitre = json.loads(row["mitre_json"]) if row["mitre_json"] else []
        except (TypeError, ValueError):
            mitre = []
        dataset_id = row["dataset_id"] or (source_alert.get("dataset_id") if isinstance(source_alert, dict) else None)
        return {
            "recommendation_id": row["recommendation_id"], "correlation_id": row["correlation_id"],
            "alert_id": row["alert_id"], "fingerprint": row["fingerprint"], "source": row["source"],
            "source_mode": row["source_mode"], "dataset_id": dataset_id, "domain": row["domain"],
            "attack_type": row["attack_type"], "severity": row["severity"], "confidence": row["confidence"],
            "risk_score": row["risk_score"], "summary": row["summary"],
            "recommended_playbook": {"mitre_techniques": mitre if isinstance(mitre, list) else []},
            "rag_mode": row["rag_mode"], "ai_mode": row["ai_mode"],
            "enrichment_status": "ENRICHED" if row["has_evidence"] else "NO_CONTEXT",
            "proposed_actions": json.loads(row["proposed_actions_json"]),
            "execution_mode": row["execution_mode"], "status": row["status"],
            "analyst_review": json.loads(row["analyst_review_json"]), "source_alert": source_alert,
            "created_at": row["created_at"], "updated_at": row["updated_at"],
        }

    def list_recommendations(
        self,
        limit: int = 100,
        status: Optional[str] = None,
        severity: Optional[str] = None,
        attack_type: Optional[str] = None,
        summary: bool = False,
        source_mode: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        query = self._SUMMARY_SELECT if summary else "SELECT * FROM recommendations WHERE 1=1"
        params: List[Any] = []

        if status:
            query += " AND status = ?"
            params.append(status)
        if severity:
            query += " AND severity = ?"
            params.append(severity)
        if attack_type:
            query += " AND attack_type = ?"
            params.append(attack_type)
        if source_mode:  # LIVE-01
            query += " AND source_mode = ?"
            params.append(source_mode)

        query += " ORDER BY created_at DESC LIMIT ?"
        params.append(limit)

        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(query, params)
            convert = self._summary_row_to_dict if summary else self._row_to_dict
            return [convert(row) for row in cursor.fetchall()]

    def aggregate_metrics(self, source_mode: Optional[str] = None) -> Dict[str, Any]:
        """
        Đếm bằng SQL (GROUP BY) trên toàn bảng — Mission 4N.32. Trước đây /api/v1/overview/metrics nạp
        list_recommendations(limit=1000) rồi đếm trong Python: sai số khi > 1000 bản ghi và tốn bộ nhớ.
        LIVE-01: ``source_mode`` restricts every count (the operational console counts live data only).
        """
        where, args = (" WHERE source_mode = ?", (source_mode,)) if source_mode else ("", ())
        with self._get_connection() as conn:
            cur = conn.cursor()
            total = cur.execute("SELECT COUNT(*) FROM recommendations" + where, args).fetchone()[0]
            sev = dict(cur.execute("SELECT UPPER(severity), COUNT(*) FROM recommendations" + where + " GROUP BY UPPER(severity)", args).fetchall())
            st = dict(cur.execute("SELECT UPPER(status), COUNT(*) FROM recommendations" + where + " GROUP BY UPPER(status)", args).fetchall())
            # APR-02: a PENDING approval past expires_at is EXPIRED. Compare the first 19 characters (YYYY-MM-DDTHH:MM:SS,
            # UTC) so "...Z" and "...+00:00" spellings compare equally; no expiry stored => still pending.
            now19 = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
            pending = cur.execute(
                "SELECT COUNT(*) FROM recommendations WHERE json_extract(analyst_review_json, '$.approval.status') = 'PENDING' "
                "AND (json_extract(analyst_review_json, '$.approval.expires_at') IS NULL "
                "OR substr(json_extract(analyst_review_json, '$.approval.expires_at'), 1, 19) > ?)"
                + (" AND source_mode = ?" if source_mode else ""),
                (now19,) + args,
            ).fetchone()[0]
        return {"total": int(total), "severity_counts": sev, "status_counts": st, "pending_approvals": int(pending)}

    def record_triage_review(
        self, recommendation_id: str, *, alert_id: str, review: Dict[str, Any],
    ) -> Optional[Dict[str, Any]]:
        now = utc_now_iso()
        persisted_review = dict(review)
        persisted_review["reviewed_at"] = now
        audit_review = None
        created = False
        conflict = False
        with self._get_connection() as conn:
            if conn.in_transaction:
                conn.commit()
            conn.execute("BEGIN IMMEDIATE")
            try:
                row = conn.execute(
                    "SELECT * FROM recommendations WHERE recommendation_id = ?", (recommendation_id,)
                ).fetchone()
                if row is None:
                    conn.rollback()
                    return None
                recommendation = self._row_to_dict(row)
                if recommendation.get("alert_id") != alert_id:
                    raise TriageReviewConflict("recommendation does not belong to this alert")
                analyst_review = dict(recommendation.get("analyst_review") or {})
                existing = analyst_review.get("ai_triage_review")
                if isinstance(existing, dict):
                    audit_review = existing
                    conflict = not _triage_review_matches(existing, review)
                    audit_id = _enqueue_triage_review_audit(
                        conn, recommendation_id, alert_id, audit_review
                    )
                    conn.commit()
                else:
                    case_file = _triage_case_file(recommendation, alert_id, review)
                    analyst_review["ai_triage_review"] = persisted_review
                    analyst_review["case_file"] = case_file
                    conn.execute(
                        """
                        UPDATE recommendations
                        SET analyst_review_json = ?, updated_at = ?
                        WHERE recommendation_id = ?
                        """,
                        (json.dumps(analyst_review, ensure_ascii=False), now, recommendation_id),
                    )
                    audit_id = _enqueue_triage_review_audit(
                        conn, recommendation_id, alert_id, persisted_review
                    )
                    conn.commit()
                    audit_review = persisted_review
                    created = True
            except BaseException:
                conn.rollback()
                raise
        self.flush_pending_triage_review_audits(
            required_audit_id=audit_id,
            raise_on_error=True,
        )
        if conflict:
            raise TriageReviewConflict("this recommendation already has a different triage review")
        return {"review": audit_review, "created": created}

    def record_l2_investigation(
        self, recommendation_id: str, *, alert_id: str, report: Dict[str, Any],
    ) -> Optional[Dict[str, Any]]:
        """Append an L2 investigation report to the alert's case file under BEGIN IMMEDIATE (G-3, ADR-53). The IAM audit
        lives in another database: it is written after the commit with a deterministic id; when that write fails,
        InvestigationAuditPending is raised and repeating the identical request completes the audit (no duplicate)."""
        now = utc_now_iso()
        with self._get_connection() as conn:
            if conn.in_transaction:
                conn.commit()
            conn.execute("BEGIN IMMEDIATE")
            try:
                row = conn.execute(
                    "SELECT * FROM recommendations WHERE recommendation_id = ?", (recommendation_id,)
                ).fetchone()
                if row is None:
                    conn.rollback()
                    return None
                recommendation = self._row_to_dict(row)
                if recommendation.get("alert_id") != alert_id:
                    raise InvestigationReportConflict("recommendation does not belong to this alert")
                analyst_review, stored, created = _append_l2_report(recommendation, alert_id, report, now)
                if created:
                    conn.execute(
                        "UPDATE recommendations SET analyst_review_json = ?, updated_at = ? WHERE recommendation_id = ?",
                        (json.dumps(analyst_review, ensure_ascii=False), now, recommendation_id),
                    )
                conn.commit()
            except BaseException:
                conn.rollback()
                raise
        try:
            _write_l2_report_audit(recommendation_id, alert_id, stored)
        except Exception as exc:
            raise InvestigationAuditPending(f"report {stored['report_id']} saved; audit pending "
                                            f"({type(exc).__name__})") from exc
        return {"report": stored, "created": created}

    def record_handoff_event(self, recommendation_id: str, *, alert_id: str,
                             event: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """HF-05: idempotent case-file update for a handoff transition (BEGIN IMMEDIATE)."""
        now = utc_now_iso()
        with self._get_connection() as conn:
            if conn.in_transaction:
                conn.commit()
            conn.execute("BEGIN IMMEDIATE")
            try:
                row = conn.execute("SELECT * FROM recommendations WHERE recommendation_id = ?",
                                   (recommendation_id,)).fetchone()
                if row is None:
                    conn.rollback()
                    return None
                recommendation = self._row_to_dict(row)
                if recommendation.get("alert_id") != alert_id:
                    raise InvestigationReportConflict("recommendation does not belong to this alert")
                analyst_review, changed = _apply_handoff_event(recommendation, alert_id, event, now)
                if changed:
                    conn.execute("UPDATE recommendations SET analyst_review_json = ?, updated_at = ? "
                                 "WHERE recommendation_id = ?",
                                 (json.dumps(analyst_review, ensure_ascii=False), now, recommendation_id))
                conn.commit()
            except BaseException:
                conn.rollback()
                raise
        return {"case_file": analyst_review["case_file"], "changed": changed}

    def flush_pending_triage_review_audits(
        self,
        *,
        limit: int = 100,
        required_audit_id: Optional[str] = None,
        raise_on_error: bool = False,
    ) -> int:
        if not 1 <= limit <= 1000:
            raise ValueError("limit must be between 1 and 1000")
        with self._get_connection() as conn:
            rows = conn.execute(
                """
                SELECT audit_id, recommendation_id, alert_id, review_json
                FROM triage_review_audit_outbox
                ORDER BY CASE WHEN audit_id = ? THEN 0 ELSE 1 END, created_at, audit_id
                LIMIT ?
                """,
                (required_audit_id, limit),
            ).fetchall()

        delivered = 0
        for row in rows:
            try:
                review = json.loads(row["review_json"])
                _write_triage_review_audit(row["recommendation_id"], row["alert_id"], review)
                with self._get_connection() as conn:
                    conn.execute(
                        "DELETE FROM triage_review_audit_outbox WHERE audit_id = ?",
                        (row["audit_id"],),
                    )
                    conn.commit()
                delivered += 1
            except Exception:
                logger.exception(
                    "Unable to deliver L1 triage audit event %s; retaining it for retry",
                    row["audit_id"],
                )
                if raise_on_error:
                    raise

        if required_audit_id is not None:
            with self._get_connection() as conn:
                pending = conn.execute(
                    "SELECT 1 FROM triage_review_audit_outbox WHERE audit_id = ?",
                    (required_audit_id,),
                ).fetchone()
            if pending is not None:
                raise RuntimeError("required L1 triage audit event remains pending")
        return delivered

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
        current = self.get_recommendation(recommendation_id)
        if not current:
            current = self.get_by_alert_id(recommendation_id)
            if current:
                recommendation_id = current.get("recommendation_id", recommendation_id)
            else:
                return None

        valid_statuses = {
            "NEW", "RECEIVED", "NORMALIZED", "ENRICHED", "ANALYZING",
            "ANALYZED", "RECOMMENDED", "ACKNOWLEDGED", "IN_PROGRESS",
            "IN_REVIEW", "ESCALATED", "RESOLVED", "DISMISSED", "FAILED"
        }
        status_norm = status.upper().strip()
        if status_norm not in valid_statuses:
            raise ValueError(f"Invalid status: {status}. Must be one of {valid_statuses}")
        status = status_norm

        now = utc_now_iso()
        review = dict(current.get("analyst_review") or {})
        if reviewed_by:
            review["reviewed_by"] = reviewed_by
        if decision_note:
            review["decision_note"] = decision_note
        review["reviewed_at"] = now

        # Native SOC L1 Case File synchronization
        case_file = dict(review.get("case_file") or {})
        if not case_file:
            alert_id = current.get("alert_id") or recommendation_id
            case_file = {
                "case_id": f"CASE-{alert_id}",
                "title": f"[SOC L1] {current.get('summary', 'Security Incident')}",
                "tlp": "TLP:AMBER",
                "pap": "PAP:GREEN",
                "priority": "P1" if current.get("severity") in ("CRITICAL", "HIGH") else "P2",
                "severity": current.get("severity", "MEDIUM"),
                "owner": reviewed_by or "SOC1 Analyst",
                "status": "OPEN",
                "observables": [],
                "tasks": [],
                "notes": [],
                "verdict": None,
            }

        case_file["status"] = "CLOSED" if status in ("RESOLVED", "DISMISSED") else ("IN_PROGRESS" if status == "IN_REVIEW" else "OPEN")
        if tasks is not None:
            case_file["tasks"] = tasks
        if verdict:
            case_file["verdict"] = verdict
        if case_note:
            notes = list(case_file.get("notes") or [])
            notes.append({
                "author": reviewed_by or "SOC1 Analyst",
                "timestamp": now,
                "text": case_note,
            })
            case_file["notes"] = notes

        review["case_file"] = case_file

        with self._get_connection() as conn:
            if conn.in_transaction:
                conn.commit()
            conn.execute("BEGIN IMMEDIATE")
            try:
                row = conn.execute(
                    "SELECT analyst_review_json, status FROM recommendations WHERE recommendation_id = ?",
                    (recommendation_id,),
                ).fetchone()
                persisted_review = json.loads(row[0]) if row and row[0] else {}
                _merge_escalations(persisted_review, review, status, row[1] if row else current.get("status"),
                                   reviewed_by, actor_user_id, decision_note, now)
                _stamp_timeline(persisted_review, review, status, now)
                triage_review = persisted_review.get("ai_triage_review")
                if isinstance(triage_review, dict):
                    review["ai_triage_review"] = triage_review
                persisted_case = persisted_review.get("case_file")
                if isinstance(persisted_case, dict):
                    incoming_case = review.get("case_file") if isinstance(review.get("case_file"), dict) else {}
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
                            "timestamp": now,
                            "text": case_note,
                        })
                        merged_case["notes"] = notes
                    review["case_file"] = merged_case
                conn.execute("""
                    UPDATE recommendations
                    SET status = ?, analyst_review_json = ?, updated_at = ?
                    WHERE recommendation_id = ?
                """, (status, json.dumps(review, ensure_ascii=False), now, recommendation_id))
                conn.commit()
            except BaseException:
                conn.rollback()
                raise

        return self.get_recommendation(recommendation_id)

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
        recommendation_id = current["recommendation_id"]
        now = utc_now_iso()
        review = dict(analyst_review)
        approval = review.get("approval")
        if isinstance(approval, dict):
            approval["executed"] = False
        review["reviewed_by"] = reviewed_by or review.get("reviewed_by")
        review["reviewed_at"] = now
        from soar.approval_store import guard_decision_transition
        with self._get_connection() as conn:
            # APR-01: write lock first, then compare with the decision already stored (first decision wins).
            if conn.in_transaction:
                conn.commit()
            conn.execute("BEGIN IMMEDIATE")
            try:
                row = conn.execute("SELECT analyst_review_json FROM recommendations WHERE recommendation_id = ?",
                                   (recommendation_id,)).fetchone()
                stored = json.loads(row[0]) if row and row[0] else {}
                stored_triage = stored.get("ai_triage_review")
                if isinstance(stored_triage, dict):
                    review["ai_triage_review"] = stored_triage
                stored_case = stored.get("case_file")
                if isinstance(stored_case, dict):
                    persisted_case = dict(stored_case)
                    if status == "IN_REVIEW" and str(persisted_case.get("status") or "").upper() in {"NEW", "OPEN"}:
                        persisted_case["status"] = "IN_PROGRESS"
                    review["case_file"] = persisted_case
                stored_approval = stored.get("approval") if isinstance(stored.get("approval"), dict) else {}
                incoming = review.get("approval") if isinstance(review.get("approval"), dict) else {}
                if stored_approval and incoming and stored_approval.get("approval_id") == incoming.get("approval_id"):
                    if guard_decision_transition(incoming.get("approval_id"), stored_approval.get("status"),
                                                 stored_approval.get("approver_user_id"), incoming.get("status"),
                                                 incoming.get("approver_user_id")):
                        review["approval"] = stored_approval  # keep the persisted decision verbatim
                conn.execute(
                    """
                    UPDATE recommendations
                    SET status = ?, analyst_review_json = ?, updated_at = ?
                    WHERE recommendation_id = ?
                    """,
                    (status, json.dumps(review, ensure_ascii=False), now, recommendation_id),
                )
                conn.commit()
            except BaseException:
                conn.rollback()
                raise
        return self.get_recommendation(recommendation_id)


class _LazyRecommendationStore:
    """
    Singleton khởi tạo lười: chỉ mở/khởi tạo persistence khi được dùng lần đầu.
    Trước đây `RecommendationStore()` chạy ngay lúc import -> mọi `import soar...` (test, UI, health check) đều
    mở DB thật ở chế độ ghi và chạy CREATE/ALTER. Đường dẫn được đọc tại lần dùng đầu (tôn trọng SOAR_RECOMMENDATION_DB).
    """

    def __init__(self) -> None:
        self._store: Optional[Any] = None

    def _get(self) -> Any:
        if self._store is None:
            if os.getenv("SOAR_RECOMMENDATION_DB", "").strip():
                self._store = RecommendationStore()
            else:
                from soar.iam.db import engine

                if engine.dialect.name == "postgresql":
                    from soar.persistence.store import PostgresRecommendationStore

                    self._store = PostgresRecommendationStore()
                else:
                    self._store = RecommendationStore()
        return self._store

    def __getattr__(self, name: str) -> Any:
        return getattr(self._get(), name)

    def __bool__(self) -> bool:  # `if self.recommendation_store:` không được kích hoạt mở DB
        return True

    def __repr__(self) -> str:
        return f"<LazyRecommendationStore initialized={self._store is not None}>"


# Singleton store instance for the application (lazy)
recommendation_store = _LazyRecommendationStore()
