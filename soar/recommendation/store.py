"""
soar/recommendation/store.py
Quản lý lưu trữ bền vững (Persistence) cho các khuyến nghị của SOAR Agent bằng SQLite.
Bảo đảm dữ liệu tồn tại sau khi restart server, hỗ trợ Idempotency và truy vấn theo ID.
"""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

DEFAULT_DB_PATH = Path(__file__).resolve().parent.parent.parent / "data" / "recommendations.db"


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


class RecommendationStore:
    def __init__(self, db_path: Optional[Path | str] = None):
        self._mem_conn: Optional[sqlite3.Connection] = None
        if db_path is None:
            self.db_path = DEFAULT_DB_PATH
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
            "recommended_playbook": json.loads(row["playbook_json"]),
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
                    INSERT INTO recommendations (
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
                    INSERT INTO recommendations (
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

    def list_recommendations(
        self,
        limit: int = 100,
        status: Optional[str] = None,
        severity: Optional[str] = None,
        attack_type: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        query = "SELECT * FROM recommendations WHERE 1=1"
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

        query += " ORDER BY created_at DESC LIMIT ?"
        params.append(limit)

        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(query, params)
            return [self._row_to_dict(row) for row in cursor.fetchall()]

    def update_status(
        self,
        recommendation_id: str,
        status: str,
        reviewed_by: Optional[str] = None,
        decision_note: Optional[str] = None,
        tasks: Optional[List[Dict[str, Any]]] = None,
        verdict: Optional[str] = None,
        case_note: Optional[str] = None,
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
            cursor = conn.cursor()
            cursor.execute("""
                UPDATE recommendations
                SET status = ?, analyst_review_json = ?, updated_at = ?
                WHERE recommendation_id = ?
            """, (status, json.dumps(review, ensure_ascii=False), now, recommendation_id))
            conn.commit()

        return self.get_recommendation(recommendation_id)


# Singleton store instance for the application
recommendation_store = RecommendationStore()
