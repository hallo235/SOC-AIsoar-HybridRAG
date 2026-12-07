from __future__ import annotations

from datetime import datetime, timezone
from typing import Any  # noqa: F401  (re-exported)

from sqlalchemy import (
    JSON,
    BigInteger,
    Boolean,
    CheckConstraint,
    Column,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.dialects.postgresql import JSONB

from soar.iam.models import Base

JSON_DOCUMENT = JSON().with_variant(JSONB(), "postgresql")


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


class SoarAlert(Base):
    __tablename__ = "soar_alerts"
    __table_args__ = (
        Index("ix_soar_alerts_occurred_severity", "occurred_at", "severity"),
    )

    alert_id = Column(String(256), primary_key=True)
    source = Column(String(64), nullable=False)
    source_alert_id = Column(String(256), nullable=True)
    fingerprint = Column(String(64), unique=True, nullable=True)
    event_id = Column(String(256), nullable=False, index=True)
    lifecycle_status = Column(String(32), nullable=False, default="RECEIVED", index=True)
    severity = Column(String(32), nullable=False, default="UNKNOWN")
    source_mode = Column(String(32), nullable=False, default="synthetic")
    sanitized_payload = Column(JSON_DOCUMENT, nullable=False, default=dict)
    occurred_at = Column(DateTime(timezone=True), nullable=True)
    received_at = Column(DateTime(timezone=True), default=utc_now, nullable=False)
    updated_at = Column(DateTime(timezone=True), default=utc_now, onupdate=utc_now, nullable=False)


class SoarRecommendation(Base):
    __tablename__ = "soar_recommendations"
    __table_args__ = (
        Index("ix_soar_recommendations_created_at", "created_at"),
    )

    recommendation_id = Column(String(256), primary_key=True)
    correlation_id = Column(String(256), nullable=False, index=True)
    alert_id = Column(String(256), ForeignKey("soar_alerts.alert_id", ondelete="RESTRICT"), nullable=False, index=True)
    fingerprint = Column(String(64), unique=True, nullable=True)
    source = Column(String(64), nullable=False)
    source_mode = Column(String(32), nullable=False)
    dataset_id = Column(String(256), nullable=True)
    domain = Column(String(64), nullable=False)
    attack_type = Column(String(128), nullable=False)
    severity = Column(String(32), nullable=False)
    confidence = Column(Float, nullable=False)
    risk_score = Column(Integer, nullable=False)
    summary = Column(Text, nullable=False)
    evidence_json = Column(JSON_DOCUMENT, nullable=False, default=list)
    knowledge_refs_json = Column(JSON_DOCUMENT, nullable=False, default=list)
    playbook_json = Column(JSON_DOCUMENT, nullable=False, default=dict)
    proposed_actions_json = Column(JSON_DOCUMENT, nullable=False, default=list)
    execution_mode = Column(String(64), nullable=False)
    status = Column(String(32), nullable=False, index=True)
    analyst_review_json = Column(JSON_DOCUMENT, nullable=False, default=dict)
    source_alert_json = Column(JSON_DOCUMENT, nullable=False, default=dict)
    created_at = Column(DateTime(timezone=True), default=utc_now, nullable=False)
    updated_at = Column(DateTime(timezone=True), default=utc_now, onupdate=utc_now, nullable=False)


class SoarWorkflowExecution(Base):
    __tablename__ = "soar_workflow_executions"

    execution_id = Column(String(256), primary_key=True)
    alert_id = Column(String(256), ForeignKey("soar_alerts.alert_id", ondelete="RESTRICT"), nullable=False, index=True)
    trace_id = Column(String(256), nullable=False, unique=True)
    source = Column(String(64), nullable=False)
    status = Column(String(32), nullable=False, index=True)
    execution_mode = Column(String(32), nullable=False)
    initiated_by = Column(String(64), ForeignKey("iam_users.id", ondelete="SET NULL"), nullable=True)
    started_at = Column(DateTime(timezone=True), default=utc_now, nullable=False)
    completed_at = Column(DateTime(timezone=True), nullable=True)


class SoarWorkflowEvent(Base):
    __tablename__ = "soar_workflow_events"

    id = Column(String(64), primary_key=True)
    execution_id = Column(
        String(256),
        ForeignKey("soar_workflow_executions.execution_id", ondelete="CASCADE"),
        nullable=False,
    )
    sequence = Column(Integer, nullable=False)
    phase = Column(String(64), nullable=False)
    status = Column(String(32), nullable=False)
    details = Column(JSON_DOCUMENT, nullable=False, default=dict)
    occurred_at = Column(DateTime(timezone=True), default=utc_now, nullable=False)

    __table_args__ = (
        UniqueConstraint("execution_id", "sequence", name="uq_soar_workflow_event_sequence"),
        Index("ix_soar_workflow_events_execution_time", "execution_id", "occurred_at"),
    )


class SoarCase(Base):
    __tablename__ = "soar_cases"

    case_id = Column(String(256), primary_key=True)
    alert_id = Column(String(256), ForeignKey("soar_alerts.alert_id", ondelete="RESTRICT"), nullable=False, index=True)
    title = Column(Text, nullable=False)
    status = Column(String(32), nullable=False, index=True)
    severity = Column(String(32), nullable=False)
    owner_label = Column(String(128), nullable=True)
    assigned_to = Column(String(64), ForeignKey("iam_users.id", ondelete="SET NULL"), nullable=True)
    details = Column(JSON_DOCUMENT, nullable=False, default=dict)
    created_at = Column(DateTime(timezone=True), default=utc_now, nullable=False)
    updated_at = Column(DateTime(timezone=True), default=utc_now, onupdate=utc_now, nullable=False)


class SoarCaseTask(Base):
    __tablename__ = "soar_case_tasks"

    id = Column(String(64), primary_key=True)
    case_id = Column(String(256), ForeignKey("soar_cases.case_id", ondelete="CASCADE"), nullable=False)
    task_code = Column(String(64), nullable=False)
    title = Column(Text, nullable=False)
    status = Column(String(32), nullable=False)
    completed_by = Column(String(128), nullable=True)
    details = Column(JSON_DOCUMENT, nullable=False, default=dict)
    updated_at = Column(DateTime(timezone=True), default=utc_now, onupdate=utc_now, nullable=False)

    __table_args__ = (
        UniqueConstraint("case_id", "task_code", name="uq_soar_case_task_code"),
        Index("ix_soar_case_tasks_case_status", "case_id", "status"),
    )


class SoarApproval(Base):
    __tablename__ = "soar_approvals"

    approval_id = Column(String(128), primary_key=True)
    alert_id = Column(String(256), ForeignKey("soar_alerts.alert_id", ondelete="RESTRICT"), nullable=False, index=True)
    execution_id = Column(
        String(256),
        ForeignKey("soar_workflow_executions.execution_id", ondelete="SET NULL"),
        nullable=True,
    )
    action = Column(String(64), nullable=False)
    target = Column(Text, nullable=False)
    reason = Column(Text, nullable=False)
    risk_score = Column(Integer, nullable=False)
    status = Column(String(32), nullable=False, index=True)
    requested_by = Column(String(64), ForeignKey("iam_users.id", ondelete="SET NULL"), nullable=True)
    decided_by = Column(String(64), ForeignKey("iam_users.id", ondelete="SET NULL"), nullable=True)
    approver_label = Column(String(128), nullable=True)
    decision_note = Column(Text, nullable=True)
    executed = Column(Boolean, nullable=False, default=False)
    created_at = Column(DateTime(timezone=True), default=utc_now, nullable=False)
    expires_at = Column(DateTime(timezone=True), nullable=False)
    decided_at = Column(DateTime(timezone=True), nullable=True)

    __table_args__ = (
        Index("ix_soar_approvals_status_expiry", "status", "expires_at"),
        # Four-Eyes ở tầng CSDL: người yêu cầu không thể là người quyết định (Mission 4N.32).
        CheckConstraint(
            "requested_by IS NULL OR decided_by IS NULL OR requested_by <> decided_by",
            name="ck_soar_approvals_four_eyes",
        ),
    )


class SoarAuditLog(Base):
    __tablename__ = "soar_audit_logs"

    id = Column(String(64), primary_key=True)
    alert_id = Column(String(256), ForeignKey("soar_alerts.alert_id", ondelete="SET NULL"), nullable=True, index=True)
    execution_id = Column(
        String(256),
        ForeignKey("soar_workflow_executions.execution_id", ondelete="SET NULL"),
        nullable=True,
    )
    actor_user_id = Column(String(64), ForeignKey("iam_users.id", ondelete="SET NULL"), nullable=True, index=True)
    actor = Column(String(128), nullable=False)
    action = Column(String(128), nullable=False)
    result = Column(String(32), nullable=False)
    trace_id = Column(String(256), nullable=True, index=True)
    event_id = Column(String(256), nullable=True, index=True)
    details = Column(JSON_DOCUMENT, nullable=False, default=dict)
    occurred_at = Column(DateTime(timezone=True), default=utc_now, nullable=False, index=True)

    __table_args__ = (
        Index("ix_soar_audit_actor_time", "actor_user_id", "occurred_at"),
        Index("ix_soar_audit_alert_time", "alert_id", "occurred_at"),
    )


class SoarSystemSetting(Base):
    __tablename__ = "soar_system_settings"

    key = Column(String(128), primary_key=True)
    value = Column(JSON_DOCUMENT, nullable=False)
    updated_by = Column(String(64), ForeignKey("iam_users.id", ondelete="SET NULL"), nullable=True)
    version = Column(Integer, nullable=False, default=1)
    updated_at = Column(DateTime(timezone=True), default=utc_now, onupdate=utc_now, nullable=False)


class SoarIngestQueue(Base):
    __tablename__ = "soar_ingest_queue"

    ingress_id = Column(String(64), primary_key=True)
    fingerprint = Column(String(64), unique=True, nullable=False, index=True)
    source = Column(String(64), nullable=False)
    source_mode = Column(String(32), nullable=False, default="live")
    status = Column(String(32), nullable=False, default="QUEUED", index=True)
    payload = Column(JSON_DOCUMENT, nullable=False, default=dict)
    attempts = Column(Integer, nullable=False, default=0)
    max_attempts = Column(Integer, nullable=False, default=3)
    lease_worker_id = Column(String(128), nullable=True)
    lease_expires_at = Column(DateTime(timezone=True), nullable=True, index=True)
    fencing_token = Column(BigInteger, nullable=False, default=0, server_default="0")
    available_at = Column(DateTime(timezone=True), default=utc_now, nullable=False, index=True)
    last_error = Column(Text, nullable=True)
    result_summary = Column(JSON_DOCUMENT, nullable=True)
    enqueued_at = Column(DateTime(timezone=True), default=utc_now, nullable=False)
    updated_at = Column(DateTime(timezone=True), default=utc_now, onupdate=utc_now, nullable=False)

    __table_args__ = (
        Index("ix_soar_ingest_queue_claim", "status", "available_at", "lease_expires_at"),
    )


class SoarIngestCheckpoint(Base):
    """
    Checkpoint pull Wazuh Indexer (Mission 4N.40, migration c9e2a4f6b8d1). Một hàng cho mỗi nguồn logic.
    Chỉ ghi qua soar/wazuh_indexer/checkpoint.py (UPDATE có điều kiện theo lease_owner + lease_token).
    """
    __tablename__ = "soar_ingest_checkpoints"

    id = Column(String(64), primary_key=True)
    source = Column(String(64), nullable=False)
    index_pattern = Column(String(255), nullable=False)
    last_event_ts = Column(DateTime(timezone=True), nullable=True)
    last_sort = Column(JSON_DOCUMENT, nullable=True)
    events_ingested = Column(BigInteger, nullable=False, default=0, server_default="0")
    last_success_at = Column(DateTime(timezone=True), nullable=True)
    last_error = Column(Text, nullable=True)
    lease_owner = Column(String(128), nullable=True)
    lease_expires_at = Column(DateTime(timezone=True), nullable=True)
    lease_token = Column(BigInteger, nullable=False, default=0, server_default="0")
    created_at = Column(DateTime(timezone=True), default=utc_now, nullable=False)
    updated_at = Column(DateTime(timezone=True), default=utc_now, onupdate=utc_now, nullable=False)

    __table_args__ = (
        UniqueConstraint("source", "index_pattern", name="uq_soar_ingest_checkpoints_source_pattern"),
        CheckConstraint("events_ingested >= 0", name="ck_soar_ingest_checkpoints_events_nonneg"),
        CheckConstraint("lease_token >= 0", name="ck_soar_ingest_checkpoints_lease_token_nonneg"),
        Index("ix_soar_ingest_checkpoints_lease_expires", "lease_expires_at"),
    )


class SoarAuthFailureEvent(Base):
    """
    Persistent distributed authentication failure telemetry.
    Supports multi-worker sliding-window correlation for brute-force attacks.
    Survives worker crashes, restarts, and concurrent multi-process worker ingestion.
    """
    __tablename__ = "soar_auth_failure_events"

    id = Column(String(64), primary_key=True)
    event_id = Column(String(256), unique=True, nullable=True, index=True)
    source_ip = Column(String(64), nullable=False, index=True)
    target_user = Column(String(128), nullable=False, default="unknown", index=True)
    occurred_at = Column(DateTime(timezone=True), nullable=False, index=True)
    created_at = Column(DateTime(timezone=True), default=utc_now, nullable=False)

    __table_args__ = (
        Index("ix_soar_auth_fail_ip_time", "source_ip", "occurred_at"),
        Index("ix_soar_auth_fail_user_time", "source_ip", "target_user", "occurred_at"),
    )



class SoarAIUsage(Base):
    """
    One row per Gemini call or AI cache hit (ADR-34, migration d3f5a7b9c1e2). Written best-effort by
    soar/ai_usage_store.py from whichever process called the model (API or worker), so usage is visible across
    processes. Never stores prompt or answer text; cost is an application estimate, not billing.
    """
    __tablename__ = "soar_ai_usage"

    id = Column(String(64), primary_key=True)
    created_at = Column(DateTime(timezone=True), default=utc_now, nullable=False)
    request_id = Column(String(128), nullable=True)
    alert_id = Column(String(256), nullable=True)
    investigation_id = Column(String(256), nullable=True)
    provider = Column(String(64), nullable=False, default="gemini")
    model = Column(String(128), nullable=False, default="unknown")
    task_category = Column(String(64), nullable=True)
    status = Column(String(32), nullable=False, default="success")
    cache_hit = Column(Boolean, nullable=False, default=False, server_default="false")
    input_tokens = Column(Integer, nullable=False, default=0, server_default="0")
    output_tokens = Column(Integer, nullable=False, default=0, server_default="0")
    saved_tokens = Column(Integer, nullable=False, default=0, server_default="0")
    estimated_cost_usd = Column(Float, nullable=False, default=0.0, server_default="0")
    latency_ms = Column(Float, nullable=False, default=0.0, server_default="0")
    retry_count = Column(Integer, nullable=False, default=0, server_default="0")
    fallback_used = Column(Boolean, nullable=False, default=False, server_default="false")
    usage_source = Column(String(32), nullable=False, default="unknown")
    worker_id = Column(String(128), nullable=True)

    __table_args__ = (
        CheckConstraint("input_tokens >= 0 AND output_tokens >= 0 AND saved_tokens >= 0",
                        name="ck_soar_ai_usage_tokens_nonneg"),
        Index("ix_soar_ai_usage_created_at", "created_at"),
        Index("ix_soar_ai_usage_model_created", "model", "created_at"),
    )



# ── Agent Core (ADR-48, migration f6b2c8d4e0a1) ──────────────────────────────────────────────────────────────────────
# Sessions, messages, tool calls and handoffs of the role agents. A session belongs to the user who opened it and is
# never read across users. Nothing here executes a response: agent tools are read-only, and a handoff is reviewed by a
# human of the target role, never by its creator (Four-Eyes, also as a database constraint).

class SoarAgentSession(Base):
    __tablename__ = "soar_agent_sessions"

    id = Column(String(64), primary_key=True)
    user_id = Column(String(64), nullable=False)
    username = Column(String(64), nullable=False)
    profile = Column(String(32), nullable=False)
    title = Column(String(200), nullable=False, default="")
    context_alert_id = Column(String(256), nullable=True)
    created_at = Column(DateTime(timezone=True), default=utc_now, nullable=False)
    updated_at = Column(DateTime(timezone=True), default=utc_now, nullable=False)

    __table_args__ = (
        CheckConstraint("profile IN ('soar_dev','soc_l1','soc_l2','admin')", name="ck_soar_agent_sessions_profile"),
        Index("ix_soar_agent_sessions_user_updated", "user_id", "updated_at"),
    )


class SoarAgentMessage(Base):
    __tablename__ = "soar_agent_messages"

    id = Column(String(64), primary_key=True)
    session_id = Column(String(64), ForeignKey("soar_agent_sessions.id", ondelete="CASCADE"), nullable=False)
    role = Column(String(16), nullable=False)
    content = Column(Text, nullable=False, default="")
    result = Column(JSON_DOCUMENT, nullable=True)
    task = Column(String(48), nullable=True)
    status = Column(String(32), nullable=False, default="OK")
    model = Column(String(128), nullable=True)
    input_tokens = Column(Integer, nullable=False, default=0, server_default="0")
    output_tokens = Column(Integer, nullable=False, default=0, server_default="0")
    latency_ms = Column(Float, nullable=False, default=0.0, server_default="0")
    created_at = Column(DateTime(timezone=True), default=utc_now, nullable=False)

    __table_args__ = (
        CheckConstraint("role IN ('user','assistant')", name="ck_soar_agent_messages_role"),
        Index("ix_soar_agent_messages_session_created", "session_id", "created_at"),
    )


class SoarAgentToolCall(Base):
    __tablename__ = "soar_agent_tool_calls"

    id = Column(String(64), primary_key=True)
    session_id = Column(String(64), ForeignKey("soar_agent_sessions.id", ondelete="CASCADE"), nullable=False)
    message_id = Column(String(64), nullable=True)
    user_id = Column(String(64), nullable=False)
    profile = Column(String(32), nullable=False)
    tool = Column(String(64), nullable=False)
    arguments = Column(JSON_DOCUMENT, nullable=True)
    status = Column(String(16), nullable=False)
    error = Column(String(500), nullable=True)
    duration_ms = Column(Float, nullable=False, default=0.0, server_default="0")
    created_at = Column(DateTime(timezone=True), default=utc_now, nullable=False)

    __table_args__ = (
        CheckConstraint("status IN ('SUCCESS','ERROR','DENIED','UNAVAILABLE')", name="ck_soar_agent_tool_calls_status"),
        Index("ix_soar_agent_tool_calls_session", "session_id", "created_at"),
    )


class SoarAgentHandoff(Base):
    __tablename__ = "soar_agent_handoffs"

    id = Column(String(64), primary_key=True)
    kind = Column(String(32), nullable=False)
    from_profile = Column(String(32), nullable=False)
    to_profile = Column(String(32), nullable=False)
    created_by = Column(String(64), nullable=False)
    created_by_user_id = Column(String(64), nullable=False)
    session_id = Column(String(64), nullable=True)
    message_id = Column(String(64), nullable=True)
    alert_id = Column(String(256), nullable=True)
    title = Column(String(200), nullable=False)
    payload = Column(JSON_DOCUMENT, nullable=False)
    status = Column(String(16), nullable=False, default="OPEN")
    decided_by = Column(String(64), nullable=True)
    decided_by_user_id = Column(String(64), nullable=True)
    decision_note = Column(Text, nullable=True)
    created_at = Column(DateTime(timezone=True), default=utc_now, nullable=False)
    decided_at = Column(DateTime(timezone=True), nullable=True)

    __table_args__ = (
        CheckConstraint("kind IN ('escalation_package','response_review','change_proposal')",
                        name="ck_soar_agent_handoffs_kind"),
        CheckConstraint("status IN ('OPEN','ACCEPTED','RETURNED')", name="ck_soar_agent_handoffs_status"),
        CheckConstraint("decided_by_user_id IS NULL OR decided_by_user_id <> created_by_user_id",
                        name="ck_soar_agent_handoffs_four_eyes"),
        CheckConstraint("status = 'OPEN' OR decided_by_user_id IS NOT NULL", name="ck_soar_agent_handoffs_decider"),
        UniqueConstraint("message_id", name="uq_soar_agent_handoffs_message"),
        Index("ix_soar_agent_handoffs_to_status", "to_profile", "status", "created_at"),
    )
