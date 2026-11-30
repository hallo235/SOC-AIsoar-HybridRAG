"""add agent core tables (sessions, messages, tool calls, handoffs; ADR-48)

Revision ID: f6b2c8d4e0a1
Revises: d3f5a7b9c1e2
Create Date: 2026-12-01

New tables only (additive). Downgrade drops agent conversation history only; no operational data is touched.
Also creates three indexes that models declared since e20cf99 but no migration created (QA-SOAR-4); IF NOT EXISTS, so a
database that already has them is unchanged.
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "f6b2c8d4e0a1"
down_revision: Union[str, Sequence[str], None] = "d3f5a7b9c1e2"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

JSONB = sa.JSON().with_variant(postgresql.JSONB(), "postgresql")


def upgrade() -> None:
    op.create_table(
        "soar_agent_sessions",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column("user_id", sa.String(64), nullable=False),
        sa.Column("username", sa.String(64), nullable=False),
        sa.Column("profile", sa.String(32), nullable=False),
        sa.Column("title", sa.String(200), nullable=False, server_default=""),
        sa.Column("context_alert_id", sa.String(256), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.CheckConstraint("profile IN ('soar_dev','soc_l1','soc_l2','admin')", name="ck_soar_agent_sessions_profile"),
    )
    op.create_index("ix_soar_agent_sessions_user_updated", "soar_agent_sessions", ["user_id", "updated_at"])
    op.create_table(
        "soar_agent_messages",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column("session_id", sa.String(64), sa.ForeignKey("soar_agent_sessions.id", ondelete="CASCADE"), nullable=False),
        sa.Column("role", sa.String(16), nullable=False),
        sa.Column("content", sa.Text(), nullable=False, server_default=""),
        sa.Column("result", JSONB, nullable=True),
        sa.Column("task", sa.String(48), nullable=True),
        sa.Column("status", sa.String(32), nullable=False, server_default="OK"),
        sa.Column("model", sa.String(128), nullable=True),
        sa.Column("input_tokens", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("output_tokens", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("latency_ms", sa.Float(), nullable=False, server_default="0"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.CheckConstraint("role IN ('user','assistant')", name="ck_soar_agent_messages_role"),
    )
    op.create_index("ix_soar_agent_messages_session_created", "soar_agent_messages", ["session_id", "created_at"])
    op.create_table(
        "soar_agent_tool_calls",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column("session_id", sa.String(64), sa.ForeignKey("soar_agent_sessions.id", ondelete="CASCADE"), nullable=False),
        sa.Column("message_id", sa.String(64), nullable=True),
        sa.Column("user_id", sa.String(64), nullable=False),
        sa.Column("profile", sa.String(32), nullable=False),
        sa.Column("tool", sa.String(64), nullable=False),
        sa.Column("arguments", JSONB, nullable=True),
        sa.Column("status", sa.String(16), nullable=False),
        sa.Column("error", sa.String(500), nullable=True),
        sa.Column("duration_ms", sa.Float(), nullable=False, server_default="0"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.CheckConstraint("status IN ('SUCCESS','ERROR','DENIED','UNAVAILABLE')", name="ck_soar_agent_tool_calls_status"),
    )
    op.create_index("ix_soar_agent_tool_calls_session", "soar_agent_tool_calls", ["session_id", "created_at"])
    op.create_table(
        "soar_agent_handoffs",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column("kind", sa.String(32), nullable=False),
        sa.Column("from_profile", sa.String(32), nullable=False),
        sa.Column("to_profile", sa.String(32), nullable=False),
        sa.Column("created_by", sa.String(64), nullable=False),
        sa.Column("created_by_user_id", sa.String(64), nullable=False),
        sa.Column("session_id", sa.String(64), nullable=True),
        sa.Column("message_id", sa.String(64), nullable=True),
        sa.Column("alert_id", sa.String(256), nullable=True),
        sa.Column("title", sa.String(200), nullable=False),
        sa.Column("payload", JSONB, nullable=False),
        sa.Column("status", sa.String(16), nullable=False, server_default="OPEN"),
        sa.Column("decided_by", sa.String(64), nullable=True),
        sa.Column("decided_by_user_id", sa.String(64), nullable=True),
        sa.Column("decision_note", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("decided_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint("kind IN ('escalation_package','response_review','change_proposal')",
                           name="ck_soar_agent_handoffs_kind"),
        sa.CheckConstraint("status IN ('OPEN','ACCEPTED','RETURNED')", name="ck_soar_agent_handoffs_status"),
        sa.CheckConstraint("decided_by_user_id IS NULL OR decided_by_user_id <> created_by_user_id",
                           name="ck_soar_agent_handoffs_four_eyes"),
        sa.CheckConstraint("status = 'OPEN' OR decided_by_user_id IS NOT NULL", name="ck_soar_agent_handoffs_decider"),
        sa.UniqueConstraint("message_id", name="uq_soar_agent_handoffs_message"),
    )
    op.create_index("ix_soar_agent_handoffs_to_status", "soar_agent_handoffs", ["to_profile", "status", "created_at"])
    op.execute("CREATE INDEX IF NOT EXISTS ix_soar_alerts_occurred_severity ON soar_alerts (occurred_at, severity)")
    op.execute("CREATE INDEX IF NOT EXISTS ix_soar_recommendations_created_at ON soar_recommendations (created_at)")
    op.execute("CREATE INDEX IF NOT EXISTS ix_soar_playbook_definitions_status ON soar_playbook_definitions (status)")


def downgrade() -> None:
    # the three model indexes (QA-SOAR-4) are kept: the models declare them, removing them would re-open the drift
    op.drop_index("ix_soar_agent_handoffs_to_status", table_name="soar_agent_handoffs")
    op.drop_table("soar_agent_handoffs")
    op.drop_index("ix_soar_agent_tool_calls_session", table_name="soar_agent_tool_calls")
    op.drop_table("soar_agent_tool_calls")
    op.drop_index("ix_soar_agent_messages_session_created", table_name="soar_agent_messages")
    op.drop_table("soar_agent_messages")
    op.drop_index("ix_soar_agent_sessions_user_updated", table_name="soar_agent_sessions")
    op.drop_table("soar_agent_sessions")
