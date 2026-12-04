"""add soar_ai_usage (persisted AI token/cost telemetry, ADR-34)

Revision ID: d3f5a7b9c1e2
Revises: c9e2a4f6b8d1
Create Date: 2026-11-28

One row per Gemini call or AI cache hit, written best-effort by whichever process called the model (API or worker),
so the console sees worker usage. No prompt or answer text. New table only -> downgrade drops usage history only.
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "d3f5a7b9c1e2"
down_revision: Union[str, Sequence[str], None] = "c9e2a4f6b8d1"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "soar_ai_usage",
        sa.Column("id", sa.String(length=64), primary_key=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("request_id", sa.String(length=128), nullable=True),
        sa.Column("alert_id", sa.String(length=256), nullable=True),
        sa.Column("investigation_id", sa.String(length=256), nullable=True),
        sa.Column("provider", sa.String(length=64), nullable=False),
        sa.Column("model", sa.String(length=128), nullable=False),
        sa.Column("task_category", sa.String(length=64), nullable=True),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("cache_hit", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("input_tokens", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("output_tokens", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("saved_tokens", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("estimated_cost_usd", sa.Float(), nullable=False, server_default="0"),
        sa.Column("latency_ms", sa.Float(), nullable=False, server_default="0"),
        sa.Column("retry_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("fallback_used", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("usage_source", sa.String(length=32), nullable=False, server_default="unknown"),
        sa.Column("worker_id", sa.String(length=128), nullable=True),
        sa.CheckConstraint("input_tokens >= 0 AND output_tokens >= 0 AND saved_tokens >= 0",
                           name="ck_soar_ai_usage_tokens_nonneg"),
    )
    op.create_index("ix_soar_ai_usage_created_at", "soar_ai_usage", ["created_at"])
    op.create_index("ix_soar_ai_usage_model_created", "soar_ai_usage", ["model", "created_at"])


def downgrade() -> None:
    op.drop_index("ix_soar_ai_usage_model_created", table_name="soar_ai_usage")
    op.drop_index("ix_soar_ai_usage_created_at", table_name="soar_ai_usage")
    op.drop_table("soar_ai_usage")
