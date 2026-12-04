"""add soar_ingest_checkpoints (Wazuh Indexer pull checkpoint, Mission 4N.40)

Revision ID: c9e2a4f6b8d1
Revises: b8d4f6a0c2e3
Create Date: 2026-11-27

Một hàng cho mỗi nguồn pull logic (UNIQUE(source, index_pattern)). Checkpoint (last_event_ts, last_sort) chỉ
được ghi sau khi alert đã commit vào soar_ingest_queue; lease (lease_owner, lease_expires_at, lease_token) cho
phép đúng một puller hoạt động trên mỗi nguồn. Bảng mới, không đụng dữ liệu hiện có -> downgrade an toàn
(chỉ mất vị trí checkpoint; lần pull kế tiếp dùng WAZUH_PULL_LOOKBACK và dedup của queue).
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "c9e2a4f6b8d1"
down_revision: Union[str, Sequence[str], None] = "b8d4f6a0c2e3"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    json_type = sa.JSON().with_variant(postgresql.JSONB(), "postgresql")
    op.create_table(
        "soar_ingest_checkpoints",
        sa.Column("id", sa.String(length=64), primary_key=True),
        sa.Column("source", sa.String(length=64), nullable=False),
        sa.Column("index_pattern", sa.String(length=255), nullable=False),
        sa.Column("last_event_ts", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_sort", json_type, nullable=True),
        sa.Column("events_ingested", sa.BigInteger(), nullable=False, server_default="0"),
        sa.Column("last_success_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_error", sa.Text(), nullable=True),
        sa.Column("lease_owner", sa.String(length=128), nullable=True),
        sa.Column("lease_expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("lease_token", sa.BigInteger(), nullable=False, server_default="0"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.UniqueConstraint("source", "index_pattern", name="uq_soar_ingest_checkpoints_source_pattern"),
        sa.CheckConstraint("events_ingested >= 0", name="ck_soar_ingest_checkpoints_events_nonneg"),
        sa.CheckConstraint("lease_token >= 0", name="ck_soar_ingest_checkpoints_lease_token_nonneg"),
    )
    op.create_index("ix_soar_ingest_checkpoints_lease_expires", "soar_ingest_checkpoints", ["lease_expires_at"])


def downgrade() -> None:
    op.drop_index("ix_soar_ingest_checkpoints_lease_expires", table_name="soar_ingest_checkpoints")
    op.drop_table("soar_ingest_checkpoints")
