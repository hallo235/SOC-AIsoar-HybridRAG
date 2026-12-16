"""add_four_eyes_check_on_soar_approvals

Revision ID: a7c3e5d9b1f2
Revises: f4a91b2c3d4e
Create Date: 2026-11-22 16:40:00

Mission 4N.32 — ràng buộc Four-Eyes ở tầng CSDL: requested_by <> decided_by.

Không phá hủy dữ liệu: trước 4N.32 cột requested_by luôn NULL nên mọi dòng hiện có đều thỏa ràng buộc.
Trên PostgreSQL ràng buộc được thêm với NOT VALID rồi VALIDATE riêng để không khóa bảng lâu.
"""
from typing import Sequence, Union

from alembic import op


revision: str = "a7c3e5d9b1f2"
down_revision: Union[str, Sequence[str], None] = "f4a91b2c3d4e"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

CONSTRAINT = "ck_soar_approvals_four_eyes"
CONDITION = "requested_by IS NULL OR decided_by IS NULL OR requested_by <> decided_by"


def upgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        op.execute(f"ALTER TABLE soar_approvals ADD CONSTRAINT {CONSTRAINT} CHECK ({CONDITION}) NOT VALID")
        op.execute(f"ALTER TABLE soar_approvals VALIDATE CONSTRAINT {CONSTRAINT}")
    else:
        with op.batch_alter_table("soar_approvals") as batch:
            batch.create_check_constraint(CONSTRAINT, CONDITION)


def downgrade() -> None:
    with op.batch_alter_table("soar_approvals") as batch:
        batch.drop_constraint(CONSTRAINT, type_="check")
