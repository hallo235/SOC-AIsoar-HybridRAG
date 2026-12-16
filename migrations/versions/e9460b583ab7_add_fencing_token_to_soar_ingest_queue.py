"""add_fencing_token_to_soar_ingest_queue

Revision ID: e9460b583ab7
Revises: 8b44a0039edf
Create Date: 2026-11-10 01:22:56.672911

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = 'e9460b583ab7'
down_revision: Union[str, Sequence[str], None] = '8b44a0039edf'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema: Add true monotonically increasing fencing token."""
    op.add_column(
        'soar_ingest_queue',
        sa.Column('fencing_token', sa.BigInteger(), nullable=False, server_default='0')
    )


def downgrade() -> None:
    """Downgrade schema."""
    op.drop_column('soar_ingest_queue', 'fencing_token')
