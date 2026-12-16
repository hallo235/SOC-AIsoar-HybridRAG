"""add_enterprise_iam_and_governance

Revision ID: f4a91b2c3d4e
Revises: e9c1eb560f5a
Create Date: 2026-11-12 21:30:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

# revision identifiers, used by Alembic.
revision: str = 'f4a91b2c3d4e'
down_revision: Union[str, Sequence[str], None] = 'e9c1eb560f5a'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # 1. iam_user_scopes
    op.create_table(
        'iam_user_scopes',
        sa.Column('id', sa.String(length=64), nullable=False),
        sa.Column('user_id', sa.String(length=64), nullable=False),
        sa.Column('scope_type', sa.String(length=32), nullable=False),
        sa.Column('scope_value', sa.String(length=128), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(['user_id'], ['iam_users.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id')
    )
    op.create_index(op.f('ix_iam_user_scopes_user_id'), 'iam_user_scopes', ['user_id'], unique=False)

    # 2. iam_break_glass_sessions
    op.create_table(
        'iam_break_glass_sessions',
        sa.Column('id', sa.String(length=64), nullable=False),
        sa.Column('user_id', sa.String(length=64), nullable=False),
        sa.Column('session_id', sa.String(length=64), nullable=True),
        sa.Column('reason', sa.Text(), nullable=False),
        sa.Column('ticket_ref', sa.String(length=128), nullable=True),
        sa.Column('status', sa.String(length=32), nullable=False, server_default='ACTIVE'),
        sa.Column('activated_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('expires_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('revoked_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('revoked_by', sa.String(length=64), nullable=True),
        sa.ForeignKeyConstraint(['session_id'], ['iam_sessions.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['user_id'], ['iam_users.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id')
    )
    op.create_index(op.f('ix_iam_break_glass_sessions_session_id'), 'iam_break_glass_sessions', ['session_id'], unique=False)
    op.create_index(op.f('ix_iam_break_glass_sessions_user_id'), 'iam_break_glass_sessions', ['user_id'], unique=False)

    # 3. soar_playbook_definitions
    op.create_table(
        'soar_playbook_definitions',
        sa.Column('playbook_id', sa.String(length=128), nullable=False),
        sa.Column('name', sa.String(length=128), nullable=False),
        sa.Column('description', sa.Text(), nullable=False, server_default=''),
        sa.Column('author_id', sa.String(length=64), nullable=True),
        sa.Column('current_version', sa.String(length=32), nullable=True),
        sa.Column('status', sa.String(length=32), nullable=False, server_default='DRAFT'),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(['author_id'], ['iam_users.id'], ondelete='SET NULL'),
        sa.PrimaryKeyConstraint('playbook_id')
    )

    # 4. soar_playbook_versions
    op.create_table(
        'soar_playbook_versions',
        sa.Column('id', sa.String(length=64), nullable=False),
        sa.Column('playbook_id', sa.String(length=128), nullable=False),
        sa.Column('version', sa.String(length=32), nullable=False),
        sa.Column('content_yaml', sa.Text(), nullable=False),
        sa.Column('content_hash', sa.String(length=64), nullable=False),
        sa.Column('test_status', sa.String(length=32), nullable=False, server_default='PENDING'),
        sa.Column('security_classification', sa.String(length=32), nullable=False, server_default='STANDARD'),
        sa.Column('required_permissions', postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column('allowed_parameters', postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column('allowed_scopes', postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column('release_status', sa.String(length=32), nullable=False, server_default='DRAFT'),
        sa.Column('changelog', sa.Text(), nullable=True),
        sa.Column('created_by', sa.String(length=64), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('published_by', sa.String(length=64), nullable=True),
        sa.Column('published_at', sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(['created_by'], ['iam_users.id'], ondelete='SET NULL'),
        sa.ForeignKeyConstraint(['playbook_id'], ['soar_playbook_definitions.playbook_id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['published_by'], ['iam_users.id'], ondelete='SET NULL'),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('playbook_id', 'version', name='uq_playbook_version')
    )
    op.create_index('ix_playbook_version_hash', 'soar_playbook_versions', ['playbook_id', 'content_hash'], unique=False)
    op.create_index(op.f('ix_soar_playbook_versions_playbook_id'), 'soar_playbook_versions', ['playbook_id'], unique=False)

    # 5. soar_playbook_activations
    op.create_table(
        'soar_playbook_activations',
        sa.Column('id', sa.String(length=64), nullable=False),
        sa.Column('playbook_id', sa.String(length=128), nullable=False),
        sa.Column('version', sa.String(length=32), nullable=False),
        sa.Column('status', sa.String(length=32), nullable=False, server_default='ENABLED'),
        sa.Column('scope', postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column('runtime_parameters', postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column('activated_by', sa.String(length=64), nullable=True),
        sa.Column('activated_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('disabled_by', sa.String(length=64), nullable=True),
        sa.Column('disabled_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('reason', sa.Text(), nullable=True),
        sa.ForeignKeyConstraint(['activated_by'], ['iam_users.id'], ondelete='SET NULL'),
        sa.ForeignKeyConstraint(['disabled_by'], ['iam_users.id'], ondelete='SET NULL'),
        sa.ForeignKeyConstraint(['playbook_id'], ['soar_playbook_definitions.playbook_id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id')
    )
    op.create_index('ix_playbook_activations_status', 'soar_playbook_activations', ['playbook_id', 'status'], unique=False)
    op.create_index(op.f('ix_soar_playbook_activations_playbook_id'), 'soar_playbook_activations', ['playbook_id'], unique=False)

    # 6. soar_playbook_execution_history
    op.create_table(
        'soar_playbook_execution_history',
        sa.Column('id', sa.String(length=64), nullable=False),
        sa.Column('playbook_id', sa.String(length=128), nullable=False),
        sa.Column('version', sa.String(length=32), nullable=False),
        sa.Column('execution_id', sa.String(length=256), nullable=True),
        sa.Column('actor', sa.String(length=128), nullable=False),
        sa.Column('outcome', sa.String(length=32), nullable=False),
        sa.Column('parameters', postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column('executed_at', sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint('id')
    )
    op.create_index(op.f('ix_soar_playbook_execution_history_execution_id'), 'soar_playbook_execution_history', ['execution_id'], unique=False)
    op.create_index(op.f('ix_soar_playbook_execution_history_playbook_id'), 'soar_playbook_execution_history', ['playbook_id'], unique=False)

    # 7. soar_knowledge_sources
    op.create_table(
        'soar_knowledge_sources',
        sa.Column('id', sa.String(length=64), nullable=False),
        sa.Column('name', sa.String(length=128), nullable=False),
        sa.Column('source_type', sa.String(length=64), nullable=False),
        sa.Column('description', sa.Text(), nullable=True),
        sa.Column('url_or_path', sa.Text(), nullable=False),
        sa.Column('status', sa.String(length=32), nullable=False, server_default='ACTIVE'),
        sa.Column('last_imported_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('last_hash', sa.String(length=64), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('name')
    )

    # 8. soar_knowledge_releases
    op.create_table(
        'soar_knowledge_releases',
        sa.Column('id', sa.String(length=64), nullable=False),
        sa.Column('source_id', sa.String(length=64), nullable=False),
        sa.Column('version', sa.String(length=32), nullable=False),
        sa.Column('content_hash', sa.String(length=64), nullable=False),
        sa.Column('record_count', sa.Integer(), nullable=False, server_default='0'),
        sa.Column('manifest_json', postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column('status', sa.String(length=32), nullable=False, server_default='RELEASED'),
        sa.Column('created_by', sa.String(length=64), nullable=True),
        sa.Column('released_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('notes', sa.Text(), nullable=True),
        sa.ForeignKeyConstraint(['created_by'], ['iam_users.id'], ondelete='SET NULL'),
        sa.ForeignKeyConstraint(['source_id'], ['soar_knowledge_sources.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('source_id', 'version', name='uq_knowledge_release_version')
    )
    op.create_index('ix_knowledge_release_hash', 'soar_knowledge_releases', ['source_id', 'content_hash'], unique=False)
    op.create_index(op.f('ix_soar_knowledge_releases_source_id'), 'soar_knowledge_releases', ['source_id'], unique=False)


def downgrade() -> None:
    op.drop_index(op.f('ix_soar_knowledge_releases_source_id'), table_name='soar_knowledge_releases')
    op.drop_index('ix_knowledge_release_hash', table_name='soar_knowledge_releases')
    op.drop_table('soar_knowledge_releases')
    op.drop_table('soar_knowledge_sources')

    op.drop_index(op.f('ix_soar_playbook_execution_history_playbook_id'), table_name='soar_playbook_execution_history')
    op.drop_index(op.f('ix_soar_playbook_execution_history_execution_id'), table_name='soar_playbook_execution_history')
    op.drop_table('soar_playbook_execution_history')

    op.drop_index(op.f('ix_soar_playbook_activations_playbook_id'), table_name='soar_playbook_activations')
    op.drop_index('ix_playbook_activations_status', table_name='soar_playbook_activations')
    op.drop_table('soar_playbook_activations')

    op.drop_index(op.f('ix_soar_playbook_versions_playbook_id'), table_name='soar_playbook_versions')
    op.drop_index('ix_playbook_version_hash', table_name='soar_playbook_versions')
    op.drop_table('soar_playbook_versions')
    op.drop_table('soar_playbook_definitions')

    op.drop_index(op.f('ix_iam_break_glass_sessions_user_id'), table_name='iam_break_glass_sessions')
    op.drop_index(op.f('ix_iam_break_glass_sessions_session_id'), table_name='iam_break_glass_sessions')
    op.drop_table('iam_break_glass_sessions')

    op.drop_index(op.f('ix_iam_user_scopes_user_id'), table_name='iam_user_scopes')
    op.drop_table('iam_user_scopes')
