"""enforce_append_only_audit_logs

Revision ID: b8d4f6a0c2e3
Revises: a7c3e5d9b1f2
Create Date: 2026-11-25 10:00:00

Mission 4N.38 — AUDIT-01: "immutable audit history" was an application convention only; any role with
UPDATE/DELETE on the tables (including the application role) could rewrite or erase audit evidence.

This migration makes ``soar_audit_logs`` and ``iam_audit_logs`` append-only at the database layer:

* INSERT is unchanged.
* DELETE and TRUNCATE are rejected.
* UPDATE is rejected, with one narrow exception on ``soar_audit_logs``: the referential action of its
  ``ON DELETE SET NULL`` foreign keys (alert_id, execution_id, actor_user_id). When a referenced alert,
  workflow execution or user is deleted, PostgreSQL's RI trigger nulls the link column. That UPDATE runs
  nested inside the RI trigger (``pg_trigger_depth() > 1``) and may change nothing except setting those
  link columns to NULL. The audit content (actor, action, result, trace_id, event_id, details,
  occurred_at) can never change. A direct un-linking UPDATE (depth 1) is rejected.
* One further UPDATE is allowed on ``soar_audit_logs``: setting ``execution_id`` from NULL to a value with
  every other column unchanged. ``SoarPersistenceStore._save_audit_record`` relies on this to link an
  existing audit row to its workflow execution (legacy import). Once set, the link cannot change.

Non-destructive: no data is modified. PostgreSQL only (the Alembic chain is PostgreSQL-only; the SQLite
fallback used by the offline test suite is created with ``create_all`` and is not affected).

Owner action required to apply to the live ``soar_db`` (``alembic upgrade head``). A database owner can still
``ALTER TABLE ... DISABLE TRIGGER`` — that is a deliberate, privileged, server-logged operation, not an
application path.
"""
from typing import Sequence, Union

from alembic import op


revision: str = "b8d4f6a0c2e3"
down_revision: Union[str, Sequence[str], None] = "a7c3e5d9b1f2"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

SOAR_LINK_COLUMNS = ("alert_id", "execution_id", "actor_user_id")

_SOAR_FN = """
CREATE OR REPLACE FUNCTION soar_audit_logs_append_only() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'UPDATE'
       AND pg_trigger_depth() > 1
       AND (to_jsonb(NEW) - ARRAY['alert_id', 'execution_id', 'actor_user_id'])
           = (to_jsonb(OLD) - ARRAY['alert_id', 'execution_id', 'actor_user_id'])
       AND (NEW.alert_id IS NOT DISTINCT FROM OLD.alert_id OR NEW.alert_id IS NULL)
       AND (NEW.execution_id IS NOT DISTINCT FROM OLD.execution_id OR NEW.execution_id IS NULL)
       AND (NEW.actor_user_id IS NOT DISTINCT FROM OLD.actor_user_id OR NEW.actor_user_id IS NULL)
    THEN
        -- Referential ON DELETE SET NULL from a deleted alert / execution / user: content is untouched.
        RETURN NEW;
    END IF;
    IF TG_OP = 'UPDATE'
       AND OLD.execution_id IS NULL AND NEW.execution_id IS NOT NULL
       AND (to_jsonb(NEW) - 'execution_id') = (to_jsonb(OLD) - 'execution_id')
    THEN
        -- One-time link enrichment used by SoarPersistenceStore._save_audit_record (legacy import links an
        -- existing audit row to its workflow execution). Content is untouched; the link cannot change again.
        RETURN NEW;
    END IF;
    RAISE EXCEPTION 'soar_audit_logs is append-only: % is not permitted', TG_OP
        USING ERRCODE = 'insufficient_privilege',
              HINT = 'Audit history is immutable (Mission 4N.38 AUDIT-01).';
END;
$$;
"""

_IAM_FN = """
CREATE OR REPLACE FUNCTION iam_audit_logs_append_only() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'iam_audit_logs is append-only: % is not permitted', TG_OP
        USING ERRCODE = 'insufficient_privilege',
              HINT = 'Audit history is immutable (Mission 4N.38 AUDIT-01).';
END;
$$;
"""


def _create_triggers(table: str, fn: str) -> None:
    op.execute(
        f"CREATE TRIGGER trg_{table}_no_update_delete BEFORE UPDATE OR DELETE ON {table} "
        f"FOR EACH ROW EXECUTE FUNCTION {fn}()"
    )
    op.execute(
        f"CREATE TRIGGER trg_{table}_no_truncate BEFORE TRUNCATE ON {table} "
        f"FOR EACH STATEMENT EXECUTE FUNCTION {fn}()"
    )


def upgrade() -> None:
    if op.get_bind().dialect.name != "postgresql":
        return
    op.execute(_SOAR_FN)
    op.execute(_IAM_FN)
    _create_triggers("soar_audit_logs", "soar_audit_logs_append_only")
    _create_triggers("iam_audit_logs", "iam_audit_logs_append_only")


def downgrade() -> None:
    if op.get_bind().dialect.name != "postgresql":
        return
    for table in ("soar_audit_logs", "iam_audit_logs"):
        op.execute(f"DROP TRIGGER IF EXISTS trg_{table}_no_update_delete ON {table}")
        op.execute(f"DROP TRIGGER IF EXISTS trg_{table}_no_truncate ON {table}")
    op.execute("DROP FUNCTION IF EXISTS soar_audit_logs_append_only()")
    op.execute("DROP FUNCTION IF EXISTS iam_audit_logs_append_only()")
