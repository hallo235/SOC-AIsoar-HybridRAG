"""
tests/test_mission4n38_audit_append_only_pg.py
Mission 4N.38 — AUDIT-01: audit tables are append-only at the PostgreSQL layer (migration b8d4f6a0c2e3).

Opt-in, like the other PostgreSQL integration tests. It needs a throw-away PostgreSQL database:

    SOAR_EPHEMERAL_PG_URL=postgresql+psycopg://user:pass@127.0.0.1:55432/soar_ephemeral_4n38

The database name MUST contain "ephemeral" (refused otherwise) and must be empty: the test runs the full
Alembic chain (`alembic upgrade head`) into it as a subprocess, then a downgrade/upgrade round-trip.
Never point this at soar_db.
"""

from __future__ import annotations

import os
import subprocess
import sys
import uuid
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
URL = os.getenv("SOAR_EPHEMERAL_PG_URL", "")

pytestmark = [
    pytest.mark.security,
    pytest.mark.skipif(not URL, reason="Set SOAR_EPHEMERAL_PG_URL to an empty *ephemeral* PostgreSQL database to run."),
]


def _alembic(*args: str) -> None:
    env = {k: v for k, v in os.environ.items() if not k.startswith("POSTGRES_")}
    env.update({"IAM_DATABASE_URL": URL, "GOOGLE_API_KEY": "", "GEMINI_API_KEY": "", "NEO4J_URI": ""})
    env.pop("PYTEST_CURRENT_TEST", None)
    proc = subprocess.run(
        [sys.executable, "-m", "alembic", *args], cwd=ROOT, env=env, capture_output=True, text=True, timeout=180
    )
    assert proc.returncode == 0, proc.stdout[-2000:] + proc.stderr[-2000:]


@pytest.fixture(scope="module")
def engine():
    from sqlalchemy import create_engine
    from sqlalchemy.engine import make_url

    url = make_url(URL)
    if "ephemeral" not in (url.database or ""):
        pytest.fail("Refusing to run: database name must contain 'ephemeral'.")
    _alembic("upgrade", "head")
    # Re-apply this revision so a database left at head by an earlier run always gets the current trigger code.
    _alembic("downgrade", "a7c3e5d9b1f2")
    _alembic("upgrade", "head")
    eng = create_engine(URL, future=True)
    yield eng
    eng.dispose()


def _expect_blocked(engine, sql: str, params: dict | None = None) -> None:
    from sqlalchemy import exc, text

    with pytest.raises(exc.DBAPIError) as info:
        with engine.begin() as conn:
            conn.execute(text(sql), params or {})
    assert "append-only" in str(info.value)


def _seed(engine):
    from sqlalchemy import text

    suffix = uuid.uuid4().hex[:10]
    ids = {
        "user": f"usr-{suffix}",
        "alert": f"alert-{suffix}",
        "soar_audit": f"aud-{suffix}",
        "iam_audit": f"iam-audit-{suffix}",
    }
    with engine.begin() as conn:
        conn.execute(text(
            "INSERT INTO iam_users (id, username, email, password_hash, display_name, status, "
            "must_change_password, failed_login_attempts, created_at, updated_at) "
            "VALUES (:id, :u, :e, 'x', 'Ephemeral', 'ACTIVE', false, 0, now(), now())"
        ), {"id": ids["user"], "u": f"u{suffix}", "e": f"{suffix}@example.invalid"})
        conn.execute(text(
            "INSERT INTO soar_alerts (alert_id, source, event_id, lifecycle_status, severity, source_mode, "
            "sanitized_payload, received_at, updated_at) "
            "VALUES (:a, 'wazuh', :a, 'NEW', 'HIGH', 'synthetic', '{}'::jsonb, now(), now())"
        ), {"a": ids["alert"]})
        conn.execute(text(
            "INSERT INTO soar_audit_logs (id, alert_id, actor_user_id, actor, action, result, details, occurred_at) "
            "VALUES (:id, :a, :u, 'analyst', 'APPROVAL_DECIDED', 'SUCCESS', '{\"k\": 1}'::jsonb, now())"
        ), {"id": ids["soar_audit"], "a": ids["alert"], "u": ids["user"]})
        conn.execute(text(
            "INSERT INTO iam_audit_logs (id, actor_user_id, action, resource_type, result, timestamp) "
            "VALUES (:id, :u, 'LOGIN', 'session', 'SUCCESS', now())"
        ), {"id": ids["iam_audit"], "u": ids["user"]})
    return ids


def test_insert_still_allowed_and_rows_readable(engine):
    from sqlalchemy import text

    ids = _seed(engine)
    with engine.connect() as conn:
        assert conn.execute(text("SELECT count(*) FROM soar_audit_logs WHERE id=:i"), {"i": ids["soar_audit"]}).scalar() == 1
        assert conn.execute(text("SELECT count(*) FROM iam_audit_logs WHERE id=:i"), {"i": ids["iam_audit"]}).scalar() == 1


@pytest.mark.parametrize("sql", [
    "UPDATE soar_audit_logs SET result='FAILED' WHERE id=:i",
    "UPDATE soar_audit_logs SET details='{}'::jsonb WHERE id=:i",
    "UPDATE soar_audit_logs SET alert_id=NULL WHERE id=:i",  # direct un-linking is not a referential action
    "DELETE FROM soar_audit_logs WHERE id=:i",
])
def test_soar_audit_rows_cannot_be_rewritten_or_deleted(engine, sql):
    ids = _seed(engine)
    _expect_blocked(engine, sql, {"i": ids["soar_audit"]})


@pytest.mark.parametrize("sql", [
    "UPDATE iam_audit_logs SET result='DENIED' WHERE id=:i",
    "DELETE FROM iam_audit_logs WHERE id=:i",
])
def test_iam_audit_rows_cannot_be_rewritten_or_deleted(engine, sql):
    ids = _seed(engine)
    _expect_blocked(engine, sql, {"i": ids["iam_audit"]})


@pytest.mark.parametrize("table", ["soar_audit_logs", "iam_audit_logs"])
def test_truncate_blocked(engine, table):
    _seed(engine)
    _expect_blocked(engine, f"TRUNCATE {table}")


def test_deleting_referenced_alert_and_user_still_works_and_keeps_audit_content(engine):
    """ON DELETE SET NULL must keep working; only the link is nulled, never the content."""
    from sqlalchemy import text

    ids = _seed(engine)
    with engine.begin() as conn:
        before = conn.execute(text(
            "SELECT actor, action, result, details::text FROM soar_audit_logs WHERE id=:i"), {"i": ids["soar_audit"]}).one()
        conn.execute(text("DELETE FROM soar_alerts WHERE alert_id=:a"), {"a": ids["alert"]})
        conn.execute(text("DELETE FROM iam_users WHERE id=:u"), {"u": ids["user"]})
    with engine.connect() as conn:
        row = conn.execute(text(
            "SELECT alert_id, actor_user_id, actor, action, result, details::text FROM soar_audit_logs WHERE id=:i"),
            {"i": ids["soar_audit"]}).one()
        assert row.alert_id is None and row.actor_user_id is None
        assert (row.actor, row.action, row.result, row.details) == tuple(before)
        # iam_audit_logs has no FK: its row (and the deleted user's id) survives untouched.
        assert conn.execute(text("SELECT actor_user_id FROM iam_audit_logs WHERE id=:i"),
                            {"i": ids["iam_audit"]}).scalar() == ids["user"]


def _add_execution(engine, alert_id: str) -> str:
    from sqlalchemy import text

    exec_id = f"exec-{uuid.uuid4().hex[:10]}"
    with engine.begin() as conn:
        conn.execute(text(
            "INSERT INTO soar_workflow_executions (execution_id, alert_id, trace_id, source, status, execution_mode, started_at) "
            "VALUES (:e, :a, :e, 'wazuh', 'COMPLETED', 'SYNTHETIC_TEST', now())"
        ), {"e": exec_id, "a": alert_id})
    return exec_id


def test_execution_link_can_be_set_once_but_never_changed(engine):
    """Mirrors SoarPersistenceStore._save_audit_record: NULL -> execution_id backfill is the only allowed edit."""
    from sqlalchemy import text

    ids = _seed(engine)
    first = _add_execution(engine, ids["alert"])
    second = _add_execution(engine, ids["alert"])
    with engine.begin() as conn:
        conn.execute(text("UPDATE soar_audit_logs SET execution_id=:e WHERE id=:i"), {"e": first, "i": ids["soar_audit"]})
    _expect_blocked(engine, "UPDATE soar_audit_logs SET execution_id=:e WHERE id=:i", {"e": second, "i": ids["soar_audit"]})
    _expect_blocked(engine, "UPDATE soar_audit_logs SET execution_id=NULL WHERE id=:i", {"i": ids["soar_audit"]})


def test_execution_backfill_cannot_smuggle_content_changes(engine):
    from sqlalchemy import text

    ids = _seed(engine)
    exec_id = _add_execution(engine, ids["alert"])
    _expect_blocked(engine, "UPDATE soar_audit_logs SET execution_id=:e, result='FAILED' WHERE id=:i",
                    {"e": exec_id, "i": ids["soar_audit"]})
    with engine.connect() as conn:
        assert conn.execute(text("SELECT execution_id FROM soar_audit_logs WHERE id=:i"),
                            {"i": ids["soar_audit"]}).scalar() is None


def test_migration_downgrade_and_reupgrade(engine):
    from sqlalchemy import text

    _alembic("downgrade", "a7c3e5d9b1f2")
    ids = _seed(engine)
    with engine.begin() as conn:  # without the triggers the table is mutable again (proves the triggers do the work)
        conn.execute(text("UPDATE iam_audit_logs SET result='X' WHERE id=:i"), {"i": ids["iam_audit"]})
    _alembic("upgrade", "head")
    _expect_blocked(engine, "UPDATE iam_audit_logs SET result='Y' WHERE id=:i", {"i": ids["iam_audit"]})
