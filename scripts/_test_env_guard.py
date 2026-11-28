"""
scripts/_test_env_guard.py — Mission 4N.38 CRED-01 / DATA-01 safety guard for test, replay and benchmark scripts.

Several scripts (E2E verification, Wazuh replay, worker/stress benchmarks) wipe the durable ingest queue
and/or create privileged accounts. Before 4N.38 they did this against whatever database the environment
pointed at (including staging/production) and seeded a SUPER_ADMIN with a password published in this public
repository and ``must_change_password=False``.

Usage (call BEFORE any destructive operation or account creation):

    from _test_env_guard import require_isolated_database, ephemeral_credentials
    require_isolated_database("verify_live_staging_e2e")       # refuses non-isolated databases
    user, password = ephemeral_credentials("e2e_senior")        # random per-run identity, never printed

A database is "isolated" when its name contains ``ephemeral`` or ``_bench`` (same rule as
scripts/benchmark_api_isolated_4n32.py). Any other target requires the explicit, deliberately long
confirmation ``SOAR_DESTRUCTIVE_SCRIPT_CONFIRM=I_UNDERSTAND_THIS_WIPES_TEST_DATA``.
"""
from __future__ import annotations

import os
import secrets
import sys
from pathlib import Path

ISOLATED_TAGS = ("ephemeral", "_bench")
CONFIRM_ENV = "SOAR_DESTRUCTIVE_SCRIPT_CONFIRM"
CONFIRM_VALUE = "I_UNDERSTAND_THIS_WIPES_TEST_DATA"

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))


def describe_target_database() -> tuple[str, str]:
    """Return (backend, database name) of the configured IAM/SOAR database without connecting or exposing secrets."""
    from soar.iam.db import get_database_url

    url = get_database_url()
    return url.get_backend_name(), str(url.database or "")


def is_isolated_database_name(name: str) -> bool:
    lowered = name.replace("\\", "/").rsplit("/", 1)[-1].lower()
    return any(tag in lowered for tag in ISOLATED_TAGS)


def require_isolated_database(purpose: str) -> None:
    backend, name = describe_target_database()
    if is_isolated_database_name(name):
        return
    if os.getenv(CONFIRM_ENV) == CONFIRM_VALUE:
        print(f"[guard] {purpose}: explicit confirmation given for non-isolated {backend} database.", file=sys.stderr)
        return
    shown = name.replace("\\", "/").rsplit("/", 1)[-1] or "<default>"
    raise SystemExit(
        f"[guard] Refusing to run {purpose}: it wipes the durable queue and/or creates test accounts, and the "
        f"configured {backend} database '{shown}' is not an isolated test database.\n"
        f"Point IAM_DATABASE_URL at a database whose name contains one of {ISOLATED_TAGS}, or set "
        f"{CONFIRM_ENV}={CONFIRM_VALUE} if this is a disposable test database."
    )


def ephemeral_credentials(prefix: str) -> tuple[str, str]:
    """A unique username and a strong random password for this run only (kept in memory, never printed)."""
    return f"{prefix}_{secrets.token_hex(4)}", f"Run-{secrets.token_urlsafe(24)}!Aa1"
