"""
tests/test_mission4n38_script_guards.py
Mission 4N.38 — CRED-01 / DATA-01.

Test/replay/benchmark scripts used to (a) wipe the durable ingest queue and (b) create a SUPER_ADMIN with a password
published in this public repository, against whatever database the environment pointed to. They now go through
scripts/_test_env_guard.py. These tests are hermetic: nothing connects to a database.
"""

import ast
import importlib.util
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"

pytestmark = pytest.mark.security


def _load_guard():
    spec = importlib.util.spec_from_file_location("_test_env_guard_4n38", SCRIPTS / "_test_env_guard.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture()
def guard(monkeypatch):
    for key in ("POSTGRES_HOST", "POSTGRES_PORT", "POSTGRES_DB", "POSTGRES_USER", "POSTGRES_PASSWORD"):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.delenv("SOAR_DESTRUCTIVE_SCRIPT_CONFIRM", raising=False)
    return _load_guard()


@pytest.mark.parametrize("url", [
    "postgresql+psycopg://u:p@127.0.0.1:5432/soar_db",
    "postgresql+psycopg://u:p@db.internal:5432/soc_aisoar",
    "sqlite:///data/iam.db",
])
def test_guard_refuses_non_isolated_databases(guard, monkeypatch, url):
    monkeypatch.setenv("IAM_DATABASE_URL", url)
    with pytest.raises(SystemExit) as info:
        guard.require_isolated_database("unit-test")
    message = str(info.value)
    assert "Refusing" in message
    assert ":p@" not in message and "u:p" not in message  # never echo credentials


@pytest.mark.parametrize("url", [
    "postgresql+psycopg://u:p@127.0.0.1:55432/soar_m4n38_ephemeral",
    "postgresql+psycopg://u:p@127.0.0.1:55432/soar_bench",
])
def test_guard_allows_isolated_databases(guard, monkeypatch, url):
    monkeypatch.setenv("IAM_DATABASE_URL", url)
    guard.require_isolated_database("unit-test")


def test_guard_needs_exact_confirmation_phrase(guard, monkeypatch):
    monkeypatch.setenv("IAM_DATABASE_URL", "postgresql+psycopg://u:p@127.0.0.1:5432/soar_db")
    monkeypatch.setenv("SOAR_DESTRUCTIVE_SCRIPT_CONFIRM", "yes")
    with pytest.raises(SystemExit):
        guard.require_isolated_database("unit-test")
    monkeypatch.setenv("SOAR_DESTRUCTIVE_SCRIPT_CONFIRM", "I_UNDERSTAND_THIS_WIPES_TEST_DATA")
    guard.require_isolated_database("unit-test")


def test_ephemeral_credentials_are_unique_and_strong(guard):
    (u1, p1), (u2, p2) = guard.ephemeral_credentials("x"), guard.ephemeral_credentials("x")
    assert u1 != u2 and p1 != p2
    assert len(p1) >= 30 and re.search(r"[A-Z]", p1) and re.search(r"[a-z]", p1) and re.search(r"\d", p1)


# ------------------------------------------------------------------ static wiring of the six scripts

DESTRUCTIVE = {
    "verify_live_staging_e2e.py": ("setup_users", None),
    "verify_mission4_e2e_trace.py": ("setup_users", None),
    "replay_wazuh_alerts.py": ("execute_staging_replay", "create_user"),
    "benchmark_multiprocess_workers.py": ("clean_queue", "execute"),
    "benchmark_worker_pipeline.py": ("clean_environment", "clear"),
    "stress_load_test.py": ("clean_queue_db", "clear"),
}


def _call_names(fn):
    for node in ast.walk(fn):
        if isinstance(node, ast.Call):
            f = node.func
            yield node.lineno, (f.attr if isinstance(f, ast.Attribute) else getattr(f, "id", ""))


@pytest.mark.parametrize("script,spec", DESTRUCTIVE.items())
def test_destructive_scripts_call_guard_first(script, spec):
    func_name, destructive_call = spec
    tree = ast.parse((SCRIPTS / script).read_text(encoding="utf-8"))
    fn = next(n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == func_name)
    calls = sorted(_call_names(fn))
    guard_lines = [ln for ln, name in calls if name == "require_isolated_database"]
    assert guard_lines, f"{script}:{func_name} must call require_isolated_database()"
    if destructive_call:
        first_destructive = min(ln for ln, name in calls if name == destructive_call)
        assert min(guard_lines) < first_destructive


def test_no_published_passwords_or_queue_wipe_without_guard_in_scripts():
    published = re.compile(r"(Senior|Junior)AnalystPass123")
    offenders = [p.name for p in SCRIPTS.glob("*.py") if published.search(p.read_text(encoding="utf-8", errors="ignore"))]
    assert offenders == []
    wipes = re.compile(r"durable_queue\.clear\(\)|DELETE FROM soar_ingest_queue")
    unguarded = [
        p.name for p in SCRIPTS.glob("*.py")
        if wipes.search(p.read_text(encoding="utf-8", errors="ignore"))
        and "require_isolated_database" not in p.read_text(encoding="utf-8", errors="ignore")
    ]
    assert unguarded == []
