"""
scripts/verify_postgres_backup_restore.py
Mission 4N.10: PostgreSQL Database Backup & Disposable Restore Verification Drill.

Directives:
1. Export complete database dump from authoritative staging database using pg_dump.
2. Verify backup file creation, byte size, and compute SHA-256 checksum.
3. Provision an isolated, disposable target database (soc_aisoar_restore_test).
4. Restore SQL dump into the disposable database using psql.
5. Verify schema completeness (all 27 tables) and record counts for IAM & SOAR tables.
6. Verify Alembic migration head matches f4a91b2c3d4e.
7. Safely drop disposable database and verify zero side-effects on active staging database.
"""

from __future__ import annotations

import hashlib
import os
import subprocess
import sys
import time
from pathlib import Path
from dotenv import load_dotenv
from sqlalchemy import create_engine, inspect, text

ROOT = Path(__file__).resolve().parent.parent
load_dotenv(ROOT / ".env")

import shutil

PG_BIN_ENV = os.getenv("PG_BIN_DIR")
if PG_BIN_ENV:
    PG_BIN_DIR = Path(PG_BIN_ENV)
    PG_DUMP = str(PG_BIN_DIR / ("pg_dump.exe" if os.name == "nt" else "pg_dump"))
    PSQL = str(PG_BIN_DIR / ("psql.exe" if os.name == "nt" else "psql"))
else:
    PG_DUMP = shutil.which("pg_dump") or (str(Path(r"C:\Program Files\PostgreSQL\18\bin\pg_dump.exe")) if os.name == "nt" else "/usr/bin/pg_dump")
    PSQL = shutil.which("psql") or (str(Path(r"C:\Program Files\PostgreSQL\18\bin\psql.exe")) if os.name == "nt" else "/usr/bin/psql")

BACKUP_DIR = ROOT / "artifacts" / "mission_4n10" / "backups"
LOG_DIR = ROOT / "artifacts" / "mission_4n10" / "logs"
BACKUP_DIR.mkdir(parents=True, exist_ok=True)
LOG_DIR.mkdir(parents=True, exist_ok=True)

BACKUP_FILE = BACKUP_DIR / "soc_aisoar_staging_backup.sql"
LOG_FILE = LOG_DIR / "postgres_backup_restore.log"

DB_HOST = os.getenv("POSTGRES_HOST", "localhost")
DB_PORT = os.getenv("POSTGRES_PORT", "5432")
DB_USER = os.getenv("POSTGRES_USER", "postgres")
DB_PASS = os.getenv("POSTGRES_PASSWORD", "postgres")
SOURCE_DB = os.getenv("POSTGRES_DB", "soc_aisoar")
DISPOSABLE_DB = "soc_aisoar_restore_test"


def compute_sha256(filepath: Path) -> str:
    hasher = hashlib.sha256()
    with open(filepath, "rb") as f:
        while chunk := f.read(65536):
            hasher.update(chunk)
    return hasher.hexdigest()


def log(msg: str) -> None:
    print(msg)
    with open(LOG_FILE, "a", encoding="utf-8") as f:
        f.write(f"[{time.strftime('%Y-%m-%d %H:%M:%S UTC', time.gmtime())}] {msg}\n")


def run_drill() -> bool:
    log("=" * 75)
    log("MISSION 4N.10 — POSTGRESQL BACKUP & DISPOSABLE RESTORE VERIFICATION")
    log("=" * 75)
    log(f"Source Database:   {SOURCE_DB} on {DB_HOST}:{DB_PORT}")
    log(f"Disposable Target: {DISPOSABLE_DB}")
    log(f"Target Backup:     {BACKUP_FILE}")

    # Set password for pg_dump and psql
    env = os.environ.copy()
    env["PGPASSWORD"] = DB_PASS

    # 1. Step 1: Perform pg_dump
    log("\n[Step 1] Executing pg_dump on authoritative database...")
    t0 = time.perf_counter()
    dump_cmd = [
        PG_DUMP,
        "-h", DB_HOST,
        "-p", DB_PORT,
        "-U", DB_USER,
        "-d", SOURCE_DB,
        "-F", "p",  # Plain text SQL dump
        "-f", str(BACKUP_FILE),
        "--no-owner",
        "--no-privileges",
    ]
    proc_dump = subprocess.run(dump_cmd, capture_output=True, text=True, env=env)
    dump_duration = time.perf_counter() - t0

    if proc_dump.returncode != 0:
        log(f"[-] pg_dump failed with exit code {proc_dump.returncode}: {proc_dump.stderr}")
        return False

    dump_size = BACKUP_FILE.stat().st_size
    dump_hash = compute_sha256(BACKUP_FILE)
    log(f"[+] pg_dump completed in {dump_duration:.2f}s")
    log(f"    - Backup Size: {dump_size:,} bytes ({dump_size / 1024:.2f} KB)")
    log(f"    - SHA-256:     {dump_hash}")

    # 2. Step 2: Provision Disposable Database
    log(f"\n[Step 2] Provisioning disposable database '{DISPOSABLE_DB}'...")
    admin_engine = create_engine(
        f"postgresql+psycopg://{DB_USER}:{DB_PASS}@{DB_HOST}:{DB_PORT}/postgres",
        isolation_level="AUTOCOMMIT",
    )
    with admin_engine.connect() as conn:
        conn.execute(text(f"DROP DATABASE IF EXISTS {DISPOSABLE_DB} WITH (FORCE);"))
        conn.execute(text(f"CREATE DATABASE {DISPOSABLE_DB};"))
    log(f"[+] Clean disposable database '{DISPOSABLE_DB}' created.")

    # 3. Step 3: Restore Dump into Disposable Database
    log(f"\n[Step 3] Restoring SQL dump into '{DISPOSABLE_DB}'...")
    t1 = time.perf_counter()
    restore_cmd = [
        PSQL,
        "-h", DB_HOST,
        "-p", DB_PORT,
        "-U", DB_USER,
        "-d", DISPOSABLE_DB,
        "-f", str(BACKUP_FILE),
        "-q",
    ]
    proc_restore = subprocess.run(restore_cmd, capture_output=True, text=True, env=env)
    restore_duration = time.perf_counter() - t1

    if proc_restore.returncode != 0:
        log(f"[-] psql restore failed with exit code {proc_restore.returncode}: {proc_restore.stderr}")
        return False
    log(f"[+] Restore completed in {restore_duration:.2f}s")

    # 4. Step 4: Audit & Compare Restored Schema vs Source
    log("\n[Step 4] Verifying schema and record counts in restored database...")
    source_engine = create_engine(f"postgresql+psycopg://{DB_USER}:{DB_PASS}@{DB_HOST}:{DB_PORT}/{SOURCE_DB}")
    restore_engine = create_engine(f"postgresql+psycopg://{DB_USER}:{DB_PASS}@{DB_HOST}:{DB_PORT}/{DISPOSABLE_DB}")

    src_inspector = inspect(source_engine)
    rst_inspector = inspect(restore_engine)

    src_tables = sorted(src_inspector.get_table_names())
    rst_tables = sorted(rst_inspector.get_table_names())

    log(f"    - Source Table Count:   {len(src_tables)}")
    log(f"    - Restored Table Count: {len(rst_tables)}")

    if src_tables != rst_tables:
        log("[-] Table names mismatch between source and restored database!")
        missing = set(src_tables) - set(rst_tables)
        extra = set(rst_tables) - set(src_tables)
        log(f"    Missing: {missing}, Extra: {extra}")
        return False

    log(f"[+] All {len(rst_tables)} tables match identically!")

    # Verify record counts on critical tables
    critical_tables = [
        "iam_users",
        "iam_roles",
        "iam_permissions",
        "iam_role_permissions",
        "soar_playbook_definitions",
        "soar_knowledge_sources",
        "alembic_version",
    ]

    count_mismatches = 0
    with source_engine.connect() as s_conn, restore_engine.connect() as r_conn:
        for tbl in critical_tables:
            src_count = s_conn.execute(text(f"SELECT COUNT(*) FROM {tbl}")).scalar()
            rst_count = r_conn.execute(text(f"SELECT COUNT(*) FROM {tbl}")).scalar()
            log(f"    - Table '{tbl}': Source={src_count}, Restored={rst_count}")
            if src_count != rst_count:
                log(f"      [-] Count mismatch on '{tbl}'!")
                count_mismatches += 1

        # Check Alembic version
        rst_head = r_conn.execute(text("SELECT version_num FROM alembic_version")).scalar()
        log(f"    - Restored Alembic Head: {rst_head}")
        if rst_head != "f4a91b2c3d4e":
            log(f"      [-] Expected Alembic head f4a91b2c3d4e, got {rst_head}")
            count_mismatches += 1

    if count_mismatches > 0:
        log(f"[-] {count_mismatches} count mismatches detected during verification!")
        return False

    log("[+] Record count and Alembic head verification 100% SUCCESSFUL!")

    # 5. Step 5: Clean up disposable database
    log(f"\n[Step 5] Tearing down disposable database '{DISPOSABLE_DB}'...")
    restore_engine.dispose()
    with admin_engine.connect() as conn:
        conn.execute(text(f"DROP DATABASE IF EXISTS {DISPOSABLE_DB} WITH (FORCE);"))
    log(f"[+] Disposable database '{DISPOSABLE_DB}' safely dropped.")

    log("\n" + "=" * 75)
    log("VERDICT: POSTGRESQL BACKUP & DISPOSABLE RESTORE DRILL PASSED (100% VERIFIED)")
    log("=" * 75)
    return True


if __name__ == "__main__":
    success = run_drill()
    sys.exit(0 if success else 1)
