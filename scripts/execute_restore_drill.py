"""
scripts/execute_restore_drill.py
Mission 4N.1: Backup Restore Drill & Verification Script.

Executes:
1. Verify SHA-256 manifest of the backup directory.
2. Restore backup into an isolated directory (D:\\<workspace>\\backups\\restore_drill_test).
3. Validate restored components (source, git, config, migrations, docs, tests).
4. Run a controlled subset of pytest tests inside the restored copy.
5. Clean up temporary restored copy after test verification.
6. Output comprehensive drill metrics.
"""

import hashlib
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BACKUP_DIR = Path(os.getenv("BACKUP_DIR", r"D:\<workspace>\backups\SOC-AIsoar-HybridRAG_recovery_4k" if os.name == "nt" else "/tmp/soc_backups/SOC-AIsoar-HybridRAG_recovery_4k")).resolve()
RESTORE_TARGET = Path(os.getenv("RESTORE_TARGET", r"D:\<workspace>\backups\restore_drill_test" if os.name == "nt" else "/tmp/soc_backups/restore_drill_test")).resolve()
MANIFEST_FILE = BACKUP_DIR / "BACKUP_SHA256_MANIFEST.txt"


def compute_sha256(filepath: Path) -> str:
    hasher = hashlib.sha256()
    with open(filepath, "rb") as f:
        while chunk := f.read(65536):
            hasher.update(chunk)
    return hasher.hexdigest()


def _force_remove_readonly(func, path, _):
    import stat
    try:
        os.chmod(path, stat.S_IWRITE)
        func(path)
    except Exception:
        pass


def main():
    print("=" * 70)
    print("MISSION 4N.1: BACKUP RESTORE DRILL EXECUTION")
    print("=" * 70)

    if not BACKUP_DIR.exists():
        print(f"[-] ERROR: Backup directory not found at {BACKUP_DIR}")
        sys.exit(1)

    # 1. Verify Manifest
    print(f"[*] Step 1: Verifying SHA-256 manifest in {BACKUP_DIR}...")
    start_v = time.perf_counter()
    with open(MANIFEST_FILE, "r", encoding="utf-8") as f:
        lines = [line.strip() for line in f if line.strip()]

    total_manifest = len(lines)
    mismatches = []
    missing = []

    for line in lines:
        parts = line.split("  ", 1)
        if len(parts) != 2:
            continue
        expected_hash, rel_path = parts
        file_path = BACKUP_DIR / rel_path
        if not file_path.exists():
            missing.append(rel_path)
            continue
        actual_hash = compute_sha256(file_path)
        if actual_hash != expected_hash:
            mismatches.append((rel_path, expected_hash, actual_hash))

    verify_time = time.perf_counter() - start_v
    print(f"[+] Step 1 Completed in {verify_time:.2f}s:")
    print(f"    - Manifest entries: {total_manifest}")
    print(f"    - Verified bit-for-bit: {total_manifest - len(missing) - len(mismatches)}")
    print(f"    - Missing files: {len(missing)}")
    print(f"    - Hash mismatches: {len(mismatches)}")

    if missing or mismatches:
        print("[-] Verification failed!")
        sys.exit(1)

    # 2. Restore into target directory
    print(f"\n[*] Step 2: Restoring backup to {RESTORE_TARGET}...")
    if RESTORE_TARGET.exists():
        shutil.rmtree(RESTORE_TARGET, onexc=_force_remove_readonly)

    start_r = time.perf_counter()
    # Copy directory tree
    shutil.copytree(BACKUP_DIR, RESTORE_TARGET, dirs_exist_ok=True)
    restore_time = time.perf_counter() - start_r

    total_restored_files = sum(1 for _ in RESTORE_TARGET.rglob("*") if _.is_file())
    total_restored_bytes = sum(_.stat().st_size for _ in RESTORE_TARGET.rglob("*") if _.is_file())
    print(f"[+] Step 2 Completed in {restore_time:.2f}s:")
    print(f"    - Restored files: {total_restored_files}")
    print(f"    - Restored size: {total_restored_bytes / (1024*1024):.2f} MiB")

    # 3. Component Verification
    print(f"\n[*] Step 3: Auditing restored components...")
    components = {
        "Source files (soar/)": (RESTORE_TARGET / "soar").is_dir(),
        "UI Console (soc_dashboard/)": (RESTORE_TARGET / "soc_dashboard").is_dir(),
        "Git metadata (.git/)": (RESTORE_TARGET / ".git").is_dir(),
        "Config template (.env.example)": (RESTORE_TARGET / ".env.example").is_file(),
        "Dependencies (requirements.txt)": (RESTORE_TARGET / "requirements.txt").is_file(),
        "Migrations (migrations/ & alembic.ini)": (RESTORE_TARGET / "migrations").is_dir() and (RESTORE_TARGET / "alembic.ini").is_file(),
        "Documentation (docs/)": (RESTORE_TARGET / "docs").is_dir(),
        "Test suite & fixtures (tests/)": (RESTORE_TARGET / "tests").is_dir(),
    }
    for comp, exists in components.items():
        status = "OK" if exists else "MISSING"
        print(f"    - {comp}: [{status}]")

    all_components_ok = all(components.values())
    if not all_components_ok:
        print("[-] Component audit failed!")
        sys.exit(1)

    # 4. Controlled Test Run inside Restored Copy
    print(f"\n[*] Step 4: Executing controlled test subset inside restored copy...")
    test_files = [
        "tests/test_iam_core.py",
        "tests/test_durable_ingestion_queue.py",
        "tests/test_phase1_recommendation_pipeline.py",
    ]
    cmd = [
        sys.executable,
        "-m",
        "pytest",
        "-q",
        *[str(RESTORE_TARGET / tf) for tf in test_files],
    ]
    env = os.environ.copy()
    env["PYTHONPATH"] = str(RESTORE_TARGET)

    start_t = time.perf_counter()
    proc = subprocess.run(cmd, cwd=str(RESTORE_TARGET), capture_output=True, text=True, env=env)
    test_time = time.perf_counter() - start_t

    print(f"[+] Step 4 Completed in {test_time:.2f}s:")
    print(f"    - Exit code: {proc.returncode}")
    print(f"    - Pytest output:\n{proc.stdout.strip()}")
    if proc.stderr:
        print(f"    - Stderr: {proc.stderr.strip()}")

    test_passed = proc.returncode == 0

    # 5. Cleanup
    print(f"\n[*] Step 5: Cleaning up restore target directory...")
    if RESTORE_TARGET.exists():
        shutil.rmtree(RESTORE_TARGET, onexc=_force_remove_readonly)
    print(f"[+] Cleaned up {RESTORE_TARGET} successfully.")

    print("\n" + "=" * 70)
    print(f"RESTORE DRILL VERDICT: {'SUCCESSFUL' if test_passed else 'FAILED'}")
    print("=" * 70)


if __name__ == "__main__":
    main()
