"""
scripts/create_recovery_backup.py
Mission 4K - Phase 4K.2: Full Local Recovery Backup and Verification.
"""

import os
import sys
import shutil
import hashlib
import time
from pathlib import Path

def hash_file(filepath: Path) -> str:
    h = hashlib.sha256()
    with open(filepath, "rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest()

def main():
    repo_root = Path(__file__).resolve().parent.parent
    backup_base = repo_root.parent / "backups"
    backup_dir = backup_base / "SOC-AIsoar-HybridRAG_recovery_4k"

    print("=" * 75)
    print("MISSION 4K — FULL LOCAL RECOVERY BACKUP & CHANGE SAFETY")
    print("=" * 75)
    print(f"Original Repository: {repo_root}")
    print(f"Target Backup Path:  {backup_dir}")
    print(f"Backup Timestamp:    {time.strftime('%Y-%m-%d %H:%M:%S UTC', time.gmtime())}")

    backup_base.mkdir(parents=True, exist_ok=True)
    if backup_dir.exists():
        print(f"Removing previous backup at {backup_dir}...")
        shutil.rmtree(backup_dir)

    print("Copying repository tree...")
    t0 = time.time()
    # We copy everything, ignoring transient cache directories
    ignore_patterns = shutil.ignore_patterns(".pytest_cache", "__pycache__", "*.pyc")
    shutil.copytree(repo_root, backup_dir, ignore=ignore_patterns, symlinks=False)
    copy_duration = time.time() - t0
    print(f"Copy completed in {copy_duration:.2f} seconds.")

    # Verification: File counts and size
    print("\nVerifying file counts and bytes...")
    src_files = []
    for root, dirs, files in os.walk(repo_root):
        if any(skip in root for skip in (".pytest_cache", "__pycache__")):
            continue
        for f in files:
            if f.endswith(".pyc"):
                continue
            src_files.append(Path(root) / f)

    dst_files = []
    for root, dirs, files in os.walk(backup_dir):
        if any(skip in root for skip in (".pytest_cache", "__pycache__")):
            continue
        for f in files:
            if f.endswith(".pyc"):
                continue
            dst_files.append(Path(root) / f)

    src_count = len(src_files)
    dst_count = len(dst_files)
    src_size = sum(f.stat().st_size for f in src_files)
    dst_size = sum(f.stat().st_size for f in dst_files)

    print(f"Source Files: {src_count} | Size: {src_size / 1024 / 1024:.2f} MiB")
    print(f"Backup Files: {dst_count} | Size: {dst_size / 1024 / 1024:.2f} MiB")
    assert src_count == dst_count, f"File count mismatch: {src_count} != {dst_count}"
    assert src_size == dst_size, f"Size mismatch: {src_size} != {dst_size}"

    # SHA-256 Checksum Verification on critical files
    print("\nVerifying SHA-256 Checksums across all critical files...")
    verified_files = 0
    mismatches = []
    manifest_lines = []

    for s_file in src_files:
        rel = s_file.relative_to(repo_root)
        d_file = backup_dir / rel
        if not d_file.exists():
            mismatches.append(f"Missing in backup: {rel}")
            continue

        s_hash = hash_file(s_file)
        d_hash = hash_file(d_file)
        if s_hash != d_hash:
            mismatches.append(f"Hash mismatch on {rel}: {s_hash} != {d_hash}")
        else:
            verified_files += 1
            manifest_lines.append(f"{s_hash}  {rel.as_posix()}\n")

    manifest_path = backup_dir / "BACKUP_SHA256_MANIFEST.txt"
    manifest_path.write_text("".join(manifest_lines), encoding="utf-8")

    print(f"Total SHA-256 Verified Files: {verified_files} / {src_count}")
    print(f"Hash Mismatches: {len(mismatches)}")
    if mismatches:
        for m in mismatches[:10]:
            print(f"  ERROR: {m}")
        sys.exit(1)

    print("\n[SUCCESS] Backup integrity 100% verified. Zero mismatches.")
    print("=" * 75)

if __name__ == "__main__":
    main()
