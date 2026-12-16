"""
scripts/documentation/run_all_checks.py
Mission 4N.22: Master Documentation Drift Detection Orchestrator.
Sequentially executes:
  1. validate_links.py (Markdown link resolution)
  2. validate_source_references.py (Physical code path existence)
  3. validate_gemini_catalog.py (Gemini model governance & catalog compliance)
  4. validate_canonical_docs.py (Metadata headers and structural standards)

Exits with code 0 if ALL checks pass, or 1 if any check fails.
"""

from __future__ import annotations

import io
import subprocess
import os
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
DOCS_SCRIPTS_DIR = REPO_ROOT / "scripts" / "documentation"

CHECKS = [
    ("Link Integrity", DOCS_SCRIPTS_DIR / "validate_links.py"),
    ("Source Code Path References", DOCS_SCRIPTS_DIR / "validate_source_references.py"),
    ("Gemini Model Governance", DOCS_SCRIPTS_DIR / "validate_gemini_catalog.py"),
    ("Canonical Metadata & Structure", DOCS_SCRIPTS_DIR / "validate_canonical_docs.py"),
]


def main() -> int:
    # 4N.38: emoji output crashed on Windows consoles using a legacy code page (e.g. cp1258).
    if isinstance(sys.stdout, io.TextIOWrapper):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    child_env = {**os.environ, "PYTHONIOENCODING": "utf-8"}
    print("=" * 80)
    print("🚀 SOC-AISOAR-HYBRIDRAG — DOCUMENTATION DRIFT DETECTION SUITE")
    print(f"Repository Root: {REPO_ROOT}")
    print("=" * 80)

    overall_pass = True
    results: list[tuple[str, bool, str]] = []

    for name, script_path in CHECKS:
        print(f"\n[RUNNING CHECK] {name} ({script_path.name})...")
        cmd = [sys.executable, str(script_path)]
        try:
            res = subprocess.run(
                cmd,
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                env=child_env,
                check=False,
            )
            passed = (res.returncode == 0)
            if not passed:
                overall_pass = False
            results.append((name, passed, res.stdout + ("\n" + res.stderr if res.stderr else "")))
            status_badge = "[PASS]" if passed else "[FAIL]"
            print(f"{status_badge} {name}: Completed with exit code {res.returncode}")
            if not passed:
                print(res.stdout)
                if res.stderr:
                    print(res.stderr)
        except Exception as e:
            overall_pass = False
            results.append((name, False, str(e)))
            print(f"[ERROR] Failed to execute {name}: {e}")

    print("\n" + "=" * 80)
    print("📋 DRIFT DETECTION SUITE SUMMARY RESULTS")
    print("=" * 80)
    for name, passed, _ in results:
        status_str = "✅ PASS" if passed else "❌ FAIL"
        print(f"  {status_str:10} | {name}")
    print("=" * 80)

    if overall_pass:
        print("\n🎉 ALL DOCUMENTATION DRIFT CHECKS PASSED. SYSTEM IS FULLY CANONICAL.")
        return 0
    else:
        print("\n💥 ONE OR MORE DRIFT CHECKS FAILED. PLEASE REMEDIATE FINDINGS ABOVE.")
        return 1


if __name__ == "__main__":
    sys.exit(main())
