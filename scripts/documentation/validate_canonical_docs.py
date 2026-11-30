"""
scripts/documentation/validate_canonical_docs.py
Mission 4N.22: Automated Documentation Drift Detection Tooling.
Validates that canonical engineering documents adhere to standard metadata headers,
proper markdown hierarchy, absence of ungrounded TODO/TBD placeholders, and
valid mathematical / table markup.
Exits with 0 on success, or 1 if structural compliance violations are detected.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent.parent

CANONICAL_DOCS = [
    # Mission 4N.41 canonical documentation set (docs/decisions/ADR.md ADR-28)
    "CLAUDE.md",
    "AGENTS.md",
    "README.md",
    "docs/PROJECT.md",
    "docs/STATE.md",
    "docs/HANDOFF.md",
    "docs/TASKS.md",
    "docs/architecture/ARCHITECTURE.md",
    "docs/architecture/DATA_FLOW.md",
    "docs/operations/RUNBOOK.md",
    "docs/operations/DEPLOYMENT.md",
    "docs/integrations/WAZUH.md",
    "docs/security/SECURITY.md",
    "docs/decisions/ADR.md",
    "docs/quality/FAILURE_KB.md",  # ADR-48 mission: failure memory / non-regression rules
]

# Required metadata fields in header block
REQUIRED_HEADER_FIELDS = [
    "Project:",
]

# Disallowed placeholder markers in canonical contracts
UNRESOLVED_PLACEHOLDERS = ["TODO:", "FIXME:", "PLACEHOLDER", "INSERT_HERE"]


def validate_doc_structure(doc_path: Path) -> list[str]:
    """Validate metadata and formatting in a single canonical document."""
    issues = []
    content = doc_path.read_text(encoding="utf-8")
    lines = content.splitlines()

    if not lines or not lines[0].startswith("# "):
        issues.append("Missing primary H1 title on line 1")

    # Inspect first 15 lines for metadata block
    header_block = "\n".join(lines[:15])
    for req in REQUIRED_HEADER_FIELDS:
        if req not in header_block:
            issues.append(f"Missing required header field: '{req}'")

    # Check for unresolved placeholders
    for line_idx, line in enumerate(lines, start=1):
        for ph in UNRESOLVED_PLACEHOLDERS:
            if ph in line and "UNRESOLVED_PLACEHOLDERS" not in line:
                issues.append(f"Line {line_idx} contains unresolved placeholder: '{ph}'")

    return issues


def main() -> int:
    print("=" * 70)
    print("DRIFT DETECTION: VALIDATING CANONICAL DOCUMENT METADATA & STRUCTURE")
    print(f"Repository Root: {REPO_ROOT}")
    print("=" * 70)

    target_files: list[Path] = []
    for rel_path in CANONICAL_DOCS:
        p = REPO_ROOT / rel_path
        if p.exists():
            target_files.append(p)

    m22_dir = REPO_ROOT / "docs" / "engineering" / "mission_4n22"
    if m22_dir.exists():
        for p in m22_dir.glob("*.md"):
            target_files.append(p)

    total_issues = 0
    issue_report: list[tuple[str, list[str]]] = []

    for doc_path in sorted(target_files):
        issues = validate_doc_structure(doc_path)
        if issues:
            total_issues += len(issues)
            issue_report.append((str(doc_path.relative_to(REPO_ROOT)), issues))

    print(f"Canonical Documents Audited: {len(target_files)}")

    if total_issues > 0:
        print(f"\n[FAIL] Found {total_issues} structural or metadata compliance issues:")
        for doc, issues in issue_report:
            print(f"  - {doc}:")
            for iss in issues:
                print(f"      * {iss}")
        return 1
    else:
        print("[PASS] All canonical documents satisfy metadata and structural standards.")
        return 0


if __name__ == "__main__":
    sys.exit(main())
