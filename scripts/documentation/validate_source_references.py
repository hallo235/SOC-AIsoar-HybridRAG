"""
scripts/documentation/validate_source_references.py
Mission 4N.22: Automated Documentation Drift Detection Tooling.
Validates that physical source code paths and directories cited in canonical documents exist on disk.
Exits with 0 on success, or 1 if invalid/stale source references are detected.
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
]


def extract_source_references(text: str) -> set[str]:
    """Extract code path references matching project directory prefixes."""
    refs = set()
    for line in text.splitlines():
        # Match backtick spans
        backtick_matches = re.findall(r"`([^`]+)`", line)
        for m in backtick_matches:
            m_clean = m.strip()
            if any(m_clean.startswith(prefix) for prefix in ["soar/", "soc_dashboard/", "scripts/", "tests/", "migrations/", "data/"]):
                cleaned = m_clean.split("#")[0].split(":")[0].rstrip(",.;()[]")
                if "file:///" in cleaned:
                    cleaned = cleaned.split("file:///")[-1]
                refs.add(cleaned)

        # Match markdown link paths
        link_matches = re.findall(r"\]\(([^)]+)\)", line)
        for m in link_matches:
            m_clean = m.strip()
            if "file:///" in m_clean:
                path_part = m_clean.split("file:///")[-1].replace("\\", "/")
                repo_norm = str(REPO_ROOT).replace("\\", "/")
                if repo_norm in path_part:
                    rel = path_part.split(repo_norm)[-1].lstrip("/")
                    cleaned = rel.split("#")[0].split(":")[0].rstrip(",.;()[]")
                    refs.add(cleaned)
            elif any(m_clean.startswith(prefix) for prefix in ["soar/", "soc_dashboard/", "scripts/", "tests/", "migrations/", "data/"]):
                cleaned = m_clean.split("#")[0].split(":")[0].rstrip(",.;()[]")
                refs.add(cleaned)

    return refs


def is_valid_reference(ref: str) -> bool:
    """Check if a reference exists as a file, directory, or valid glob pattern."""
    # Skip template placeholders like <vendor>_adapter.py or <target>
    if "<" in ref or ">" in ref or "..." in ref:
        return True

    # Handle directory references ending with /
    if ref.endswith("/"):
        clean_dir = ref.rstrip("/")
        return (REPO_ROOT / clean_dir).is_dir()

    # Handle glob patterns like scripts/evaluate_*.py
    if "*" in ref:
        matches = list(REPO_ROOT.glob(ref))
        return len(matches) > 0

    target = REPO_ROOT / ref
    return target.exists()


def main() -> int:
    print("=" * 70)
    print("DRIFT DETECTION: VALIDATING SOURCE CODE REFERENCES IN CANONICAL DOCS")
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

    total_scanned = len(target_files)
    missing_refs: list[tuple[str, str]] = []
    all_refs_checked = set()

    for doc_path in target_files:
        content = doc_path.read_text(encoding="utf-8")
        refs = extract_source_references(content)
        for ref in refs:
            all_refs_checked.add(ref)
            if not is_valid_reference(ref):
                missing_refs.append((str(doc_path.relative_to(REPO_ROOT)), ref))

    print(f"Canonical Documents Audited: {total_scanned}")
    print(f"Unique Physical Source References Checked: {len(all_refs_checked)}")

    if missing_refs:
        print(f"\n[FAIL] Found {len(missing_refs)} invalid physical source references:")
        for doc, ref in missing_refs:
            print(f"  - {doc} references non-existent path: '{ref}'")
        return 1
    else:
        print("[PASS] All referenced source files and directories physically exist on disk.")
        return 0


if __name__ == "__main__":
    sys.exit(main())
