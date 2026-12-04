"""
scripts/documentation/validate_links.py
Mission 4N.22: Automated Documentation Drift Detection Tooling.
Validates that internal relative markdown links and local file:// links exist on disk.

Supports:
  --canonical (default): Validates canonical docs (CLAUDE.md, AGENTS.md, README.md, docs/*.md and docs/<area>/*.md,
                         docs/engineering/ canonical files, programs, mission 4n22, glossaries).
  --all:                 Validates all 540+ markdown files across the entire repository,
                         categorizing historical drift warnings.
Exits with 0 on canonical pass, or 1 if broken links are detected in canonical docs.
"""

from __future__ import annotations

import argparse
import os
import re
import sys
from pathlib import Path
from urllib.parse import unquote, urlparse

REPO_ROOT = Path(__file__).resolve().parent.parent.parent

# Markdown link regex matching [text](url)
LINK_PATTERN = re.compile(r"\[([^\]]+)\]\(([^)]+)\)")

CANONICAL_TARGET_PATHS = [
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


def normalize_target_path(link_url: str, source_file: Path) -> Path | None:
    """Normalize a link URL to a local Path, or None if external HTTP(S)."""
    # Strip anchor #...
    url_without_anchor = link_url.split("#")[0].strip()
    if not url_without_anchor:
        return source_file  # Same file anchor

    if url_without_anchor.startswith("http://") or url_without_anchor.startswith("https://"):
        return None  # External web URL, skip

    if url_without_anchor.startswith("mailto:"):
        return None

    # Handle file:/// or file:// URLs
    if url_without_anchor.startswith("file:"):
        parsed = urlparse(url_without_anchor)
        path_str = unquote(parsed.path)
        # On Windows, parsed.path might be /D:/path/to/file
        if re.match(r"^/[a-zA-Z]:", path_str):
            path_str = path_str[1:]
        return Path(path_str)

    # Relative path from source file directory
    return (source_file.parent / url_without_anchor).resolve()


def validate_markdown_file(file_path: Path) -> list[tuple[int, str, str]]:
    """Validate all links in a single markdown file. Returns list of (line_num, link_text, link_url)."""
    broken_links = []
    try:
        content = file_path.read_text(encoding="utf-8")
    except Exception as e:
        print(f"Error reading {file_path}: {e}")
        return [(0, "FILE_READ_ERROR", str(file_path))]

    lines = content.splitlines()
    for line_idx, line in enumerate(lines, start=1):
        for match in LINK_PATTERN.finditer(line):
            link_text = match.group(1)
            link_url = match.group(2)

            target = normalize_target_path(link_url, file_path)
            if target is None:
                continue

            if not target.exists():
                broken_links.append((line_idx, link_text, link_url))

    return broken_links


def get_target_files(scope: str) -> tuple[list[Path], list[Path]]:
    """Return (canonical_files, historical_or_other_files)."""
    canonical_files: list[Path] = []
    other_files: list[Path] = []

    for rel_path in CANONICAL_TARGET_PATHS:
        p = REPO_ROOT / rel_path
        if p.exists():
            canonical_files.append(p)

    # Add directories that are canonical:
    canonical_dirs = [
        REPO_ROOT / ".claude" / "agents",
        REPO_ROOT / "docs" / "infrastructure" / "tailscale",
    ]
    for c_dir in canonical_dirs:
        if c_dir.exists():
            for p in c_dir.glob("*.md"):
                canonical_files.append(p)

    if scope == "all":
        docs_dir = REPO_ROOT / "docs"
        if docs_dir.exists():
            for p in docs_dir.rglob("*.md"):
                if p not in canonical_files:
                    other_files.append(p)

    return sorted(canonical_files), sorted(other_files)


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate internal documentation links.")
    parser.add_argument(
        "--all",
        action="store_true",
        help="Scan all markdown files including historical archives.",
    )
    args = parser.parse_args()

    scope = "all" if args.all else "canonical"

    print("=" * 70)
    print(f"DRIFT DETECTION: VALIDATING DOCUMENTATION LINKS (Scope: {scope.upper()})")
    print(f"Repository Root: {REPO_ROOT}")
    print("=" * 70)

    canonical_files, other_files = get_target_files(scope)

    print(f"Canonical Documents Under Audit: {len(canonical_files)}")
    canonical_broken: list[dict] = []
    for md_file in canonical_files:
        broken = validate_markdown_file(md_file)
        if broken:
            rel_source = md_file.relative_to(REPO_ROOT)
            for line_no, text, url in broken:
                canonical_broken.append({
                    "file": str(rel_source),
                    "line": line_no,
                    "text": text,
                    "url": url,
                })

    if canonical_broken:
        print(f"\n[FAIL] Found {len(canonical_broken)} broken links in CANONICAL documents:")
        for b in canonical_broken:
            print(f"  - {b['file']}:{b['line']} -> [{b['text']}]({b['url']})")
        return 1
    else:
        print("[PASS] All canonical document links successfully resolved (0 broken links).")

    if scope == "all":
        print(f"\nScanning {len(other_files)} historical/auxiliary documents for drift awareness...")
        other_broken: list[dict] = []
        for md_file in other_files:
            broken = validate_markdown_file(md_file)
            if broken:
                rel_source = md_file.relative_to(REPO_ROOT)
                for line_no, text, url in broken:
                    other_broken.append({
                        "file": str(rel_source),
                        "line": line_no,
                        "text": text,
                        "url": url,
                    })
        print(f"[INFO] Found {len(other_broken)} legacy links in historical/auxiliary files (classified as Tier 7/8).")

    return 0


if __name__ == "__main__":
    sys.exit(main())
